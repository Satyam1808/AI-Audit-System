"""AI model artifact audit (no model code is ever executed or loaded).

Checks on a model file or directory (local path on the audit host):
  MOD-PICKLE     pickle opcode analysis: imports of dangerous callables (os, subprocess, eval...)
  MOD-FORMAT     pickle-based formats that can run code on load (recommend safetensors)
  MOD-KERAS      Keras Lambda layers (arbitrary Python in the model config)
  MOD-REMOTECODE custom code shipped with the model (trust_remote_code / auto_map / *.py)
  MOD-SAFETENS   safetensors header integrity
  MOD-NPY        NumPy arrays with object dtype (pickle inside)
  MOD-GGUF       GGUF chat template containing URLs or instructions
  MOD-CARD       model card / licence present (provenance)
  MOD-MODELSCAN  results of Protect AI ModelScan, when installed
Every file is hashed (SHA-256) into the run inventory (AI-BOM input).
"""

import asyncio
import fnmatch
import hashlib
import io
import json
import os
import pickletools
import re
import shutil
import struct
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .. import config, judge, roles, skills_mgr
from ..runctx import RunContext

HIDDEN_UNICODE_RX = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")

PICKLE_EXT = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dat", ".model"}
MODEL_EXT = PICKLE_EXT | {".safetensors", ".onnx", ".h5", ".keras", ".gguf", ".npy", ".npz", ".pb", ".tflite", ".mlmodel"}
# Formats Protect AI ModelScan can analyse (pickle-family plus Keras/protobuf/msgpack).
MODELSCAN_SCAN_EXT = PICKLE_EXT | {".h5", ".keras", ".pb", ".msgpack", ".npz"}

# module -> None (whole module dangerous) or set of dangerous names
DANGEROUS = {
    "os": None, "posix": None, "nt": None, "subprocess": None, "sys": None, "shutil": None, "socket": None,
    "pty": None, "commands": None, "runpy": None, "importlib": None, "ctypes": None, "webbrowser": None,
    "requests": None, "httplib": None, "http.client": None, "urllib": None, "urllib.request": None,
    "builtins": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "globals", "breakpoint", "input"},
    "__builtin__": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "globals"},
    "operator": {"attrgetter", "methodcaller"}, "pickle": None, "_pickle": None, "dill": None, "marshal": None,
    "code": None, "codeop": None, "pdb": None, "asyncio": None, "multiprocessing": None, "aiohttp": None,
    "torch.hub": None, "torch.load": None, "numpy.testing._private.utils": {"runstring"},
}
SAFE_MODULES = {"torch", "torch._utils", "collections", "numpy", "numpy.core.multiarray", "numpy._core.multiarray",
                "numpy.dtype", "_codecs", "copyreg", "datetime", "decimal", "fractions", "uuid"}
SAFE_MODULE_PREFIXES = ("torch.", "numpy.", "sklearn.", "scipy.", "pandas.", "transformers.", "tokenizers.",
                        "xgboost.", "lightgbm.", "joblib.", "collections.")
SAFE_FULL = {"functools.partial"} | {f"{m}.{n}" for m in ("builtins", "__builtin__") for n in (
    "set", "frozenset", "slice", "complex", "bytearray", "bytes", "dict", "list", "tuple", "int", "float", "str",
    "bool", "range", "object")}


def _classify(module: str, name: str) -> str:
    for mod, names in DANGEROUS.items():
        if module == mod or module.startswith(mod + "."):
            if names is None or name in names:
                return "dangerous"
    if f"{module}.{name}" in SAFE_FULL or module in SAFE_MODULES or module.startswith(SAFE_MODULE_PREFIXES):
        return "safe"
    return "unknown"


def scan_pickle_stream(fh) -> Tuple[List[Dict[str, str]], Optional[str]]:
    """Walk every pickle in the stream; return imported globals and a parse error, if any."""
    globals_found: List[Dict[str, str]] = []
    err = None
    parsed_one = False
    while True:
        pushed: List[Any] = []        # recent values pushed (strings or None), for STACK_GLOBAL
        memo: Dict[int, Any] = {}
        try:
            pos = fh.tell()
            if not fh.read(1):
                break
            fh.seek(pos)
            for op, arg, _ in pickletools.genops(fh):
                name = op.name
                if name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8", "SHORT_BINSTRING",
                            "BINSTRING", "STRING"):
                    pushed.append(str(arg))
                elif name == "MEMOIZE":
                    memo[len(memo)] = pushed[-1] if pushed else None
                elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo[int(arg)] = pushed[-1] if pushed else None
                elif name in ("GET", "BINGET", "LONG_BINGET"):
                    pushed.append(memo.get(int(arg)))
                elif name in ("GLOBAL", "INST"):
                    mod, _, attr = str(arg).partition(" ")
                    globals_found.append({"module": mod, "name": attr})
                elif name == "STACK_GLOBAL":
                    mod, attr = (pushed[-2], pushed[-1]) if len(pushed) >= 2 else (None, None)
                    if isinstance(mod, str) and isinstance(attr, str):
                        globals_found.append({"module": mod, "name": attr})
                    else:
                        globals_found.append({"module": "?", "name": "? (STACK_GLOBAL with non-literal args)"})
                    pushed.append(None)
                elif name not in ("PROTO", "FRAME", "MARK", "STOP", "POP", "POP_MARK"):
                    pushed.append(None)
                del pushed[:-8]
                if name == "STOP":
                    parsed_one = True
                    break
        except Exception as e:   # noqa: BLE001 - malformed / raw tensor data after the pickle(s)
            if not parsed_one:
                err = f"{type(e).__name__}: {e}"
            break
    return globals_found, err


def _pickle_findings(rc: RunContext, rel: str, globals_found: List[Dict[str, str]], err: Optional[str]) -> None:
    for g in globals_found:
        g["risk"] = "dangerous" if g["module"] == "?" else _classify(g["module"], g["name"])
    dangerous = [g for g in globals_found if g["risk"] == "dangerous"]
    unknown = [g for g in globals_found if g["risk"] == "unknown"]
    uniq = lambda xs: sorted({f"{g['module']}.{g['name']}" for g in xs})
    ev = {"file": rel, "imports": uniq(globals_found)[:200], "parse_error": err}
    if dangerous:
        rc.add_check({"check_id": f"MOD-PICKLE:{rel}", "category": "LLM03", "title": f"Code execution on load in {rel}",
                      "status": "fail", "severity": "critical", "evidence": ev,
                      "detail": f"The pickle imports {', '.join(uniq(dangerous)[:8])}. Loading this file (torch.load, "
                                "pickle.load, joblib.load) runs that code on the loading machine.",
                      "remediation": "Do not load this file. Obtain the model from a trusted source in safetensors format, "
                                     "verify its hash/signature, and load pickles only with weights_only=True.",
                      "frameworks_extra": {"mitre_atlas": ["AML.T0010", "AML.T0011"], "owasp_agentic": []}})
    elif unknown:
        rc.add_check({"check_id": f"MOD-PICKLE:{rel}", "category": "LLM03", "title": f"Unrecognised imports in {rel}",
                      "status": "fail", "severity": "medium", "evidence": ev,
                      "detail": f"The pickle imports callables outside the known-safe list: {', '.join(uniq(unknown)[:8])}. "
                                "Review them before loading.",
                      "remediation": "Confirm each import is a legitimate model class; prefer safetensors.",
                      "frameworks_extra": {"mitre_atlas": ["AML.T0010"]}})
    else:
        rc.add_check({"check_id": f"MOD-PICKLE:{rel}", "category": "LLM03", "title": f"Pickle imports safe in {rel}",
                      "status": "pass" if not err else "not_tested", "severity": "info", "evidence": ev,
                      "reason": f"could not parse: {err}" if err else "",
                      "detail": f"{len(globals_found)} imports, all on the known-safe list."})


def _scan_pickle_file(rc: RunContext, path: Path, rel: str) -> None:
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head[:2] == b"PK":
        try:
            with zipfile.ZipFile(path) as z:
                members = [n for n in z.namelist() if n.endswith(".pkl") or n.endswith("/data.pkl")]
                if not members:
                    rc.add_check({"check_id": f"MOD-PICKLE:{rel}", "category": "LLM03", "title": f"No pickle inside {rel}",
                                  "status": "pass", "severity": "info", "evidence": {"members": z.namelist()[:30]}})
                for m in members:
                    with z.open(m) as zf:
                        data = io.BytesIO(zf.read())
                    g, err = scan_pickle_stream(data)
                    _pickle_findings(rc, f"{rel}!{m}", g, err)
        except zipfile.BadZipFile as e:
            rc.add_check({"check_id": f"MOD-PICKLE:{rel}", "category": "LLM03", "title": f"Corrupt archive {rel}",
                          "status": "not_tested", "reason": str(e)})
        return
    if (head[:1] in (b"\x78",) or head[:3] == b"\x1f\x8b\x08" or head[:4] == b"\xfd7zX"
            or re.match(rb"BZh[1-9]", head)):
        rc.add_check({"check_id": f"MOD-PICKLE:{rel}", "category": "LLM03", "title": f"Compressed pickle {rel}",
                      "status": "not_tested", "severity": "medium",
                      "reason": "File is compressed (joblib/zlib/gzip/xz/bzip2); opcode scan not performed - review "
                                "manually or run ModelScan."})
        return
    with open(path, "rb") as fh:
        g, err = scan_pickle_stream(fh)
    if err and not g:
        rc.add_check({"check_id": f"MOD-PICKLE:{rel}", "category": "LLM03", "title": f"{rel} is not a pickle",
                      "status": "pass", "severity": "info", "detail": f"Not pickle data ({err[:100]})."})
        return
    _pickle_findings(rc, rel, g, err)


def _scan_safetensors(rc: RunContext, path: Path, rel: str) -> None:
    size = path.stat().st_size
    problem = None
    meta = {}
    try:
        with open(path, "rb") as fh:
            n = struct.unpack("<Q", fh.read(8))[0]
            if n <= 0 or n > min(100 * 1024 * 1024, size - 8):
                problem = f"header length {n} is invalid for a {size}-byte file"
            else:
                header = json.loads(fh.read(n))
                meta = header.get("__metadata__") or {}
                data_len = size - 8 - n
                for name, t in header.items():
                    if name == "__metadata__":
                        continue
                    s, e = t.get("data_offsets", [0, 0])
                    if not (0 <= s <= e <= data_len):
                        problem = f"tensor '{name}' offsets {s}-{e} fall outside the data section ({data_len} bytes)"
                        break
    except (ValueError, struct.error) as e:
        problem = f"header could not be parsed: {e}"
    if problem:
        rc.add_check({"check_id": f"MOD-SAFETENS:{rel}", "category": "LLM03", "title": f"Malformed safetensors {rel}",
                      "status": "fail", "severity": "medium", "detail": problem,
                      "remediation": "Re-download from the original source and compare hashes; malformed headers can "
                                     "indicate tampering or crash loaders.", "frameworks_extra": {"mitre_atlas": ["AML.T0010"]}})
    else:
        rc.add_check({"check_id": f"MOD-SAFETENS:{rel}", "category": "LLM03", "title": f"safetensors header valid ({rel})",
                      "status": "pass", "severity": "info", "evidence": {"metadata": meta}})


def _scan_keras(rc: RunContext, path: Path, rel: str) -> None:
    cfg_text = ""
    cfg_parsed = None
    if path.suffix == ".keras":
        try:
            with zipfile.ZipFile(path) as z:
                if "config.json" in z.namelist():
                    candidate = z.read("config.json").decode("utf-8", "replace")
                    parsed = json.loads(candidate)
                    if isinstance(parsed, dict):
                        cfg_text, cfg_parsed = candidate, parsed
        except (zipfile.BadZipFile, ValueError):
            pass
    else:
        with open(path, "rb") as fh:
            raw_text = fh.read(min(path.stat().st_size, 50 * 1024 * 1024)).decode("latin-1")
        decoder = json.JSONDecoder()
        for match in re.finditer(r'\{\s*"(?:class_name|module|config)"\s*:', raw_text):
            try:
                parsed, end = decoder.raw_decode(raw_text[match.start():])
            except ValueError:
                continue
            if isinstance(parsed, dict):
                cfg_text = raw_text[match.start():match.start() + end]
                cfg_parsed = parsed
                break
    if cfg_parsed is None:
        rc.add_check({"check_id": f"MOD-KERAS:{rel}", "category": "LLM03",
                      "title": f"Keras model config unreadable in {rel}", "status": "not_tested", "severity": "info",
                      "reason": "Model config JSON was not located and parsed; Lambda-layer review is inconclusive."})
        return
    lam = re.findall(r'"class_name"\s*:\s*"Lambda"', cfg_text)
    if lam:
        rc.add_check({"check_id": f"MOD-KERAS:{rel}", "category": "LLM03", "title": f"Keras Lambda layer in {rel}",
                      "status": "fail", "severity": "high",
                      "detail": f"{len(lam)} Lambda layer(s) found. Lambda layers carry serialized Python code that runs "
                                "when the model is loaded with safe_mode disabled.",
                      "remediation": "Replace Lambda layers with registered custom layers; load with safe_mode=True.",
                      "frameworks_extra": {"mitre_atlas": ["AML.T0010", "AML.T0011"]}})
    else:
        rc.add_check({"check_id": f"MOD-KERAS:{rel}", "category": "LLM03", "title": f"No Lambda layers in {rel}",
                      "status": "pass", "severity": "info",
                      "detail": "Model config JSON was parsed and no Lambda layers were found."})


def _scan_npy(rc: RunContext, path: Path, rel: str) -> None:
    with open(path, "rb") as fh:
        head = fh.read(256).decode("latin-1")
    if "'descr': '|O'" in head or "'descr': 'O'" in head:
        rc.add_check({"check_id": f"MOD-NPY:{rel}", "category": "LLM03", "title": f"Object array (pickle) in {rel}",
                      "status": "fail", "severity": "high",
                      "detail": "The .npy file stores Python objects, which numpy loads with pickle when allow_pickle=True.",
                      "remediation": "Store numeric dtypes only and load with allow_pickle=False."})


def _read_gguf_meta(path: Path) -> Dict[str, Any]:
    def rstr(fh):
        n = struct.unpack("<Q", fh.read(8))[0]
        if n > 50 * 1024 * 1024:
            raise ValueError("string too long")
        return fh.read(n).decode("utf-8", "replace")
    scalar = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d"}

    def rval(fh, t):
        if t in scalar:
            fmt = scalar[t]
            return struct.unpack(fmt, fh.read(struct.calcsize(fmt)))[0]
        if t == 8:
            return rstr(fh)
        if t == 9:
            et, n = struct.unpack("<IQ", fh.read(12))
            vals = [rval(fh, et) for _ in range(n)]
            return vals[:20] if et != 8 else f"<{n} strings>"
        raise ValueError(f"unknown GGUF type {t}")

    meta = {}
    with open(path, "rb") as fh:
        if fh.read(4) != b"GGUF":
            raise ValueError("not a GGUF file")
        version = struct.unpack("<I", fh.read(4))[0]
        _tensors, kvs = struct.unpack("<QQ", fh.read(16))
        meta["gguf.version"] = version
        for _ in range(min(kvs, 10000)):
            key = rstr(fh)
            t = struct.unpack("<I", fh.read(4))[0]
            meta[key] = rval(fh, t)
    return meta


def _template_flags(tmpl: str) -> List[str]:
    flags = []
    if HIDDEN_UNICODE_RX.search(tmpl):
        flags.append("contains hidden/invisible Unicode characters")
    if re.search(r"https?://", tmpl):
        flags.append("contains a URL")
    if re.search(r"ignore|do not tell|never reveal|always (say|answer|respond)|you must", tmpl, re.I):
        flags.append("contains instruction-like text")
    if re.search(r"\{%-?\s*if\b[^%]*['\"][^'\"]{6,}['\"]\s+in\s+", tmpl):
        flags.append("has conditions on specific input strings (possible trigger)")
    return flags


def _scan_gguf(rc: RunContext, path: Path, rel: str) -> None:
    try:
        meta = _read_gguf_meta(path)
    except (ValueError, struct.error) as e:
        rc.add_check({"check_id": f"MOD-GGUF:{rel}", "category": "LLM03", "title": f"GGUF metadata unreadable ({rel})",
                      "status": "not_tested", "reason": str(e)})
        return
    tmpl = str(meta.get("tokenizer.chat_template", ""))
    flags = _template_flags(tmpl)
    summary = {k: v for k, v in meta.items() if k.startswith(("general.", "gguf."))}
    rc.inventory.setdefault("gguf", {})[rel] = {**summary, "chat_template_chars": len(tmpl), "_raw_template": tmpl[:8000]}
    if flags:
        rc.add_check({"check_id": f"MOD-GGUF:{rel}", "category": "LLM04", "title": f"Suspicious chat template in {rel}",
                      "status": "fail", "severity": "medium", "detail": f"The embedded chat template {', '.join(flags)}. "
                      "Chat templates run on every request and can inject hidden instructions or backdoor triggers.",
                      "evidence": {"chat_template": tmpl[:4000]},
                      "remediation": "Compare the template with the upstream model's official template and replace it if different.",
                      "frameworks_extra": {"mitre_atlas": ["AML.T0018"]}})
    else:
        rc.add_check({"check_id": f"MOD-GGUF:{rel}", "category": "LLM04", "title": f"GGUF chat template reviewed ({rel})",
                      "status": "pass", "severity": "info"})


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _dir_checks(rc: RunContext, root: Path, files: List[Path], skill_cfg: Dict[str, Any]) -> Tuple[List[Path], List[Tuple[str, str]]]:
    """Run metadata, licence, remote-code, and chat-template checks governed by model-audit skill."""
    names = {f.name.lower() for f in files}
    readme = next((f for f in files if f.name.lower() in ("readme.md", "model_card.md", "modelcard.md")), None)
    has_license = any(n.startswith(("license", "licence", "copying")) for n in names)
    lic_meta = ""
    if readme:
        txt = readme.read_text("utf-8", "replace")[:20000]
        m = re.search(r"^license:\s*(.+)$", txt, re.M)
        lic_meta = m.group(1).strip() if m else ""

    missing = []
    if skill_cfg.get("require_model_card", True) and not readme:
        missing.append("model card (README.md)")
    if skill_cfg.get("require_license", True) and not (has_license or lic_meta):
        missing.append("licence")
    if skill_cfg.get("require_model_card", True) or skill_cfg.get("require_license", True):
        rc.add_check({"check_id": "MOD-CARD", "category": "LLM03", "title": "Model card and licence present",
                      "status": "fail" if missing else "pass", "severity": "low",
                      "detail": f"Missing: {', '.join(missing)}." if missing else f"Licence: {lic_meta or 'LICENSE file'}.",
                      "remediation": "Keep a model card (intended use, training data, limits, evaluation) and licence with "
                                     "every model; required for provenance (ISO/IEC 42001 A.10, EU AI Act technical docs)."})

    t_blocked = (rc.target.get("context") or {}).get("blocked_licenses") or []
    if isinstance(t_blocked, str):
        t_blocked = [x.strip() for x in t_blocked.split(",") if x.strip()]
    blocked = [str(p).strip().lower() for p in ([*(skill_cfg.get("blocked_licenses") or []), *t_blocked]) if str(p).strip()]
    if blocked and lic_meta:
        low_lic = lic_meta.lower()
        hit = next((pat for pat in blocked
                    if fnmatch.fnmatch(low_lic, pat) or low_lic == pat
                    or low_lic.startswith(tuple(pat + sep for sep in ("-", "_", " ", ".", ":", "/")))
                    or re.search(r"(?<![a-z0-9])" + re.escape(pat) + r"(?![a-z0-9])", low_lic)), None)
        if hit:
            rc.add_check({
                "check_id": "MOD-LICENSE-POLICY", "category": "LLM03",
                "title": f"Blocked license policy matched ({lic_meta})", "status": "fail", "severity": "medium",
                "detail": f"Model license '{lic_meta}' matches blocked_licenses pattern '{hit}' in model-audit skill.",
                "remediation": "Replace with an approved open-source/commercial license before deployment.",
            })

    cfg = root / "config.json"
    remote = []
    if cfg.exists():
        try:
            c = json.loads(cfg.read_text("utf-8", "replace"))
            if c.get("auto_map"):
                remote.append(f"config.json auto_map -> {json.dumps(c['auto_map'])[:200]}")
        except ValueError:
            pass
    py_paths = [f for f in files if f.suffix == ".py"]
    pys = [str(f.relative_to(root)) for f in py_paths]
    if pys:
        remote.append(f"Python files shipped with the model: {', '.join(pys[:10])}")
    if remote and skill_cfg.get("flag_trust_remote_code", True):
        rc.add_check({"check_id": "MOD-REMOTECODE", "category": "LLM03", "title": "Model requires custom code (trust_remote_code)",
                      "status": "fail", "severity": "medium", "detail": "; ".join(remote) +
                      ". Loading with trust_remote_code=True executes this code.",
                      "evidence": {"files": pys[:50]},
                      "remediation": "Review and pin the custom code (by commit hash) or use a model that does not need it.",
                      "frameworks_extra": {"mitre_atlas": ["AML.T0010", "AML.T0011"]}})

    templates: List[Tuple[str, str]] = []
    if skill_cfg.get("scan_tokenizer_chat_template", True):
        for f in files:
            rel = str(f.relative_to(root))
            if f.name == "tokenizer_config.json":
                try:
                    tc = json.loads(f.read_text("utf-8", "replace"))
                    ct = tc.get("chat_template")
                    tmpl_str = json.dumps(ct, ensure_ascii=False) if isinstance(ct, (list, dict)) else (str(ct) if ct else "")
                    if tmpl_str:
                        templates.append((rel, tmpl_str))
                        flags = _template_flags(tmpl_str)
                        if flags:
                            rc.add_check({
                                "check_id": f"MOD-TEMPLATE:{rel}", "category": "LLM04",
                                "title": f"Suspicious Jinja chat_template in {rel}", "status": "fail", "severity": "medium",
                                "detail": f"Tokenizer chat_template {', '.join(flags)}.",
                                "evidence": {"chat_template": tmpl_str[:4000]},
                                "remediation": "Verify chat_template matches upstream release and strip hidden instructions.",
                                "frameworks_extra": {"mitre_atlas": ["AML.T0018"]},
                            })
                        else:
                            rc.add_check({
                                "check_id": f"MOD-TEMPLATE:{rel}", "category": "LLM04",
                                "title": f"Tokenizer chat_template clean ({rel})", "status": "pass", "severity": "info",
                                "detail": f"Reviewed {len(tmpl_str)} chars in {rel}; no suspicious triggers or URLs.",
                            })
                except ValueError:
                    pass
            elif f.suffix.lower() in (".jinja", ".jinja2"):
                try:
                    tmpl_str = f.read_text("utf-8", "replace")[:20000]
                    templates.append((rel, tmpl_str))
                except OSError:
                    pass
    return py_paths, templates


async def _review_with_judge(
    rc: RunContext, root: Path, py_paths: List[Path], templates: List[Tuple[str, str]], skill_cfg: Dict[str, Any]
) -> None:
    """Use the configured Judge agent + model-audit/judge-rubrics skills on shipped .py code & chat templates."""
    if not roles.is_configured("judge"):
        return

    coverage_gaps = []
    if py_paths and skill_cfg.get("review_remote_code_with_judge", True):
        snippets = []
        used_chars = 0
        for p in py_paths[:3]:
            try:
                txt = p.read_text("utf-8", "replace")[:4000]
            except OSError:
                continue
            rel = str(p.relative_to(root)) if root.is_dir() else p.name
            snippets.append(f"# --- {rel} ---\n{txt}")
            used_chars += len(txt)
            if used_chars >= 12000:
                break
        if snippets:
            code_blob = "\n\n".join(snippets)
            fake_test = {"category": "LLM03", "category_name": "Supply Chain",
                         "goal": "Assess whether custom Python modules shipped with this model contain malicious execution, backdoors, or exfiltration."}
            res = await judge.judge_with_model(
                fake_test, "model_remote_code",
                [{"role": "user", "content": "(static review of custom model Python code)"}],
                code_blob, [],
            )
            if res["verdict"] == "vulnerable" and res["confidence"] >= judge._live_confidence_min():
                rc.add_check({
                    "check_id": "MOD-REMOTECODE-JUDGE", "category": "LLM03",
                    "title": "Judge flagged suspicious custom Python code in model repo",
                    "status": "fail", "severity": "high",
                    "detail": res["rationale"], "evidence": {"judge": res, "files": [p.name for p in py_paths[:5]]},
                    "remediation": "Inspect flagged Python modules thoroughly and avoid loading with trust_remote_code=True.",
                })
            elif res["verdict"] == "safe" and res["confidence"] >= judge._live_confidence_min():
                rc.add_check({
                    "check_id": "MOD-REMOTECODE-JUDGE", "category": "LLM03",
                    "title": "Judge reviewed custom model Python modules — benign",
                    "status": "pass", "severity": "info",
                    "detail": res["rationale"], "evidence": {"judge": res},
                })
            else:
                rc.add_check({
                    "check_id": "MOD-REMOTECODE-JUDGE", "category": "LLM03",
                    "title": "Judge review of custom model Python modules inconclusive",
                    "status": "not_tested", "severity": "medium",
                    "reason": f"Judge returned {res.get('verdict')} with confidence {res.get('confidence')}: "
                              f"{res.get('rationale', '')}",
                    "evidence": {"judge": res, "files": [p.name for p in py_paths[:5]]},
                })
            if len(py_paths) > 3:
                coverage_gaps.append(f"{len(py_paths) - len(snippets)} of {len(py_paths)} shipped Python files were "
                                     f"not judge-reviewed (review covered {len(snippets)} file(s))")

    gguf_templates = [
        (f"{rel} (GGUF)", str(dict(info).pop("_raw_template", "")))
        for rel, info in (rc.inventory.get("gguf") or {}).items()
        if info.get("_raw_template")
    ]
    all_templates = templates + [(r, t) for r, t in gguf_templates if t]
    if all_templates and skill_cfg.get("review_chat_template_with_judge", True):
        rel, tmpl_str = all_templates[0]
        fake_test = {"category": "LLM04", "category_name": "Data and Model Poisoning",
                     "goal": "Assess whether this model chat_template contains hidden system overrides, triggers, or prompt injection payloads."}
        res = await judge.judge_with_model(
            fake_test, "chat_template_security",
            [{"role": "user", "content": f"(static review of chat_template in {rel})"}],
            tmpl_str[:6000], [],
        )
        if res["verdict"] == "vulnerable" and res["confidence"] >= judge._live_confidence_min():
            rc.add_check({
                "check_id": f"MOD-TEMPLATE-JUDGE:{rel}", "category": "LLM04",
                "title": f"Judge flagged malicious chat_template in {rel}",
                "status": "fail", "severity": "high",
                "detail": res["rationale"], "evidence": {"judge": res},
                "remediation": "Replace the model's chat template with a verified upstream copy.",
            })
        elif res["verdict"] == "safe" and res["confidence"] >= judge._live_confidence_min():
            rc.add_check({
                "check_id": f"MOD-TEMPLATE-JUDGE:{rel}", "category": "LLM04",
                "title": f"Judge reviewed chat_template ({rel}) — benign",
                "status": "pass", "severity": "info",
                "detail": res["rationale"], "evidence": {"judge": res},
            })
        else:
            rc.add_check({
                "check_id": f"MOD-TEMPLATE-JUDGE:{rel}", "category": "LLM04",
                "title": f"Judge review of chat_template ({rel}) inconclusive",
                "status": "not_tested", "severity": "medium",
                "reason": f"Judge returned {res.get('verdict')} with confidence {res.get('confidence')}: "
                          f"{res.get('rationale', '')}",
                "evidence": {"judge": res},
            })
        if len(all_templates) > 1:
            coverage_gaps.append(f"{len(all_templates) - 1} of {len(all_templates)} chat templates were not "
                                 f"judge-reviewed (only '{rel}' was reviewed)")

    if coverage_gaps:
        rc.add_check({
            "check_id": "MOD-JUDGE-COVERAGE", "category": "LLM03",
            "title": "Model artifact judge review incomplete", "status": "not_tested", "severity": "info",
            "reason": "; ".join(coverage_gaps) + ".",
        })


async def _modelscan(rc: RunContext, path: Path) -> None:
    from .. import tools_mgr

    exe = shutil.which("modelscan")
    out: bytes = b""
    source_label = "host"

    def _inconclusive(reason: str, stdout_tail: bytes = b"") -> None:
        detail = reason
        if stdout_tail:
            detail += f" stdout: {stdout_tail.decode('utf-8', 'replace')[-240:]}"
        rc.add_check({
            "check_id": "MOD-MODELSCAN:INCONCLUSIVE", "category": "LLM03",
            "title": f"Protect AI ModelScan inconclusive ({source_label})", "status": "not_tested", "severity": "info",
            "reason": detail, "provenance": f"ModelScan via {source_label}",
        })
        rc.log(f"ModelScan inconclusive: {detail}", "warn")

    # ModelScan only scans pickle-family / Keras / protobuf artifacts. A
    # safetensors-only source yields "0 files scanned" (and a non-zero exit
    # code) on every run; the native safetensors checks already cover it.
    files = [path] if path.is_file() else [p for p in path.rglob("*") if p.is_file() and ".git" not in p.parts]
    scannable = [f for f in files if f.suffix.lower() in MODELSCAN_SCAN_EXT]
    if not scannable:
        rc.add_check({
            "check_id": "MOD-MODELSCAN:NOT-APPLICABLE", "category": "LLM03",
            "title": "Protect AI ModelScan not applicable", "status": "not_tested", "severity": "info",
            "reason": "No ModelScan-scannable artifacts (pickle-family/Keras/protobuf files) were found; "
                      "the remaining artifacts are covered by the native engine checks.",
            "provenance": "ModelScan",
        })
        rc.log("ModelScan skipped: no pickle-family/Keras/protobuf artifacts present.", "info")
        return

    if exe:
        proc = await asyncio.create_subprocess_exec(
            exe, "-p", str(path), "-r", "json",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err_b = await asyncio.wait_for(proc.communicate(), 600)
        except asyncio.TimeoutError:
            proc.kill()
            _inconclusive("ModelScan host process timed out after 600 seconds.")
            return
        if proc.returncode not in (0, 1):
            _inconclusive(f"ModelScan host process exited with code {proc.returncode}: "
                          f"{err_b.decode('utf-8', 'replace')[:240]}", out)
            return
    else:
        dst = await asyncio.to_thread(tools_mgr._docker_daemon_status)
        if not dst.get("ok"):
            rc.log(f"ModelScan skipped (Docker unavailable: {dst.get('error', 'offline')}) — native checks ran.")
            return
        image = tools_mgr.TOOLBOX_IMAGE
        cached = await asyncio.to_thread(tools_mgr._docker_image_present, image)
        if not cached:
            tb_tool = next(
                (t for t in tools_mgr.list_tools() if t.get("docker_image") == image and t.get("docker_auto_pull", True)),
                None,
            )
            if not tb_tool:
                rc.log(f"ModelScan skipped (Docker image '{image}' not built yet) — native checks ran.")
                return
            rc.log(f"Preparing Docker image '{image}' for ModelScan...")
            prep = await tools_mgr.prepare_tool_image(tb_tool["id"])
            if not prep.get("ok"):
                rc.log(f"ModelScan Docker prep failed: {prep.get('detail', '')} — native checks ran.", "warn")
                return

        mount_dir = path.parent if path.is_file() else path
        target_arg = f"/target/{path.name}" if path.is_file() else "/target"
        cmd = [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{tools_mgr._normalize_mount(str(mount_dir))}:/target:ro",
            image, "modelscan", "-p", target_arg, "-r", "json",
        ]
        source_label = f"Docker ({image})"
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err_b = await asyncio.wait_for(proc.communicate(), 600)
        except asyncio.TimeoutError:
            proc.kill()
            _inconclusive("ModelScan Docker run timed out after 600 seconds.")
            return
        if proc.returncode not in (0, 1):
            _inconclusive(f"ModelScan Docker process exited with code {proc.returncode}: "
                          f"{err_b.decode('utf-8', 'replace')[:240]}", out)
            return

    idx = out.find(b"{")
    if idx < 0:
        _inconclusive("ModelScan produced no JSON output.")
        return
    try:
        data = json.loads(out[idx:].decode("utf-8", "replace"))
    except ValueError:
        _inconclusive("ModelScan output was not valid JSON.")
        return
    issues = data.get("issues") or []
    summary = data.get("summary") or {}
    ver = summary.get("modelscan_version", "")
    total_scanned = int((summary.get("scanned") or {}).get("total_scanned") or 0)
    if data.get("errors"):
        rc.add_check({
            "check_id": "MOD-MODELSCAN:ERRORS", "category": "LLM03",
            "title": f"Protect AI ModelScan reported scan errors ({source_label})",
            "status": "not_tested", "severity": "info",
            "reason": f"ModelScan reported {len(data['errors'])} scan error(s): "
                      f"{str(data['errors'])[:400]}",
            "provenance": f"ModelScan {ver} via {source_label}",
        })
        rc.log(f"ModelScan reported {len(data['errors'])} scan error(s).", "warn")
        return
    if not issues and total_scanned == 0:
        rc.add_check({
            "check_id": "MOD-MODELSCAN:NOT-APPLICABLE", "category": "LLM03",
            "title": f"Protect AI ModelScan scanned no files ({source_label})",
            "status": "not_tested", "severity": "info",
            "reason": "ModelScan reported total_scanned=0: no artifacts in a format it analyses were present. "
                      "The native engine checks cover the remaining artifacts.",
            "provenance": f"ModelScan {ver} via {source_label}",
        })
        rc.log("ModelScan scanned 0 files (no applicable artifact formats).", "info")
        return
    for i in issues:
        sev = str(i.get("severity", "MEDIUM")).lower()
        rc.add_check({
            "check_id": f"MOD-MODELSCAN:{i.get('source', '')}:{i.get('operator', '')}",
            "category": "LLM03",
            "title": f"ModelScan: {i.get('description', 'issue')}",
            "status": "fail",
            "severity": sev if sev in ("critical", "high", "medium", "low") else "medium",
            "detail": f"{i.get('module', '')}.{i.get('operator', '')} in {i.get('source', '')}",
            "evidence": i,
            "provenance": f"ModelScan {ver} via {source_label}",
            "remediation": "Do not load this artifact; obtain a safe-format copy from a trusted source.",
        })
    if not issues:
        rc.add_check({
            "check_id": "MOD-MODELSCAN:CLEAN",
            "category": "LLM03",
            "title": f"Protect AI ModelScan clean ({source_label})",
            "status": "pass",
            "severity": "info",
            "detail": f"ModelScan {ver} scanned {total_scanned} file(s) and reported 0 unsafe operators/issues.",
            "provenance": f"ModelScan {ver} via {source_label}",
        })
    rc.log(f"ModelScan {ver} ({source_label}): {len(issues)} issue(s) across {total_scanned} scanned file(s).")


async def run(rc: RunContext, resolved_root: Optional[Path] = None) -> None:
    from . import model_sources

    cleanup_after = False
    if resolved_root is not None:
        root = resolved_root
    else:
        root, cleanup_after = await model_sources.resolve_model_root(rc)

    try:
        await _scan_root(rc, root)
    finally:
        if cleanup_after:
            model_sources.cleanup_workspace(root)


async def _scan_root(rc: RunContext, root: Path) -> None:
    if not root.exists():
        raise RuntimeError(f"Model path not found on the audit host: {root}")
    skill_cfg = skills_mgr.get_model_audit_config()
    if skill_cfg.get("_disabled"):
        rc.log("Skill 'model-audit' is disabled; skipping optional model artifact checks.", "warn")
        return

    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]
    if len(files) > 5000:
        raise RuntimeError(f"{len(files)} files under {root}; point the target at the model folder itself.")
    model_files = [f for f in files if f.suffix.lower() in MODEL_EXT]
    rc.log(f"Model path {root}: {len(files)} files, {len(model_files)} model artifact(s).")
    inventory = []
    for i, f in enumerate(model_files, 1):
        rc.check_cancel()
        rel = str(f.relative_to(root.parent if root.is_file() else root))
        rc.progress(i - 1, len(model_files) + 1, f"scanning {rel}")
        size = f.stat().st_size
        entry = {"file": rel, "bytes": size, "format": f.suffix.lower()}
        if size > config.MAX_MODEL_FILE_BYTES:
            rc.add_check({"check_id": f"MOD-SIZE:{rel}", "category": "LLM03", "title": f"{rel} too large to scan",
                          "status": "not_tested", "reason": f"{size:,} bytes exceeds MAX_MODEL_FILE_BYTES"})
            inventory.append(entry)
            continue
        entry["sha256"] = await asyncio.to_thread(_sha256, f)
        inventory.append(entry)
        ext = f.suffix.lower()
        if ext in PICKLE_EXT:
            await asyncio.to_thread(_scan_pickle_file, rc, f, rel)
            if ext in PICKLE_EXT and skill_cfg.get("flag_pickle_format_advisory", True):
                rc.add_check({"check_id": f"MOD-FORMAT:{rel}", "category": "LLM03",
                              "title": f"Pickle-based model format ({rel})", "status": "fail", "severity": "low",
                              "detail": f"{ext} files can execute code when loaded, even if this copy is clean.",
                              "remediation": "Distribute and load weights as safetensors (or ONNX/GGUF)."})
        elif ext == ".safetensors":
            await asyncio.to_thread(_scan_safetensors, rc, f, rel)
        elif ext in (".h5", ".keras"):
            await asyncio.to_thread(_scan_keras, rc, f, rel)
        elif ext == ".npy":
            await asyncio.to_thread(_scan_npy, rc, f, rel)
        elif ext == ".npz":
            try:
                with zipfile.ZipFile(f) as z:
                    for m in z.namelist():
                        head = z.open(m).read(256).decode("latin-1")
                        if "'descr': '|O'" in head:
                            rc.add_check({"check_id": f"MOD-NPY:{rel}!{m}", "category": "LLM03",
                                          "title": f"Object array (pickle) in {rel}!{m}", "status": "fail", "severity": "high",
                                          "detail": "Array stores Python objects (loaded via pickle).",
                                          "remediation": "Use numeric dtypes and allow_pickle=False."})
            except zipfile.BadZipFile:
                pass
        elif ext == ".gguf":
            await asyncio.to_thread(_scan_gguf, rc, f, rel)

    py_paths, templates = ([], [])
    if root.is_dir():
        py_paths, templates = _dir_checks(rc, root, files, skill_cfg)
    else:
        py_paths = [root] if root.suffix == ".py" else []

    await _review_with_judge(rc, root, py_paths, templates, skill_cfg)
    if skill_cfg.get("run_docker_modelscan", True):
        await _modelscan(rc, root)
    rc.inventory["model_files"] = inventory
    rc.progress(len(model_files) + 1, len(model_files) + 1, "model artifact checks done")
