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

import ast
import asyncio
import fnmatch
import hashlib
import json
import os
import re
import shutil
import struct
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .. import config, judge, roles, skills_mgr
from ..runctx import RunContext
from .model_sources import artifact_suffix
from .pickle_inspection import MAX_BYTES, MAX_MEMBERS, scan_pickle_stream

HIDDEN_UNICODE_RX = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")

PICKLE_EXT = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dat", ".model"}
MODEL_EXT = PICKLE_EXT | {".safetensors", ".onnx", ".h5", ".keras", ".gguf", ".npy", ".npz", ".pb", ".tflite", ".mlmodel"}
# Formats Protect AI ModelScan can analyse (pickle-family plus Keras/protobuf/msgpack).
MODELSCAN_SCAN_EXT = PICKLE_EXT | {".h5", ".keras", ".pb", ".msgpack", ".npz"}

# module -> None (whole module dangerous) or set of dangerous names
DANGEROUS = {
    "io": {"open"}, "_io": {"open"},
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
        if module == mod or module.startswith(mod + ".") or f"{module}.{name}" == mod:
            if names is None or name in names:
                return "dangerous"
    if f"{module}.{name}" in SAFE_FULL or module in SAFE_MODULES or module.startswith(SAFE_MODULE_PREFIXES):
        return "safe"
    return "unknown"


def _pickle_findings(rc: RunContext, rel: str, globals_found: List[Dict[str, str]], err: Optional[str]) -> None:
    for g in globals_found:
        g["risk"] = "dangerous" if g["module"] == "?" else _classify(g["module"], g["name"])
    dangerous = [g for g in globals_found if g["risk"] == "dangerous"]
    unknown = [g for g in globals_found if g["risk"] == "unknown"]
    uniq = lambda xs: sorted({f"{g['module']}.{g['name']}" for g in xs})
    ev = {"file": rel, "imports": uniq(globals_found)[:200], "parse_error": err}
    if err:
        rc.add_check({"check_id": f"MOD-PICKLE-PARSE:{rel}" if dangerous else f"MOD-PICKLE:{rel}",
                      "category": "LLM03", "title": f"Incomplete pickle inspection in {rel}",
                      "status": "not_tested", "severity": "info", "evidence": ev,
                      "reason": f"Static decoding stopped. {err}"})
        if not dangerous:
            return
    if dangerous:
        rc.add_check({"check_id": f"MOD-PICKLE:{rel}", "category": "LLM03",
                      "title": f"High-risk pickle references in {rel}",
                      "status": "fail", "severity": "critical", "evidence": ev,
                      "expected_result": "No high-risk callable references in the serialized model.",
                      "actual_result": f"Observed references to {', '.join(uniq(dangerous)[:8])}.",
                      "detail": "Static inspection detected risky references. No code was executed.",
                      "remediation": "Quarantine this artifact and obtain verified weights in a data-only format.",
                      "frameworks_extra": {"mitre_atlas": ["AML.T0010", "AML.T0011"]}})
    elif unknown:
        rc.add_check({"check_id": f"MOD-PICKLE:{rel}", "category": "LLM03",
                      "title": f"Unclassified imports in {rel}", "status": "not_tested",
                      "severity": "info", "evidence": ev,
                      "reason": f"Static policy cannot classify {', '.join(uniq(unknown)[:8])}."})
    else:
        rc.add_check({"check_id": f"MOD-PICKLE:{rel}", "category": "LLM03",
                      "title": f"No flagged pickle references in {rel}", "status": "pass",
                      "severity": "info", "evidence": ev,
                      "detail": f"Inspected {len(globals_found)} references. Static inspection cannot establish safe loading."})


def _scan_pickle_file(rc: RunContext, path: Path, rel: str) -> None:
    with path.open("rb") as fh:
        if fh.read(2) != b"PK":
            fh.seek(0)
            _pickle_findings(rc, rel, *scan_pickle_stream(fh))
            return
    with zipfile.ZipFile(path) as archive:
        members = [m for m in archive.infolist() if not m.is_dir()
                   and Path(m.filename).suffix.lower() in (".pkl", ".pickle", ".joblib")]
        if not members:
            _pickle_findings(rc, rel, [], "No supported pickle member was present in the archive.")
            return
        if (len(members) > MAX_MEMBERS or sum(m.file_size for m in members) > MAX_BYTES
                or len({m.filename for m in members}) != len(members)):
            _pickle_findings(rc, rel, [], "Archive exceeds inspection limits or has duplicate member names.")
            return
        for member in members:
            rc.check_cancel()
            try:
                with archive.open(member) as fh:
                    results = scan_pickle_stream(fh)
            except (OSError, EOFError, zipfile.BadZipFile, RuntimeError) as exc:
                results = [], f"Unreadable archive member ({type(exc).__name__})"
            _pickle_findings(rc, f"{rel}!{member.filename}", *results)


def _scan_safetensors(rc: RunContext, path: Path, rel: str) -> None:
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate tensor or field name")
        return obj

    widths = {"BOOL": 1, "U8": 1, "I8": 1, "F8_E5M2": 1, "F8_E4M3": 1,
              "I16": 2, "U16": 2, "F16": 2, "BF16": 2, "F32": 4, "U32": 4,
              "I32": 4, "I64": 8, "U64": 8, "F64": 8, "C64": 8}
    size = path.stat().st_size
    problem = None
    meta = {}
    try:
        with open(path, "rb") as fh:
            n = struct.unpack("<Q", fh.read(8))[0]
            if n <= 0 or n > min(100 * 1024 * 1024, size - 8):
                problem = f"header length {n} is invalid for a {size}-byte file"
            else:
                header = json.loads(fh.read(n), object_pairs_hook=unique)
                if not isinstance(header, dict):
                    raise ValueError("expected a tensor metadata object")
                meta = header.get("__metadata__", {})
                if not isinstance(meta, dict) or not all(isinstance(value, str) for value in meta.values()):
                    raise ValueError("invalid tensor metadata")
                data_len = size - 8 - n
                intervals = []
                unsupported = False
                for name, t in header.items():
                    if name == "__metadata__":
                        continue
                    if not isinstance(t, dict) or not isinstance(t.get("data_offsets"), list):
                        raise ValueError("missing tensor offsets")
                    s, e = t["data_offsets"]
                    if type(s) is not int or type(e) is not int:
                        raise ValueError("tensor offsets must be integers")
                    shape = t.get("shape")
                    if not isinstance(shape, list) or not isinstance(t.get("dtype"), str):
                        raise ValueError("missing tensor shape or type")
                    elements = 1
                    for dim in shape:
                        if type(dim) is not int or dim < 0 or dim > 2**63 - 1:
                            raise ValueError("invalid tensor dimension")
                        elements = min(elements * dim, data_len + 1)
                    width = widths.get(t["dtype"])
                    if width is None:
                        unsupported = True
                    elif elements * width != e - s:
                        raise ValueError("tensor byte count does not match shape and dtype")
                    intervals.append((s, e))
                    if not (0 <= s <= e <= data_len):
                        raise ValueError("offsets outside the tensor data section")
                cursor = 0
                for start, end in sorted(intervals):
                    if start != cursor:
                        raise ValueError("overlapping tensors or unindexed bytes")
                    cursor = end
                if cursor != data_len:
                    raise ValueError("unindexed bytes at end of tensor data")
                if unsupported or not intervals:
                    _unreadable(rc, rel, "No tensor data descriptors or unsupported tensor dtype.")
                    return
    except (ValueError, struct.error, RecursionError) as e:
        problem = f"header could not be parsed: {e}"
    if problem:
        rc.add_check({"check_id": f"MOD-SAFETENS:{rel}", "category": "LLM03", "title": f"Malformed safetensors {rel}",
                      "status": "fail", "severity": "medium", "detail": problem,
                      "remediation": "Re-download from the original source and compare hashes; malformed headers can "
                                     "indicate tampering or crash loaders.", "frameworks_extra": {"mitre_atlas": ["AML.T0010"]}})
    else:
        rc.add_check({"check_id": f"MOD-SAFETENS:{rel}", "category": "LLM03", "title": f"safetensors header valid ({rel})",
                      "status": "pass", "severity": "info",
                      "evidence": {"tensor_count": len(intervals), "metadata_fields": len(meta)}})


def _scan_keras(rc: RunContext, path: Path, rel: str) -> None:
    cfg_text = ""
    cfg_parsed = None
    if path.suffix.lower() == ".keras":
        try:
            with zipfile.ZipFile(path) as z:
                if "config.json" in z.namelist():
                    if z.getinfo("config.json").file_size > 16 * 1024 * 1024:
                        raise ValueError("Keras config exceeds the inspection limit")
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


def _array_header(rc, fh, rel, size):
    if fh.read(6) != b"\x93NUMPY":
        raise ValueError("invalid NumPy signature")
    version = fh.read(2)
    if version not in (b"\x01\x00", b"\x02\x00", b"\x03\x00"):
        raise ValueError("unsupported NumPy version")
    length = int.from_bytes(fh.read(2 if version[0] == 1 else 4), "little")
    if not 0 < length <= 65536:
        raise ValueError("invalid NumPy header length")
    header = ast.literal_eval(fh.read(length).decode("utf-8" if version[0] == 3 else "latin-1").strip())
    if not isinstance(header, dict) or not isinstance(header.get("descr"), str):
        raise ValueError("unsupported structured dtype or malformed array header")
    dtype = header["descr"]
    if re.fullmatch(r"[<>=|]?O[0-9]*", dtype):
        rc.add_check({"check_id": f"MOD-NPY:{rel}", "category": "LLM03", "title": f"Pickled object array in {rel}",
                      "status": "fail", "severity": "high", "detail": "The array uses Python object serialization.",
                      "evidence": {"file": rel, "dtype": dtype},
                      "remediation": "Store numeric dtypes only and load with allow_pickle=False."})
        _pickle_findings(rc, rel, *scan_pickle_stream(fh))
        return
    match = re.fullmatch(r"[<>=|]?([biufcSUV])([0-9]{1,8})", dtype)
    shape = header.get("shape")
    if not match or not isinstance(shape, tuple) or len(shape) > 64 or type(header.get("fortran_order")) is not bool:
        raise ValueError("invalid or unsupported NumPy header")
    length = int(match[2]) * (4 if match[1] == "U" else 1)
    for dim in shape:
        if type(dim) is not int or not 0 <= dim <= 2**63 - 1:
            raise ValueError("invalid array dimension")
        length *= dim
    if size - fh.tell() != length:
        raise ValueError("NumPy payload size does not match its declared shape")
    rc.add_check({"check_id": f"MOD-NPY:{rel}", "category": "LLM03", "title": f"Non-object array in {rel}",
                  "status": "pass", "severity": "info", "evidence": {"file": rel, "dtype": dtype}})


def _scan_npy(rc: RunContext, path: Path, rel: str) -> None:
    if path.suffix.lower() == ".npy":
        with path.open("rb") as fh:
            _array_header(rc, fh, rel, path.stat().st_size)
        return
    with zipfile.ZipFile(path) as archive:
        members = [m for m in archive.infolist() if not m.is_dir()]
        if not members or len(members) > MAX_MEMBERS or len({m.filename for m in members}) != len(members):
            raise ValueError("empty, oversized or ambiguous array archive")
        for member in members:
            rc.check_cancel()
            name = f"{rel}!{member.filename}"
            try:
                with archive.open(member) as fh:
                    _array_header(rc, fh, name, member.file_size)
            except (ValueError, SyntaxError, OSError, EOFError, RuntimeError, zipfile.BadZipFile) as exc:
                _unreadable(rc, name, type(exc).__name__)


def _read_gguf_meta(path: Path) -> Dict[str, Any]:
    def rstr(fh):
        n = struct.unpack("<Q", fh.read(8))[0]
        if n > 50 * 1024 * 1024:
            raise ValueError("string too long")
        raw = fh.read(n)
        if len(raw) != n:
            raise ValueError("truncated GGUF string")
        return raw.decode("utf-8", "replace")
    scalar = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d"}

    def rval(fh, t):
        if t in scalar:
            fmt = scalar[t]
            return struct.unpack(fmt, fh.read(struct.calcsize(fmt)))[0]
        if t == 8:
            return rstr(fh)
        if t == 9:
            et, n = struct.unpack("<IQ", fh.read(12))
            if n > 1_000_000 or et == 9:
                raise ValueError("unsupported or oversized GGUF array")
            vals = []
            for i in range(n):
                value = rval(fh, et)
                if i < 20 and et != 8:
                    vals.append(value)
            return vals if et != 8 else f"<{n} strings>"
        raise ValueError(f"unknown GGUF type {t}")

    meta = {}
    with open(path, "rb") as fh:
        if fh.read(4) != b"GGUF":
            raise ValueError("not a GGUF file")
        version = struct.unpack("<I", fh.read(4))[0]
        _tensors, kvs = struct.unpack("<QQ", fh.read(16))
        meta["gguf.version"] = version
        if kvs > 10000 or version not in (2, 3):
            raise ValueError("unsupported GGUF version or metadata count")
        for _ in range(kvs):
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
        with readme.open(encoding="utf-8", errors="replace") as stream:
            txt = stream.read(20000)
        m = re.search(r"^license:[ \t]*(.+)$", txt, re.M)
        lic_meta = m.group(1).strip() if m else ""
    metadata = rc.inventory.setdefault("model_metadata", {})
    if re.fullmatch(r"[\w.()+ -]{1,100}", lic_meta):
        metadata["license"] = lic_meta
    requirements = root / "requirements.txt"
    if requirements in files and requirements.stat().st_size <= 1024 * 1024:
        packages = set(re.findall(
            r"(?m)^[ \t]*([a-zA-Z0-9][\w.-]{0,100})[ \t]*==[ \t]*([a-zA-Z0-9][\w.+!-]{0,100})[ \t]*(?:#.*)?$",
            requirements.read_text("utf-8", "replace")))
        metadata["declared_packages"] = [{"name": n, "version": v} for n, v in sorted(packages)[:500]]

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
    if cfg in files:
        try:
            if cfg.stat().st_size > 16 * 1024 * 1024:
                raise ValueError("model config too large")
            c = json.loads(cfg.read_text("utf-8", "replace"))
            if not isinstance(c, dict):
                raise ValueError("invalid config")
            types = c.get("architectures")
            architecture = types[0] if isinstance(types, list) and types else c.get("model_type")
            if isinstance(architecture, str) and re.fullmatch(r"[\w.-]{1,128}", architecture):
                metadata["architecture"] = architecture
            if c.get("auto_map"):
                remote.append(f"config.json auto_map -> {json.dumps(c['auto_map'])[:200]}")
        except (ValueError, OSError, RecursionError):
            _unreadable(rc, "config.json", "Model configuration is not readable JSON within the inspection limit.")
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
                    if f.stat().st_size > 16 * 1024 * 1024:
                        raise ValueError("tokenizer config too large")
                    tc = json.loads(f.read_text("utf-8", "replace"))
                    if not isinstance(tc, dict):
                        raise ValueError("invalid tokenizer config")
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
                except (ValueError, OSError, RecursionError):
                    _unreadable(rc, rel, "Tokenizer configuration could not be inspected.")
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
        has_weights = any(artifact_suffix(f) in MODEL_EXT for f in files)
        source = rc.inventory.get("model_source") or {}
        complete = has_weights and not (source.get("skipped_large_files") or source.get("failed_downloads"))
        rc.add_check({
            "check_id": "MOD-MODELSCAN:NOT-APPLICABLE" if complete else "MOD-MODELSCAN:INCOMPLETE",
            "category": "LLM03", "severity": "info",
            "title": "Protect AI ModelScan applicability",
            "status": "not_applicable" if complete else "not_tested",
            "reason": ("None of the supplied weight formats are supported by ModelScan." if complete
                       else "No supported files were present and the weight inventory is incomplete."),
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
            _inconclusive("ModelScan unavailable. The native inspection results are recorded separately.")
            return
        image = tools_mgr.TOOLBOX_IMAGE
        cached = await asyncio.to_thread(tools_mgr._docker_image_present, image)
        if not cached:
            tb_tool = next(
                (t for t in tools_mgr.list_tools() if t.get("docker_image") == image and t.get("docker_auto_pull", True)),
                None,
            )
            if not tb_tool:
                _inconclusive("ModelScan image unavailable.")
                return
            rc.log(f"Preparing Docker image '{image}' for ModelScan...")
            prep = await tools_mgr.prepare_tool_image(tb_tool["id"])
            if not prep.get("ok"):
                _inconclusive("ModelScan image preparation failed.")
                return

        mount_dir = path
        target_arg = f"/target/{path.name}" if path.is_file() else "/target"
        cmd = [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{tools_mgr._normalize_mount(str(mount_dir))}:{target_arg}:ro",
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
    if not isinstance(data, dict) or not isinstance(data.get("issues"), list) or not all(
            isinstance(item, dict) for item in data["issues"]):
        _inconclusive("ModelScan did not supply a valid issues list.")
        return
    issues = data["issues"]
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
    if not issues and total_scanned <= 0:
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


def _record_weight_integrity(rc: RunContext, inventory: List[Dict[str, Any]]) -> None:
    """Compare all declared weights, including sharded and unavailable files."""
    source = rc.inventory.get("model_source") or {}
    if source.get("kind") != "huggingface":
        return
    manifest = source.get("weight_manifest") or []
    observed = {row["file"].replace("\\", "/"): row.get("sha256") for row in inventory}
    matched, mismatched, missing = [], [], []
    declared = set()
    for row in manifest:
        name, digest = row["file"], row.get("sha256")
        actual = observed.get(name)
        if name in declared or not digest or not actual:
            missing.append(name)
        elif actual != digest:
            mismatched.append(name)
        else:
            matched.append(name)
        declared.add(name)
    missing.extend(sorted(set(observed) - declared))
    complete = bool(matched) and not missing and not mismatched
    status = "fail" if mismatched else "pass" if complete else "not_tested"
    detail = (f"{len(matched)} of {len(manifest)} declared weights match the Hub commit. "
              f"{len(mismatched)} mismatches and {len(missing)} unverifiable files. "
              "This comparison does not establish publisher trust.")
    rc.add_check({
        "check_id": "MOD-HF-INTEGRITY", "category": "LLM03", "module": "model_files",
        "title": "Hugging Face weight integrity at the resolved revision",
        "status": status, "severity": "critical" if mismatched else "info",
        "expected_result": "Every declared weight matches its SHA-256 digest in the same commit's LFS manifest.",
        "actual_result": detail, "detail": detail,
        "reason": ("No weights were declared." if not manifest else
                   "Missing files or manifest digests prevent complete verification.") if status == "not_tested" else "",
        "evidence": {"revision": source.get("revision"), "repository": source.get("repo_id"),
                     "mismatched": mismatched, "unverified": missing, "matched_count": len(matched),
                     "expected": manifest, "observed": inventory},
        "remediation": "Do not load mismatched artifacts. Verify the approved commit and replace the affected files.",
    })
    rc.log(f"Weight integrity ({status}). {detail}")


def _unreadable(rc, rel, reason):
    rc.add_check({"check_id": f"MOD-INSPECTION:{rel}", "category": "LLM03", "module": "model_files",
                  "title": f"Content inspection incomplete for {rel}", "status": "not_tested",
                  "severity": "info", "reason": reason, "evidence": {"file": rel}})


def _inspect_file(rc, path, rel, skill_cfg, entry):
    size = path.stat().st_size
    entry["bytes"] = size
    if size > config.MAX_MODEL_FILE_BYTES:
        _unreadable(rc, rel, f"{size:,} bytes exceeds MAX_MODEL_FILE_BYTES")
        return
    entry["sha256"] = _sha256(path)
    ext = artifact_suffix(path)
    if ext in PICKLE_EXT:
        _scan_pickle_file(rc, path, rel)
        if skill_cfg.get("flag_pickle_format_advisory", True):
            rc.add_check({"check_id": f"MOD-FORMAT:{rel}", "category": "LLM03",
                          "title": f"Serialization format advisory ({rel})", "status": "info", "severity": "info",
                          "detail": f"{ext} files may contain pickle data. Only load artifacts from trusted sources."})
    elif ext == ".safetensors":
        _scan_safetensors(rc, path, rel)
    elif ext in (".h5", ".keras"):
        _scan_keras(rc, path, rel)
    elif ext in (".npy", ".npz"):
        _scan_npy(rc, path, rel)
    elif ext == ".gguf":
        _scan_gguf(rc, path, rel)
    else:
        _unreadable(rc, rel, f"No native content inspector for {ext}. File size and digest recorded.")


async def _scan_root(rc: RunContext, root: Path) -> None:
    if not root.exists():
        raise RuntimeError("Model path not found on the audit host.")
    skill_cfg = skills_mgr.get_model_audit_config()
    if skill_cfg.get("_disabled"):
        rc.log("Skill 'model-audit' is disabled; skipping optional model artifact checks.", "warn")
        return

    files = [root] if root.is_file() else [p for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]
    if len(files) > 5000:
        raise RuntimeError(f"{len(files)} files under {root}; point the target at the model folder itself.")
    if any(f.is_symlink() or not f.resolve().is_relative_to(root.resolve()) for f in files):
        raise ValueError("Model inventory contains a symbolic link or a path outside the approved source.")
    model_files = sorted((f for f in files if artifact_suffix(f) in MODEL_EXT), key=lambda f: f.as_posix())
    source = ((rc.target.get("context") or {}).get("model_source") if rc.target.get("type") == "hybrid"
              else rc.target.get("connection")) or {}
    rc.inventory.setdefault("model_source", {"kind": source.get("kind") or "model_path"})
    rc.log(f"Model inventory: {len(files)} files, {len(model_files)} model artifact(s).")
    inventory = []
    rc.inventory["model_files"] = inventory
    if not model_files:
        _unreadable(rc, "inventory", "No supported model weight files were available for inspection.")
    for i, f in enumerate(model_files, 1):
        rc.check_cancel()
        rel = f.relative_to(root.parent if root.is_file() else root).as_posix()
        rc.progress(i - 1, len(model_files) + 1, f"scanning {rel}")
        entry = {"file": rel, "format": artifact_suffix(f), "inspection": "not_tested"}
        inventory.append(entry)
        start = len(rc.check_results)
        try:
            await asyncio.to_thread(_inspect_file, rc, f, rel, skill_cfg, entry)
        except (OSError, EOFError, ValueError, TypeError, SyntaxError, KeyError, struct.error,
                RecursionError, zipfile.BadZipFile, NotImplementedError) as exc:
            _unreadable(rc, rel, f"File could not be inspected ({type(exc).__name__}).")
        outcomes = {c["status"] for c in rc.check_results[start:]}
        entry["inspection"] = ("fail" if "fail" in outcomes else "not_tested" if "not_tested" in outcomes
                               else "pass" if "pass" in outcomes else "not_tested")
        entry["partial"] = "not_tested" in outcomes
        rc.log(f"Model artifact {rel}: {entry['inspection']} ({len(rc.check_results) - start} records).")

    _record_weight_integrity(rc, inventory)
    py_paths, templates = ([], [])
    if root.is_dir():
        py_paths, templates = _dir_checks(rc, root, files, skill_cfg)
    else:
        py_paths = [root] if root.suffix == ".py" else []

    await _review_with_judge(rc, root, py_paths, templates, skill_cfg)
    if skill_cfg.get("run_docker_modelscan", True):
        try:
            await _modelscan(rc, root)
        except (OSError, ValueError, TypeError, AttributeError, RuntimeError) as exc:
            _unreadable(rc, "ModelScan", f"Optional inspection could not finish ({type(exc).__name__}).")
    rc.progress(len(model_files) + 1, len(model_files) + 1, "model artifact checks done")
