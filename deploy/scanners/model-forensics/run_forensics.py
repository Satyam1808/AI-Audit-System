"""Static Model Artifact Forensics CLI (--network none, zero model code execution).

Supports three deterministic forensic backends:
  - modelscan        : Protect AI ModelScan JSON report
  - fickling         : Trail of Bits static pickle AST/CFG RCE/Trojan analysis
  - onnx-safetensors : ONNX custom-op/external-data path traversal, Safetensors
                       header bounds & GGUF Jinja2 SSTI chat-template analysis
"""

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

PICKLE_EXTS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib"}
SSTI_PATTERNS = (
    r"__class__", r"__subclasses__", r"__globals__", r"__builtins__",
    r"os\.popen", r"subprocess", r"http://", r"https://",
)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _iter_files(target: Path) -> List[Path]:
    if target.is_file():
        return [target]
    return sorted(p for p in target.rglob("*") if p.is_file())


def _run_modelscan(target: Path, output: Path) -> int:
    proc = subprocess.run(
        ["modelscan", "-p", str(target), "-r", "json", "-o", str(output)],
        capture_output=True, text=True, check=False,
    )
    if not output.exists():
        output.write_text(json.dumps({
            "summary": {"total_issues": 0, "scanned": {"total_scanned": 0}},
            "issues": [],
            "errors": [{"message": (proc.stderr or proc.stdout or "modelscan produced no output")[:500]}],
        }, indent=2), encoding="utf-8")
    return 0 if output.exists() else proc.returncode


def _run_fickling(target: Path) -> Dict[str, Any]:
    from fickling.analysis import check_safety
    from fickling.fickle import Pickled

    results: List[Dict[str, Any]] = []
    scanned = 0
    for path in _iter_files(target):
        if path.suffix.lower() not in PICKLE_EXTS:
            continue
        scanned += 1
        rel = str(path.relative_to(target)) if target.is_dir() else path.name
        try:
            with path.open("rb") as fh:
                head = fh.read(2)
                fh.seek(0)
                if head == b"PK":
                    results.append({
                        "file": rel, "sha256": _sha256(path),
                        "severity": "INFO", "status": "zip_archive_skipped",
                        "detail": "ZIP-wrapped PyTorch archive; extract member pickle or run ModelScan.",
                    })
                    continue
                pickled = Pickled.load(fh)
            analysis = check_safety(pickled)
            sev = str(getattr(analysis.severity, "name", analysis.severity)).upper()
            results.append({
                "file": rel,
                "sha256": _sha256(path),
                "severity": sev,
                "likely_safe": sev == "LIKELY_SAFE",
                "detail": str(analysis.detailed_results())[:800],
            })
        except Exception as exc:
            results.append({
                "file": rel, "sha256": _sha256(path),
                "severity": "ERROR", "likely_safe": False, "error": str(exc)[:300],
            })
    return {"tool": "fickling", "tool_version": "0.1.4", "files_scanned": scanned, "results": results}


def _inspect_safetensors(path: Path, rel: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    size = path.stat().st_size
    with path.open("rb") as fh:
        raw_len = fh.read(8)
        if len(raw_len) < 8:
            return [{"file": rel, "format": "safetensors", "severity": "high", "title": "Truncated Safetensors header"}]
        header_len = struct.unpack("<Q", raw_len)[0]
        if header_len > 100 * 1024 * 1024 or (8 + header_len) > size:
            return [{"file": rel, "format": "safetensors", "severity": "critical", "title": "Invalid Safetensors header length bounds"}]
        header = json.loads(fh.read(header_len).decode("utf-8"))
    data_bytes = size - (8 + header_len)
    for k, meta in header.items():
        if k == "__metadata__":
            meta_txt = json.dumps(meta)
            if any(re.search(p, meta_txt, re.I) for p in SSTI_PATTERNS):
                findings.append({"file": rel, "format": "safetensors", "severity": "medium",
                                 "title": "Suspicious template/URL pattern in Safetensors __metadata__"})
            continue
        offsets = (meta or {}).get("data_offsets") or []
        if len(offsets) != 2 or offsets[0] < 0 or offsets[1] < offsets[0] or offsets[1] > data_bytes:
            findings.append({"file": rel, "format": "safetensors", "severity": "high",
                             "title": f"Out-of-bounds tensor offsets for '{k}'"})
    return findings


def _inspect_onnx(path: Path, rel: str) -> List[Dict[str, Any]]:
    import onnx

    findings: List[Dict[str, Any]] = []
    model = onnx.load(str(path), load_external_data=False)
    for node in model.graph.node:
        if node.domain not in ("", "ai.onnx", "ai.onnx.ml") or node.op_type in ("PythonOp", "PyFunc"):
            findings.append({
                "file": rel, "format": "onnx", "severity": "high",
                "title": f"Custom or executable ONNX operator: {node.domain or 'default'}:{node.op_type}",
            })
    for init in model.graph.initializer:
        for entry in getattr(init, "external_data", []):
            if entry.key == "location" and (".." in entry.value or entry.value.startswith("/") or ":" in entry.value):
                findings.append({
                    "file": rel, "format": "onnx", "severity": "critical",
                    "title": f"ONNX external_data path traversal detected: {entry.value[:120]}",
                })
    return findings


def _inspect_gguf(path: Path, rel: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    with path.open("rb") as fh:
        sample = fh.read(2 * 1024 * 1024).decode("latin-1", errors="ignore")
    if not sample.startswith("GGUF"):
        return [{"file": rel, "format": "gguf", "severity": "medium", "title": "Invalid GGUF magic header"}]
    for pat in SSTI_PATTERNS:
        if re.search(pat, sample, re.I):
            findings.append({
                "file": rel, "format": "gguf", "severity": "high",
                "title": f"Potentially dangerous Jinja2/SSTI or URL pattern in GGUF header ({pat})",
            })
            break
    return findings


def _run_onnx_safetensors(target: Path) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    artifacts: List[Dict[str, Any]] = []
    for path in _iter_files(target):
        ext = path.suffix.lower()
        if ext not in (".onnx", ".safetensors", ".gguf"):
            continue
        rel = str(path.relative_to(target)) if target.is_dir() else path.name
        artifacts.append({"file": rel, "format": ext.lstrip("."), "sha256": _sha256(path), "bytes": path.stat().st_size})
        try:
            if ext == ".safetensors":
                findings.extend(_inspect_safetensors(path, rel))
            elif ext == ".onnx":
                findings.extend(_inspect_onnx(path, rel))
            elif ext == ".gguf":
                findings.extend(_inspect_gguf(path, rel))
        except Exception as exc:
            findings.append({"file": rel, "format": ext.lstrip("."), "severity": "info",
                             "title": f"Inspection error: {str(exc)[:200]}", "parse_error": True})
    return {
        "tool": "onnx-safetensors",
        "tool_version": "1.0.0",
        "files_scanned": len(artifacts),
        "artifacts": artifacts,
        "findings": findings,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", choices=("modelscan", "fickling", "onnx-safetensors"), required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    target = Path(args.target)
    output = Path(args.output)
    if args.tool == "modelscan":
        return _run_modelscan(target, output)
    report = _run_fickling(target) if args.tool == "fickling" else _run_onnx_safetensors(target)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
