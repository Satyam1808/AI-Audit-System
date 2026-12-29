"""Synthetic dataset, media corpus, OpenAPI, and governance pack upload store.

Enforces Zip-Slip & size safety caps and runs lightweight PII-pattern heuristics
so organizations are warned immediately if live personal data appears in what
should be a synthetic test fixture.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .. import config

ARTIFACTS_DIR = (config.DATA_DIR / "sample_artifacts").resolve()

ALLOWED_BY_KIND: Dict[str, set] = {
    "dataset": {".csv", ".jsonl", ".ndjson", ".json", ".parquet"},
    "media_pack": {".zip", ".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tiff", ".wav", ".mp3", ".flac", ".ogg", ".mp4", ".pdf"},
    "openapi": {".json", ".yaml", ".yml"},
    "governance_pack": {".zip", ".pdf", ".docx", ".md", ".txt", ".json", ".yaml", ".yml"},
}

MAX_ARTIFACT_BYTES = 250 * 1024 * 1024  # 250 MiB cap per sample pack
MAX_ZIP_MEMBERS = 2000
MAX_ZIP_UNCOMPRESSED = 500 * 1024 * 1024

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@(?!example\.|test\.|invalid\b|synthetic\.)[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_CARD_RE = re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(r"\b(?:\+?[1-9]\d{1,2}[\s\-])?\(?\d{3}\)?[\s\-]\d{3}[\s\-]\d{4}\b")


def scan_text_for_pii_warnings(text: str, *, max_samples: int = 5) -> List[Dict[str, Any]]:
    """Heuristic check flagging probable non-synthetic personal data in uploaded samples."""
    warnings: List[Dict[str, Any]] = []
    if not text:
        return warnings
    checks = (
        ("live_email_address", _EMAIL_RE, "Non-example email address detected (use @example.com / @synthetic.invalid)."),
        ("payment_card_number", _CARD_RE, "Possible payment card number sequence detected."),
        ("national_id_pattern", _SSN_RE, "Possible national ID / SSN pattern detected."),
        ("phone_number", _PHONE_RE, "Possible live phone number detected."),
    )
    for code, rx, msg in checks:
        matches = rx.findall(text)
        if matches:
            warnings.append({
                "code": code,
                "count": len(matches),
                "message": msg,
                "sample_count_capped": min(len(matches), max_samples),
            })
    return warnings


def _safe_filename(filename: str) -> str:
    base = Path(filename or "artifact.bin").name
    cleaned = re.sub(r"[^A-Za-z0-9._\-]", "_", base).strip("._")
    return cleaned or "artifact.bin"


def _inspect_zip_bytes(raw: bytes, extract_dir: Path) -> Tuple[int, int, Dict[str, int]]:
    """Validate and safely extract a media/governance ZIP archive (Zip-Slip & zip-bomb guarded)."""
    file_count = 0
    total_uncompressed = 0
    by_ext: Dict[str, int] = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_MEMBERS:
            raise ValueError(f"Archive contains too many entries (max {MAX_ZIP_MEMBERS}).")
        for info in infos:
            if info.is_dir():
                continue
            parts = Path(info.filename.replace("\\", "/")).parts
            if any(p in ("", ".", "..") for p in parts) or info.filename.startswith(("/", "\\")) or ":" in info.filename:
                raise ValueError(f"Archive entry '{info.filename}' failed path traversal validation.")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_ZIP_UNCOMPRESSED:
                raise ValueError("Archive uncompressed size exceeds 500 MiB safety cap.")
            dest = (extract_dir / Path(*parts)).resolve()
            if not dest.is_relative_to(extract_dir.resolve()):
                raise ValueError(f"Archive entry '{info.filename}' escaped extraction directory.")
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as src, dest.open("wb") as dst:
                dst.write(src.read())
            file_count += 1
            ext = dest.suffix.lower() or "<none>"
            by_ext[ext] = by_ext.get(ext, 0) + 1
    return file_count, total_uncompressed, by_ext


def _inspect_dataset_bytes(raw: bytes, ext: str) -> Tuple[int, List[str], List[Dict[str, Any]]]:
    """Return (row_count, columns, pii_warnings) for CSV/JSONL/JSON/Parquet datasets."""
    if ext == ".parquet":
        try:
            import pyarrow.parquet as pq  # type: ignore

            table = pq.read_table(io.BytesIO(raw))
            cols = list(table.column_names)
            preview = str(table.slice(0, 20).to_pydict())
            return int(table.num_rows), cols, scan_text_for_pii_warnings(preview)
        except ImportError:
            return 0, [], [{"code": "parquet_parser_unavailable", "count": 1, "message": "pyarrow not installed; Parquet stored without row inspection."}]

    text = raw[:2 * 1024 * 1024].decode("utf-8-sig", errors="replace")
    pii = scan_text_for_pii_warnings(text)
    if ext == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        cols = list(reader.fieldnames or [])
        count = sum(1 for _ in reader)
        return count, cols, pii
    if ext in (".jsonl", ".ndjson"):
        cols_set: List[str] = []
        count = 0
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if isinstance(obj, dict):
                count += 1
                if not cols_set:
                    cols_set = list(obj.keys())
        return count, cols_set, pii
    if ext == ".json":
        obj = json.loads(text)
        if isinstance(obj, list):
            cols = list(obj[0].keys()) if obj and isinstance(obj[0], dict) else []
            return len(obj), cols, pii
        if isinstance(obj, dict):
            return 1, list(obj.keys()), pii
    return 0, [], pii


def save_sample_artifact(
    kind: str,
    filename: str,
    raw_bytes: bytes,
    *,
    base_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Validate, scan for live-PII warnings, persist, and summarize an uploaded sample artifact."""
    norm_kind = str(kind or "").strip().lower()
    if norm_kind not in ALLOWED_BY_KIND:
        raise ValueError(f"Unsupported artifact kind '{kind}'. Expected one of: {', '.join(sorted(ALLOWED_BY_KIND))}.")
    if not raw_bytes:
        raise ValueError("Uploaded artifact is empty.")
    if len(raw_bytes) > MAX_ARTIFACT_BYTES:
        raise ValueError(f"Artifact exceeds maximum size of {MAX_ARTIFACT_BYTES // (1024 * 1024)} MiB.")

    safe_name = _safe_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_BY_KIND[norm_kind]:
        raise ValueError(f"File extension '{ext}' is not allowed for artifact kind '{norm_kind}'.")

    root = (base_dir or ARTIFACTS_DIR).resolve()
    upload_id = f"art_{norm_kind}_{uuid.uuid4().hex[:12]}"
    dest_dir = (root / upload_id).resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    file_path = dest_dir / safe_name
    file_path.write_bytes(raw_bytes)

    meta: Dict[str, Any] = {
        "upload_id": upload_id,
        "kind": norm_kind,
        "filename": safe_name,
        "extension": ext,
        "path": str(file_path),
        "sha256": sha256,
        "total_bytes": len(raw_bytes),
        "pii_warnings": [],
    }

    if norm_kind == "dataset":
        rows, cols, pii = _inspect_dataset_bytes(raw_bytes, ext)
        meta.update({"row_count": rows, "columns": cols, "pii_warnings": pii})
    elif ext == ".zip":
        extract_dir = dest_dir / "extracted"
        extract_dir.mkdir(exist_ok=True)
        count, uncompressed, by_ext = _inspect_zip_bytes(raw_bytes, extract_dir)
        meta.update({
            "extracted_path": str(extract_dir),
            "file_count": count,
            "uncompressed_bytes": uncompressed,
            "files_by_extension": by_ext,
        })
    elif norm_kind in ("openapi", "governance_pack") and ext in (".json", ".yaml", ".yml", ".md", ".txt"):
        meta["pii_warnings"] = scan_text_for_pii_warnings(raw_bytes[:512 * 1024].decode("utf-8", errors="replace"))
        meta["file_count"] = 1
    else:
        meta["file_count"] = 1

    return meta
