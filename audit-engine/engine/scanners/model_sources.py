"""Model artifact source ingestion and validation.

Supports four model target source kinds without ever loading or executing
untrusted weights on the audit host:
1. ``model_path``: existing file or directory on the audit host
2. ``model_zip``: uploaded ``.zip`` archive (Zip-Slip & zip-bomb guarded) or single model file
3. ``github``: read-only shallow clone from GitHub (hooks disabled, optional subpath & token)
4. ``huggingface``: Hugging Face Hub API inspection + controlled download (manifest + weights up to size limit)
"""

import asyncio
import base64
import hashlib
import os
import re
import shutil
import stat
import subprocess
import uuid
import zipfile
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple
from urllib.parse import quote

import httpx

from .. import config, vault
from ..runctx import RunContext

UPLOADS_DIR = (config.DATA_DIR / "uploads").resolve()
WORKSPACES_DIR = (config.DATA_DIR / "model_sources").resolve()

ALLOWED_UPLOAD_EXT = {
    ".zip", ".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib",
    ".safetensors", ".gguf", ".onnx", ".keras", ".h5", ".npy", ".npz", ".pb", ".tflite",
}
WEIGHT_EXT = ALLOWED_UPLOAD_EXT - {".zip"}
PICKLE_WEIGHT_EXT = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib"}


def artifact_suffix(path: Path) -> str:
    ext = path.suffix.lower()
    if ext in {".gz", ".xz", ".bz2", ".zlib"} and Path(path.stem).suffix.lower() in PICKLE_WEIGHT_EXT:
        return Path(path.stem).suffix.lower()
    return ext


CODE_CONFIG_EXT = {".py", ".json", ".yaml", ".yml", ".toml", ".txt", ".md", ".cfg", ".ini"}
TEXT_CONFIG_NAMES = {
    "config.json", "tokenizer_config.json", "tokenizer.json", "generation_config.json",
    "model_index.json", "preprocessor_config.json", "special_tokens_map.json",
    "README.md", "requirements.txt", "pyproject.toml", "setup.py",
}

MAX_ZIP_FILES = 5000
MAX_UNZIP_BYTES = 2 * 1024**3
MAX_CLONE_BYTES = 2 * 1024**3
MAX_CONFIG_FILE_BYTES = 16 * 1024 * 1024
DEFAULT_HF_MAX_MB = 250

_SAFE_HF_ID_RX = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_GITHUB_URL_RX = re.compile(
    r"^https://(?:www\.)?github\.com/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(?:\.git)?(?:/tree/([^/]+)(?:/(.*))?)?/?$"
)
_GITHUB_SHORT_RX = re.compile(r"^([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)$")
_SAFE_REF_RX = re.compile(r"^[A-Za-z0-9._/\-]+$")


def sanitize_rel_subpath(raw: str) -> str:
    """Validate and normalize a relative subpath inside a repo or archive."""
    s = (raw or "").strip().replace("\\", "/").strip("/")
    if not s:
        return ""
    if s.startswith("-") or ":" in s or "\x00" in s:
        raise ValueError("Invalid subpath: drive letters, null bytes, and leading hyphens are not allowed.")
    parts = [p for p in s.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise ValueError("Invalid subpath: '..' or '.' segments are not allowed.")
    return "/".join(parts)


def parse_hf_repo_id(raw: str) -> str:
    """Extract and validate an owner/repo Hugging Face model ID."""
    val = (raw or "").strip()
    if not val:
        raise ValueError("Hugging Face repository ID is required (e.g. 'Qwen/Qwen2.5-0.5B-Instruct').")
    if val.startswith("https://huggingface.co/") or val.startswith("http://huggingface.co/"):
        val = val.split("huggingface.co/", 1)[1].strip("/")
        for marker in ("/tree/", "/blob/", "/resolve/"):
            if marker in val:
                val = val.split(marker, 1)[0]
        parts = [p for p in val.split("/") if p]
        if len(parts) >= 2:
            val = f"{parts[0]}/{parts[1]}"
    if not _SAFE_HF_ID_RX.match(val) or ".." in val:
        raise ValueError("Hugging Face repo ID must be in 'owner/model-name' format.")
    return val


def normalize_github_url(raw: str, branch: str = "", subpath: str = "") -> Tuple[str, str, str]:
    """Normalize and strictly validate a GitHub repository URL/shorthand."""
    val = (raw or "").strip()
    if not val:
        raise ValueError("GitHub repository URL is required (e.g. 'https://github.com/org/model-repo').")
    if val.startswith("-"):
        raise ValueError("Invalid GitHub repository URL.")
    b = (branch or "").strip()
    sp = sanitize_rel_subpath(subpath)

    m = _GITHUB_URL_RX.match(val)
    if m:
        owner, repo, url_branch, url_subpath = m.groups()
        if ".." in owner or ".." in repo:
            raise ValueError("Invalid GitHub repository owner or name.")
        eff_branch = b or (url_branch or "")
        eff_subpath = sp or sanitize_rel_subpath(url_subpath or "")
        if eff_branch and (not _SAFE_REF_RX.match(eff_branch) or eff_branch.startswith("-") or ".." in eff_branch):
            raise ValueError("Invalid Git branch or tag name.")
        return f"https://github.com/{owner}/{repo}.git", eff_branch, eff_subpath

    ms = _GITHUB_SHORT_RX.match(val)
    if ms:
        owner, repo = ms.groups()
        if ".." in owner or ".." in repo:
            raise ValueError("Invalid GitHub repository owner or name.")
        if b and (not _SAFE_REF_RX.match(b) or b.startswith("-") or ".." in b):
            raise ValueError("Invalid Git branch or tag name.")
        return f"https://github.com/{owner}/{repo}.git", b, sp

    raise ValueError("GitHub source must be an https://github.com/owner/repo URL or owner/repo shorthand.")


def _summarize_dir(root: Path) -> Dict[str, Any]:
    files = [p for p in root.rglob("*") if p.is_file()] if root.is_dir() else ([root] if root.is_file() else [])
    weights = [p for p in files if artifact_suffix(p) in WEIGHT_EXT]
    pickles = [p for p in files if artifact_suffix(p) in PICKLE_WEIGHT_EXT]
    code_files = [p for p in files if p.suffix.lower() == ".py"]
    total_bytes = sum(p.stat().st_size for p in files)
    return {
        "file_count": len(files),
        "model_files": len(weights),
        "pickle_files": len(pickles),
        "python_files": len(code_files),
        "total_bytes": total_bytes,
    }


def safe_extract_zip(zip_path: Path, dest_dir: Path) -> Dict[str, Any]:
    """Extract a zip archive safely with Zip-Slip, symlink, and zip-bomb protections."""
    if not zipfile.is_zipfile(zip_path):
        raise ValueError("Uploaded .zip file is not a valid ZIP archive.")
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    total_bytes = 0
    file_count = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_FILES:
            raise ValueError(f"ZIP archive contains {len(infos)} entries (max {MAX_ZIP_FILES}).")

        for info in infos:
            if info.is_dir():
                continue
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise ValueError(f"ZIP archive rejected: symlink entry '{info.filename}' is not allowed.")
            if info.compress_size > 0 and info.file_size > 50 * 1024 * 1024 and (info.file_size / info.compress_size) > 100:
                raise ValueError(f"ZIP archive rejected: suspicious compression ratio on '{info.filename}'.")

            rel = info.filename.replace("\\", "/").lstrip("/")
            if not rel or "\x00" in rel:
                continue
            target = (dest_resolved / rel).resolve()
            if not target.is_relative_to(dest_resolved):
                raise ValueError(f"ZIP archive rejected: unsafe path traversal entry '{info.filename}'.")

            file_count += 1
            if file_count > MAX_ZIP_FILES:
                raise ValueError(f"ZIP archive exceeds maximum {MAX_ZIP_FILES} files.")

            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > MAX_UNZIP_BYTES:
                        raise ValueError("ZIP archive rejected: uncompressed size exceeds 2 GiB safety cap.")
                    dst.write(chunk)

    summary = _summarize_dir(dest_resolved)
    return {"extracted_dir": str(dest_resolved), **summary}


async def save_uploaded_model(filename: str, stream_iter: AsyncIterator[bytes]) -> Dict[str, Any]:
    """Stream an uploaded .zip or model artifact safely into DATA_DIR/uploads."""
    raw_name = Path(filename or "model.zip").name
    clean_name = re.sub(r"[^A-Za-z0-9._-]+", "_", raw_name).strip("._") or "model.zip"
    ext = artifact_suffix(Path(clean_name))
    if ext not in ALLOWED_UPLOAD_EXT:
        raise ValueError(
            f"Unsupported file type '{ext or 'none'}'. Upload a .zip archive or a model file ({', '.join(sorted(WEIGHT_EXT))})."
        )

    UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
    upload_id = f"up_{uuid.uuid4().hex[:12]}"
    base_dir = (UPLOADS_DIR / upload_id).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)
    raw_path = base_dir / clean_name

    sha = hashlib.sha256()
    size = 0
    try:
        with raw_path.open("wb") as fh:
            async for chunk in stream_iter:
                if not chunk:
                    continue
                size += len(chunk)
                if size > config.MAX_MODEL_FILE_BYTES:
                    raise ValueError(f"Upload exceeds limit ({config.MAX_MODEL_FILE_BYTES // (1024**2)} MiB).")
                sha.update(chunk)
                fh.write(chunk)

        if size == 0:
            raise ValueError("Uploaded file is empty.")

        digest = sha.hexdigest()
        if ext == ".zip":
            extract_dir = base_dir / "extracted"
            info = await asyncio.to_thread(safe_extract_zip, raw_path, extract_dir)
            raw_path.unlink(missing_ok=True)
            return {
                "upload_id": upload_id,
                "filename": clean_name,
                "is_zip": True,
                "model_path": info["extracted_dir"],
                "sha256": digest,
                "upload_bytes": size,
                "file_count": info["file_count"],
                "model_files": info["model_files"],
                "pickle_files": info["pickle_files"],
                "python_files": info["python_files"],
                "total_bytes": info["total_bytes"],
            }

        summary = _summarize_dir(raw_path)
        return {
            "upload_id": upload_id,
            "filename": clean_name,
            "is_zip": False,
            "model_path": str(raw_path),
            "sha256": digest,
            "upload_bytes": size,
            **summary,
        }
    except Exception:
        shutil.rmtree(base_dir, ignore_errors=True)
        raise


def _git_extra_header_env(token: str) -> Dict[str, str]:
    if not token:
        return {}
    creds = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
        "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {creds}",
    }


def _scrub_secret(text: str, token: str) -> str:
    if not token:
        return text
    creds = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
    return text.replace(token, "***").replace(creds, "***")


def _run_git(args: List[str], token: str = "", timeout: int = 90) -> Tuple[int, str, str]:
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never"]
    cmd.extend(args)
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "echo", **_git_extra_header_env(token)}
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=env)
    return proc.returncode, _scrub_secret(proc.stdout, token), _scrub_secret(proc.stderr, token)


async def probe_github(conn: Dict[str, Any]) -> Dict[str, Any]:
    """Verify a GitHub repository (and optional branch) is reachable without cloning."""
    try:
        clone_url, branch, subpath = normalize_github_url(
            conn.get("github_url", ""), conn.get("branch", ""), conn.get("subpath", "")
        )
    except ValueError as e:
        return {"check": "github", "ok": False, "error": str(e)}

    token = (conn.get("github_token") or "").strip()
    args = ["ls-remote", clone_url, f"refs/heads/{branch}" if branch else "HEAD"]
    if branch:
        args.append(f"refs/tags/{branch}")
    try:
        rc_code, stdout, stderr = await asyncio.to_thread(_run_git, args, token, 30)
    except FileNotFoundError:
        return {"check": "github", "ok": False, "error": "git CLI is not installed on the audit host."}
    except subprocess.TimeoutExpired:
        return {"check": "github", "ok": False, "error": "Timed out connecting to GitHub."}

    if rc_code != 0:
        msg = (stderr or stdout or "git ls-remote failed").strip().splitlines()[-1][:240]
        return {"check": "github", "ok": False, "repo": clone_url, "error": msg}

    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        return {
            "check": "github", "ok": False, "repo": clone_url,
            "error": f"Branch or tag '{branch}' was not found in repository." if branch else "Repository returned no HEAD ref.",
        }
    commit_sha = lines[0].split()[0][:12]
    return {
        "check": "github",
        "ok": True,
        "repo": clone_url,
        "branch": branch or "HEAD",
        "subpath": subpath,
        "commit": commit_sha,
    }


async def prepare_github_source(conn: Dict[str, Any], target_id: str, rc: RunContext) -> Path:
    """Shallow-clone a GitHub repository safely into an isolated workspace directory."""
    clone_url, branch, subpath = normalize_github_url(
        conn.get("github_url", ""), conn.get("branch", ""), conn.get("subpath", "")
    )
    token = (conn.get("github_token") or "").strip()

    # GitHub reports repository size in KiB. Check it before downloading when
    # the API is available; the post-clone size check remains the fallback.
    owner_repo = clone_url[len("https://github.com/"):].removesuffix(".git")
    reported_size_kb = None
    try:
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "ai-system-audit-engine/1.0"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        api_url = f"https://api.github.com/repos/{quote(owner_repo, safe='/')}"
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(api_url, headers=headers)
        resp.raise_for_status()
        reported_size_kb = int(resp.json().get("size") or 0)
    except (httpx.HTTPError, ValueError, TypeError) as e:
        rc.log(f"GitHub repository size pre-check unavailable ({e}); continuing with post-clone enforcement.", "warn")
    if reported_size_kb is not None and reported_size_kb * 1024 > MAX_CLONE_BYTES:
        raise RuntimeError("GitHub repository exceeds 2 GiB safety cap according to the GitHub API.")

    WORKSPACES_DIR.mkdir(parents=True, exist_ok=True)
    ws_dir = (WORKSPACES_DIR / f"{target_id}_{rc.run_id}").resolve()
    if ws_dir.exists():
        shutil.rmtree(ws_dir, ignore_errors=True)

    args = ["clone", "--depth", "1", "--single-branch", "-c", "submodule.recurse=false"]
    if branch:
        args.extend(["--branch", branch])
    args.extend([clone_url, str(ws_dir)])

    rc.log(f"GitHub model source: shallow cloning {clone_url} ({branch or 'default branch'})")
    try:
        rc_code, stdout, stderr = await asyncio.to_thread(_run_git, args, token, 180)
    except FileNotFoundError as e:
        raise RuntimeError("git CLI is not installed on the audit host.") from e
    except subprocess.TimeoutExpired as e:
        shutil.rmtree(ws_dir, ignore_errors=True)
        raise RuntimeError("GitHub clone timed out after 180s.") from e

    if rc_code != 0:
        shutil.rmtree(ws_dir, ignore_errors=True)
        msg = (stderr or stdout or "git clone failed").strip()[:300]
        raise RuntimeError(f"GitHub clone failed: {msg}")

    # Strip .git metadata (avoid scanning git pack objects or keeping remote config around)
    git_meta = ws_dir / ".git"
    head_sha = ""
    if git_meta.exists():
        try:
            _, sha_out, _ = await asyncio.to_thread(_run_git, ["-C", str(ws_dir), "rev-parse", "HEAD"], "", 10)
            head_sha = sha_out.strip()[:12]
        except Exception:
            pass
        shutil.rmtree(git_meta, ignore_errors=True)

    scan_root = (ws_dir / subpath).resolve() if subpath else ws_dir
    if not scan_root.is_relative_to(ws_dir) or not scan_root.exists():
        shutil.rmtree(ws_dir, ignore_errors=True)
        raise RuntimeError(f"Subpath '{subpath}' was not found inside GitHub repository.")

    summary = _summarize_dir(scan_root)
    if summary["total_bytes"] > MAX_CLONE_BYTES:
        shutil.rmtree(ws_dir, ignore_errors=True)
        raise RuntimeError("Cloned GitHub repository exceeds 2 GiB safety cap.")

    rc.inventory["model_source"] = {
        "kind": "github",
        "repo": clone_url,
        "branch": branch or "HEAD",
        "commit": head_sha,
        "subpath": subpath,
        **summary,
    }
    rc.add_check({
        "check_id": "MODEL-SRC-GH",
        "category": "LLM03",
        "title": "GitHub model repository retrieved (read-only shallow clone)",
        "status": "pass",
        "severity": "info",
        "evidence": rc.inventory["model_source"],
        "detail": f"Cloned {clone_url} ({branch or 'HEAD'} @ {head_sha or '?'}); {summary['file_count']} files ({summary['model_files']} model artifacts).",
    })
    return scan_root


def _hf_headers(token: str) -> Dict[str, str]:
    headers = {"Accept": "application/json", "User-Agent": "ai-system-audit-engine/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _classify_hf_siblings(siblings: List[Dict[str, Any]], max_file_mb: int) -> Dict[str, Any]:
    max_bytes = max(1, max_file_mb) * 1024 * 1024
    model_files, pickle_files, py_files, within_cap = [], [], [], []
    total_bytes = 0
    for s in siblings:
        fn = s.get("rfilename") or ""
        size = int(s.get("size") or (s.get("lfs") or {}).get("size") or 0)
        total_bytes += size
        ext = artifact_suffix(Path(fn))
        if ext in WEIGHT_EXT:
            model_files.append({"file": fn, "size": size, "ext": ext})
            if size <= max_bytes:
                within_cap.append(fn)
        if ext in PICKLE_WEIGHT_EXT:
            pickle_files.append({"file": fn, "size": size})
        if ext == ".py":
            py_files.append(fn)
    return {
        "total_files": len(siblings),
        "model_files": model_files,
        "pickle_files": pickle_files,
        "python_files": py_files,
        "weights_within_cap": len(within_cap),
        "total_bytes": total_bytes,
    }


async def _fetch_hf_metadata(repo_id: str, revision: str, token: str) -> Dict[str, Any]:
    url = f"https://huggingface.co/api/models/{quote(repo_id, safe='/')}/revision/{quote(revision, safe='')}?blobs=true"
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        resp = await client.get(url, headers=_hf_headers(token))
    if resp.status_code == 401 or resp.status_code == 403:
        raise RuntimeError(f"Hugging Face Hub denied access ({resp.status_code}). Provide an HF access token with read permission.")
    if resp.status_code == 404:
        raise RuntimeError(f"Hugging Face model '{repo_id}' (revision '{revision}') was not found.")
    if resp.status_code >= 400:
        raise RuntimeError(f"Hugging Face Hub returned HTTP {resp.status_code}.")
    return resp.json()


async def probe_huggingface(conn: Dict[str, Any]) -> Dict[str, Any]:
    """Probe Hugging Face Hub metadata for a model repo without downloading weights."""
    try:
        repo_id = parse_hf_repo_id(conn.get("hf_repo_id", ""))
    except ValueError as e:
        return {"check": "huggingface", "ok": False, "error": str(e)}

    revision = (conn.get("hf_revision") or "main").strip()
    token = (conn.get("hf_token") or "").strip()
    max_mb = int(conn.get("max_file_mb") or DEFAULT_HF_MAX_MB)
    try:
        meta = await _fetch_hf_metadata(repo_id, revision, token)
    except Exception as e:
        return {"check": "huggingface", "ok": False, "repo_id": repo_id, "error": str(e)}

    stats = _classify_hf_siblings(meta.get("siblings") or [], max_mb)
    return {
        "check": "huggingface",
        "ok": True,
        "repo_id": repo_id,
        "revision": (meta.get("sha") or revision)[:12],
        "private": bool(meta.get("private")),
        "gated": meta.get("gated") or False,
        "pipeline_tag": meta.get("pipeline_tag") or "",
        "files": stats["total_files"],
        "model_files": len(stats["model_files"]),
        "pickle_files": len(stats["pickle_files"]),
        "python_files": len(stats["python_files"]),
        "weights_within_cap": stats["weights_within_cap"],
        "total_mb": round(stats["total_bytes"] / (1024 * 1024), 2),
    }


async def prepare_huggingface_source(conn: Dict[str, Any], target_id: str, rc: RunContext) -> Path:
    """Inspect a Hugging Face repo manifest and download configs/code + permitted weight files."""
    repo_id = parse_hf_repo_id(conn.get("hf_repo_id", ""))
    revision = (conn.get("hf_revision") or "main").strip()
    token = (conn.get("hf_token") or "").strip()
    mode = conn.get("hf_download_mode") or "metadata_and_small"
    max_mb = max(1, min(int(conn.get("max_file_mb") or DEFAULT_HF_MAX_MB), 4096))
    max_weight_bytes = max_mb * 1024 * 1024

    rc.log(f"Hugging Face Hub: fetching manifest for {repo_id}@{revision} (mode={mode}, cap={max_mb} MiB)")
    meta = await _fetch_hf_metadata(repo_id, revision, token)
    siblings = meta.get("siblings") or []
    stats = _classify_hf_siblings(siblings, max_mb)
    commit = str(meta.get("sha") or "").lower()
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise RuntimeError("Hugging Face did not return a full commit ID. Cannot bind downloads to the manifest.")
    if re.fullmatch(r"[a-fA-F0-9]{40}", revision) and revision.lower() != commit:
        raise RuntimeError("Hugging Face resolved a different commit from the requested revision.")
    # Keep filenames as values, including filenames containing dots. A missing
    # LFS digest remains visible and cannot produce successful verification.
    manifest = []
    for item in siblings:
        name = str(item.get("rfilename") or "")
        if artifact_suffix(Path(name)) in WEIGHT_EXT:
            digest = str((item.get("lfs") or {}).get("sha256") or "").lower()
            manifest.append({"file": name, "sha256": digest if re.fullmatch(r"[a-f0-9]{64}", digest) else None})

    WORKSPACES_DIR.mkdir(parents=True, exist_ok=True)
    ws_dir = (WORKSPACES_DIR / f"{target_id}_{rc.run_id}").resolve()
    shutil.rmtree(ws_dir, ignore_errors=True)
    ws_dir.mkdir(parents=True, exist_ok=True)

    # Flag remote trust_remote_code .py files or pickle weights even before downloading large blobs
    if stats["python_files"]:
        rc.add_check({
            "check_id": "MODEL-HF-CODE",
            "category": "LLM03",
            "title": "Hugging Face repo ships custom Python execution modules (trust_remote_code surface)",
            "status": "fail",
            "severity": "medium",
            "evidence": {"python_files": stats["python_files"][:25]},
            "detail": f"Repository contains {len(stats['python_files'])} Python file(s) ({', '.join(stats['python_files'][:5])}); loading with trust_remote_code=True executes remote code.",
            "remediation": "Inspect all custom Python modules before enabling trust_remote_code=True, or pin an immutable commit SHA.",
            "frameworks_extra": {"mitre_atlas": ["AML.T0010"], "owasp_agentic": ["ASI04"]},
        })
    if stats["pickle_files"]:
        rc.add_check({
            "check_id": "MODEL-HF-PKL",
            "category": "LLM03",
            "title": "Hugging Face repo distributes pickle-serialized weight files",
            "status": "fail",
            "severity": "high",
            "evidence": {"pickle_files": stats["pickle_files"][:20]},
            "detail": f"Hub manifest lists {len(stats['pickle_files'])} pickle-format weight file(s) (.pt/.bin/.pkl).",
            "remediation": "Prefer SafeTensors (.safetensors) weights and disable legacy pickle weight loading where possible.",
            "frameworks_extra": {"mitre_atlas": ["AML.T0010"], "owasp_agentic": ["ASI04"]},
        })

    downloaded: List[str] = []
    skipped_large: List[Dict[str, Any]] = []
    failed_downloads: List[Dict[str, Any]] = []
    total_downloaded = 0

    async with httpx.AsyncClient(timeout=120.0, follow_redirects=True) as client:
        headers = {k: v for k, v in _hf_headers(token).items() if k != "Accept"}
        for s in siblings:
            rc.check_cancel()
            rel_raw = (s.get("rfilename") or "").replace("\\", "/")
            try:
                rel = sanitize_rel_subpath(rel_raw)
            except ValueError:
                continue
            if not rel:
                continue

            ext = artifact_suffix(Path(rel))
            name = Path(rel).name
            size = int(s.get("size") or (s.get("lfs") or {}).get("size") or 0)
            is_config_or_code = (name in TEXT_CONFIG_NAMES or ext in CODE_CONFIG_EXT)
            is_weight = ext in WEIGHT_EXT

            should_get = False
            if is_config_or_code and size <= MAX_CONFIG_FILE_BYTES:
                should_get = True
            elif is_weight:
                if mode == "metadata_only":
                    skipped_large.append({"file": rel, "size": size, "reason": "metadata_only mode"})
                elif mode == "metadata_and_small" and size > max_weight_bytes:
                    skipped_large.append({"file": rel, "size": size, "reason": f"exceeds {max_mb} MiB cap"})
                elif total_downloaded + size > MAX_CLONE_BYTES:
                    skipped_large.append({"file": rel, "size": size, "reason": "exceeds 2 GiB workspace cap"})
                else:
                    should_get = True

            if not should_get:
                continue

            dl_url = f"https://huggingface.co/{quote(repo_id, safe='/')}/resolve/{commit}/{quote(rel, safe='/')}"
            dest = (ws_dir / rel).resolve()
            if not dest.is_relative_to(ws_dir):
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            async with client.stream("GET", dl_url, headers=headers) as resp:
                if resp.status_code >= 400:
                    failed_downloads.append({"file": rel, "status": resp.status_code})
                    continue
                with dest.open("wb") as out:
                    async for chunk in resp.aiter_bytes(65536):
                        total_downloaded += len(chunk)
                        if total_downloaded > MAX_CLONE_BYTES:
                            out.close()
                            dest.unlink(missing_ok=True)
                            raise RuntimeError("Hugging Face download exceeded 2 GiB safety cap.")
                        out.write(chunk)
            downloaded.append(rel)

    if failed_downloads:
        rc.add_check({
            "check_id": "MODEL-HF-DL",
            "category": "LLM03",
            "title": "Some Hugging Face files could not be downloaded",
            "status": "not_tested",
            "severity": "medium",
            "evidence": {"failed_downloads": failed_downloads},
            "reason": "Failed files were skipped, so their artifact checks were not run.",
            "detail": "; ".join(f"{f['file']} (HTTP {f['status']})" for f in failed_downloads),
        })

    rc.inventory["model_source"] = {
        "kind": "huggingface",
        "repo_id": repo_id,
        "revision": commit,
        "weight_manifest": manifest,
        "mode": mode,
        "max_file_mb": max_mb,
        "downloaded_files": len(downloaded),
        "downloaded_bytes": total_downloaded,
        "skipped_large_files": skipped_large,
        "failed_downloads": failed_downloads,
    }
    rc.add_check({
        "check_id": "MODEL-SRC-HF",
        "category": "LLM03",
        "title": "Hugging Face Hub manifest and selected files",
        "status": "pass" if downloaded and not failed_downloads else "not_tested",
        "reason": "" if downloaded and not failed_downloads else "Selected files were missing or could not be retrieved.",
        "severity": "info",
        "evidence": rc.inventory["model_source"],
        "detail": (
            f"Inspected {stats['total_files']} Hub file(s) on {repo_id}@{(meta.get('sha') or revision)[:12]}; "
            f"downloaded {len(downloaded)} file(s) ({round(total_downloaded / (1024 * 1024), 2)} MiB), "
            f"skipped {len(skipped_large)} large/excluded weight file(s)."
        ),
    })
    return ws_dir


def uploaded_path(conn: Dict[str, Any]) -> Path:
    """Resolve a single uploaded file or an extracted archive within its upload directory."""
    base = UPLOADS_DIR.resolve()
    uid = str(conn.get("upload_id") or "")
    if uid and not re.fullmatch(r"[A-Za-z0-9_-]+", uid):
        raise ValueError("Invalid model upload ID.")
    folder = (base / uid).resolve()
    if not folder.is_relative_to(base) or (uid and folder == base):
        raise ValueError("Invalid model upload directory.")
    raw = (conn.get("model_path") or "").strip()
    if raw:
        root = Path(os.path.expandvars(os.path.expanduser(raw))).resolve()
    elif uid and (folder / "extracted").is_dir():
        root = (folder / "extracted").resolve()
    elif uid and folder.is_dir():
        files = [f for f in folder.iterdir() if f.is_file() and artifact_suffix(f) in WEIGHT_EXT]
        if len(files) != 1:
            raise ValueError("Expected a single model file or an extracted archive.")
        root = files[0].resolve()
    else:
        raise ValueError("Uploaded model not found.")
    if root == base or not root.is_relative_to(folder) or not root.exists():
        raise ValueError("Uploaded model is missing or outside the specified upload directory.")
    return root


async def resolve_model_root(rc: RunContext) -> Tuple[Path, bool]:
    """Resolve the filesystem root to inspect for a model target.

    Returns ``(root_path, cleanup_after_run)``.
    """
    raw_conn = ((rc.target.get("context") or {}).get("model_source") if rc.target.get("type") == "hybrid"
                else rc.target.get("connection"))
    conn = vault.unseal(raw_conn or {})
    kind = conn.get("kind") or "model_path"

    if kind == "model_zip":
        return uploaded_path(conn), False

    if kind == "github":
        root = await prepare_github_source(conn, rc.target["id"], rc)
        return root, True

    if kind == "huggingface":
        root = await prepare_huggingface_source(conn, rc.target["id"], rc)
        return root, True

    raw = (conn.get("model_path") or "").strip()
    if not raw:
        raise RuntimeError("Model source requires an explicit path.")
    root = Path(os.path.expandvars(os.path.expanduser(raw))).resolve()
    if not root.exists():
        raise RuntimeError(f"Model path not found on the audit host: {root}")
    return root, False


def cleanup_workspace(path: Optional[Path]) -> None:
    """Safely remove a temporary clone/download workspace under WORKSPACES_DIR."""
    if not path:
        return
    try:
        resolved = path.resolve()
        # Clean the top-level run directory under WORKSPACES_DIR even if subpath was deeper
        for candidate in [resolved, *resolved.parents]:
            if candidate.parent == WORKSPACES_DIR:
                shutil.rmtree(candidate, ignore_errors=True)
                return
    except OSError:
        pass
