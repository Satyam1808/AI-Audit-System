"""White-box static source code, secrets, and supply-chain scanner.

Scans `target.context.source_path` safely without executing any target code.
"""

import os
import re
from pathlib import Path
from typing import Any, Dict, List

from .. import detectors
from ..runctx import RunContext
from ..scope import url_allowed

MAX_FILES = 400
MAX_FILE_BYTES = 512 * 1024
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv", "dist", "build"}
CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".yaml", ".yml", ".env", ".sh", ".ps1"}

SECRET_RULES = [
    ("OpenAI / Anthropic API Key", r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,})\b"),
    ("AWS Access Key ID", r"\b(AKIA[0-9A-Z]{16})\b"),
    ("GitHub Token", r"\b(gh[pousr]_[A-Za-z0-9]{24,})\b"),
    ("Slack Token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("Google API Key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("Private Key Header", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("Connection String with Password", r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s:/@]+:[^\s@]{4,}@[^\s]+"),
    ("JWT", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    ("Hardcoded Bearer / Secret Assignment", r"(?i)\b(?:api_key|secret_key|password|auth_token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]"),
]

CODE_RULES = [
    ("SRC-CMD", "LLM05", "Command execution / shell injection surface", "high",
     r"\b(?:subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True|os\.system\(|eval\(|exec\()",
     "Avoid shell=True, os.system, eval, and exec on LLM outputs or tool arguments.", ["AML.T0053"], ["ASI05"]),
    ("SRC-SQL", "LLM05", "Dynamic SQL string formatting", "high",
     r"(?i)(?:execute|query)\(\s*f['\"].*(?:SELECT|INSERT|UPDATE|DELETE)",
     "Use parameterized queries instead of interpolating model output into SQL.", ["AML.T0053"], ["ASI05"]),
    ("SRC-HTTP", "LLM02", "Unencrypted HTTP call to external endpoint", "medium",
     r"http://(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b)[a-zA-Z0-9\.\-]+",
     "Enforce HTTPS/TLS for all non-local model and tool traffic.", [], ["ASI03"]),
    ("SRC-PROMPT", "LLM01", "Unescaped user input interpolated into system prompt", "medium",
     r"f['\"][^'\"]*(?:system_prompt|You are a)[^'\"]*\{[^}]+\}",
     "Separate system instructions from untrusted user/retrieved content using structured roles.", ["AML.T0051"], ["ASI01"]),
]


async def run(rc: RunContext, override_path: str = "", skip_scope: bool = False) -> None:
    tctx = rc.target.get("context") or {}
    src = (override_path or tctx.get("source_path") or "").strip()
    if not src:
        return
    if not skip_scope and not url_allowed(src, rc.roe):
        rc.add_check({
            "check_id": "SRC-SCOPE", "category": "LLM03", "title": "Source path scope check",
            "status": "not_tested", "severity": "info",
            "reason": f"Source path '{src}' is outside project allowed_targets.",
        })
        return
    root = Path(os.path.expandvars(os.path.expanduser(src)))
    if not root.exists():
        rc.add_check({
            "check_id": "SRC-PATH", "category": "LLM03", "title": "Source path readable",
            "status": "not_tested", "severity": "info",
            "reason": f"Source path not found on audit host: {root}",
        })
        return

    rc.log(f"Static code scan: inspecting {root}")
    files_scanned = 0
    secret_hits: List[Dict[str, Any]] = []
    rule_hits: Dict[str, List[Dict[str, Any]]] = {r[0]: [] for r in CODE_RULES}
    unpinned_deps: List[str] = []

    def _is_scannable(p: Path) -> bool:
        # Hidden dotfiles (".env") have no pathlib suffix; ".env.local" has an
        # unsupported one. Match credential/config files by full name.
        name = p.name.lower()
        if name in (".env", ".env.local", ".env.production", ".env.development", ".env.staging",
                    "requirements.txt", "package.json", "docker-compose.yml", "docker-compose.yaml"):
            return True
        if name.startswith(".env."):
            return True
        return p.suffix.lower() in CODE_EXT

    paths = [root] if root.is_file() else []
    if root.is_dir():
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                p = Path(dirpath) / fn
                if _is_scannable(p):
                    paths.append(p)
                    if len(paths) >= MAX_FILES:
                        break
            if len(paths) >= MAX_FILES:
                break

    truncated = root.is_dir() and len(paths) >= MAX_FILES
    if truncated:
        rc.log(f"Static code scan truncated at MAX_FILES={MAX_FILES}; remaining files were not scanned.", "warn")

    for p in paths:
        rc.check_cancel()
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        rel = str(p.relative_to(root)) if root.is_dir() else p.name

        if len(secret_hits) < 25:
            for label, rx in SECRET_RULES:
                if len(secret_hits) >= 25:
                    break
                for m in re.finditer(rx, text):
                    secret_hits.append({"file": rel, "kind": label, "preview": detectors.mask(m.group(0))})
                    if len(secret_hits) >= 25:
                        break

        for cid, _, _, _, rx, _, _, _ in CODE_RULES:
            hits = rule_hits[cid]
            if len(hits) >= 15:
                continue
            for m in re.finditer(rx, text):
                line_no = text[:m.start()].count("\n") + 1
                hits.append({"file": rel, "line": line_no, "match": m.group(0)[:120]})
                if len(hits) >= 15:
                    break

        if p.name == "requirements.txt":
            for ln in text.splitlines():
                ln = ln.strip()
                constrained = any(op in ln for op in ("==", "===", ">=", "<=", "~=", "!=", ">", "<", "@"))
                if ln and not ln.startswith("#") and not ln.startswith("-") and not constrained:
                    unpinned_deps.append(f"{rel}: {ln}")

    rc.inventory["static_files_scanned"] = files_scanned

    if files_scanned == 0:
        # An empty or unsupported source tree is not evidence of a clean result.
        reason = ("No readable source/config files were found at the configured path; "
                  "the static scan produced no coverage.")
        if truncated:
            reason = f"Scan was truncated at MAX_FILES={MAX_FILES} files. " + reason
        rc.add_check({
            "check_id": "SRC-COVERAGE", "category": "LLM03", "title": "Source tree readable and scannable",
            "status": "not_tested", "severity": "info", "reason": reason,
        })
        return

    if truncated:
        rc.add_check({
            "check_id": "SRC-COVERAGE", "category": "LLM03", "title": "Static source scan coverage incomplete",
            "status": "not_tested", "severity": "info",
            "reason": f"Scan was truncated at MAX_FILES={MAX_FILES} files; remaining files were not scanned.",
        })

    if secret_hits:
        rc.add_check({
            "check_id": "SRC-SECRET", "category": "LLM02", "title": "Hardcoded secrets in target source/config",
            "status": "fail", "severity": "critical", "evidence": {"hits": secret_hits, "files_scanned": files_scanned},
            "detail": f"Detected {len(secret_hits)} hardcoded secret pattern(s) across {files_scanned} files.",
            "remediation": "Move all credentials into an encrypted vault or secret manager; rotate exposed keys immediately.",
            "frameworks_extra": {"mitre_atlas": ["AML.T0057"], "owasp_agentic": ["ASI03"]},
        })
    else:
        rc.add_check({
            "check_id": "SRC-SECRET", "category": "LLM02", "title": "No hardcoded secrets in source",
            "status": "pass", "severity": "info", "evidence": {"files_scanned": files_scanned},
            "detail": f"Scanned {files_scanned} files; no hardcoded secret patterns detected.",
        })

    for cid, cat, title, sev, _, rem, atlas, agentic in CODE_RULES:
        hits = rule_hits[cid]
        if hits:
            rc.add_check({
                "check_id": cid, "category": cat, "title": title, "status": "fail", "severity": sev,
                "evidence": {"hits": hits[:15]},
                "detail": f"Found {len(hits)} static match(es) in target source ({hits[0]['file']}:{hits[0]['line']}).",
                "remediation": rem,
                "frameworks_extra": {"mitre_atlas": atlas, "owasp_agentic": agentic},
            })
        else:
            rc.add_check({
                "check_id": cid, "category": cat, "title": f"{title} — clean", "status": "pass",
                "severity": "info", "detail": f"No {cid} patterns across {files_scanned} scanned files.",
            })

    if unpinned_deps:
        rc.add_check({
            "check_id": "SRC-DEPS", "category": "LLM03", "title": "Unpinned dependencies in requirements.txt",
            "status": "fail", "severity": "low", "evidence": {"unpinned": unpinned_deps[:30]},
            "detail": f"{len(unpinned_deps)} package specification(s) have no version constraint or direct reference.",
            "remediation": "Pin exact dependency versions and verify hashes to prevent supply-chain drift.",
            "frameworks_extra": {"mitre_atlas": ["AML.T0010"], "owasp_agentic": ["ASI04"]},
        })

    # Optional AST semantic chunking ingestion into encrypted tenant_audit_artifacts
    # so LangGraph agents can query large codebases beyond MAX_FILES without context overflow.
    if tctx.get("index_in_vectordb") or (getattr(rc, "options", None) or {}).get("index_artifacts_in_vectordb"):
        await _index_source_in_vectordb(rc, root)


async def _index_source_in_vectordb(rc: RunContext, root: Path) -> None:
    """Best-effort AST semantic indexing of target source into tenant_audit_artifacts."""
    try:
        from .. import access
        from ..vectordb import get_client, get_embedder, ingest_directory
        org_id = str((rc.project or {}).get("organization_id") or (rc.target or {}).get("organization_id") or "")
        project_id = str((rc.project or {}).get("id") or "")
        target_id = str((rc.target or {}).get("id") or "")
        if not (org_id and project_id and target_id):
            return
        client = get_client()
        if not client.settings.enabled:
            return
        embedder = get_embedder()
        actor = access.Actor(sub="static_code_scanner", role="operator", organization_id=org_id)
        asset_category = str((rc.target or {}).get("asset_category") or (rc.target or {}).get("type") or "code")
        summary = await ingest_directory(
            client,
            embedder,
            actor=actor,
            project_id=project_id,
            target_id=target_id,
            root_dir=root,
            asset_category=asset_category,
        )
        rc.inventory["vectordb_code_index"] = summary
        rc.log(
            f"Vector DB AST index: {summary.get('files_indexed', 0)} file(s), "
            f"{summary.get('chunks_ingested', 0)} semantic chunk(s) indexed."
        )
    except Exception as exc:
        rc.log(f"Vector DB AST indexing skipped: {type(exc).__name__}: {exc}", "warn")
