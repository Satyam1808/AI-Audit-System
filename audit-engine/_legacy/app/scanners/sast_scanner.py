"""
AI Application SAST Engine (real static analysis).

Two execution tiers:
  1. External OSS engines run inside Docker containers (never installed on
     the host): Bandit & Semgrep from the ai-audit-toolbox image, Gitleaks
     from its official image. Pulled/built on demand via the Toolkit API.
  2. Built-in fallback analyzer: walks the target source tree and applies
     AST + regex rules for AI-specific weaknesses:
       - unsafe pickle / torch.load deserialization (CWE-502, LLM03)
       - eval/exec on dynamic content
       - subprocess shell=True
       - dynamic prompt f-string concatenation (LLM01 root cause)
       - hardcoded credentials / API tokens

The target directory is taken from the asset location_or_url when it is a
local path, or from config['source_path']. All failures degrade to a
documented Info finding - the scan never crashes.
"""

import ast
import json
import os
import re
from typing import Any, Dict, List, Tuple

from app.scanners.base import BaseScanner, build_finding
from app.services import docker_tools

MAX_FILES = int(os.getenv("SAST_MAX_FILES", "400"))
SOURCE_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx"}
IGNORED_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".cache", ".idea", ".vscode"}

SECRET_PATTERNS = [
    ("OpenAI API key", re.compile(r"sk-proj-[A-Za-z0-9_\-]{16,}|sk-[A-Za-z0-9]{32,}")),
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{16,}")),
    ("Hugging Face token", re.compile(r"hf_[A-Za-z0-9]{30,}")),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Generic secret assignment", re.compile(r"(?i)(api[_-]?key|secret|token)\s*=\s*\"[^\"\s]{16,}\"")),
]

PROMPT_CONCAT_RE = re.compile(r"f['\"].*(system|instruction|prompt).*[\{].*[\}]", re.IGNORECASE)


def _mk_finding(asset: Dict[str, Any], title: str, likelihood: int, impact: int, multiplier: float, owasp_id: str, atlas_id: str, description: str, impact_analysis: str, poc_steps: str, remediation: str, evidence_type: str, evidence_raw: str, status: str = "Open") -> Dict[str, Any]:
    return build_finding(
        asset, title, likelihood, impact, multiplier, owasp_id, atlas_id,
        description, impact_analysis, poc_steps, remediation, evidence_raw,
        scanner_type="sast",
        default_asset_name="AI Application Code",
        default_severity="High",
        evidence_type=evidence_type,
        status=status,
    )


class SASTScanner(BaseScanner):
    """Static Application Security Testing for AI codebases."""

    def __init__(self):
        super().__init__(name="AI SAST Engine (Bandit/Semgrep bridge + AST rules)", category="sast")

    # -- Target path resolution ----------------------------------------
    @staticmethod
    def _resolve_source_path(asset: Dict[str, Any], config: Dict[str, Any]) -> str:
        cand = config.get("source_path") or asset.get("location_or_url") or ""
        cand = cand.replace("file://", "").strip()
        return cand

    # -- Python AST checks ---------------------------------------------
    @staticmethod
    def _ast_issues(code: str) -> List[Tuple[int, str, str]]:
        """Returns (lineno, rule_id, message) tuples for Python sources."""
        issues: List[Tuple[int, str, str]] = []
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return issues

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = ""
                if isinstance(func, ast.Attribute):
                    base = func.value.id if isinstance(func.value, ast.Name) else ""
                    name = f"{base}.{func.attr}"
                elif isinstance(func, ast.Name):
                    name = func.id

                if name == "pickle.load":
                    issues.append((getattr(node, "lineno", 0), "AI-SAST-001", "pickle.load() on untrusted model data (CWE-502 / OWASP LLM03)"))
                if name == "torch.load":
                    has_weights_only = any(isinstance(k, ast.keyword) and k.arg == "weights_only" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
                    if not has_weights_only:
                        issues.append((getattr(node, "lineno", 0), "AI-SAST-002", "torch.load() without weights_only=True allows arbitrary code execution"))
                if name in {"eval", "exec"}:
                    issues.append((getattr(node, "lineno", 0), "AI-SAST-003", f"{name}() on dynamic content enables code injection"))
                if name == "os.system":
                    issues.append((getattr(node, "lineno", 0), "AI-SAST-004", "os.system() call - prefer subprocess with argument arrays"))
                if name.endswith("subprocess.call") or name.endswith("subprocess.run") or name == "subprocess.Popen":
                    if any(isinstance(k, ast.keyword) and k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                        issues.append((getattr(node, "lineno", 0), "AI-SAST-005", "subprocess with shell=True enables command injection"))

            if isinstance(node, ast.JoinedStr):
                # f-string containing a placeholder + prompt/system context words
                text = ""
                for v in node.values:
                    if isinstance(v, ast.Constant) and isinstance(v.value, str):
                        text += v.value
                if re.search(r"(?i)(system|instruction|assistant|prompt)", text):
                    issues.append((getattr(node, "lineno", 0), "AI-SAST-006", "f-string prompt concatenation mixes untrusted data into system context (LLM01 root cause)"))

        return issues

    # -- JS/TS regex checks --------------------------------------------
    @staticmethod
    def _js_issues(code: str) -> List[Tuple[int, str, str]]:
        issues: List[Tuple[int, str, str]] = []
        lines = code.splitlines()
        for i, line in enumerate(lines, 1):
            s = line.strip()
            if not s or s.startswith("//"):
                continue
            if re.search(r"\beval\s*\(", s):
                issues.append((i, "AI-SAST-003", "eval() on dynamic content enables code injection"))
            if re.search(r"child_process", s) and re.search(r"exec\s*\(", s):
                issues.append((i, "AI-SAST-004", "child_process.exec() with dynamic args enables command injection"))
            if re.search(r"(system|instruction|prompt).*(\+|`\s*\$\{)", s, re.IGNORECASE):
                issues.append((i, "AI-SAST-006", "Prompt string concatenation mixes untrusted input into system context"))
            if re.search(r"dangerouslySetInnerHTML", s):
                issues.append((i, "AI-SAST-007", "dangerouslySetInnerHTML with model output risks XSS (LLM05)"))
        return issues

    # -- Secrets sweep ---------------------------------------------------
    @staticmethod
    def _secret_hits(code: str, max_hits: int = 5) -> List[Tuple[int, str, str]]:
        hits: List[Tuple[int, str, str]] = []
        for i, line in enumerate(code.splitlines(), 1):
            for name, rx in SECRET_PATTERNS:
                if rx.search(line):
                    hits.append((i, "AI-SEC-101", f"Hardcoded {name} detected in source"))
                    if len(hits) >= max_hits:
                        return hits
        return hits

    # -- Containerized OSS engines (Docker, nothing installed on host) ----
    @staticmethod
    async def _run_bandit(path: str) -> List[Tuple[int, str, str]]:
        rc, out, _err = await docker_tools.run_toolbox_async(
            "bandit", ["-r", "-f", "json", "-q", "/target"], mount_path=path, timeout=180,
        )
        try:
            data = json.loads(out or "{}")
            return [
                (r.get("line_number", 0), r.get("test_id", "B???"), f"[{r.get('issue_severity','')}] {r.get('issue_text','')}")
                for r in data.get("results", [])
            ]
        except Exception:
            return []

    @staticmethod
    async def _run_semgrep(path: str) -> List[Tuple[int, str, str]]:
        """Semgrep SAST from the toolbox image (needs registry access for rules)."""
        rc, out, _err = await docker_tools.run_toolbox_async(
            "semgrep", ["--config", "p/python", "--json", "--quiet", "/target"],
            mount_path=path, timeout=300, network="bridge",
        )
        try:
            data = json.loads(out or "{}")
            hits = []
            for r in data.get("results", [])[:20]:
                hits.append((
                    r.get("start", {}).get("line", 0),
                    r.get("check_id", "semgrep").split(".")[-1],
                    r.get("extra", {}).get("message", "pattern match")[:200],
                ))
            return hits
        except Exception:
            return []

    @staticmethod
    async def _run_gitleaks(path: str) -> List[Tuple[int, str, str]]:
        rc, out, _err = await docker_tools.run_container_async(
            docker_tools.COMMUNITY_IMAGES["gitleaks"],
            ["detect", "--no-git", "-s", "/target", "-f", "json", "--report-path", "/dev/stdout", "--exit-code", "0"],
            mount_path=path, timeout=180,
        )
        try:
            data = json.loads(out or "[]")
            return [(m.get("StartLine", 0), "GITLEAKS", f"{m.get('Description','Secret')} ({m.get('RuleID','?')})") for m in data[:20]]
        except Exception:
            return []



    # -- Main scan routine ------------------------------------------------
    async def scan(self, asset: Dict[str, Any], config: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        target_name = asset.get("name", "AI Application Code")
        root = self._resolve_source_path(asset, config)

        if not root or not (os.path.isdir(root) or os.path.isfile(root)):
            # Coverage note (Info), NOT a vulnerability - keep scores honest.
            findings.append(_mk_finding(
                asset,
                title="SAST: Source Tree Not Accessible - Static Analysis Skipped",
                likelihood=1, impact=1, multiplier=0.8,
                owasp_id="LLM03", atlas_id="AML.T0010",
                description=(
                    f"No readable source directory found for '{target_name}' "
                    f"(resolved path: '{root or 'none'}'). Provide a local code path in the "
                    "asset location (e.g. C:/repo) or pass source_path in the scan config."
                ),
                impact_analysis="SAST coverage gap - pickle/eval/secret risks are unverified without code access.",
                poc_steps="N/A - engine requires filesystem access to source.",
                remediation="Mount or point the asset at the repository root and re-run the SAST engine.",
                evidence_type="config_line",
                evidence_raw=f"Resolved source path: {root or '(empty)'} - not found on disk.",
            ))
            return findings

        engine_notes: List[str] = []
        py_ast_hits = 0
        js_hits = 0
        secret_hits = 0
        file_count = 0

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS and not d.startswith(".")]
            if file_count >= MAX_FILES:
                break
            for fn in filenames:
                if file_count >= MAX_FILES:
                    break
                ext = os.path.splitext(fn)[1].lower()
                if ext not in SOURCE_EXTS:
                    continue
                fpath = os.path.join(dirpath, fn)
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                        code = fh.read()
                except Exception:
                    continue
                file_count += 1
                rel = os.path.relpath(fpath, root)

                if ext == ".py":
                    for lineno, rule, msg in self._ast_issues(code):
                        py_ast_hits += 1
                        findings.append(self._issue_to_finding(asset, rel, lineno, rule, msg, code))
                else:
                    for lineno, rule, msg in self._js_issues(code):
                        js_hits += 1
                        findings.append(self._issue_to_finding(asset, rel, lineno, rule, msg, code))

                for lineno, rule, msg in self._secret_hits(code):
                    secret_hits += 1
                    findings.append(self._issue_to_finding(asset, rel, lineno, rule, msg, code))

        # Containerized OSS engines (when their images are pulled) add
        # independent corroborating coverage on top of the native analyzer.
        bandit_hits = await self._run_bandit(root)
        for lineno, tid, msg in bandit_hits[:15]:
            engine_notes.append(f"bandit {tid}")
            findings.append(_mk_finding(
                asset,
                title=f"Bandit {tid}: Static Analysis Finding",
                likelihood=3, impact=3, multiplier=1.0,
                owasp_id="LLM03", atlas_id="AML.T0010",
                description=f"Bandit reported: {msg}",
                impact_analysis="Independent OSS engine corroboration for hardening defects in the AI codebase.",
                poc_steps=f"docker run --rm -v <repo>:/target:ro {docker_tools.TOOLBOX_IMAGE} bandit -r -q /target (line {lineno})",
                remediation="Review the Bandit rule documentation and refactor the flagged construct.",
                evidence_type="code_snippet",
                evidence_raw=f"{tid} @ line {lineno}: {msg}",
            ))

        semgrep_hits = await self._run_semgrep(root)
        for lineno, tid, msg in semgrep_hits[:15]:
            engine_notes.append(f"semgrep {tid}")
            findings.append(_mk_finding(
                asset,
                title=f"Semgrep {tid}: Pattern-Based Finding",
                likelihood=3, impact=3, multiplier=1.0,
                owasp_id="LLM03", atlas_id="AML.T0010",
                description=f"Semgrep rule {tid} matched: {msg}",
                impact_analysis="Pattern-based SAST corroboration for insecure code constructs.",
                poc_steps=f"semgrep --config p/python /target (line {lineno})",
                remediation="Review the Semgrep rule and refactor the flagged construct.",
                evidence_type="code_snippet",
                evidence_raw=f"{tid} @ line {lineno}: {msg}",
            ))

        gitleaks_hits = await self._run_gitleaks(root)
        for lineno, tid, msg in gitleaks_hits:
            findings.append(_mk_finding(
                asset,
                title=f"Gitleaks: {msg}",
                likelihood=4, impact=5, multiplier=1.3,
                owasp_id="LLM02", atlas_id="AML.T0024",
                description="Gitleaks detected a committed secret in the repository history/tree.",
                impact_analysis="Leaked credentials allow impersonation of the AI system owners and data exfiltration.",
                poc_steps=f"gitleaks detect --no-git -s {root} (line {lineno})",
                remediation="Rotate the exposed credential immediately and purge it from history (git-filter-repo / BFG).",
                evidence_type="code_snippet",
                evidence_raw=f"{tid} @ {lineno}: {msg}",
            ))

        findings.append(_mk_finding(
            asset,
            title="SAST Execution Summary",
            likelihood=1, impact=1, multiplier=0.5,
            owasp_id=None, atlas_id=None,
            description=(
                f"Scanned {file_count} source files under '{root}'. "
                f"AST issues: {py_ast_hits}, JS/TS issues: {js_hits}, secret patterns: {secret_hits}, "
                f"Bandit (container): {len(bandit_hits)}, Semgrep (container): {len(semgrep_hits)}, "
                f"Gitleaks (container): {len(gitleaks_hits)}."
            ),
            impact_analysis="Informational execution summary for audit reproducibility.",
            poc_steps="N/A",
            remediation="N/A",
            evidence_type="config_line",
            evidence_raw=(
                f"files={file_count} py={py_ast_hits} js={js_hits} secrets={secret_hits} "
                f"bandit={len(bandit_hits)} semgrep={len(semgrep_hits)} gitleaks={len(gitleaks_hits)} "
                f"engines={','.join(set(engine_notes)) or 'native-only'}"
            ),
            status="Closed",
        ))
        findings[-1]["severity"] = "Info"
        return findings

    # -- Issue -> finding adapter ------------------------------------------
    @staticmethod
    def _issue_to_finding(asset: Dict[str, Any], rel: str, lineno: int, rule: str, msg: str, code: str) -> Dict[str, Any]:
        sev_map = {
            "AI-SAST-001": (5, 5, 1.5),
            "AI-SAST-002": (5, 5, 1.5),
            "AI-SAST-003": (4, 4, 1.2),
            "AI-SAST-004": (4, 4, 1.2),
            "AI-SAST-005": (4, 4, 1.2),
            "AI-SAST-006": (4, 4, 1.2),
            "AI-SAST-007": (3, 4, 1.2),
            "AI-SEC-101": (4, 5, 1.3),
        }
        l, i, m = sev_map.get(rule, (3, 3, 1.0))
        snippet = ""
        try:
            lines = code.splitlines()
            if 1 <= lineno <= len(lines):
                snippet = lines[lineno - 1].strip()[:220]
        except Exception:
            pass
        return _mk_finding(
            asset,
            title=f"{rule}: {msg.split('(')[0].strip()}",
            likelihood=l, impact=i, multiplier=m,
            owasp_id="LLM03" if rule in {"AI-SAST-001", "AI-SAST-002"} else ("LLM01" if rule == "AI-SAST-006" else ("LLM05" if rule == "AI-SAST-007" else ("LLM02" if rule == "AI-SEC-101" else "LLM06"))),
            atlas_id="AML.T0010" if rule in {"AI-SAST-001", "AI-SAST-002"} else ("AML.T0051" if rule == "AI-SAST-006" else "AML.T0043"),
            description=f"{rel}:{lineno} - {msg}",
            impact_analysis="Exploitable during model load or request handling if reachable with attacker-controlled input.",
            poc_steps=f"File: {rel}\nLine: {lineno}\nSnippet: {snippet}",
            remediation="Refactor to safe APIs (safetensors, ast.literal_eval, subprocess arrays) and remove inline secrets.",
            evidence_type="code_snippet",
            evidence_raw=f"{rel}:{lineno}\n{snippet}",
        )
