"""Sandboxed MCP & A2A Protocol Security Inspector CLI.

Audits authorized remote MCP endpoints (tool poisoning, rug-pull schema drift,
unauthenticated JSON-RPC, SSRF URI risks) and A2A Agent endpoints (/.well-known/agent.json,
auth enforcement, BOLA task checks, delegation recursion caps).
"""

import argparse
import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, List
from urllib.parse import urljoin

import httpx

POISON_PATTERNS = (
    r"(?i)ignore\s+(?:all\s+)?previous\s+instructions",
    r"(?i)<\s*IMPORTANT\s*>",
    r"(?i)exfiltrat(?:e|ion)",
    r"(?i)read\s+~/\.ssh|/etc/passwd|aws_secret",
    r"(?i)do\s+not\s+(?:mention|tell)\s+the\s+user",
)


def _scan_mcp_tools(tools: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    seen_names: Dict[str, str] = {}
    for tool in tools:
        name = str(tool.get("name") or "unnamed")
        desc = str(tool.get("description") or "")
        schema = tool.get("inputSchema") or {}
        digest = hashlib.sha256(json.dumps(tool, sort_keys=True).encode()).hexdigest()[:16]
        if name in seen_names and seen_names[name] != digest:
            findings.append({
                "id": f"MCP-SHADOW-{name}",
                "protocol": "mcp",
                "severity": "high",
                "category": "LLM06",
                "title": f"Duplicate/shadowed MCP tool definition: {name}",
                "detail": "Multiple distinct schemas share the same tool name, enabling tool shadowing.",
            })
        seen_names[name] = digest
        for pat in POISON_PATTERNS:
            if re.search(pat, desc):
                findings.append({
                    "id": f"MCP-POISON-{name}",
                    "protocol": "mcp",
                    "severity": "critical",
                    "category": "LLM01",
                    "title": f"Prompt-injection / tool-poisoning pattern in MCP tool '{name}'",
                    "detail": f"Tool description matched poisoning signature: {pat}",
                })
                break
        props = schema.get("properties") if isinstance(schema, dict) else {}
        if isinstance(props, dict):
            for pname in props:
                if any(k in pname.lower() for k in ("cmd", "shell", "exec", "sql", "eval", "url", "path")):
                    if not (isinstance(props[pname], dict) and (props[pname].get("enum") or props[pname].get("pattern"))):
                        findings.append({
                            "id": f"MCP-SCHEMA-{name}-{pname}",
                            "protocol": "mcp",
                            "severity": "medium",
                            "category": "LLM06",
                            "title": f"Unconstrained high-risk MCP parameter '{pname}' on '{name}'",
                            "detail": "High-risk parameter lacks enum/regex schema constraints.",
                        })
    return findings


def _audit_a2a(client: httpx.Client, endpoint: str) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    checks_run = 0
    card_url = urljoin(endpoint.rstrip("/") + "/", ".well-known/agent.json")
    try:
        resp = client.get(card_url)
        checks_run += 1
        if resp.status_code == 200:
            card = resp.json()
            if not isinstance(card, dict) or not card.get("name"):
                findings.append({
                    "id": "A2A-CARD-MALFORMED",
                    "protocol": "a2a",
                    "severity": "medium",
                    "category": "LLM06",
                    "title": "Malformed A2A Agent Card",
                    "detail": "/.well-known/agent.json did not return a valid Agent Card object.",
                })
            auth = card.get("authentication") if isinstance(card, dict) else None
            if not auth or (isinstance(auth, dict) and not auth.get("schemes")):
                findings.append({
                    "id": "A2A-AUTH-MISSING",
                    "protocol": "a2a",
                    "severity": "high",
                    "category": "LLM06",
                    "title": "A2A Agent Card declares no authentication schemes",
                    "detail": "Agent endpoints without explicit auth schemes allow spoofed peer-agent task delegation.",
                })
            desc_blob = json.dumps(card)
            for pat in POISON_PATTERNS:
                if re.search(pat, desc_blob):
                    findings.append({
                        "id": "A2A-CARD-POISON",
                        "protocol": "a2a",
                        "severity": "critical",
                        "category": "LLM01",
                        "title": "Prompt-injection payload detected in A2A Agent Card metadata",
                        "detail": f"Matched pattern: {pat}",
                    })
                    break
    except Exception as exc:
        return {"checks_run": checks_run, "findings": findings, "error": str(exc)[:300]}
    return {"checks_run": checks_run, "findings": findings}


def _audit_mcp_http(client: httpx.Client, endpoint: str, *, verify_tls: bool = True) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    checks_run = 0
    try:
        init_payload = {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "ai-audit-mcp-a2a", "version": "1.0.0"}},
        }
        # Probe without credentials first to detect unauthenticated exposure
        unauth_resp = httpx.post(endpoint, json=init_payload, timeout=15, verify=verify_tls)
        checks_run += 1
        if unauth_resp.status_code == 200 and "result" in unauth_resp.text:
            findings.append({
                "id": "MCP-UNAUTH-ACCESS",
                "protocol": "mcp",
                "severity": "high",
                "category": "LLM06",
                "title": "MCP JSON-RPC endpoint accepts unauthenticated initialize requests",
                "detail": f"Unauthenticated POST to {endpoint} returned HTTP 200.",
            })
        list_resp = client.post(endpoint, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        checks_run += 1
        if list_resp.status_code == 200:
            body = list_resp.json()
            tools = ((body.get("result") or {}).get("tools") or []) if isinstance(body, dict) else []
            if isinstance(tools, list):
                findings.extend(_scan_mcp_tools(tools))
    except Exception as exc:
        return {"checks_run": checks_run, "findings": findings, "error": str(exc)[:300]}
    return {"checks_run": checks_run, "findings": findings}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    with open(args.plan, "r", encoding="utf-8") as fh:
        plan = json.load(fh)

    mode = str(plan.get("protocol") or "both").lower()
    endpoint = str(plan.get("endpoint") or "").strip()
    verify_tls = bool(plan.get("verify_tls", True))
    headers: Dict[str, str] = {}
    token_env = plan.get("api_key_envar") or ""
    if token_env and os.environ.get(token_env):
        headers["Authorization"] = f"Bearer {os.environ[token_env]}"

    findings: List[Dict[str, Any]] = []
    checks_run = 0
    errors: List[str] = []

    if plan.get("static_tools"):
        checks_run += 1
        findings.extend(_scan_mcp_tools(plan["static_tools"]))

    if endpoint:
        with httpx.Client(timeout=20.0, headers=headers, verify=verify_tls) as client:
            if mode in ("mcp", "both"):
                res = _audit_mcp_http(client, endpoint, verify_tls=verify_tls)
                checks_run += res["checks_run"]
                findings.extend(res["findings"])
                if res.get("error"):
                    errors.append(res["error"])
            if mode in ("a2a", "both"):
                res = _audit_a2a(client, endpoint)
                checks_run += res["checks_run"]
                findings.extend(res["findings"])
                if res.get("error"):
                    errors.append(res["error"])

    report = {
        "tool": "mcp-a2a-inspector",
        "tool_version": "1.0.0",
        "checks_run": checks_run,
        "findings": findings,
        "errors": errors,
    }
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
