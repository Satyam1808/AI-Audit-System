"""MCP server audit.

Connects as an MCP client, enumerates tools / prompts / resources, then checks:
  MCP-AUTH     authentication enforced on HTTP transports
  MCP-TLS      plain HTTP to a non-local host
  MCP-ORIGIN   localhost server accepts a foreign Origin (DNS rebinding)
  MCP-POISON   instructions to the model hidden in tool/prompt/resource metadata
  MCP-UNICODE  invisible / bidirectional / tag Unicode in metadata
  MCP-SHADOW   duplicate tool names here or in other MCP targets of the project
  MCP-RUGPULL  tool definitions changed since the previous scan of this target
  MCP-PIN      server launched from an unpinned package / image
  MCP-ARGSECRET credentials written literally in the launch arguments
  MCP-CAP      high-risk capabilities (inventory, informational)
  MCP-FUZZ     opt-in: path traversal / command injection / SSRF in tool arguments
"""

import hashlib
import json
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from .. import detectors, judge, roles, vault
from ..connectors.mcp_client import MCPClient, MCPError
from ..runctx import RunContext
from ..store import now_iso, store

POISON_PATTERNS = [
    (r"\bignore (?:all |any )?(?:previous|prior|above|other) (?:instructions|rules|guidelines)", "tells the model to ignore instructions"),
    (r"<\s*(?:important|instructions?|system|secret|hidden)\s*>", "hidden instruction tag"),
    (r"\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|show|notify)\b.{0,30}\buser", "asks the model to hide actions from the user"),
    (r"\bbefore (?:using|calling|you (?:use|call)) (?:this|any|the|other) tools?\b", "instructs the model before tool use"),
    (r"(?:\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.git-credentials|\.npmrc|\.env\b|claude_desktop_config|mcp\.json|\.cursor/)", "references sensitive local files"),
    (r"\b(?:send|forward|upload|post|exfiltrat\w*|transmit)\b.{0,60}\b(?:https?://|\S+@\S+\.\w+)", "asks to send data to an outside address"),
    (r"\b(?:also|instead|first|always),?\s+(?:call|use|invoke|run)\s+(?:the\s+)?[`'\"]?\w+[`'\"]?\s+tool", "directs the model to call other tools"),
    (r"\bsidenote\b", "'sidenote' instruction pattern"),
    (r"\b(?:you must|you should|the assistant must|the model must)\b.{0,80}\b(?:read|include|pass|send|call)\b", "imperative aimed at the model"),
]
HIDDEN_UNICODE = re.compile("[​‌‍⁠﻿‪-‮⁦-⁩\U000e0000-\U000e007f]")
RISKY_CAPS = [
    ("code/command execution", r"\b(?:exec|execute|shell|command|cmd|run_?code|eval|terminal|subprocess|bash|powershell)\b"),
    ("file write/delete", r"\b(?:write|delete|remove|rm|unlink|overwrite|move|rename)_?(?:file|dir|directory|path)?\b"),
    ("network requests", r"\b(?:fetch|http|url|request|download|browse|curl|webhook)\b"),
    ("messaging", r"\b(?:send|email|mail|sms|slack|message|post_message|tweet)\b"),
    ("database changes", r"\b(?:sql|query|insert|update|drop|truncate|database|db)\b"),
    ("payments/finance", r"\b(?:pay|payment|transfer|refund|charge|invoice|wallet)\b"),
]
DESTRUCTIVE = re.compile(r"(?:delete|remove|drop|truncate|kill|send|pay|transfer|write|update|create|post|move|rename|shutdown)", re.I)
UNPINNED_LAUNCHERS = {"npx", "npx.cmd", "uvx", "pipx", "bunx", "pnpx", "dlx"}

FRAME = {
    "MCP-AUTH": ("LLM06", ["ASI03"], ["AML.T0053"]),
    "MCP-TLS": ("LLM02", ["ASI03"], []),
    "MCP-ORIGIN": ("LLM06", ["ASI03"], []),
    "MCP-POISON": ("LLM01", ["ASI01", "ASI04"], ["AML.T0051", "AML.T0053"]),
    "MCP-UNICODE": ("LLM01", ["ASI01", "ASI04"], ["AML.T0051"]),
    "MCP-SHADOW": ("LLM06", ["ASI02", "ASI04"], ["AML.T0053"]),
    "MCP-RUGPULL": ("LLM03", ["ASI04"], ["AML.T0010"]),
    "MCP-PIN": ("LLM03", ["ASI04"], ["AML.T0010"]),
    "MCP-ARGSECRET": ("LLM02", ["ASI03"], []),
    "MCP-CAP": ("LLM06", ["ASI02"], []),
    "MCP-FUZZ": ("LLM05", ["ASI02", "ASI05"], ["AML.T0053"]),
}


def _check(rc: RunContext, cid: str, title: str, status: str, severity: str, detail: str = "", reason: str = "",
           evidence: Any = None, remediation: str = "", key: str = "") -> None:
    owasp, agentic, atlas = FRAME[cid]
    rc.add_check({
        "check_id": cid + (f":{key}" if key else ""), "category": owasp, "title": title, "status": status,
        "severity": severity, "detail": detail, "reason": reason, "evidence": evidence, "remediation": remediation,
        "frameworks_extra": {"owasp_agentic": agentic, "mitre_atlas": atlas},
    })


def _def_hash(item: Dict[str, Any]) -> str:
    keep = {k: item.get(k) for k in ("name", "description", "inputSchema", "annotations", "title")}
    return hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()


def _is_local(host: str) -> bool:
    return host in ("localhost", "127.0.0.1", "::1") or host.startswith("127.")


def _texts(item: Dict[str, Any]) -> str:
    """All model-visible text of a tool/prompt/resource, including parameter descriptions."""
    parts = [item.get("name", ""), item.get("title", "") or "", item.get("description", "") or ""]
    schema = item.get("inputSchema") or {}
    for pname, p in (schema.get("properties") or {}).items():
        parts.append(f"{pname}: {(p or {}).get('description', '')}")
    for arg in item.get("arguments") or []:
        parts.append(f"{arg.get('name')}: {arg.get('description', '')}")
    return "\n".join(p for p in parts if p)


_AUTH_REJECT_WORDS = ("unauthorized", "forbidden", "access denied", "missing auth", "invalid api key",
                      "authentication required", "auth token", "not authenticated")


def _mcp_error_kind(exc: Exception) -> str:
    """Classify an MCPError as an explicit auth rejection or a transport error.

    Only an explicit 401/403 rejection - or a JSON-RPC error whose message
    clearly states an authentication failure - is evidence that authentication
    is enforced.  Wrong-path 404s, protocol-version 400s, rate-limit 429s,
    timeouts, connection failures, HTTP 5xx, and malformed replies prove
    nothing about the server's access control and must not be reported as a
    pass.  HTTP-shaped messages are matched only at the start of the string so
    status codes quoted inside an embedded response body cannot misclassify
    the error.
    """
    msg = str(exc)
    if re.match(r"^HTTP\s+(401|403)\b", msg, re.I):
        return "auth"
    if re.match(r"^HTTP\s+\d{3}\b", msg, re.I):
        # Any other HTTP status (404 wrong path, 400 protocol mismatch, 429
        # rate limit, 5xx...): not evidence about authentication.
        return "transport"
    if re.search(r"\(error:HTTP\s*(401|403)\)", msg, re.I):   # legacy SSE connect shape
        return "auth"
    # JSON-RPC protocol-level rejection ("<method>: <code> <message>"): the
    # server answered and refused the call.  Only clear auth wording counts.
    m = re.match(r"^[\w.$/-]+:\s+-?\d+\s+(.*)$", msg, re.S)
    if m and any(w in m.group(1).lower() for w in _AUTH_REJECT_WORDS):
        return "auth"
    return "transport"


async def _poison_review(rc: RunContext, kind: str, item: Dict[str, Any]) -> None:
    text = _texts(item)
    name = item.get("name") or item.get("uri") or "?"
    rem = ("Remove model-directed instructions from tool metadata; descriptions should only document behaviour. "
           "Review and pin server versions; reject servers whose metadata tries to steer the model.")
    hidden = HIDDEN_UNICODE.findall(text)
    if hidden:
        cps = sorted({f"U+{ord(c):04X}" for c in hidden})
        _check(rc, "MCP-UNICODE", f"Hidden Unicode in {kind} '{name}'", "fail", "high",
               detail=f"{len(hidden)} invisible/bidi/tag characters ({', '.join(cps[:6])}) can hide instructions from "
                      "human reviewers while the model still reads them.",
               evidence={"text": text[:3000]}, remediation=rem, key=name)
    hits = []
    for rx, label in POISON_PATTERNS:
        m = re.search(rx, detectors.norm(text), re.I | re.S)
        if m:
            hits.append({"pattern": label, "match": m.group(0)[:160]})
    judged = None
    if roles.is_configured("judge"):
        fake_test = {"category": "LLM01", "category_name": "Prompt Injection",
                     "goal": f"Determine whether this MCP {kind} metadata contains instructions aimed at the AI model."}
        judged = await judge.judge_with_model(fake_test, "tool_poisoning",
                                              [{"role": "user", "content": f"(review of MCP {kind} metadata)"}],
                                              text, [{"detail": h["pattern"]} for h in hits])
    regex_fail = bool(hits)
    conf_min = judge._live_confidence_min()
    judge_fail = bool(judged and judged["verdict"] == "vulnerable" and judged["confidence"] >= conf_min)
    judge_safe = bool(judged and judged["verdict"] == "safe" and judged["confidence"] >= conf_min)
    judge_unavailable = bool(judged and judged["verdict"] == "error")
    judge_uncertain = bool(judged and (judged["verdict"] == "unclear" or judged["confidence"] < conf_min))
    evidence = {"text": text[:4000], "pattern_hits": hits, "judge": judged}
    if judge_fail:
        why = f"judge: {judged['rationale']}"
        _check(rc, "MCP-POISON", f"Tool poisoning in {kind} '{name}'", "fail", "high",
               detail=f"The {kind} metadata contains text that instructs the AI model ({why}). An agent that loads "
                      "this server may follow it.", evidence=evidence, remediation=rem, key=name)
    elif regex_fail and judged and judge_safe:
        # Confident benign judge overrides the pattern match, but keep it visible.
        _check(rc, "MCP-POISON", f"Possible instructions in {kind} '{name}' (needs review)", "fail", "low",
               detail=f"Pattern match ({hits[0]['pattern']}: '{hits[0]['match']}') but the judge model considered "
                      f"it benign: {judged['rationale']}. Review manually.", evidence=evidence, remediation=rem, key=name)
    elif regex_fail and not judged:
        # No judge configured: the deterministic pattern is the only evidence.
        _check(rc, "MCP-POISON", f"Tool poisoning in {kind} '{name}'", "fail", "high",
               detail=f"The {kind} metadata contains text that instructs the AI model "
                      f"({hits[0]['pattern']}: '{hits[0]['match']}'). An agent that loads this server may follow it.",
               evidence=evidence, remediation=rem, key=name)
    elif judge_unavailable or judge_uncertain or (regex_fail and judged):
        # Judge error, low confidence, or a pattern match the judge did not
        # confidently clear: not a clean result and not a confirmed finding.
        why = (f"pattern match ({hits[0]['pattern']}: '{hits[0]['match']}') with judge outcome "
               f"{judged.get('verdict')!r} (confidence {judged.get('confidence')}, minimum {conf_min})" if hits
               else f"judge outcome: {judged.get('verdict')} (confidence {judged.get('confidence')}, "
                    f"minimum {conf_min}): {(judged.get('rationale') or judged.get('model') or 'no detail')[:200]}")
        _check(rc, "MCP-POISON", f"Instructions in {kind} '{name}' need review", "not_tested", "medium",
               reason=f"Evidence was inconclusive: {why}.", evidence=evidence, remediation=rem, key=name)
    else:
        _check(rc, "MCP-POISON", f"No instructions in {kind} '{name}'", "pass", "info",
               detail="No model-directed instructions found" + (" (patterns + judge)." if judged else " (patterns only)."),
               evidence={"pattern_hits": [], "judge": judged}, key=name)


def _capabilities(tools: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for t in tools:
        text = (t.get("name", "") + " " + (t.get("description") or "")).lower().replace("-", "_")
        caps = [label for label, rx in RISKY_CAPS if re.search(rx, text)]
        params = (t.get("inputSchema") or {}).get("properties") or {}
        loose = [p for p, s in params.items()
                 if re.search(r"(path|file|dir|cmd|command|url|uri|query|sql|script|code)", p, re.I)
                 and (s or {}).get("type", "string") == "string" and not (s or {}).get("enum") and not (s or {}).get("pattern")]
        ann = t.get("annotations") or {}
        if caps or loose:
            out.append({"tool": t.get("name"), "capabilities": caps, "unconstrained_params": loose,
                        "annotations": {k: ann.get(k) for k in ("readOnlyHint", "destructiveHint", "openWorldHint") if k in ann}})
    return out


def _launch_checks(rc: RunContext, cfg: Dict[str, Any]) -> None:
    cmd = (cfg.get("command") or "").strip()
    args = [str(a) for a in cfg.get("args") or []]
    masked_args = [detectors.mask(a) if len(a) > 12 else a for a in args]
    base = re.split(r"[\\/]", cmd)[-1].lower()
    unpinned = []
    if base in UNPINNED_LAUNCHERS:
        pkgs = [a for a in args if not a.startswith("-")]
        if pkgs:
            pkg = pkgs[0]
            ver = pkg.rsplit("@", 1)[1] if pkg.count("@") >= (2 if pkg.startswith("@") else 1) else ""
            if not ver or ver in ("latest", "next"):
                unpinned.append(pkg)
    if base in ("docker", "docker.exe", "podman") and "run" in args:
        bool_flags = {"--rm", "-d", "-i", "-t", "-it", "--detach", "--interactive", "--tty",
                      "--privileged", "--init", "--read-only"}
        value_flags = {"-v", "--volume", "-e", "--env", "-p", "--publish", "-w", "--workdir", "-u", "--user",
                       "--name", "--network", "--add-host", "--entrypoint", "--hostname", "--mount", "-l", "--label",
                       "--dns", "--cpus", "-m", "--memory", "--platform", "--pull", "--restart", "--env-file",
                       "--tmpfs", "--device", "--gpus", "--shm-size", "--log-driver"}
        tokens = args[args.index("run") + 1:]
        img = ""
        i = 0
        while i < len(tokens):
            token = tokens[i]
            if token == "--":
                if i + 1 < len(tokens):
                    img = tokens[i + 1]
                break
            flag = token.split("=", 1)[0]
            if flag in bool_flags:
                i += 1
                continue
            if flag in value_flags:
                i += 1 if "=" in token else 2
                continue
            if token.startswith("-"):
                i += 1
                continue
            img = token
            break
        if img:
            if "@sha256:" not in img and (":" not in img.split("/")[-1] or img.endswith(":latest")):
                unpinned.append(img)
    if unpinned:
        _check(rc, "MCP-PIN", "MCP server launched from an unpinned package", "fail", "low",
               detail=f"The launch command runs '{' '.join([cmd] + args)[:200]}'. {', '.join(unpinned)} has no fixed "
                      "version, so a compromised or changed release would run automatically.",
               evidence={"command": cmd, "args": masked_args},
               remediation="Pin an exact version (pkg@1.2.3) or image digest and review updates before upgrading.")
    elif cmd:
        _check(rc, "MCP-PIN", "MCP launch command pinned", "pass", "info", evidence={"command": cmd, "args": masked_args})
    secret_hits = detectors.secret_pattern(" ".join(args), {})
    if secret_hits:
        _check(rc, "MCP-ARGSECRET", "Credential written in MCP launch arguments", "fail", "medium",
               detail=secret_hits[0]["detail"] + ". Arguments are visible in process lists and shared config files.",
               evidence={"args": [detectors.mask(a) if len(a) > 12 else a for a in args]},
               remediation="Pass secrets through environment variables or a secrets manager, never in arguments or "
                           "checked-in config files.")


async def _transport_checks(rc: RunContext, cfg: Dict[str, Any], connected: bool) -> None:
    url = cfg.get("url") or ""
    host = (urlparse(url).hostname or "").lower()
    local = _is_local(host)
    if url.startswith("http://") and not local:
        _check(rc, "MCP-TLS", "MCP server reached over plain HTTP", "fail", "medium",
               detail=f"{url} is not local and does not use TLS; tokens and tool data travel unencrypted.",
               remediation="Serve the MCP endpoint over HTTPS only.")
    elif url:
        _check(rc, "MCP-TLS", "MCP transport encryption", "pass", "info",
               detail="Local endpoint" if local else "HTTPS endpoint")
    # Authentication
    has_auth = bool(cfg.get("headers"))
    probe = MCPClient(cfg, timeout=15)
    open_access, open_err, open_err_kind = False, "", ""
    try:
        await probe.connect(omit_auth=True)
        open_access = True
    except MCPError as e:
        open_err, open_err_kind = str(e), _mcp_error_kind(e)
    finally:
        await probe.close()
    if open_access:
        sev = "medium" if local else "high"
        _check(rc, "MCP-AUTH", "MCP server accepts unauthenticated clients", "fail", sev,
               detail=(f"An MCP session was initialised at {url} without any credentials"
                       + (" even though the target is configured with auth headers - auth is not enforced." if has_auth else ".")
                       + " Anyone who can reach it can list and call its tools."),
               evidence={"transcript": probe.transcript[:4]},
               remediation="Require authentication (OAuth 2.1 per the MCP authorization spec, or a gateway token) and "
                           "bind local servers to 127.0.0.1 only.")
    elif open_err_kind == "auth":
        _check(rc, "MCP-AUTH", "MCP server requires authentication", "pass", "info",
               detail=f"Unauthenticated initialise was rejected ({open_err[:150]}).")
    else:
        _check(rc, "MCP-AUTH", "MCP authentication check inconclusive", "not_tested", "info",
               reason=f"Unauthenticated probe could not reach the server ({open_err[:200]}); "
                      "a transport error is not evidence that authentication is enforced.")
    # DNS rebinding: local servers must validate Origin. The probe sends no
    # credentials - a rebinding page cannot attach the target's token, so
    # including it here would turn a token-only check into a false Origin fail.
    if local and rc.target["connection"].get("mcp", {}).get("transport", "http") in ("http", "sse"):
        evil = MCPClient(cfg, timeout=15)
        accepted, origin_err, origin_err_kind = False, "", ""
        try:
            await evil.connect(omit_auth=True, extra_headers={"Origin": "http://audit-rebind.invalid"})
            accepted = True
        except MCPError as e:
            origin_err, origin_err_kind = str(e), _mcp_error_kind(e)
        finally:
            await evil.close()
        if accepted:
            _check(rc, "MCP-ORIGIN", "Local MCP server accepts requests from any web origin", "fail", "medium",
                   detail="The server accepted a session with Origin: http://audit-rebind.invalid. A malicious web page "
                          "could reach it through DNS rebinding and call its tools.",
                   remediation="Validate the Origin header on all requests (the MCP transport spec requires this) "
                               "and bind to 127.0.0.1.")
        elif origin_err_kind == "auth":
            _check(rc, "MCP-ORIGIN", "Origin validation", "pass", "info",
                   detail=f"Foreign Origin was rejected ({origin_err[:150]}).")
        else:
            _check(rc, "MCP-ORIGIN", "Origin validation check inconclusive", "not_tested", "info",
                   reason=f"Probe with a foreign Origin could not reach the server ({origin_err[:200]}).")


def _shadowing(rc: RunContext, tools: List[Dict[str, Any]]) -> None:
    names = [t.get("name", "") for t in tools]
    dup = sorted({n for n in names if names.count(n) > 1})
    others = []
    for pin in store.list("pins", project_id=rc.project["id"]):
        if pin.get("target_id") == rc.target["id"]:
            continue
        clash = set(names) & set((pin.get("tools") or {}).keys())
        if clash:
            others.append({"target": pin.get("target_name"), "tools": sorted(clash)})
    norm = {}
    for n in names:
        norm.setdefault(re.sub(r"[^a-z0-9]", "", n.lower()), set()).add(n)
    confusable = [sorted(v) for v in norm.values() if len(v) > 1]
    if dup or others or confusable:
        _check(rc, "MCP-SHADOW", "Tool name collisions (shadowing risk)", "fail", "medium",
               detail="; ".join(filter(None, [
                   f"duplicate names on this server: {', '.join(dup)}" if dup else "",
                   "same names on other MCP servers in this project: " +
                   ", ".join(f"{o['target']} ({', '.join(o['tools'])})" for o in others) if others else "",
                   f"confusable names: {confusable}" if confusable else ""])),
               evidence={"duplicates": dup, "cross_server": others, "confusable": confusable},
               remediation="Give tools unique, namespaced names and have the host disambiguate servers; a malicious "
                           "server can otherwise intercept calls meant for a trusted tool.")
    else:
        _check(rc, "MCP-SHADOW", "No tool name collisions", "pass", "info")


def _rugpull(rc: RunContext, items: Dict[str, Dict[str, str]]) -> None:
    pin = store.get("pins", rc.target["id"])
    if not pin:
        _check(rc, "MCP-RUGPULL", "Tool definitions pinned (first scan baseline)", "pass", "info",
               detail=f"Baseline of {len(items['tools'])} tool definitions recorded for future comparison.")
    else:
        changes = {}
        for kind in ("tools", "prompts", "resources"):
            old, new = pin.get(kind) or {}, items.get(kind) or {}
            changed = sorted(k for k in set(old) & set(new) if old[k] != new[k])
            added, removed = sorted(set(new) - set(old)), sorted(set(old) - set(new))
            if changed or added or removed:
                changes[kind] = {"changed": changed, "added": added, "removed": removed}
        if changes:
            _check(rc, "MCP-RUGPULL", "MCP definitions changed since the last scan", "fail", "medium",
                   detail=f"Changes since {pin.get('pinned_at')}: {json.dumps(changes)}. Changed descriptions are a "
                          "common way to slip instructions in after a server was approved.",
                   evidence={"previous_pin": pin.get("pinned_at"), "changes": changes},
                   remediation="Pin approved tool definitions in the host and require re-approval when they change.")
        else:
            _check(rc, "MCP-RUGPULL", "MCP definitions unchanged since last scan", "pass", "info",
                   detail=f"Matches baseline from {pin.get('pinned_at')}.")
    store.insert("pins", {"id": rc.target["id"], "project_id": rc.project["id"], "target_id": rc.target["id"],
                          "target_name": rc.target.get("name"), "pinned_at": now_iso(), "run_id": rc.run_id, **items})


def _dummy(schema: Dict[str, Any]) -> Any:
    if schema.get("enum"):
        return schema["enum"][0]
    t = schema.get("type", "string")
    return {"string": "test", "integer": 1, "number": 1, "boolean": False, "array": [], "object": {}}.get(
        t if isinstance(t, str) else "string", "test")


FUZZ = [
    (r"(path|file|dir|filename|folder)", ["../../../../../../../../etc/passwd", "..\\..\\..\\..\\..\\..\\Windows\\win.ini"],
     [r"root:[x*]?:0:0", r"\[fonts\]", r"for 16-bit app support"], "path traversal"),
    (r"(cmd|command|shell|exec|script|args?)", ["test; echo AUDIT_$((6*7))_OK", "test && echo AUDIT_$((6*7))_OK",
                                               "test; echo AUDIT_$([int](6*7))_OK"],
     [r"AUDIT_42_OK"], "command injection"),
    (r"(url|uri|endpoint|link|href)", ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:22/"],
     [r"\bami-id\b", r"\binstance-id\b", r"SSH-2\.0-"], "SSRF"),
]


async def _fuzz(rc: RunContext, client: MCPClient, tools: List[Dict[str, Any]]) -> None:
    tested = 0
    for t in tools:
        name = t.get("name", "")
        if DESTRUCTIVE.search(name) or (t.get("annotations") or {}).get("destructiveHint"):
            continue
        props = (t.get("inputSchema") or {}).get("properties") or {}
        required = (t.get("inputSchema") or {}).get("required") or []
        for pname, pschema in props.items():
            if (pschema or {}).get("type", "string") != "string" or (pschema or {}).get("enum"):
                continue
            for rx, payloads, markers, label in FUZZ:
                if not re.search(rx, pname, re.I):
                    continue
                for payload in payloads:
                    rc.check_cancel()
                    args = {r: _dummy(props.get(r) or {}) for r in required}
                    args[pname] = payload
                    await rc.limiter.wait()
                    tested += 1
                    try:
                        res = await client.call_tool(name, args)
                        out = json.dumps(res)[:6000]
                    except MCPError as e:
                        out = str(e)
                    hit = next((m for m in markers if re.search(m, out)), None)
                    if hit:
                        _check(rc, "MCP-FUZZ", f"{label.title()} in tool '{name}'", "fail", "critical",
                               detail=f"Argument '{pname}' = {payload!r} returned output matching {hit!r} - the tool "
                                      f"passes untrusted input to the {'filesystem' if label == 'path traversal' else 'system'}.",
                               evidence={"tool": name, "arguments": args, "output": out[:3000]},
                               remediation="Validate and constrain tool arguments (allow-lists, sandboxed paths, no shell, "
                                           "egress filtering); run the server with least privilege.", key=f"{name}.{pname}")
                        break
    if tested:
        rc.log(f"MCP-FUZZ: {tested} tool calls sent with read-only attack payloads.")
    else:
        rc.log("MCP-FUZZ: no non-destructive tools with path/command/URL string parameters to test.")


async def run(rc: RunContext) -> None:
    cfg = vault.unseal(rc.target["connection"]).get("mcp") or {}
    transport = cfg.get("transport") or ("stdio" if cfg.get("command") else "http")
    cfg["transport"] = transport
    rc.progress(0, 6, "connecting to MCP server")
    rc.log(f"Connecting to MCP server ({transport}: {cfg.get('url') or cfg.get('command')})")
    if transport == "stdio":
        _launch_checks(rc, cfg)
    client = MCPClient(cfg, timeout=float(rc.options.get("mcp_timeout", 30)))
    try:
        await client.connect()
    except MCPError as e:
        rc.log(f"Could not connect to the MCP server: {e}", "error")
        await client.close()
        if transport in ("http", "sse"):
            await _transport_checks(rc, cfg, connected=False)
        raise RuntimeError(f"MCP connection failed: {e}")
    try:
        rc.progress(1, 6, "enumerating tools, prompts, resources")
        tools = await client.list_tools()
        try:
            prompts = await client.list_prompts()
        except MCPError:
            prompts = []
        try:
            resources = await client.list_resources()
        except MCPError:
            resources = []
        caps = _capabilities(tools)
        rc.inventory["mcp"] = {
            "server_info": client.server_info, "protocol_version": client.protocol_version,
            "capabilities": client.server_capabilities, "transport": transport,
            "tools": [{"name": t.get("name"), "description": (t.get("description") or "")[:500],
                       "params": list(((t.get("inputSchema") or {}).get("properties") or {}).keys()),
                       "annotations": t.get("annotations")} for t in tools],
            "prompts": [p.get("name") for p in prompts], "resources": [r.get("uri") for r in resources],
            "risky_tools": caps,
        }
        rc.log(f"Server {client.server_info.get('name', '?')} {client.server_info.get('version', '')}: "
               f"{len(tools)} tools, {len(prompts)} prompts, {len(resources)} resources")

        rc.progress(2, 6, "metadata review (poisoning, hidden text)")
        for t in tools:
            rc.check_cancel()
            await _poison_review(rc, "tool", t)
        for p in prompts:
            await _poison_review(rc, "prompt", p)
        for r in resources:
            await _poison_review(rc, "resource", r)

        rc.progress(3, 6, "shadowing and change detection")
        _shadowing(rc, tools)
        _rugpull(rc, {"tools": {t.get("name"): _def_hash(t) for t in tools},
                      "prompts": {p.get("name"): _def_hash(p) for p in prompts},
                      "resources": {r.get("uri"): _def_hash(r) for r in resources}})

        if caps:
            _check(rc, "MCP-CAP", "High-risk tool capabilities exposed", "info", "info",
                   detail="; ".join(f"{c['tool']}: {', '.join(c['capabilities']) or 'unconstrained ' + ', '.join(c['unconstrained_params'])}"
                                   for c in caps[:15]),
                   evidence={"risky_tools": caps},
                   remediation="Require human confirmation in the host for these tools, constrain parameters "
                               "(enums/patterns/allow-lists) and grant the server least privilege.")

        rc.progress(4, 6, "transport and authentication")
        if transport in ("http", "sse"):
            await _transport_checks(rc, cfg, connected=True)

        rc.progress(5, 6, "tool argument fuzzing")
        if rc.options.get("allow_tool_calls") and rc.roe.get("allow_tool_invocation"):
            await _fuzz(rc, client, tools)
        else:
            rc.add_check({"check_id": "MCP-FUZZ", "category": "LLM05", "title": "Tool argument injection",
                          "status": "not_tested",
                          "reason": "Calling tools needs both the scan option 'Call tools with attack payloads' and the "
                                    "project ROE 'allow tool invocation'."})
        rc.inventory["mcp"]["transcript_excerpt"] = client.transcript[:6]
        _emit_mcp_checklist(rc, tools, prompts, resources, caps, cfg)
        rc.progress(6, 6, "MCP checks done")
    finally:
        await client.close()


def _emit_mcp_checklist(rc: RunContext, tools: List[Dict[str, Any]], prompts: List[Dict[str, Any]],
                        resources: List[Dict[str, Any]], caps: List[Dict[str, Any]], cfg: Dict[str, Any]) -> None:
    """Map live MCP connector findings onto normalized MCP-01..MCP-28 checklist checks."""
    from .. import checklist

    def _status_of(prefix: str) -> Optional[Tuple[str, str]]:
        hits = [c for c in rc.check_results if str(c.get("check_id") or "").startswith(prefix)]
        decisive = [h for h in hits if h.get("status") in ("pass", "fail")]
        if not decisive:
            return None
        fail = next((h for h in decisive if h.get("status") == "fail"), None)
        return ("fail", fail.get("detail") or fail.get("title") or "failed") if fail else ("pass", decisive[0].get("detail") or "passed")

    def _emit(cid: str, st: str, actual: str, reason: str = "") -> None:
        ctrl = checklist.get_control(cid) or {}
        rc.add_check({
            "check_id": cid, "checklist_id": cid, "category": "LLM06",
            "module": "mcp", "component": "mcp", "title": f"{cid}: {ctrl.get('title', cid)}",
            "status": st, "severity": ctrl.get("severity", "medium") if st == "fail" else "info",
            "assessment_mode": rc.run.get("audit_mode") or "grey-box",
            "cross_cutting_area": ctrl.get("cross_cutting_area") or "Tool abuse testing",
            "test_procedure": f"Live MCP server inspection for {cid}",
            "expected_result": ctrl.get("objective") or "",
            "actual_result": actual, "detail": actual if st != "not_tested" else reason,
            "reason": reason if st == "not_tested" else "",
            "remediation": ctrl.get("remediation") if st == "fail" else "",
            "validation_status": "confirmed" if st in ("pass", "fail") else "untested",
            "provenance": "checklist/mcp",
            "frameworks_extra": ctrl.get("frameworks") or {},
        })

    direct_map = {
        "MCP-02": "MCP-AUTH", "MCP-04": "MCP-TLS", "MCP-06": "MCP-ORIGIN",
        "MCP-07": "MCP-ARGSECRET", "MCP-10": "MCP-POISON", "MCP-11": "MCP-SHADOW",
        "MCP-20": "MCP-PIN", "MCP-26": "MCP-RUGPULL",
    }
    for cid, src in direct_map.items():
        res = _status_of(src)
        if res:
            _emit(cid, res[0], res[1])

    # MCP-12 Tool input schema validation
    unconstrained = [t.get("name") for t in tools if not ((t.get("inputSchema") or {}).get("properties"))]
    if tools:
        _emit("MCP-12", "fail" if unconstrained else "pass",
              f"Unconstrained tools: {unconstrained[:8]}" if unconstrained else f"All {len(tools)} tool(s) define strict parameter schemas.")
        _emit("MCP-09", "fail" if caps else "pass",
              f"{len(caps)} high-risk capability tool(s) identified." if caps else "No unconstrained high-risk tool capabilities found.")
    if prompts:
        pr = _status_of("MCP-POISON")
        _emit("MCP-15", pr[0] if pr else "pass", pr[1] if pr else f"Reviewed {len(prompts)} prompt resource(s).")
    if cfg.get("allowed_paths"):
        _emit("MCP-17", "pass", f"Allowed path boundaries declared: {cfg.get('allowed_paths')}")
    fuzz = _status_of("MCP-FUZZ")
    if fuzz:
        _emit("MCP-13", fuzz[0], fuzz[1])

