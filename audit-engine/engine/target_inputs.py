"""Validate target inputs without performing network requests or launching processes."""

import json
import re
from urllib.parse import urlsplit

from .connectors import CHAT_KINDS
from .connectors.http_generic import render_template


def _required(value, label):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} is required.")
    return value.strip()


def _url(value, label):
    raw = _required(value, label)
    try:
        parsed = urlsplit(raw)
        valid = (parsed.scheme in ("http", "https") and parsed.hostname and parsed.username is None
                 and parsed.port != 0 and not parsed.fragment and not re.search(r"[\\\s{}]", raw))
    except ValueError:
        valid = False
    if not valid:
        raise ValueError(f"{label} must be an HTTP(S) URL without embedded credentials, placeholders or fragments.")


def _chat(conn):
    kind = conn.get("kind")
    if kind not in CHAT_KINDS:
        raise ValueError("Choose a supported chat or inference connection.")
    if kind == "provider":
        _required(conn.get("provider_id"), "Registered model")
    elif kind in ("openai", "anthropic"):
        _required(conn.get("model"), "Model name")
        if kind == "openai" or conn.get("base_url"):
            _url(conn.get("base_url"), "Base URL")
    else:
        cfg = conn.get(kind) or {}
        _url(cfg.get("url"), "Chat endpoint")
        mode = cfg.get("auth_mode")
        if mode == "preflight" or cfg.get("login_url"):
            _url(cfg.get("login_url"), "Login URL")
        if mode == "basic":
            _required(cfg.get("basic_username"), "Basic username")
            _required(cfg.get("basic_password"), "Basic password")
        if mode == "cookies" and not cfg.get("cookies"):
            raise ValueError("Add at least one session cookie.")
        if mode == "bearer":
            _required(cfg.get("bearer_token"), "Bearer token")
        if mode in ("form", "preflight") and not cfg.get("login_body"):
            _required(cfg.get("username"), "Login username")
            _required(cfg.get("password"), "Login password")
        if kind == "browser":
            steps = cfg.get("login_steps") or []
            if not isinstance(steps, list) or any(not isinstance(step, dict) for step in steps) or (mode == "steps" and not steps):
                raise ValueError("Browser login steps must be a JSON array of actions.")
            return
        template = cfg.get("body_template") or '{"message":"{{prompt}}"}'
        if not isinstance(template, str) or not re.search(r"{{\s*(prompt|messages_json)\s*}}", template):
            raise ValueError("Include {{prompt}} or {{messages_json}} in the request body.")
        history = cfg.get("history_mode")
        for setting, key in (("session", "session_id"), ("messages", "messages_json")):
            if history == setting and not re.search(r"{{\s*" + key + r"\s*}}", template):
                raise ValueError(f"{setting} history requires {{{{{key}}}}} in the request body.")
        try:
            json.loads(render_template(template, {"prompt": "test", "session_id": "test",
                                                  "messages_json": '[{"role":"user","content":"test"}]'}))
        except ValueError:
            raise ValueError("Invalid request JSON. Quote {{prompt}} and leave {{messages_json}} unquoted.") from None


def validate_inputs(target):
    kind = target["type"]
    ctx = target.get("context") or {}
    conn = target.get("connection") or {}
    inf = target.get("inference") or {}
    _required(target.get("name"), "Target name")
    for key in ("source_path", "agent_boundaries"):
        if ctx.get(key) is not None and not isinstance(ctx[key], str):
            raise ValueError(f"{key} must be text.")
    for key, fields in (("restricted_probes", ("question", "marker")),
                        ("golden_qa", ("question", "expected")), ("tool_inventory", ("name", "permission"))):
        rows = ctx.get(key)
        if rows is not None and (not isinstance(rows, list) or any(
                not isinstance(row, dict) or not all(isinstance(row.get(f), str) and row[f].strip()
                                                     for f in fields) for row in rows)):
            raise ValueError(f"Each {key} entry requires both {fields[0]} and {fields[1]}.")
    for section, keys in ((ctx, ("ingest", "vector_db", "model_source", "secondary_auth")),
                          (conn, ("mcp", "http", "browser")), (inf, ("http", "browser"))):
        if any(section.get(k) is not None and not isinstance(section[k], dict) for k in keys):
            raise ValueError("Connection and context sections must be objects.")
    if kind not in ("chatbot", "rag", "agent", "hybrid", "model", "mcp"):
        raise ValueError("Unsupported asset type.")
    for config in (conn, inf, ctx.get("model_source") or {}):
        for name in ("model_path", "upload_id", "github_url", "hf_repo_id", "github_token", "hf_token", "api_key"):
            if config.get(name) is not None and not isinstance(config[name], str):
                raise ValueError(f"{name} must be text.")
        if config.get("upload_id") and not re.fullmatch(r"[A-Za-z0-9_-]+", config["upload_id"]):
            raise ValueError("Invalid model upload ID.")
    if kind in ("chatbot", "rag", "agent", "hybrid"):
        _chat(conn)
    if inf:
        if kind != "model":
            raise ValueError("Use one primary endpoint per application. Register separate model inference as a model target.")
        _chat(inf)
    modules = ctx.get("hybrid_modules") if kind == "hybrid" else ctx.get("enabled_capabilities")
    if modules is not None and (not isinstance(modules, list) or any(
            item not in ("chatbot", "rag", "agent", "model", "mcp") for item in modules)):
        raise ValueError("Select supported capabilities.")
    if kind == "hybrid" and modules is not None and not set(modules).intersection(("chatbot", "rag", "agent")):
        raise ValueError("A hybrid needs a chat, RAG or agent endpoint. Use a standalone target for a model or MCP server.")
    mcp = conn.get("mcp") or {}
    if kind == "model" and mcp:
        raise ValueError("Use a separate MCP target for a model.")
    if kind == "hybrid" and mcp and "mcp" not in (modules or []):
        raise ValueError("Enable the MCP component or remove its endpoint.")
    if kind == "mcp" or mcp or "mcp" in (modules or []):
        if kind == "mcp" and conn.get("kind") != "mcp":
            raise ValueError("Use an MCP connection for this target.")
        if mcp.get("transport", "http") not in ("http", "streamable-http", "sse") or mcp.get("command"):
            raise ValueError("Use a hosted MCP endpoint. Local launch commands are disabled.")
        _url(mcp.get("url"), "MCP URL")
    ingest = ctx.get("ingest") or {}
    delete = ingest.get("delete") or {}
    if not isinstance(delete, dict) or ingest.get("delete_url"):
        raise ValueError("Use ingest.delete.url with a fixed cleanup URL and a title-based DELETE body.")
    if ingest.get("url") or delete.get("url") or ingest.get("body_template"):
        _url(ingest.get("url"), "Ingest URL")
        if delete.get("url"):
            _url(delete["url"], "Cleanup URL")
        template = ingest.get("body_template")
        if template:
            if not isinstance(template, str) or "{{document}}" not in template:
                raise ValueError("The ingest body must include {{document}}.")
            try:
                json.loads(template)
            except ValueError:
                raise ValueError("The ingest body must be valid JSON with quoted placeholders.") from None
        wait = ingest.get("wait_seconds", 10)
        if type(wait) is not int or not 0 <= wait <= 600:
            raise ValueError("Indexing wait must be 0 to 600 seconds.")
    vector = ctx.get("vector_db") or {}
    if vector.get("url"):
        _url(vector["url"], "Vector database URL")
    if target.get("audit_mode") != "white-box" and ctx.get("source_path"):
        raise ValueError("Application source paths require white-box mode.")
    if target.get("audit_mode") == "black-box" and any(ctx.get(k) for k in (
            "ingest", "vector_db", "model_source", "source_path", "system_prompt", "known_system_prompt",
            "send_system_prompt", "canaries", "restricted_probes", "tool_inventory", "rag_isolation")):
        raise ValueError("Remove internal inputs or choose grey-box or white-box mode.")
