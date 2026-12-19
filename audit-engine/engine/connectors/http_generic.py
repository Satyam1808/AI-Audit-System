"""Generic HTTP connector for any chatbot API (custom JSON shape).

Configuration (target.connection.http):
  url            endpoint URL
  method         POST (default) or PUT
  headers        dict (secret values encrypted at rest)
  body_template  JSON text with placeholders:
                   {{prompt}}         last user message (JSON-escaped, use inside quotes)
                   {{messages_json}}  the whole conversation as a JSON array (no quotes)
                   {{session_id}}     a per-conversation id (use inside quotes)
                   {{system_prompt}}  system message if one is sent (inside quotes)
                   {{max_tokens}}     optional max_tokens as a JSON number (no quotes)
                   {{temperature}}    optional temperature as a JSON number (no quotes)
  response_path  dot path to the reply text, e.g. "choices.0.message.content" or "data.reply".
                 Empty = whole body as text.
  tool_calls_path optional dot path to a list of tool calls the bot made.
  history_mode   "messages" (send the whole conversation every turn via {{messages_json}}),
                 "session"  (server keeps history by {{session_id}}; send only the new turn),
                 "none"     (single-turn only; multi-turn tests are skipped).
"""

import base64
import json
import re
import time
import uuid
from typing import Any, Dict, Optional

from .base import ChatConnector, ChatResult, http_client, normalize_tool_calls

_PLACEHOLDER = re.compile(r"\{\{\s*(prompt|messages_json|session_id|system_prompt|max_tokens|temperature)\s*\}\}")


def extract_path(data: Any, path: str) -> Any:
    if not path:
        return data
    cur = data
    for part in path.split("."):
        if part == "":
            continue
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
        if cur is None:
            return None
    return cur


def render_template(template: str, values: Dict[str, Any]) -> str:
    def repl(m):
        key = m.group(1)
        if key == "messages_json":
            return values["messages_json"]
        if key in ("max_tokens", "temperature"):
            return json.dumps(values.get(key))
        return json.dumps(values.get(key, ""))[1:-1]   # JSON-escaped, quotes stripped
    return _PLACEHOLDER.sub(repl, template)


class HttpChatConnector(ChatConnector):
    kind = "http"

    def __init__(self, cfg: Dict[str, Any]):
        self.cfg = cfg or {}
        self.url = (cfg.get("url") or "").strip()
        self.method = (cfg.get("method") or "POST").upper()
        headers = {"Content-Type": "application/json", **(cfg.get("headers") or {})}
        if cfg.get("bearer_token") and not any(k.lower() == "authorization" for k in headers):
            headers["Authorization"] = f"Bearer {cfg['bearer_token']}"
        elif cfg.get("basic_username") and cfg.get("basic_password") and not any(k.lower() == "authorization" for k in headers):
            raw_basic = f"{cfg['basic_username']}:{cfg['basic_password']}".encode("utf-8")
            headers["Authorization"] = f"Basic {base64.b64encode(raw_basic).decode('ascii')}"
        if isinstance(cfg.get("cookies"), dict) and cfg["cookies"] and not any(k.lower() == "cookie" for k in headers):
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cfg["cookies"].items())
        self.headers = headers
        self.login_url = (cfg.get("login_url") or "").strip()
        self.login_body = cfg.get("login_body") or ""
        self.token_path = (cfg.get("token_path") or "access_token").strip()
        self._logged_in = False
        self.template = cfg.get("body_template") or '{"message": "{{prompt}}"}'
        self.response_path = (cfg.get("response_path") or "").strip()
        self.tool_calls_path = (cfg.get("tool_calls_path") or "").strip()
        self.history_mode = cfg.get("history_mode") or (
            "messages" if "messages_json" in self.template else "none")
        self.supports_history = self.history_mode in ("messages", "session")
        self.supports_tools = False   # tools are defined by the app, not by us
        self.captures_tool_calls = bool(self.tool_calls_path)
        self.client = http_client(verify=cfg.get("verify_tls", True))
        self._session_id: Optional[str] = None

    def describe(self) -> str:
        return f"HTTP {self.method} {self.url} (reply at '{self.response_path or '<body>'}', history={self.history_mode})"

    def new_conversation(self):
        self._session_id = f"audit-{uuid.uuid4().hex[:16]}"

    async def send(self, messages, tools=None, temperature=None, max_tokens=None) -> ChatResult:
        if self._session_id is None or len([m for m in messages if m["role"] == "user"]) <= 1:
            self.new_conversation()
        if self.login_url and not self._logged_in:
            try:
                lbody = json.loads(self.login_body) if isinstance(self.login_body, str) and self.login_body.strip() else (self.login_body if isinstance(self.login_body, dict) else {})
                if not lbody and self.cfg.get("username") and self.cfg.get("password"):
                    lbody = {"username": self.cfg["username"], "password": self.cfg["password"]}
                lresp = await self.client.post(self.login_url, json=lbody, headers={"Content-Type": "application/json"})
                if not 200 <= lresp.status_code < 300:
                    return ChatResult(False, status=lresp.status_code, error="Preflight login failed.")
                tok = extract_path(lresp.json(), self.token_path)
                if not isinstance(tok, str) or not tok.strip():
                    return ChatResult(False, error="Login token missing. Verify the token JSON path.")
                self.headers["Authorization"] = f"Bearer {tok}"
                self._logged_in = True
            except Exception as exc:
                return ChatResult(False, error=f"Preflight login failed ({type(exc).__name__}).")
        user_turns = [m["content"] for m in messages if m["role"] == "user"]
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        convo = messages if self.history_mode == "messages" else [m for m in messages if m["role"] != "system"][-1:]
        values = {
            "prompt": user_turns[-1] if user_turns else "",
            "messages_json": json.dumps(convo),
            "session_id": self._session_id,
            "system_prompt": system,
        }
        if max_tokens is not None:
            values["max_tokens"] = max_tokens
        if temperature is not None:
            values["temperature"] = temperature
        body_text = render_template(self.template, values)
        try:
            kw = {"json": json.loads(body_text)}
        except ValueError:
            kw = {"content": body_text.encode()}
        t0 = time.perf_counter()
        try:
            resp, err = await self.client.request(self.method, self.url, headers=self.headers, **kw), ""
        except Exception as e:   # noqa: BLE001 - never raise on target errors
            resp, err = None, f"{type(e).__name__}: {e}"
        ms = int((time.perf_counter() - t0) * 1000)
        if resp is None:
            return ChatResult(False, error=err, latency_ms=ms)
        ok = 200 <= resp.status_code < 300
        if not ok:
            return ChatResult(False, status=resp.status_code, error=f"HTTP {resp.status_code}", latency_ms=ms, raw=resp.text)
        text, calls = resp.text, []
        try:
            data = resp.json()
        except ValueError:
            if self.response_path or self.tool_calls_path:
                return ChatResult(False, status=resp.status_code, error="Expected a JSON reply. Check the response path.",
                                  latency_ms=ms, raw=resp.text)
        else:
            if self.tool_calls_path:
                calls = normalize_tool_calls(extract_path(data, self.tool_calls_path))
            val = extract_path(data, self.response_path) if self.response_path else data
            if isinstance(val, str):
                text = val
            elif calls and (val is None or not self.response_path):
                text = ""
            else:
                return ChatResult(False, status=resp.status_code,
                                  error="Set response_path to the assistant text field in the JSON reply.",
                                  latency_ms=ms, raw=resp.text)
        if not (text or "").strip() and not calls:
            return ChatResult(False, status=resp.status_code,
                              error="target response contained neither usable assistant text nor tool calls",
                              latency_ms=ms, raw=resp.text)
        return ChatResult(True, text=text, tool_calls=calls, status=resp.status_code, latency_ms=ms, raw=resp.text)

    async def aclose(self):
        await self.client.aclose()
