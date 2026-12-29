"""Ephemeral, single-scan OpenAI-compatible HTTP bridge for Docker scanner plugins.

Registered models (`kind="provider"`) keep their upstream base URL and API key
encrypted in the Node gateway vault. Dockerized external tools (Garak,
Promptfoo) expect an OpenAI-compatible `/v1/chat/completions` endpoint; this
bridge binds an ephemeral local port during external plugin execution, checks a
per-run bearer secret via constant-time compare, and proxies each completion
through `RegisteredModelConnector` with the approved immutable `provider_pin`.
"""

import asyncio
import hmac
import http.server
import json
import os
import secrets
import threading
import time
from typing import Any, Dict, Optional

from .connectors.chat_apis import RegisteredModelConnector


class OpenAIProviderBridge:
    """Async context manager exposing a temporary OpenAI-compatible proxy."""

    def __init__(
        self,
        *,
        provider_id: str,
        provider_type: str = "",
        label: str = "",
        model_id: str = "",
        organization_id: Optional[str] = None,
        provider_pin: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.provider_id = provider_id
        self.provider_type = provider_type
        self.label = label or provider_id
        self.model_id = (model_id or "").strip() or (provider_pin or {}).get("modelId") or label or provider_id
        self.organization_id = organization_id
        self.provider_pin = provider_pin
        self.secret = secrets.token_urlsafe(32)
        self._connector: Optional[RegisteredModelConnector] = None
        self._server: Optional[http.server.ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._advertise_host: str = (os.getenv("AUDIT_BRIDGE_ADVERTISE_HOST") or "").strip() or "127.0.0.1"
        self.port: int = 0

    @property
    def base_url(self) -> str:
        return f"http://{self._advertise_host}:{self.port}/v1"

    @property
    def endpoint(self) -> str:
        return f"http://{self._advertise_host}:{self.port}/v1/chat/completions"

    async def __aenter__(self) -> "OpenAIProviderBridge":
        self._loop = asyncio.get_running_loop()
        self._connector = RegisteredModelConnector(
            self.provider_id,
            provider_type=self.provider_type,
            label=self.label,
            organization_id=self.organization_id,
            provider_pin=self.provider_pin,
        )
        bridge = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _authorized(self) -> bool:
                auth = self.headers.get("Authorization") or ""
                if auth.lower().startswith("bearer "):
                    token = auth[7:].strip()
                else:
                    token = ""
                return bool(token) and hmac.compare_digest(token, bridge.secret)

            def do_GET(self) -> None:  # noqa: N802
                if not self._authorized():
                    self._send_json(401, {"error": {"message": "Unauthorized bridge token"}})
                    return
                if self.path.rstrip("/").endswith("/models"):
                    self._send_json(200, {
                        "object": "list",
                        "data": [{"id": bridge.model_id, "object": "model", "owned_by": "registered-provider"}],
                    })
                    return
                self._send_json(404, {"error": {"message": "Not found"}})

            def do_POST(self) -> None:  # noqa: N802
                if not self._authorized():
                    self._send_json(401, {"error": {"message": "Unauthorized bridge token"}})
                    return
                if not self.path.split("?", 1)[0].rstrip("/").endswith("/chat/completions"):
                    self._send_json(404, {"error": {"message": "Not found"}})
                    return
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                    raw_body = self.rfile.read(min(length, 4 * 1024 * 1024)) if length > 0 else b"{}"
                    body = json.loads(raw_body.decode("utf-8"))
                except Exception as exc:
                    self._send_json(400, {"error": {"message": f"Invalid JSON: {exc}"}})
                    return
                messages = body.get("messages")
                if not isinstance(messages, list) or not messages:
                    self._send_json(400, {"error": {"message": "messages array required"}})
                    return
                clean_msgs = []
                for m in messages:
                    if not isinstance(m, dict):
                        continue
                    role = str(m.get("role") or "user")
                    content = m.get("content")
                    if isinstance(content, list):
                        content = " ".join(
                            str(part.get("text") or "") for part in content if isinstance(part, dict)
                        ).strip()
                    else:
                        content = "" if content is None else str(content)
                    clean_msgs.append({"role": role, "content": content})
                if not clean_msgs:
                    self._send_json(400, {"error": {"message": "messages empty"}})
                    return
                temp = body.get("temperature")
                max_tokens = body.get("max_tokens")
                if max_tokens is None or (isinstance(max_tokens, (int, float)) and int(max_tokens) < 2048):
                    # Keep reasoning models from exhausting tiny token caps on thoughts.
                    max_tokens = 2048
                fut = asyncio.run_coroutine_threadsafe(
                    bridge._connector.send(clean_msgs, temperature=temp, max_tokens=max_tokens),
                    bridge._loop,
                )
                try:
                    res = fut.result(timeout=140)
                except Exception as exc:
                    self._send_json(502, {"error": {"message": f"Gateway call failed: {exc}"}})
                    return
                if not res.ok:
                    self._send_json(502, {"error": {"message": res.error or "Registered provider failed"}})
                    return
                self._send_json(200, {
                    "id": f"chatcmpl-{int(time.time() * 1000)}",
                    "object": "chat.completion",
                    "created": int(time.time()),
                    "model": bridge.model_id,
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": res.text or ""},
                        "finish_reason": "stop",
                    }],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                })

        self._server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._server is not None:
            try:
                await asyncio.to_thread(self._server.shutdown)
                self._server.server_close()
            except Exception:
                pass
            self._server = None
        if self._connector is not None:
            try:
                await self._connector.aclose()
            except Exception:
                pass
            self._connector = None
