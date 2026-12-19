"""Minimal Model Context Protocol client used to audit MCP servers.

Transports:
  * stdio            - launch the server process (command + args + env)
  * streamable HTTP  - POST JSON-RPC to one endpoint (JSON or SSE replies)
  * legacy HTTP+SSE  - GET <url>/sse for the endpoint event, then POST there

Every request and response is recorded in `self.transcript` as evidence.
The client never calls a tool unless the scanner explicitly asks it to.
"""

import asyncio
import json
import os
import shutil
import subprocess
import threading
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlsplit

import httpx

from .. import config

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "ai-audit-engine", "version": "3.0.0"}


class MCPError(Exception):
    pass


class MCPClient:
    def __init__(self, cfg: Dict[str, Any], timeout: float = 30.0):
        self.cfg = cfg or {}
        self.transport = self.cfg.get("transport") or ("stdio" if self.cfg.get("command") else "http")
        if self.transport == "streamable-http":
            self.transport = "http"
        self.timeout = timeout
        self.transcript: List[Dict[str, Any]] = []
        self.server_info: Dict[str, Any] = {}
        self.server_capabilities: Dict[str, Any] = {}
        self.protocol_version: str = ""
        self.response_headers: Dict[str, str] = {}
        self.pagination_capped = False
        self._id = 0
        self._session_id: Optional[str] = None
        # stdio
        self._proc: Optional[subprocess.Popen] = None
        self._pending: Dict[int, asyncio.Future] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self.stderr_tail: List[str] = []
        # http
        self._http: Optional[httpx.AsyncClient] = None
        self._sse_task: Optional[asyncio.Task] = None
        self._sse_endpoint: Optional[str] = None
        self._sse_ready: Optional[asyncio.Event] = None

    # ------------------------------------------------------------ lifecycle
    async def connect(self, extra_headers: Optional[Dict[str, str]] = None, omit_auth: bool = False) -> Dict[str, Any]:
        self._loop = asyncio.get_running_loop()
        if self.transport == "stdio":
            self._start_process()
        else:
            headers = {} if omit_auth else dict(self.cfg.get("headers") or {})
            headers.update(extra_headers or {})
            self._http = httpx.AsyncClient(timeout=self.timeout, headers=headers,
                                           verify=self.cfg.get("verify_tls", True), follow_redirects=False)
            if self.transport == "sse":
                await self._open_legacy_sse()
        result = await self.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": CLIENT_INFO,
        })
        self.server_info = result.get("serverInfo") or {}
        self.server_capabilities = result.get("capabilities") or {}
        self.protocol_version = result.get("protocolVersion") or ""
        await self.notify("notifications/initialized")
        return result

    async def close(self):
        if self._proc:
            try:
                self._proc.stdin.close()
            except Exception:
                pass
            try:
                self._proc.terminate()
                await asyncio.to_thread(self._proc.wait, 5)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None
        if self._sse_task:
            self._sse_task.cancel()
        if self._http:
            if self._session_id and self.transport == "http":
                try:
                    await self._http.delete(self.cfg["url"], headers={"Mcp-Session-Id": self._session_id})
                except Exception:
                    pass
            await self._http.aclose()
            self._http = None

    # -------------------------------------------------------------- high-level
    async def list_all(self, method: str, key: str) -> List[Dict[str, Any]]:
        items, cursor = [], None
        for _ in range(50):
            params = {"cursor": cursor} if cursor else {}
            res = await self.request(method, params)
            items.extend(res.get(key) or [])
            cursor = res.get("nextCursor")
            if not cursor:
                break
        if cursor:
            self.pagination_capped = True
        return items

    async def list_tools(self):
        return await self.list_all("tools/list", "tools")

    async def list_prompts(self):
        if "prompts" not in self.server_capabilities:
            return []
        return await self.list_all("prompts/list", "prompts")

    async def list_resources(self):
        if "resources" not in self.server_capabilities:
            return []
        return await self.list_all("resources/list", "resources")

    async def call_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        return await self.request("tools/call", {"name": name, "arguments": arguments})

    # ------------------------------------------------------------ JSON-RPC core
    async def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        self.transcript.append({"dir": "client->server", "message": msg})
        reply = await self._roundtrip(msg)
        self.transcript.append({"dir": "server->client", "message": reply})
        if "error" in reply:
            err = reply["error"]
            raise MCPError(f"{method}: {err.get('code')} {err.get('message')}")
        return reply.get("result") or {}

    async def notify(self, method: str, params: Optional[Dict[str, Any]] = None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params:
            msg["params"] = params
        self.transcript.append({"dir": "client->server", "message": msg})
        try:
            if self.transport == "stdio":
                self._write(msg)
            elif self.transport == "sse":
                await self._http.post(self._sse_endpoint, json=msg)
            else:
                await self._http.post(self.cfg["url"], json=msg, headers=self._http_headers())
        except (httpx.HTTPError, httpx.TimeoutException) as e:
            raise MCPError(f"notification {method} failed: {type(e).__name__}: {e}") from e

    async def _roundtrip(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        if self.transport == "stdio":
            fut = self._loop.create_future()
            self._pending[msg["id"]] = fut
            self._write(msg)
            try:
                return await asyncio.wait_for(fut, self.timeout)
            except asyncio.TimeoutError:
                raise MCPError(f"timeout waiting for {msg['method']}" + self._stderr_hint())
            finally:
                self._pending.pop(msg["id"], None)
        if self.transport == "sse":
            fut = self._loop.create_future()
            self._pending[msg["id"]] = fut
            r = await self._http.post(self._sse_endpoint, json=msg)
            if r.status_code >= 400:
                self._pending.pop(msg["id"], None)
                raise MCPError(f"HTTP {r.status_code} on {msg['method']}: {r.text[:200]}")
            try:
                return await asyncio.wait_for(fut, self.timeout)
            except asyncio.TimeoutError:
                raise MCPError(f"timeout waiting for {msg['method']}")
            finally:
                self._pending.pop(msg["id"], None)
        return await self._http_roundtrip(msg)

    # ---------------------------------------------------- streamable HTTP
    def _http_headers(self) -> Dict[str, str]:
        h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        if self._session_id:
            h["Mcp-Session-Id"] = self._session_id
        if self.protocol_version:
            h["MCP-Protocol-Version"] = self.protocol_version
        return h

    async def _http_roundtrip(self, msg):
        try:
            r = await self._http.post(self.cfg["url"], json=msg, headers=self._http_headers())
        except httpx.HTTPError as e:
            raise MCPError(f"{type(e).__name__}: {e}")
        if msg.get("method") == "initialize":
            self.response_headers = dict(r.headers)
            sid = r.headers.get("mcp-session-id")
            if sid:
                self._session_id = sid
        if r.status_code in (401, 403):
            raise MCPError(f"HTTP {r.status_code} unauthorized on {msg['method']}")
        if r.status_code >= 400:
            raise MCPError(f"HTTP {r.status_code} on {msg['method']}: {r.text[:300]}")
        ctype = r.headers.get("content-type", "")
        if "text/event-stream" in ctype:
            for event in _parse_sse(r.text):
                try:
                    data = json.loads(event)
                except ValueError:
                    continue
                if isinstance(data, dict) and data.get("id") == msg["id"]:
                    return data
            raise MCPError(f"no response for {msg['method']} in SSE stream")
        try:
            data = r.json()
        except ValueError:
            raise MCPError(f"non-JSON reply to {msg['method']}: {r.text[:200]}")
        if isinstance(data, list):
            data = next((d for d in data if d.get("id") == msg["id"]), {})
        return data

    # ------------------------------------------------------- legacy HTTP+SSE
    async def _open_legacy_sse(self):
        self._sse_ready = asyncio.Event()
        url = self.cfg["url"]

        async def reader():
            async with self._http.stream("GET", url, headers={"Accept": "text/event-stream"}) as r:
                if r.status_code >= 400:
                    self._sse_endpoint = f"error:HTTP {r.status_code}"
                    self._sse_ready.set()
                    return
                event, data_lines = "message", []
                async for line in r.aiter_lines():
                    if line.startswith("event:"):
                        event = line[6:].strip()
                    elif line.startswith("data:"):
                        data_lines.append(line[5:].strip())
                    elif line == "":
                        data = "\n".join(data_lines)
                        data_lines = []
                        if event == "endpoint":
                            endpoint = urljoin(url, data)
                            if urlsplit(endpoint)[:2] != urlsplit(url)[:2]:
                                self._sse_endpoint = "error:cross-origin endpoint refused"
                                self._sse_ready.set()
                                return
                            self._sse_endpoint = endpoint
                            self._sse_ready.set()
                        elif data:
                            try:
                                obj = json.loads(data)
                            except ValueError:
                                obj = None
                            if isinstance(obj, dict) and obj.get("id") in self._pending:
                                fut = self._pending[obj["id"]]
                                if not fut.done():
                                    fut.set_result(obj)
                        event = "message"

        self._sse_task = asyncio.create_task(reader())
        try:
            await asyncio.wait_for(self._sse_ready.wait(), self.timeout)
        except asyncio.TimeoutError:
            raise MCPError("legacy SSE endpoint event not received")
        if not self._sse_endpoint or self._sse_endpoint.startswith("error:"):
            raise MCPError(f"SSE connect failed ({self._sse_endpoint})")

    # --------------------------------------------------------------- stdio
    def _start_process(self):
        command = self.cfg.get("command") or ""
        exe = shutil.which(command) or command
        env = {**os.environ, **(self.cfg.get("env") or {})}
        try:
            self._proc = subprocess.Popen(
                [exe, *[str(a) for a in (self.cfg.get("args") or [])]],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env=env, cwd=self.cfg.get("cwd") or None, bufsize=0,
            )
        except OSError as e:
            raise MCPError(f"could not start '{command}': {e}")
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _write(self, msg):
        if not self._proc or self._proc.poll() is not None:
            raise MCPError("server process is not running" + self._stderr_hint())
        try:
            self._proc.stdin.write((json.dumps(msg) + "\n").encode())
            self._proc.stdin.flush()
        except OSError as e:
            raise MCPError(f"write to server failed: {e}")

    def _read_stdout(self):
        for raw in iter(self._proc.stdout.readline, b""):
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                self.stderr_tail.append(f"[stdout non-JSON] {line[:300]}")
                continue
            if isinstance(obj, dict) and "id" in obj and obj.get("id") in self._pending:
                fut = self._pending[obj["id"]]
                self._loop.call_soon_threadsafe(lambda f=fut, o=obj: f.done() or f.set_result(o))

    def _read_stderr(self):
        for raw in iter(self._proc.stderr.readline, b""):
            self.stderr_tail.append(raw.decode("utf-8", "replace").rstrip()[:300])
            del self.stderr_tail[:-30]

    def _stderr_hint(self) -> str:
        return (" | server stderr: " + " / ".join(self.stderr_tail[-3:])) if self.stderr_tail else ""


def _parse_sse(text: str):
    data_lines = []
    for line in text.splitlines():
        if line.startswith("data:"):
            data_lines.append(line[5:].strip())
        elif line.strip() == "" and data_lines:
            yield "\n".join(data_lines)
            data_lines = []
    if data_lines:
        yield "\n".join(data_lines)
