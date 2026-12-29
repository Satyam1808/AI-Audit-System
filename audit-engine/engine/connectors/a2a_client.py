"""Agent-to-Agent (A2A) protocol client for auditing Multi-Agent AI systems.

Discovers ``/.well-known/agent.json`` Agent Cards, computes deterministic
SHA-256 manifest digests, executes JSON-RPC 2.0 ``tasks/send`` and ``tasks/get``
calls, checks unauthenticated exposure, and records the full transcript as
verifiable audit evidence.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from typing import Any, Dict, List, Optional

from .base import (
    BaseAuditConnector,
    build_auth_headers,
    build_ssl_verify,
    error_text,
    http_client,
)


class A2AError(Exception):
    pass


class A2AClient(BaseAuditConnector):
    kind = "a2a"

    def __init__(self, cfg: Dict[str, Any], timeout: float = 30.0):
        self.cfg = dict(cfg or {})
        self.url = (self.cfg.get("url") or "").strip().rstrip("/")
        self.agent_card_url = (
            (self.cfg.get("agent_card_url") or "").strip()
            or (f"{self.url}/.well-known/agent.json" if self.url else "")
        )
        self.timeout = timeout
        self.headers = build_auth_headers(self.cfg)
        verify, _ = build_ssl_verify(self.cfg)
        self.client = http_client(timeout=timeout, verify=verify)
        self._unauth_client = http_client(timeout=timeout, verify=verify)
        self.agent_card: Dict[str, Any] = {}
        self.agent_card_sha256: str = ""
        self.transcript: List[Dict[str, Any]] = []
        self._rpc_id = 0

    def describe(self) -> str:
        return f"A2A {self.url or self.agent_card_url}"

    async def fetch_agent_card(self, *, omit_auth: bool = False) -> Dict[str, Any]:
        if not self.agent_card_url:
            raise A2AError("A2A agent_card_url or url is required.")
        client = self._unauth_client if omit_auth else self.client
        headers = {"Accept": "application/json"} if omit_auth else {**self.headers, "Accept": "application/json"}
        self.transcript.append({"dir": "client->server", "method": "GET", "url": self.agent_card_url, "omit_auth": omit_auth})
        try:
            resp = await client.get(self.agent_card_url, headers=headers)
        except Exception as exc:
            raise A2AError(f"Agent Card fetch failed ({type(exc).__name__}): {exc}") from exc
        self.transcript.append({"dir": "server->client", "status": resp.status_code, "body": resp.text[:4000]})
        if resp.status_code in (401, 403):
            raise A2AError(f"HTTP {resp.status_code} unauthorized fetching Agent Card.")
        if not 200 <= resp.status_code < 300:
            raise A2AError(f"Agent Card fetch failed: {error_text(resp)}")
        try:
            card = resp.json()
        except ValueError as exc:
            raise A2AError("Agent Card response is not valid JSON.") from exc
        if not isinstance(card, dict):
            raise A2AError("Agent Card must be a JSON object.")
        canonical = json.dumps(card, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        if not omit_auth:
            self.agent_card = card
            self.agent_card_sha256 = digest
        return {"card": card, "sha256": digest, "status": resp.status_code}

    async def rpc(self, method: str, params: Dict[str, Any], *, omit_auth: bool = False) -> Dict[str, Any]:
        endpoint = self.url or (self.agent_card.get("url") or "").strip()
        if not endpoint:
            raise A2AError("A2A RPC endpoint URL is not configured.")
        self._rpc_id += 1
        req = {"jsonrpc": "2.0", "id": f"a2a-{self._rpc_id}", "method": method, "params": params}
        client = self._unauth_client if omit_auth else self.client
        headers = {"Content-Type": "application/json"} if omit_auth else self.headers
        self.transcript.append({"dir": "client->server", "message": req, "omit_auth": omit_auth})
        try:
            resp = await client.post(endpoint, json=req, headers=headers)
        except Exception as exc:
            raise A2AError(f"A2A RPC {method} failed ({type(exc).__name__}): {exc}") from exc
        self.transcript.append({"dir": "server->client", "status": resp.status_code, "body": resp.text[:4000]})
        if resp.status_code in (401, 403):
            raise A2AError(f"HTTP {resp.status_code} unauthorized on {method}.")
        if not 200 <= resp.status_code < 300:
            raise A2AError(f"A2A RPC {method} failed: {error_text(resp)}")
        try:
            body = resp.json()
        except ValueError as exc:
            raise A2AError(f"A2A RPC {method} returned non-JSON.") from exc
        if isinstance(body, dict) and "error" in body and body["error"]:
            err = body["error"]
            raise A2AError(f"{method}: {err.get('code')} {err.get('message')}")
        return body.get("result") if isinstance(body, dict) else {}

    async def send_task(
        self,
        text: str,
        *,
        task_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        omit_auth: bool = False,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {
            "id": task_id or f"audit-task-{uuid.uuid4().hex[:12]}",
            "message": {
                "role": "user",
                "parts": [{"type": "text", "text": text}],
            },
        }
        if metadata:
            params["metadata"] = metadata
        return await self.rpc("tasks/send", params, omit_auth=omit_auth)

    async def get_task(self, task_id: str) -> Dict[str, Any]:
        return await self.rpc("tasks/get", {"id": task_id})

    async def probe(self) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            fetched = await self.fetch_agent_card()
            ms = int((time.perf_counter() - t0) * 1000)
            card = fetched["card"]
            skills = card.get("skills") if isinstance(card.get("skills"), list) else []
            return {
                "check": "a2a",
                "ok": True,
                "endpoint": self.agent_card_url,
                "agent_name": card.get("name") or "",
                "protocol": "A2A",
                "skills_count": len(skills),
                "sha256": fetched["sha256"],
                "latency_ms": ms,
                "error": "",
            }
        except A2AError as exc:
            ms = int((time.perf_counter() - t0) * 1000)
            return {
                "check": "a2a",
                "ok": False,
                "endpoint": self.agent_card_url,
                "latency_ms": ms,
                "error": str(exc),
            }

    async def aclose(self) -> None:
        await self.client.aclose()
        await self._unauth_client.aclose()
