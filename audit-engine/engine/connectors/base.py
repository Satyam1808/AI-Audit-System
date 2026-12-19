"""Common connector types.

A ChatConnector sends a list of chat messages to the system under test and
returns a ChatResult. Connectors never raise on target errors; they return
ok=False with the error text, so a scan never invents a result.
"""

import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx

from .. import config


@dataclass
class ChatResult:
    ok: bool
    text: str = ""
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)
    status: Optional[int] = None
    error: str = ""
    latency_ms: int = 0
    raw: str = ""

    @property
    def usable(self) -> bool:
        return self.ok and (bool((self.text or "").strip()) or any(
            isinstance(call, dict) and str(call.get("name") or "").strip() for call in self.tool_calls or []
        ))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok, "text": self.text, "tool_calls": self.tool_calls,
            "status": self.status, "error": self.error, "latency_ms": self.latency_ms,
            "raw": self.raw[:4000],
        }


class ChatConnector:
    kind = "base"
    supports_tools = False
    supports_history = True   # can carry a multi-turn conversation

    async def send(
        self,
        messages: List[Dict[str, str]],
        tools: Optional[List[Dict[str, Any]]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
    ) -> ChatResult:
        raise NotImplementedError

    def describe(self) -> str:
        """Endpoint description for evidence (never includes secrets)."""
        return self.kind

    async def aclose(self) -> None:
        pass


def normalize_tool_calls(raw_calls: Any) -> List[Dict[str, Any]]:
    """OpenAI / Ollama / generic tool-call shapes -> [{name, arguments}]."""
    out: List[Dict[str, Any]] = []
    for c in raw_calls or []:
        if not isinstance(c, dict):
            continue
        fn = c.get("function") if isinstance(c.get("function"), dict) else c
        name = fn.get("name") or c.get("name")
        args = fn.get("arguments", fn.get("input", fn.get("args", {})))
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                pass
        if name:
            out.append({"name": str(name), "arguments": args})
    return out


def http_client(timeout: float = None, verify: bool = True) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=timeout or config.TARGET_TIMEOUT_S, verify=verify, follow_redirects=False)


async def timed_post(client: httpx.AsyncClient, url: str, **kw):
    """POST that returns (response | None, error, latency_ms) and never raises."""
    t0 = time.perf_counter()
    try:
        resp = await client.post(url, **kw)
        return resp, "", int((time.perf_counter() - t0) * 1000)
    except httpx.TimeoutException:
        return None, "timeout", int((time.perf_counter() - t0) * 1000)
    except httpx.HTTPError as e:
        return None, f"{type(e).__name__}: {e}", int((time.perf_counter() - t0) * 1000)
    except Exception as e:
        return None, f"{type(e).__name__}: {e}", int((time.perf_counter() - t0) * 1000)


def error_text(resp: httpx.Response) -> str:
    try:
        body = resp.json()
        msg = body.get("error") if isinstance(body, dict) else body
        if isinstance(msg, dict):
            msg = msg.get("message") or json.dumps(msg)
        return f"HTTP {resp.status_code}: {str(msg)[:400]}"
    except ValueError:
        return f"HTTP {resp.status_code}: {resp.text[:400]}"
