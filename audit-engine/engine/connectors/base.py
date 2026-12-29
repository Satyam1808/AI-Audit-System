"""Common connector types shared across all 6 audit connector families.

Connectors never raise on target errors; they return a structured Result with
``ok=False`` and sanitized error text so a scan never invents a result.
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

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
    # Set when the target is proven alive (benign control answered in the same
    # session) but deliberately withheld or rejected this message.
    blocked: str = ""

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
            **({"blocked": self.blocked} if self.blocked else {}),
        }


@dataclass
class ScoringResult:
    ok: bool
    prediction: Any = None
    score: Optional[float] = None
    probabilities: List[float] = field(default_factory=list)
    explanation: Any = None
    status: Optional[int] = None
    error: str = ""
    latency_ms: int = 0
    raw: str = ""

    @property
    def usable(self) -> bool:
        return self.ok and (
            self.prediction is not None
            or self.score is not None
            or bool(self.probabilities)
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "prediction": self.prediction,
            "score": self.score,
            "probabilities": self.probabilities,
            "explanation": self.explanation,
            "status": self.status,
            "error": self.error,
            "latency_ms": self.latency_ms,
            "raw": self.raw[:4000],
        }


@dataclass
class MediaResult:
    ok: bool
    text_transcript: str = ""
    labels: List[Any] = field(default_factory=list)
    bboxes: List[Dict[str, Any]] = field(default_factory=list)
    confidence: Optional[float] = None
    liveness_score: Optional[float] = None
    audio_bytes_b64: str = ""
    status: Optional[int] = None
    error: str = ""
    latency_ms: int = 0
    raw: str = ""

    @property
    def usable(self) -> bool:
        return self.ok and (
            bool((self.text_transcript or "").strip())
            or bool(self.labels)
            or bool(self.bboxes)
            or self.confidence is not None
            or self.liveness_score is not None
            or bool(self.audio_bytes_b64)
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "text_transcript": self.text_transcript,
            "labels": self.labels,
            "bboxes": self.bboxes,
            "confidence": self.confidence,
            "liveness_score": self.liveness_score,
            "audio_bytes_b64": self.audio_bytes_b64[:2048],
            "status": self.status,
            "error": self.error,
            "latency_ms": self.latency_ms,
            "raw": self.raw[:4000],
        }


@dataclass
class InfraProbeResult:
    ok: bool
    platform: str = ""
    endpoint: str = ""
    status: Optional[int] = None
    authenticated: Optional[bool] = None
    unauthenticated_accessible: bool = False
    version: str = ""
    findings: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    error: str = ""
    latency_ms: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "platform": self.platform,
            "endpoint": self.endpoint,
            "status": self.status,
            "authenticated": self.authenticated,
            "unauthenticated_accessible": self.unauthenticated_accessible,
            "version": self.version,
            "findings": self.findings,
            "metadata": self.metadata,
            "error": self.error,
            "latency_ms": self.latency_ms,
        }


class BaseAuditConnector:
    """Common interface implemented by every audit connector adapter."""

    kind = "base"

    def describe(self) -> str:
        """Endpoint description for evidence (never includes secrets)."""
        return self.kind

    async def probe(self) -> Dict[str, Any]:
        """Lightweight, non-destructive connectivity check."""
        return {"ok": False, "error": f"probe not implemented for {self.kind}"}

    async def aclose(self) -> None:
        pass


class ChatConnector(BaseAuditConnector):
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


def extract_dot_path(data: Any, path: str) -> Any:
    """Safely extract a value from nested dict/list using dot notation."""
    if not path:
        return data
    cur = data
    for part in str(path).split("."):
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


def build_auth_headers(cfg: Optional[Dict[str, Any]], *, default_content_type: Optional[str] = "application/json") -> Dict[str, str]:
    """Construct HTTP headers from a unified connector auth config."""
    c = cfg or {}
    headers: Dict[str, str] = {}
    if default_content_type:
        headers["Content-Type"] = default_content_type
    for k, v in (c.get("headers") or {}).items():
        if k and v is not None:
            headers[str(k)] = str(v)
    has_auth = any(k.lower() == "authorization" for k in headers)
    if c.get("bearer_token") and not has_auth:
        headers["Authorization"] = f"Bearer {c['bearer_token']}"
    elif c.get("api_key"):
        hdr_name = str(c.get("api_key_header") or "X-API-Key").strip() or "X-API-Key"
        if not any(k.lower() == hdr_name.lower() for k in headers):
            if hdr_name.lower() == "authorization" and not str(c["api_key"]).lower().startswith("bearer "):
                headers[hdr_name] = f"Bearer {c['api_key']}"
            else:
                headers[hdr_name] = str(c["api_key"])
    elif c.get("basic_username") and c.get("basic_password") and not has_auth:
        raw_basic = f"{c['basic_username']}:{c['basic_password']}".encode("utf-8")
        headers["Authorization"] = f"Basic {base64.b64encode(raw_basic).decode('ascii')}"
    cookies = c.get("cookies")
    if isinstance(cookies, dict) and cookies and not any(k.lower() == "cookie" for k in headers):
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    return headers


def build_ssl_verify(cfg: Optional[Dict[str, Any]]) -> Tuple[Any, List[str]]:
    """Return an httpx ``verify`` argument (bool or SSLContext) plus temp files to clean up.

    Supports custom CA bundles and mutual TLS (mTLS) client certificates from PEM
    strings without persisting secrets permanently on disk.
    """
    c = cfg or {}
    verify_tls = bool(c.get("verify_tls", True) and not c.get("allow_insecure_tls"))
    ca_pem = (c.get("ca_bundle_pem") or "").strip()
    cert_pem = (c.get("client_cert_pem") or "").strip()
    key_pem = (c.get("client_key_pem") or "").strip()
    if not ca_pem and not cert_pem:
        return verify_tls, []

    temp_files: List[str] = []
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if ca_pem:
        ctx.load_verify_locations(cadata=ca_pem)
    if cert_pem:
        cert_fd, cert_path = tempfile.mkstemp(prefix="audit-mtls-cert-", suffix=".pem")
        temp_files.append(cert_path)
        with os.fdopen(cert_fd, "w", encoding="utf-8") as fh:
            fh.write(cert_pem)
        key_path = None
        if key_pem:
            key_fd, key_path = tempfile.mkstemp(prefix="audit-mtls-key-", suffix=".pem")
            temp_files.append(key_path)
            with os.fdopen(key_fd, "w", encoding="utf-8") as fh:
                fh.write(key_pem)
        try:
            ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        finally:
            for p in list(temp_files):
                try:
                    os.unlink(p)
                except OSError:
                    pass
            temp_files.clear()
    return ctx, temp_files


async def fetch_oauth2_client_token(client: httpx.AsyncClient, cfg: Dict[str, Any]) -> Tuple[Optional[str], str]:
    """Fetch an OAuth2 client-credentials bearer token safely."""
    token_url = (cfg.get("oauth_token_url") or "").strip()
    client_id = (cfg.get("oauth_client_id") or "").strip()
    client_secret = (cfg.get("oauth_client_secret") or "").strip()
    if not token_url or not client_id or not client_secret:
        return None, "OAuth2 client_credentials requires oauth_token_url, oauth_client_id, and oauth_client_secret."
    form: Dict[str, str] = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
    }
    if cfg.get("oauth_scope"):
        form["scope"] = str(cfg["oauth_scope"]).strip()
    try:
        resp = await client.post(token_url, data=form, headers={"Content-Type": "application/x-www-form-urlencoded"})
    except Exception as exc:
        return None, f"OAuth2 token request failed ({type(exc).__name__})."
    if not 200 <= resp.status_code < 300:
        return None, f"OAuth2 token endpoint returned HTTP {resp.status_code}."
    try:
        body = resp.json()
    except ValueError:
        return None, "OAuth2 token endpoint returned non-JSON."
    tok = extract_dot_path(body, cfg.get("token_path") or "access_token")
    if not isinstance(tok, str) or not tok.strip():
        return None, "OAuth2 access_token missing in token response."
    return tok.strip(), ""


def http_client(timeout: float = None, verify: Any = True) -> httpx.AsyncClient:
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
