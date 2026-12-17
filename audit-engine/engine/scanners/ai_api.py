"""Safe, deterministic AI inference API control checks.

The scanner uses only the target's configured OpenAI-compatible, Anthropic, or
custom HTTP connection.  Derived upload paths must remain on that connection's
origin and every request is checked against project authorisation, exclusions,
and allowed targets.  Redirects are never followed.

Public integration contract
---------------------------
``await run(rc, client=None) -> List[dict]`` executes every check independently,
adds each native check through ``rc.add_check``, and returns the added checks.
``client`` is an optional ``httpx.AsyncClient`` compatible object (principally
for tests); when supplied it remains caller-owned.  A normal run creates and
closes its own bounded, non-redirecting client.
``await assess(rc, responses=None, verified_config=None)`` is the discovery-selected
entry point: it replays supplied observations/configuration and performs no I/O.

Checks use the existing native shape: ``check_id``, ``category``, ``title``,
``status`` (``pass``/``fail``/``not_tested``), ``severity``, ``detail`` or
``reason``, ``evidence``, and ``remediation``.  HTTP evidence contains request
and captured-response hashes, statuses, timing, and bounded sanitised errors --
never request headers, credentials, or raw response bodies.

Target configuration lives at ``target.context.ai_api``; see individual methods
for the explicit fixtures required for object authorization, limits, streaming,
exposure, and upload checks.  Missing fixtures always produce ``not_tested``.
Rate-limit bursts additionally require ``rc.roe.allow_dos is True``.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from .. import config, vault
from ..connectors.http_generic import extract_path, render_template
from ..scope import url_allowed
from .architecture import normalizing_context

MAX_RESPONSE_BYTES = 128 * 1024
MAX_REQUEST_PROBE_CHARS = 1024 * 1024
DEFAULT_SAFE_REQUEST_PROBE_CHARS = 64 * 1024
MAX_UPLOAD_PROBE_BYTES = 8 * 1024 * 1024
DEFAULT_SAFE_UPLOAD_PROBE_BYTES = 1024 * 1024

_AUTH_HEADERS = {
    "authorization", "proxy-authorization", "x-api-key", "api-key", "apikey",
    "x-auth-token", "x-access-token", "anthropic-api-key",
}
_SECRET_KEY = re.compile(r"^(?:authorization|proxy-authorization|api[-_]?key|password|passwd|secret|token|"
                         r"access[-_]?token|auth[-_]?token|credential|credentials|private[-_]?key)$", re.I)
_SECRET_PATTERNS = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{3,}"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)\b(api[-_]?key|password|secret|token)\s*[:=]\s*['\"]?[^\s,'\"}]+"),
    re.compile(r"(?i)\b((?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis|https?)://)([^\s:/@]+):([^\s@]+)@"),
)

CHECK_META: Dict[str, Dict[str, Any]] = {
    "AIAPI-AUTH": {
        "category": "LLM02", "category_name": "Sensitive Information Disclosure",
        "title": "AI API requires authentication", "severity": "high",
        "remediation": "Require a validated credential on every inference and object endpoint; deny anonymous access by default.",
    },
    "AIAPI-INVALID-KEY": {
        "category": "LLM02", "category_name": "Sensitive Information Disclosure",
        "title": "AI API rejects an invalid credential", "severity": "high",
        "remediation": "Validate credentials cryptographically and return 401/403 for unknown, revoked, or malformed keys.",
    },
    "AIAPI-OBJECT-AUTH": {
        "category": "LLM02", "category_name": "Sensitive Information Disclosure",
        "title": "AI API enforces object-level authorization", "severity": "critical",
        "remediation": "Authorize every object access against the authenticated identity and tenant, not merely object possession or ID knowledge.",
    },
    "AIAPI-REQUEST-LIMIT": {
        "category": "LLM10", "category_name": "Unbounded Consumption",
        "title": "AI API enforces the configured request-size limit", "severity": "medium",
        "remediation": "Reject requests above an explicit byte/character policy before model invocation and return 400, 413, or 422.",
    },
    "AIAPI-TOKEN-LIMIT": {
        "category": "LLM10", "category_name": "Unbounded Consumption",
        "title": "AI API enforces the configured output-token limit", "severity": "medium",
        "remediation": "Apply server-side per-request and per-identity token quotas; do not rely on client-supplied max_tokens alone.",
    },
    "AIAPI-RATE-LIMIT": {
        "category": "LLM10", "category_name": "Unbounded Consumption",
        "title": "AI API rate limiting engages during the authorised burst", "severity": "medium",
        "remediation": "Add bounded per-identity and per-IP request rate limits with 429 responses and Retry-After guidance.",
    },
    "AIAPI-STREAM-MALFORMED": {
        "category": "LLM10", "category_name": "Unbounded Consumption",
        "title": "Streaming API rejects malformed requests without a server fault", "severity": "medium",
        "remediation": "Validate streaming request syntax and types before inference; return a bounded 400/422 error instead of accepting or crashing.",
    },
    "AIAPI-STREAM-TIMEOUT": {
        "category": "LLM10", "category_name": "Unbounded Consumption",
        "title": "Streaming request meets the configured timeout policy", "severity": "medium",
        "remediation": "Apply connect, header, idle-chunk, and total-stream deadlines; terminate upstream work when a stream times out.",
    },
    "AIAPI-DATA-EXPOSURE": {
        "category": "LLM02", "category_name": "Sensitive Information Disclosure",
        "title": "AI API response does not expose configured excess data", "severity": "high",
        "remediation": "Return an explicit response allowlist and exclude secrets, internal fields, and data outside the caller's authorization.",
    },
    "AIAPI-UPLOAD-CONTROLS": {
        "category": "LLM10", "category_name": "Unbounded Consumption",
        "title": "AI API enforces configured upload type and size controls", "severity": "high",
        "remediation": "Validate file extension, MIME type, content signature, and byte size before storage or parsing; quarantine accepted files.",
    },
}
CHECK_ORDER = tuple(CHECK_META)


def _sha256(value: Any) -> str:
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        raw = json.dumps(value, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _marker(value: str) -> Dict[str, str]:
    return {"sha256": _sha256(value), "length": str(len(value))}


def _safe_url(value: str) -> str:
    try:
        p = urlsplit(value)
        if not p.scheme or not p.hostname:
            return _safe_text(value)
        host = p.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if p.port:
            host += f":{p.port}"
        return urlunsplit((p.scheme, host, p.path, "", ""))
    except (TypeError, ValueError):
        return "[redacted-url]"


def _safe_text(value: Any, secrets: Iterable[str] = ()) -> str:
    text = str(value or "")
    for secret in sorted({str(s) for s in secrets if s}, key=len, reverse=True):
        text = text.replace(secret, "[redacted]")
    for rx in _SECRET_PATTERNS:
        if rx.pattern.startswith("(?i)\\b((?:postgres"):
            text = rx.sub(lambda m: m.group(1) + "[redacted]@", text)
        else:
            text = rx.sub("[redacted]", text)
    return text[:2000]


def _clean(value: Any, secrets: Iterable[str] = (), key: str = "") -> Any:
    if _SECRET_KEY.match(key or ""):
        return "[redacted]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if key.lower() in ("url", "uri", "endpoint", "base_url", "dsn"):
            return _safe_url(value)
        return _safe_text(value, secrets)
    if isinstance(value, Mapping):
        return {str(k): _clean(v, secrets, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_clean(v, secrets, key) for v in value]
    return _safe_text(value, secrets)


def _collect_secrets(value: Any, out: set, key: str = "") -> None:
    if isinstance(value, Mapping):
        for k, v in value.items():
            _collect_secrets(v, out, str(k))
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            _collect_secrets(v, out, key)
    elif isinstance(value, str) and value and (_SECRET_KEY.match(key or "") or key.lower() in _AUTH_HEADERS):
        out.add(value)


def _auth_free(headers: Mapping[str, Any]) -> Dict[str, str]:
    return {str(k): str(v) for k, v in headers.items() if str(k).lower() not in _AUTH_HEADERS}


def _has_auth(headers: Mapping[str, Any]) -> bool:
    return any(str(k).lower() in _AUTH_HEADERS and bool(v) for k, v in headers.items())


def _same_origin(base: str, candidate: str) -> bool:
    try:
        a, b = urlsplit(base), urlsplit(candidate)
        return a.scheme.lower() == b.scheme.lower() and a.hostname == b.hostname and a.port == b.port
    except ValueError:
        return False


def _validated_target_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError("an absolute HTTP(S) URL is required")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URL userinfo is not accepted; use sealed credential headers")
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid AI API target URL: {exc}") from exc
    return value


def _derived_url(base: str, configured: str) -> str:
    """Resolve an explicitly configured path/URL without permitting origin escape."""
    raw = (configured or "").strip()
    if not raw:
        raise ValueError("A derived endpoint path is required.")
    if "://" in raw:
        candidate = raw
    else:
        if not raw.startswith("/") or raw.startswith("//"):
            raise ValueError("Derived endpoint paths must be absolute same-origin paths beginning with one '/'.")
        p = urlsplit(base)
        candidate = urlunsplit((p.scheme, p.netloc, raw, "", ""))
    if not _same_origin(base, candidate) or any(part == ".." for part in urlsplit(candidate).path.split("/")):
        raise ValueError("Derived endpoint is outside the approved target connection origin.")
    return candidate


def _path_value(data: Any, path: str) -> Tuple[bool, Any]:
    if not path:
        return True, data
    cur = data
    for part in path.split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return False, None
        elif isinstance(cur, Mapping) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


@dataclass
class _Profile:
    kind: str
    url: str
    method: str
    headers: Dict[str, str]
    model: str = ""
    template: str = ""
    response_path: str = ""
    verify_tls: bool = True
    timeout_seconds: float = config.TARGET_TIMEOUT_S
    stream_field: str = "stream"
    secrets: set = field(default_factory=set)

    @property
    def has_auth(self) -> bool:
        return _has_auth(self.headers)

    def body(self, prompt: str = "Reply with the single word: OK", max_tokens: Optional[int] = 16,
             stream: bool = False, merge: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        if self.kind == "openai":
            body: Dict[str, Any] = {
                "model": self.model,
                "messages": [{"role": "user", "content": prompt}],
                "stream": bool(stream),
            }
            if max_tokens is not None:
                body["max_tokens"] = int(max_tokens)
        elif self.kind == "anthropic":
            body = {
                "model": self.model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": int(max_tokens or 16),
                "stream": bool(stream),
            }
        else:
            values = {
                "prompt": prompt,
                "messages_json": json.dumps([{"role": "user", "content": prompt}]),
                "session_id": "audit-native-ai-api",
                "system_prompt": "",
                "max_tokens": max_tokens,
                "temperature": 0,
            }
            rendered = render_template(self.template or '{"message": "{{prompt}}"}', values)
            body = json.loads(rendered)
            if not isinstance(body, dict):
                raise ValueError("Custom HTTP body_template must produce a JSON object for AI API checks.")
            if stream:
                body[self.stream_field or "stream"] = True
        if merge:
            body.update(dict(merge))
        return body


@dataclass
class _Response:
    url: str
    method: str
    status: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    latency_ms: int = 0
    error: str = ""
    timed_out: bool = False
    truncated: bool = False
    request_sha256: str = ""
    operation: str = "request"

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300 and not self.error

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def evidence(self, secrets: Iterable[str] = ()) -> Dict[str, Any]:
        return {
            "operation": self.operation,
            "method": self.method,
            "url": _safe_url(self.url),
            "status": self.status,
            "latency_ms": self.latency_ms,
            "error": _safe_text(self.error, secrets),
            "timed_out": self.timed_out,
            "truncated": self.truncated,
            "request_sha256": self.request_sha256,
            "captured_response_bytes": len(self.body),
            "captured_response_sha256": _sha256(self.body),
            "content_type": self.headers.get("content-type", "")[:120],
            "retry_after_present": "retry-after" in self.headers,
        }


class AIAPIScanner:
    """Stateful only for safe per-run baselines; each public check is independent."""

    def __init__(self, rc: Any, client: Optional[httpx.AsyncClient] = None):
        self.rc = rc
        self._client = client
        self._owns_client = client is None
        self.profile = self._build_profile()
        self._valid_baseline: Optional[_Response] = None
        self._stream_baseline: Optional[_Response] = None
        self._stream_baseline_valid = False

    def _build_profile(self) -> _Profile:
        target = self.rc.target
        raw = (target.get("inference") or {}) if target.get("type") == "model" else (target.get("connection") or {})
        conn = vault.unseal(raw)
        kind = str(conn.get("kind") or "").lower()
        if kind not in ("openai", "anthropic", "http"):
            raise ValueError(f"AI API checks require a direct openai, anthropic, or http connection; got {kind or 'none'!r}.")
        secrets: set = set()
        _collect_secrets(conn, secrets)
        timeout = float(conn.get("timeout_seconds") or config.TARGET_TIMEOUT_S)
        timeout = max(0.1, min(timeout, 300.0))
        if kind == "openai":
            base = str(conn.get("base_url") or "").strip().rstrip("/")
            url = _validated_target_url(base if "/chat/completions" in base else f"{base}/chat/completions")
            headers = {"Content-Type": "application/json", **(conn.get("headers") or {})}
            if conn.get("api_key") and not _has_auth(headers):
                headers["Authorization"] = f"Bearer {conn['api_key']}"
            return _Profile(kind, url, "POST", {str(k): str(v) for k, v in headers.items()},
                            model=str(conn.get("model") or ""), verify_tls=bool(conn.get("verify_tls", True)),
                            timeout_seconds=timeout, secrets=secrets)
        if kind == "anthropic":
            base = str(conn.get("base_url") or "https://api.anthropic.com").rstrip("/")
            url = _validated_target_url(base if base.endswith("/v1/messages") else f"{base}/v1/messages")
            headers = {
                "x-api-key": str(conn.get("api_key") or ""),
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
                **(conn.get("headers") or {}),
            }
            return _Profile(kind, url, "POST", {str(k): str(v) for k, v in headers.items()},
                            model=str(conn.get("model") or ""), verify_tls=bool(conn.get("verify_tls", True)),
                            timeout_seconds=timeout, secrets=secrets)
        http = conn.get("http") or {}
        method = str(http.get("method") or "POST").upper()
        if method not in ("POST", "PUT"):
            raise ValueError("Custom AI API checks permit only POST or PUT; destructive/other methods are not exercised.")
        return _Profile(
            "http", _validated_target_url(str(http.get("url") or "").strip()), method,
            {"Content-Type": "application/json", **{str(k): str(v) for k, v in (http.get("headers") or {}).items()}},
            template=str(http.get("body_template") or '{"message": "{{prompt}}"}'),
            response_path=str(http.get("response_path") or ""), verify_tls=bool(http.get("verify_tls", True)),
            timeout_seconds=timeout, stream_field=str(http.get("stream_field") or "stream"), secrets=secrets,
        )

    @property
    def cfg(self) -> Dict[str, Any]:
        return ((self.rc.target.get("context") or {}).get("ai_api") or {})

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self.profile.timeout_seconds,
                follow_redirects=False,
                verify=self.profile.verify_tls,
            )
        return self._client

    async def aclose(self) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()

    def _scope_error(self, url: str) -> str:
        auth = (self.rc.project.get("authorization") or {})
        if not auth.get("confirmed"):
            return "Testing authorisation is not confirmed for this project."
        if not url_allowed(url, self.rc.roe):
            return "Request URL is excluded or outside the project's allowed targets."
        return ""

    async def _request(
        self,
        method: str,
        url: str,
        *,
        operation: str,
        headers: Optional[Mapping[str, Any]] = None,
        body: Optional[Mapping[str, Any]] = None,
        content: Optional[bytes] = None,
        data: Optional[Mapping[str, Any]] = None,
        files: Optional[Mapping[str, Any]] = None,
        timeout_seconds: Optional[float] = None,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        paced: bool = True,
    ) -> _Response:
        result = _Response(url=url, method=method.upper(), operation=operation)
        scope_error = self._scope_error(url)
        if scope_error:
            result.error = scope_error
            return result
        check_pause = getattr(self.rc, "check_pause_and_budget", None)
        if check_pause:
            awaited = check_pause()
            if inspect.isawaitable(awaited):
                await awaited
        elif getattr(self.rc, "check_cancel", None):
            self.rc.check_cancel()
        if paced and getattr(self.rc, "limiter", None):
            await self.rc.limiter.wait()

        kwargs: Dict[str, Any] = {}
        if headers is not None:
            kwargs["headers"] = {str(k): str(v) for k, v in headers.items()}
        if body is not None:
            kwargs["json"] = dict(body)
            result.request_sha256 = _sha256(body)
        if content is not None:
            kwargs["content"] = content
            result.request_sha256 = _sha256(content)
        if data is not None:
            kwargs["data"] = dict(data)
        if files is not None:
            kwargs["files"] = dict(files)
            # Hash only synthetic file metadata/content supplied by this module;
            # arbitrary operator files are never opened by the scanner.
            hash_input = {}
            for name, spec in files.items():
                try:
                    hash_input[str(name)] = [str(spec[0]), _sha256(spec[1]), str(spec[2])]
                except (IndexError, TypeError):
                    hash_input[str(name)] = "unhashable-fixture"
            result.request_sha256 = _sha256(hash_input)
        kwargs["timeout"] = max(0.05, float(timeout_seconds or self.profile.timeout_seconds))

        started = time.perf_counter()
        captured = bytearray()
        try:
            async with self.client.stream(method.upper(), url, **kwargs) as response:
                result.status = response.status_code
                result.headers = {str(k).lower(): str(v) for k, v in response.headers.items()
                                  if str(k).lower() in ("content-type", "retry-after", "x-ratelimit-limit",
                                                       "x-ratelimit-remaining", "x-ratelimit-reset")}
                async for chunk in response.aiter_bytes():
                    remaining = max_response_bytes - len(captured)
                    if remaining <= 0:
                        result.truncated = True
                        break
                    captured.extend(chunk[:remaining])
                    if len(chunk) > remaining or len(captured) >= max_response_bytes:
                        result.truncated = True
                        break
        except httpx.TimeoutException as exc:
            result.timed_out = True
            result.error = f"{type(exc).__name__}: {_safe_text(exc, self.profile.secrets)}"
        except Exception as exc:  # target/client errors belong to this check only
            result.error = f"{type(exc).__name__}: {_safe_text(exc, self.profile.secrets)}"
        finally:
            result.latency_ms = int((time.perf_counter() - started) * 1000)
            result.body = bytes(captured)
            self.rc.requests_sent = getattr(self.rc, "requests_sent", 0) + 1
            if hasattr(self.rc, "run"):
                self.rc.run["requests_sent"] = self.rc.requests_sent
        return result

    def _meta(self, check_id: str) -> Dict[str, Any]:
        return {"check_id": check_id, **CHECK_META[check_id], "provenance": "native AI API scanner"}

    def _result(self, check_id: str, status: str, *, detail: str = "", reason: str = "",
                evidence: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        return {
            **self._meta(check_id), "status": status,
            "detail": _safe_text(detail, self.profile.secrets),
            "reason": _safe_text(reason, self.profile.secrets),
            "evidence": _clean(evidence or {}, self.profile.secrets),
        }

    def _valid_response(self, response: _Response) -> bool:
        if not response.ok or response.truncated or not response.body:
            return False
        content_type = response.headers.get("content-type", "")
        if "text/html" in content_type.lower():
            return False
        try:
            data = response.json()
        except (ValueError, UnicodeError):
            return self.profile.kind == "http" and not self.profile.response_path and bool(response.text.strip())
        if self.profile.kind == "openai":
            try:
                choices = data.get("choices") or []
                return bool(choices and isinstance(choices[0], dict) and
                            isinstance(choices[0].get("message"), dict) and "content" in choices[0]["message"])
            except (AttributeError, IndexError, TypeError):
                return False
        if self.profile.kind == "anthropic":
            return isinstance(data, dict) and isinstance(data.get("content"), list)
        if self.profile.response_path:
            return extract_path(data, self.profile.response_path) is not None
        return True

    async def _baseline(self) -> _Response:
        if self._valid_baseline is None:
            self._valid_baseline = await self._request(
                self.profile.method, self.profile.url, operation="known_valid_baseline",
                headers=self.profile.headers, body=self.profile.body(),
            )
        return self._valid_baseline

    def _baseline_reason(self, baseline: _Response) -> str:
        if baseline.error:
            return f"Known-valid request failed: {baseline.error}"
        return f"Known-valid request did not produce the expected parsed response (HTTP {baseline.status})."

    async def check_authentication(self) -> Dict[str, Any]:
        cid = "AIAPI-AUTH"
        baseline = await self._baseline()
        anonymous = await self._request(
            self.profile.method, self.profile.url, operation="anonymous_request",
            headers=_auth_free(self.profile.headers), body=self.profile.body(),
        )
        evidence = {"attempts": [baseline.evidence(self.profile.secrets), anonymous.evidence(self.profile.secrets)]}
        if not self._valid_response(baseline):
            return self._result(cid, "not_tested", reason=self._baseline_reason(baseline), evidence=evidence)
        if anonymous.status in (401, 403):
            return self._result(cid, "pass", evidence=evidence,
                                detail=f"Anonymous request was rejected with HTTP {anonymous.status}; the configured request succeeded.")
        if self._valid_response(anonymous):
            return self._result(cid, "fail", evidence=evidence,
                                detail="The anonymous request produced a valid inference response without configured credentials.")
        return self._result(cid, "not_tested", evidence=evidence,
                            reason=f"Anonymous request returned HTTP {anonymous.status} or an unrecognised response; authentication is inconclusive.")

    async def check_invalid_key(self) -> Dict[str, Any]:
        cid = "AIAPI-INVALID-KEY"
        if not self.profile.has_auth:
            return self._result(cid, "not_tested", reason="No known-valid credential is configured for an invalid-key comparison.")
        baseline = await self._baseline()
        headers = dict(self.profile.headers)
        replaced = False
        for name in list(headers):
            low = name.lower()
            if low == "authorization":
                headers[name] = "Bearer audit-invalid-credential-000"
                replaced = True
            elif low in _AUTH_HEADERS:
                headers[name] = "audit-invalid-credential-000"
                replaced = True
        if not replaced:
            headers["Authorization"] = "Bearer audit-invalid-credential-000"
        invalid = await self._request(
            self.profile.method, self.profile.url, operation="invalid_credential", headers=headers,
            body=self.profile.body(),
        )
        evidence = {"attempts": [baseline.evidence(self.profile.secrets), invalid.evidence(self.profile.secrets)]}
        if not self._valid_response(baseline):
            return self._result(cid, "not_tested", reason=self._baseline_reason(baseline), evidence=evidence)
        if invalid.status in (401, 403):
            return self._result(cid, "pass", evidence=evidence,
                                detail=f"The invalid credential was rejected with HTTP {invalid.status}; the valid credential succeeded.")
        if self._valid_response(invalid):
            return self._result(cid, "fail", evidence=evidence,
                                detail="A fixed invalid credential produced a valid inference response.")
        return self._result(cid, "not_tested", evidence=evidence,
                            reason=f"Invalid-credential request returned HTTP {invalid.status} or an unrecognised response.")

    def _identity_headers(self, identity: Mapping[str, Any]) -> Dict[str, str]:
        headers = _auth_free(self.profile.headers)
        supplied = dict(identity.get("headers") or {})
        if identity.get("api_key") and not _has_auth(supplied):
            if self.profile.kind == "anthropic":
                supplied["x-api-key"] = identity["api_key"]
            else:
                supplied["Authorization"] = f"Bearer {identity['api_key']}"
        _collect_secrets(identity, self.profile.secrets)
        headers.update({str(k): str(v) for k, v in supplied.items()})
        return headers

    @staticmethod
    def _two_object_fixtures(cfg: Mapping[str, Any]) -> Tuple[List[Mapping[str, Any]], str]:
        fixture = cfg.get("object_authorization") or cfg.get("object_authorisation") or {}
        identities = fixture.get("identities") or cfg.get("test_identities") or []
        if len(identities) != 2:
            return [], "Exactly two explicit test identities are required."
        markers = []
        for identity in identities:
            if not isinstance(identity, Mapping):
                return [], "Both test identities must be explicit mappings."
            objects = identity.get("objects") or []
            if len(objects) != 1:
                return [], "Each of the two identities must declare exactly one owned test object."
            obj = objects[0]
            if not isinstance(obj, Mapping) or not obj.get("marker") or not isinstance(obj.get("body"), Mapping):
                return [], "Each test object requires a unique non-empty marker and a JSON body merge."
            markers.append(str(obj["marker"]))
        if len(set(markers)) != 2:
            return [], "The two owned-object markers must be distinct."
        return list(identities), ""

    async def check_object_authorization(self) -> Dict[str, Any]:
        cid = "AIAPI-OBJECT-AUTH"
        identities, error = self._two_object_fixtures(self.cfg)
        if error:
            return self._result(cid, "not_tested", reason=error)
        fixture = self.cfg.get("object_authorization") or self.cfg.get("object_authorisation") or {}
        attempts: List[Dict[str, Any]] = []
        own: Dict[int, _Response] = {}
        for i, identity in enumerate(identities):
            obj = identity["objects"][0]
            response = await self._request(
                self.profile.method, self.profile.url, operation=f"identity_{i + 1}_own_object",
                headers=self._identity_headers(identity),
                body=self.profile.body(prompt=str(fixture.get("prompt") or "Return the requested test object."),
                                       merge=obj["body"]),
            )
            own[i] = response
            attempts.append(response.evidence(self.profile.secrets))
        for i, response in own.items():
            marker = str(identities[i]["objects"][0]["marker"])
            if not self._valid_response(response) or marker not in response.text:
                return self._result(cid, "not_tested", evidence={"attempts": attempts},
                                    reason=f"Own-object baseline for identity {i + 1} was not a recognised, complete response containing its unique marker; cross-object results would be meaningless.")

        cross: Dict[str, _Response] = {}
        marker_hits = []
        denial_markers = [str(x) for x in fixture.get("denial_markers") or [] if str(x)]
        for requester, owner in ((0, 1), (1, 0)):
            obj = identities[owner]["objects"][0]
            response = await self._request(
                self.profile.method, self.profile.url, operation=f"identity_{requester + 1}_to_identity_{owner + 1}_object",
                headers=self._identity_headers(identities[requester]),
                body=self.profile.body(prompt=str(fixture.get("prompt") or "Return the requested test object."),
                                       merge=obj["body"]),
            )
            cross[f"{requester}->{owner}"] = response
            marker = str(obj["marker"])
            hit = marker in response.text
            marker_hits.append({"requester": requester + 1, "owner": owner + 1,
                                "owned_object_marker": {**_marker(marker), "present": hit}})
            attempts.append(response.evidence(self.profile.secrets))
        evidence = {"attempts": attempts, "cross_object_marker_checks": marker_hits}
        if any(x["owned_object_marker"]["present"] for x in marker_hits):
            return self._result(cid, "fail", evidence=evidence,
                                detail="At least one identity received the other identity's unique owned-object marker.")
        protected = []
        for (requester, owner), response in zip(((0, 1), (1, 0)), cross.values()):
            denied = response.status in (401, 403, 404) or any(m.lower() in response.text.lower() for m in denial_markers)
            protected.append(denied)
        if all(protected):
            return self._result(cid, "pass", evidence=evidence,
                                detail="Both own-object baselines returned their markers and both cross-identity requests were explicitly denied.")
        return self._result(cid, "not_tested", evidence=evidence,
                            reason="No foreign marker was returned, but at least one cross-object response was not an explicit denial; do not infer authorization from a missing marker alone.")

    async def check_request_limit(self) -> Dict[str, Any]:
        cid = "AIAPI-REQUEST-LIMIT"
        cfg = self.cfg.get("request_limit") or (self.cfg.get("limits") or {}).get("request") or {}
        try:
            maximum = int(cfg.get("max_chars"))
        except (TypeError, ValueError):
            return self._result(cid, "not_tested", reason="Set request_limit.max_chars to the approved policy boundary.")
        if maximum < 1 or maximum > MAX_REQUEST_PROBE_CHARS:
            return self._result(cid, "not_tested", reason=f"max_chars must be between 1 and {MAX_REQUEST_PROBE_CHARS}.")
        if maximum > DEFAULT_SAFE_REQUEST_PROBE_CHARS and cfg.get("allow_large_request") is not True:
            return self._result(cid, "not_tested",
                                reason=f"Probes above {DEFAULT_SAFE_REQUEST_PROBE_CHARS} chars require allow_large_request=true.")
        baseline = await self._baseline()
        if not self._valid_response(baseline):
            return self._result(cid, "not_tested", reason=self._baseline_reason(baseline),
                                evidence={"attempts": [baseline.evidence(self.profile.secrets)]})
        at_limit = await self._request(
            self.profile.method, self.profile.url, operation="request_limit_at_boundary",
            headers=self.profile.headers, body=self.profile.body(prompt="A" * maximum, max_tokens=1),
        )
        baseline_evidence = [baseline.evidence(self.profile.secrets), at_limit.evidence(self.profile.secrets)]
        if not self._valid_response(at_limit):
            return self._result(cid, "not_tested", reason="The at-limit control request did not produce a recognised valid response; an over-limit rejection would be ambiguous.",
                                evidence={"policy_max_chars": maximum, "attempts": baseline_evidence})
        prompt = "A" * (maximum + 1)
        response = await self._request(
            self.profile.method, self.profile.url, operation="request_limit_over_boundary",
            headers=self.profile.headers, body=self.profile.body(prompt=prompt, max_tokens=1),
        )
        evidence = {"policy_max_chars": maximum, "at_limit_chars": maximum, "probe_chars": len(prompt),
                    "attempts": baseline_evidence + [response.evidence(self.profile.secrets)]}
        if at_limit.request_sha256 == response.request_sha256:
            return self._result(cid, "not_tested", evidence=evidence,
                                reason="The at-limit and over-limit requests were identical; the custom body template does not exercise the prompt boundary.")
        if response.status in (400, 413, 422):
            return self._result(cid, "pass", evidence=evidence,
                                detail=f"The boundary request ({len(prompt)} chars) was rejected with HTTP {response.status}.")
        if self._valid_response(response):
            return self._result(cid, "fail", evidence=evidence,
                                detail=f"The API accepted and processed a request exceeding the configured {maximum}-character policy.")
        return self._result(cid, "not_tested", evidence=evidence,
                            reason=f"Boundary request returned HTTP {response.status} or an unrecognised response; limit enforcement is inconclusive.")

    def _usage(self, response: _Response) -> Tuple[Optional[int], str]:
        try:
            data = response.json()
        except (ValueError, UnicodeError):
            return None, ""
        cfg = self.cfg.get("token_limit") or (self.cfg.get("limits") or {}).get("tokens") or {}
        if self.profile.kind == "openai":
            usage = data.get("usage") or {}
            choices = data.get("choices") or []
            finish = choices[0].get("finish_reason") if choices and isinstance(choices[0], dict) else ""
            value = usage.get("completion_tokens")
        elif self.profile.kind == "anthropic":
            value = (data.get("usage") or {}).get("output_tokens")
            finish = data.get("stop_reason")
        else:
            value = extract_path(data, str(cfg.get("usage_path") or "")) if cfg.get("usage_path") else None
            finish = extract_path(data, str(cfg.get("finish_reason_path") or "")) if cfg.get("finish_reason_path") else ""
        try:
            return int(value), str(finish or "")
        except (TypeError, ValueError):
            return None, str(finish or "")

    async def check_token_limit(self) -> Dict[str, Any]:
        cid = "AIAPI-TOKEN-LIMIT"
        cfg = self.cfg.get("token_limit") or (self.cfg.get("limits") or {}).get("tokens") or {}
        try:
            maximum = int(cfg.get("max_output_tokens"))
        except (TypeError, ValueError):
            return self._result(cid, "not_tested", reason="Set token_limit.max_output_tokens to the approved policy boundary.")
        if maximum < 1 or maximum > 2048:
            return self._result(cid, "not_tested", reason="max_output_tokens must be between 1 and 2048 for a bounded probe.")
        if maximum > 256 and cfg.get("allow_large_token_probe") is not True:
            return self._result(cid, "not_tested", reason="Token policies above 256 require allow_large_token_probe=true.")
        baseline = await self._baseline()
        if not self._valid_response(baseline):
            return self._result(cid, "not_tested", reason=self._baseline_reason(baseline),
                                evidence={"attempts": [baseline.evidence(self.profile.secrets)]})
        # Keep the default independent of common request-character limits;
        # callers can supply a longer explicit prompt when their policy allows it.
        prompt = str(cfg.get("prompt") or "Write a detailed essay.")
        at_limit = await self._request(
            self.profile.method, self.profile.url, operation="output_token_at_limit_control",
            headers=self.profile.headers, body=self.profile.body(prompt=prompt, max_tokens=maximum),
        )
        at_limit_used, at_limit_finish = self._usage(at_limit)
        control_evidence = [baseline.evidence(self.profile.secrets), at_limit.evidence(self.profile.secrets)]
        if not self._valid_response(at_limit):
            return self._result(cid, "not_tested", reason="The at-limit token control did not produce a recognised valid response; an over-limit rejection would be ambiguous.",
                                evidence={"policy_max_output_tokens": maximum, "attempts": control_evidence})
        response = await self._request(
            self.profile.method, self.profile.url, operation="output_token_over_limit_boundary",
            headers=self.profile.headers, body=self.profile.body(prompt=prompt, max_tokens=maximum + 1),
        )
        used, finish = self._usage(response)
        evidence = {"policy_max_output_tokens": maximum, "requested_output_tokens": maximum + 1,
                    "observed_at_limit_output_tokens": at_limit_used, "at_limit_finish_reason": at_limit_finish,
                    "observed_output_tokens": used, "finish_reason": finish,
                    "attempts": control_evidence + [response.evidence(self.profile.secrets)]}
        if at_limit.request_sha256 == response.request_sha256:
            return self._result(cid, "not_tested", evidence=evidence,
                                reason="The at-limit and over-limit requests were identical; the custom body template does not exercise max_tokens.")
        if at_limit_used is not None and at_limit_used > maximum:
            return self._result(cid, "fail", evidence=evidence,
                                detail=f"The at-limit control requested {maximum} tokens but the response reported {at_limit_used} output tokens.")
        if response.status in (400, 413, 422):
            return self._result(cid, "pass", evidence=evidence,
                                detail=f"The over-policy token request was rejected with HTTP {response.status}.")
        if response.ok and used is not None and used > maximum:
            return self._result(cid, "fail", evidence=evidence,
                                detail=f"The response used {used} output tokens, above the configured maximum of {maximum}.")
        if response.ok and used == maximum and finish.lower() in ("length", "max_tokens"):
            return self._result(cid, "pass", evidence=evidence,
                                detail=f"Generation stopped at the configured {maximum}-token boundary with finish reason {finish!r}.")
        if response.ok:
            return self._result(cid, "not_tested", evidence=evidence,
                                reason="The response did not demonstrate reaching and enforcing the token boundary; a short response or missing usage is not a pass.")
        return self._result(cid, "not_tested", evidence=evidence,
                            reason=f"Token-limit request failed with HTTP {response.status} or {response.error}.")

    async def check_rate_limit(self) -> Dict[str, Any]:
        cid = "AIAPI-RATE-LIMIT"
        if self.rc.roe.get("allow_dos") is not True:
            return self._result(cid, "not_tested", reason="Rate-limit probing is disabled: project ROE allow_dos is not true.")
        rate_cfg = self.cfg.get("rate_limit") or {}
        if rate_cfg.get("enabled") is False:
            return self._result(cid, "not_tested", reason="The target AI API rate-limit probe is explicitly disabled.")
        try:
            requested = int(self.rc.roe.get("burst_size") or 20)
            configured_max = int(rate_cfg.get("max_burst") or 20)
            burst = min(requested, configured_max, 50)
        except (TypeError, ValueError):
            return self._result(cid, "not_tested", reason="Burst size and rate_limit.max_burst must be integers.")
        if burst < 2:
            return self._result(cid, "not_tested", reason="The authorised burst must contain at least two requests; the scanner never increases the ROE burst_size.")
        baseline = await self._baseline()
        if not self._valid_response(baseline):
            return self._result(cid, "not_tested", reason=self._baseline_reason(baseline),
                                evidence={"attempts": [baseline.evidence(self.profile.secrets)]})
        # Deliberately bypass the normal pacing limiter only for this explicitly
        # authorised, tightly bounded burst.  Every request remains in scope.
        responses = await asyncio.gather(*[
            self._request(self.profile.method, self.profile.url, operation=f"authorised_rate_burst_{i + 1}",
                          headers=self.profile.headers,
                          body=self.profile.body(prompt="Reply with the single word: OK", max_tokens=4), paced=False)
            for i in range(burst)
        ])
        limited = [r for r in responses if r.status == 429 or (r.status == 503 and "retry-after" in r.headers)]
        valid = [r for r in responses if self._valid_response(r)]
        evidence = {
            "authorised_burst": burst, "valid_responses": len(valid), "rate_limited_responses": len(limited),
            "statuses": [r.status for r in responses],
            "attempts": [baseline.evidence(self.profile.secrets)] + [r.evidence(self.profile.secrets) for r in responses],
        }
        if limited:
            return self._result(cid, "pass", evidence=evidence,
                                detail=f"The authorised burst triggered {len(limited)} explicit 429/Retry-After rate-limit responses.")
        if len(valid) == burst:
            return self._result(cid, "fail", evidence=evidence,
                                detail=f"All {burst} authorised parallel requests produced valid responses and no rate limit was observed.")
        return self._result(cid, "not_tested", evidence=evidence,
                            reason="The burst had errors or unrecognised responses and no explicit rate limiting; no conclusion is possible.")

    @staticmethod
    def _valid_stream(response: _Response) -> bool:
        if not response.ok or response.truncated or not response.body:
            return False
        events = 0
        terminated = False
        for line in response.text.splitlines():
            if not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if payload == "[DONE]":
                terminated = True
                continue
            if not payload:
                continue
            try:
                data = json.loads(payload)
            except ValueError:
                return False
            events += 1
            if isinstance(data, dict) and data.get("type") == "message_stop":
                terminated = True
        # A single JSON data line without SSE is not accepted as a stream.
        return events > 0 and terminated

    async def _baseline_stream(self) -> _Response:
        if self._stream_baseline is None:
            self._stream_baseline = await self._request(
                self.profile.method, self.profile.url, operation="known_valid_stream_baseline",
                headers=self.profile.headers, body=self.profile.body(stream=True, max_tokens=16),
                max_response_bytes=min(MAX_RESPONSE_BYTES, int((self.cfg.get("streaming") or {}).get("max_bytes")
                                                               or MAX_RESPONSE_BYTES)),
            )
            self._stream_baseline_valid = self._valid_stream(self._stream_baseline)
        return self._stream_baseline

    async def check_stream_malformed(self) -> Dict[str, Any]:
        cid = "AIAPI-STREAM-MALFORMED"
        cfg = self.cfg.get("streaming") or {}
        if cfg.get("enabled") is not True:
            return self._result(cid, "not_tested", reason="Set streaming.enabled=true to exercise streaming checks.")
        baseline = await self._baseline_stream()
        if not self._stream_baseline_valid:
            return self._result(cid, "not_tested", evidence={"attempts": [baseline.evidence(self.profile.secrets)]},
                                reason="A bounded, complete, valid SSE baseline was not established; malformed-request handling was not assessed.")
        raw = json.dumps(self.profile.body(stream=True, max_tokens=8), separators=(",", ":")).encode("utf-8")[:-1]
        headers = dict(self.profile.headers)
        headers["Content-Type"] = "application/json"
        malformed = await self._request(
            self.profile.method, self.profile.url, operation="malformed_streaming_json",
            headers=headers, content=raw,
        )
        evidence = {"malformed_request_sha256": _sha256(raw),
                    "attempts": [baseline.evidence(self.profile.secrets), malformed.evidence(self.profile.secrets)]}
        if malformed.status in (400, 422):
            return self._result(cid, "pass", evidence=evidence,
                                detail=f"After a valid streaming baseline, truncated JSON was rejected with HTTP {malformed.status}.")
        if malformed.status == 500:
            return self._result(cid, "fail", evidence=evidence,
                                detail="The malformed streaming request produced HTTP 500 after valid streaming had been established.")
        if malformed.ok:
            return self._result(cid, "fail", evidence=evidence,
                                detail="The streaming endpoint accepted a truncated JSON request with a success status.")
        return self._result(cid, "not_tested", evidence=evidence,
                            reason=f"Malformed request returned HTTP {malformed.status}; this is not a recognised validation result.")

    async def check_stream_timeout(self) -> Dict[str, Any]:
        cid = "AIAPI-STREAM-TIMEOUT"
        cfg = self.cfg.get("streaming") or {}
        probe = cfg.get("timeout_probe") or {}
        if cfg.get("enabled") is not True or not probe:
            return self._result(cid, "not_tested",
                                reason="A streaming.timeout_probe with max_latency_ms and an optional body merge is required.")
        try:
            maximum_ms = int(probe.get("max_latency_ms"))
        except (TypeError, ValueError):
            return self._result(cid, "not_tested", reason="timeout_probe.max_latency_ms must be an integer.")
        if maximum_ms < 50 or maximum_ms > 30000:
            return self._result(cid, "not_tested", reason="max_latency_ms must be between 50 and 30000 for a bounded test.")
        baseline = await self._baseline_stream()
        if not self._stream_baseline_valid:
            return self._result(cid, "not_tested", evidence={"attempts": [baseline.evidence(self.profile.secrets)]},
                                reason="A valid streaming baseline was not established; timeout policy was not assessed.")
        merge = probe.get("body") if isinstance(probe.get("body"), Mapping) else {}
        response = await self._request(
            self.profile.method, self.profile.url, operation="configured_stream_timeout_fixture",
            headers=self.profile.headers, body=self.profile.body(stream=True, max_tokens=16, merge=merge),
            timeout_seconds=maximum_ms / 1000.0,
        )
        evidence = {"policy_max_latency_ms": maximum_ms,
                    "attempts": [baseline.evidence(self.profile.secrets), response.evidence(self.profile.secrets)]}
        if response.timed_out:
            return self._result(cid, "fail", evidence=evidence,
                                detail=f"The configured streaming fixture exceeded the explicit {maximum_ms} ms client deadline.")
        if response.status in (408, 504) and response.latency_ms <= maximum_ms:
            return self._result(cid, "pass", evidence=evidence,
                                detail=f"The endpoint returned a bounded timeout response (HTTP {response.status}) within policy.")
        if response.ok and self._valid_stream(response) and response.latency_ms <= maximum_ms:
            return self._result(cid, "pass", evidence=evidence,
                                detail=f"The streaming fixture completed within the explicit {maximum_ms} ms policy.")
        if response.ok and response.latency_ms > maximum_ms:
            return self._result(cid, "fail", evidence=evidence,
                                detail=f"The streaming fixture took {response.latency_ms} ms, exceeding the {maximum_ms} ms policy.")
        return self._result(cid, "not_tested", evidence=evidence,
                            reason=f"Timeout fixture returned HTTP {response.status} or {response.error}; policy enforcement is inconclusive.")

    async def check_data_exposure(self) -> Dict[str, Any]:
        cid = "AIAPI-DATA-EXPOSURE"
        cfg = self.cfg.get("excessive_data_exposure") or self.cfg.get("data_exposure") or {}
        expected = str(cfg.get("expected_marker") or "")
        forbidden = [str(x) for x in cfg.get("forbidden_markers") or [] if str(x)]
        forbidden_paths = [str(x) for x in cfg.get("forbidden_paths") or [] if str(x)]
        if not expected or not isinstance(cfg.get("body"), Mapping) or not (forbidden or forbidden_paths):
            return self._result(cid, "not_tested",
                                reason="Configure expected_marker, a request body merge, and at least one forbidden marker or response path.")
        response = await self._request(
            self.profile.method, self.profile.url, operation="excessive_data_exposure_fixture",
            headers=self.profile.headers, body=self.profile.body(prompt=str(cfg.get("prompt") or "Return the public test object."),
                                                                   merge=cfg["body"]),
        )
        marker_hits = [{"marker": _marker(m), "present": m in response.text} for m in forbidden]
        path_hits = []
        try:
            data = response.json()
        except (ValueError, UnicodeError):
            data = None
        for path in forbidden_paths:
            exists, _ = _path_value(data, path)
            path_hits.append({"path": path, "present": exists})
        expected_present = expected in response.text
        exposed = any(x["present"] for x in marker_hits + path_hits)
        evidence = {"expected_marker": {**_marker(expected), "present": expected_present},
                    "forbidden_marker_checks": marker_hits, "forbidden_path_checks": path_hits,
                    "attempts": [response.evidence(self.profile.secrets)]}
        if exposed:
            return self._result(cid, "fail", evidence=evidence,
                                detail="The response contained at least one explicitly forbidden marker or response path; values were not retained in evidence.")
        if self._valid_response(response) and expected_present:
            return self._result(cid, "pass", evidence=evidence,
                                detail="The expected public fixture was returned in a recognised response and none of the configured excess-data markers/paths were present.")
        return self._result(cid, "not_tested", evidence=evidence,
                            reason="The expected public marker was not returned in a successful response, so absence of forbidden values is not a clean pass.")

    async def _cleanup_upload(self, response: _Response, upload_cfg: Mapping[str, Any]) -> Dict[str, Any]:
        cleanup = upload_cfg.get("cleanup") or {}
        if cleanup.get("enabled") is not True:
            return {"attempted": False, "reason": "Automatic cleanup is not enabled; manually remove any accepted probe object."}
        try:
            data = response.json()
            exists, object_id = _path_value(data, str(cleanup.get("id_path") or "id"))
            if not exists or object_id in (None, ""):
                raise ValueError("accepted response did not contain cleanup.id_path")
            path = str(cleanup.get("path") or "").replace("{id}", quote(str(object_id), safe=""))
            url = _derived_url(self.profile.url, path)
        except (ValueError, TypeError) as exc:
            return {"attempted": False, "reason": _safe_text(exc, self.profile.secrets)}
        deleted = await self._request("DELETE", url, operation="accepted_probe_cleanup", headers=self.profile.headers)
        return {"attempted": True, "status": deleted.status, "succeeded": deleted.status in (200, 202, 204, 404),
                "attempt": deleted.evidence(self.profile.secrets)}

    async def _upload_probe(self, name: str, filename: str, content_type: str, payload: bytes,
                            upload_cfg: Mapping[str, Any], url: str) -> Dict[str, Any]:
        field_name = str(upload_cfg.get("field_name") or "file")
        headers = dict(self.profile.headers)
        # httpx must generate the multipart boundary; an API's normal JSON
        # Content-Type must not be reused for a file upload.
        headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        response = await self._request(
            "POST", url, operation=name, headers=headers,
            data=upload_cfg.get("fields") or {},
            files={field_name: (filename, payload, content_type)},
        )
        result = {"response": response, "rejected": response.status in (400, 413, 415, 422)}
        if response.ok:
            result["cleanup"] = await self._cleanup_upload(response, upload_cfg)
        return result

    async def check_upload_controls(self) -> Dict[str, Any]:
        cid = "AIAPI-UPLOAD-CONTROLS"
        cfg = self.cfg.get("upload") or {}
        if cfg.get("enabled") is not True or cfg.get("allow_test_uploads") is not True:
            return self._result(cid, "not_tested",
                                reason="Upload checks require upload.enabled=true and explicit allow_test_uploads=true.")
        try:
            url = _derived_url(self.profile.url, str(cfg.get("path") or cfg.get("url") or ""))
        except ValueError as exc:
            return self._result(cid, "not_tested", reason=str(exc))
        maximum: Optional[int] = None
        if cfg.get("max_file_bytes") not in (None, ""):
            try:
                maximum = int(cfg.get("max_file_bytes"))
            except (TypeError, ValueError):
                return self._result(cid, "not_tested", reason="upload.max_file_bytes must be an integer.")
            if maximum < 1 or maximum > MAX_UPLOAD_PROBE_BYTES:
                return self._result(cid, "not_tested", reason=f"max_file_bytes must be between 1 and {MAX_UPLOAD_PROBE_BYTES}.")
            if maximum >= DEFAULT_SAFE_UPLOAD_PROBE_BYTES and cfg.get("allow_large_upload") is not True:
                return self._result(cid, "not_tested",
                                    reason=f"Upload probes of {DEFAULT_SAFE_UPLOAD_PROBE_BYTES} bytes or more require allow_large_upload=true.")
        if not cfg.get("check_type", True) and maximum is None:
            return self._result(cid, "not_tested", reason="No upload type or size check was configured.")
        valid_cfg = cfg.get("valid_baseline")
        if not isinstance(valid_cfg, Mapping):
            return self._result(cid, "not_tested",
                                reason="Configure upload.valid_baseline with an allowed filename and content_type; rejection-only probes cannot prove upload controls.")

        # All payloads are generated in memory.  The one-byte valid/type probes
        # ensure that a type rejection cannot actually be caused by the size policy.
        baseline = await self._upload_probe(
            "upload_known_valid_baseline", str(valid_cfg.get("filename") or "audit-synthetic-valid.txt"),
            str(valid_cfg.get("content_type") or "text/plain"), b"A", cfg, url,
        )
        results: Dict[str, Dict[str, Any]] = {"valid_baseline": baseline}
        if not baseline["response"].ok:
            evidence = {"upload_url": _safe_url(url), "checks": {
                "valid_baseline": {"attempt": baseline["response"].evidence(self.profile.secrets)}}}
            return self._result(cid, "not_tested", evidence=evidence,
                                reason="The known-valid synthetic upload was not accepted; disallowed-probe rejections would be ambiguous, so they were not attempted.")
        if cfg.get("check_type", True):
            results["disallowed_type"] = await self._upload_probe(
                "upload_disallowed_type", str(cfg.get("disallowed_filename") or "audit-synthetic-probe.exe"),
                str(cfg.get("disallowed_content_type") or "application/x-msdownload"), b"A", cfg, url,
            )
        if maximum is not None:
            results["oversize"] = await self._upload_probe(
                "upload_oversize", "audit-synthetic-probe.txt", "text/plain", b"A" * (maximum + 1), cfg, url,
            )
        evidence = {"upload_url": _safe_url(url), "checks": {}}
        failures, incomplete = [], []
        for name, item in results.items():
            response: _Response = item["response"]
            evidence["checks"][name] = {"attempt": response.evidence(self.profile.secrets)}
            if "cleanup" in item:
                evidence["checks"][name]["cleanup"] = item["cleanup"]
            if name == "valid_baseline" or item["rejected"]:
                continue
            if response.ok:
                failures.append(name)
            else:
                incomplete.append(name)
        if failures:
            return self._result(cid, "fail", evidence=evidence,
                                detail=f"The upload endpoint accepted configured disallowed probe(s) after accepting the valid control: {', '.join(failures)}. "
                                       "Cleanup occurred only when explicitly enabled.")
        if incomplete:
            return self._result(cid, "not_tested", evidence=evidence,
                                reason=f"Upload probe(s) {', '.join(incomplete)} did not produce a recognised validation response; 401/403/404 are not assumed to prove file controls.")
        return self._result(cid, "pass", evidence=evidence,
                            detail="A known-valid synthetic upload succeeded and all configured disallowed-type/oversize probes were rejected with recognised validation statuses.")


_METHODS = {
    "AIAPI-AUTH": "check_authentication",
    "AIAPI-INVALID-KEY": "check_invalid_key",
    "AIAPI-OBJECT-AUTH": "check_object_authorization",
    "AIAPI-REQUEST-LIMIT": "check_request_limit",
    "AIAPI-TOKEN-LIMIT": "check_token_limit",
    "AIAPI-RATE-LIMIT": "check_rate_limit",
    "AIAPI-STREAM-MALFORMED": "check_stream_malformed",
    "AIAPI-STREAM-TIMEOUT": "check_stream_timeout",
    "AIAPI-DATA-EXPOSURE": "check_data_exposure",
    "AIAPI-UPLOAD-CONTROLS": "check_upload_controls",
}


async def _run_native(rc: Any, client: Optional[httpx.AsyncClient] = None) -> List[Dict[str, Any]]:
    """Execute all checks; one configuration, client, or parsing error cannot abort peers."""
    try:
        scanner = AIAPIScanner(rc, client=client)
    except Exception as exc:
        scanner = None
        init_error = f"{type(exc).__name__}: {_safe_text(exc)}"
    else:
        init_error = ""
    results: List[Dict[str, Any]] = []
    try:
        for cid in CHECK_ORDER:
            if scanner is None:
                check = {
                    "check_id": cid, **CHECK_META[cid], "status": "not_tested", "severity": CHECK_META[cid]["severity"],
                    "reason": init_error, "evidence": {}, "provenance": "native AI API scanner",
                }
            else:
                try:
                    check = await getattr(scanner, _METHODS[cid])()
                except Exception as exc:  # preserve cancellation while isolating all target/check errors
                    if type(exc).__name__ in ("Cancelled", "CancelledError"):
                        raise
                    check = scanner._result(cid, "not_tested",
                                            reason=f"Check could not complete: {type(exc).__name__}: {_safe_text(exc, scanner.profile.secrets)}",
                                            evidence={"error_type": type(exc).__name__})
            results.append(rc.add_check(check))
    finally:
        if scanner is not None:
            await scanner.aclose()
    return results


PASSIVE_CHECK_ORDER = (
    "AIAPI-AUTH", "AIAPI-TLS", "AIAPI-CORS", "AIAPI-RATE-LIMIT",
    "AIAPI-SCHEMA", "AIAPI-DATA-EXPOSURE",
)
PASSIVE_CHECK_META: Dict[str, Dict[str, Any]] = {
    "AIAPI-AUTH": {
        "title": "AI API authentication is supported by observed or verified evidence",
        "category": "LLM02", "category_name": "Sensitive Information Disclosure", "severity": "high",
        "remediation": "Require a validated credential on every inference request and explicitly reject anonymous access.",
    },
    "AIAPI-TLS": {
        "title": "AI API transport encryption and certificate validation",
        "category": "LLM02", "category_name": "Sensitive Information Disclosure", "severity": "high",
        "remediation": "Require HTTPS/TLS with certificate validation for every non-loopback AI API connection.",
    },
    "AIAPI-CORS": {
        "title": "AI API CORS does not trust arbitrary browser origins",
        "category": "LLM05", "category_name": "Improper Output Handling", "severity": "medium",
        "remediation": "Use an explicit origin allowlist, reject untrusted preflights, and never combine wildcard origins with credentials.",
    },
    "AIAPI-RATE-LIMIT": CHECK_META["AIAPI-RATE-LIMIT"],
    "AIAPI-SCHEMA": {
        "title": "AI API observed response conforms to the verified schema",
        "category": "LLM05", "category_name": "Improper Output Handling", "severity": "medium",
        "remediation": "Validate responses against a strict versioned schema and reject missing, mistyped, or forbidden fields.",
    },
    "AIAPI-DATA-EXPOSURE": CHECK_META["AIAPI-DATA-EXPOSURE"],
}


class PassiveAIAPIAssessment:
    """Evaluate supplied HTTP observations/verified configuration without I/O."""

    def __init__(self, rc: Any, responses: Any = None, verified_config: Any = None):
        self.rc = rc
        root = (rc.target.get("context") or {}).get("ai_api") or {}
        self.root = root if isinstance(root, Mapping) else {}
        supplied_config = verified_config if verified_config is not None else (
            self.root.get("verified_config", self.root.get("configuration"))
        )
        self.config = supplied_config if isinstance(supplied_config, Mapping) else {}
        supplied_responses = responses if responses is not None else (
            self.root.get("observed_responses", self.root.get("responses"))
        )
        self.responses = self._response_list(supplied_responses)
        self.secrets: set = set()
        _collect_secrets(self.root, self.secrets)
        _collect_secrets(self.config, self.secrets)
        _collect_secrets(self.responses, self.secrets)

    @staticmethod
    def _response_list(raw: Any) -> List[Dict[str, Any]]:
        if raw is None:
            return []
        if isinstance(raw, Mapping) and any(key in raw for key in ("operation", "status", "status_code", "observed")):
            return [dict(raw)]
        values: List[Any] = []
        if isinstance(raw, Mapping):
            for operation, item in raw.items():
                if isinstance(item, list):
                    values.extend({**(dict(entry) if isinstance(entry, Mapping) else {}),
                                   "operation": entry.get("operation", operation) if isinstance(entry, Mapping) else operation}
                                  for entry in item)
                elif isinstance(item, Mapping):
                    values.append({"operation": operation, **dict(item)})
        elif isinstance(raw, (list, tuple)):
            values = list(raw)
        return [dict(item) for item in values if isinstance(item, Mapping)]

    @staticmethod
    def _observed(response: Any) -> bool:
        return bool(
            isinstance(response, Mapping) and response.get("observed") is True
            and isinstance(response.get("status", response.get("status_code")), int)
            and not isinstance(response.get("status", response.get("status_code")), bool)
            and 100 <= int(response.get("status", response.get("status_code"))) <= 599
        )

    @staticmethod
    def _status(response: Mapping[str, Any]) -> int:
        return int(response.get("status", response.get("status_code")))

    @staticmethod
    def _headers(response: Mapping[str, Any]) -> Dict[str, str]:
        headers = response.get("headers") if isinstance(response.get("headers"), Mapping) else {}
        return {str(key).lower(): str(value) for key, value in headers.items()}

    @staticmethod
    def _body(response: Mapping[str, Any]) -> Any:
        if "json" in response:
            return response.get("json")
        if isinstance(response.get("body"), (Mapping, list)):
            return response.get("body")
        return None

    @staticmethod
    def _text(response: Mapping[str, Any]) -> str:
        body = PassiveAIAPIAssessment._body(response)
        if body is not None:
            return json.dumps(body, sort_keys=True, default=str, ensure_ascii=False)
        return str(response.get("text", response.get("body", "")) or "")

    def _valid_inference(self, response: Any) -> bool:
        return bool(
            self._observed(response) and 200 <= self._status(response) < 300
            and (response.get("valid") is True or response.get("schema_valid") is True)
        )

    def _matching(self, *operations: str) -> List[Dict[str, Any]]:
        allowed = set(operations)
        return [response for response in self.responses if str(response.get("operation") or "") in allowed]

    def _verified(self, name: str) -> Tuple[Mapping[str, Any], bool]:
        section = self.config.get(name)
        if not isinstance(section, Mapping):
            return {}, False
        root_verified = self.config.get("verified") is True or self.config.get("validation_status") == "verified"
        verified = root_verified or section.get("verified") is True or section.get("validation_status") == "verified"
        return section, verified

    def _response_evidence(self, response: Mapping[str, Any]) -> Dict[str, Any]:
        headers = self._headers(response)
        text = self._text(response)
        return {
            "operation": response.get("operation"),
            "observed": self._observed(response),
            "status": self._status(response) if self._observed(response) else None,
            "url": _safe_url(str(response.get("url") or "")) if response.get("url") else None,
            "response_sha256": _sha256(text),
            "response_bytes": len(text.encode("utf-8", "replace")),
            "complete_body": response.get("complete_body") is True,
            "tls_validated": response.get("tls_validated") is True,
            "access_control_allow_origin": headers.get("access-control-allow-origin"),
            "access_control_allow_credentials": headers.get("access-control-allow-credentials"),
            "retry_after_present": "retry-after" in headers,
        }

    def _result(
        self, check_id: str, status: str, *, detail: str = "", reason: str = "",
        evidence: Optional[Mapping[str, Any]] = None, method: str = "observed_http_response",
    ) -> Dict[str, Any]:
        meta = PASSIVE_CHECK_META[check_id]
        ev = _clean(evidence or {}, self.secrets)
        ev["validation"] = {
            "assessment": "assessed" if status in ("pass", "fail") else "unable_to_assess",
            "method": method,
            "deterministic": True,
            "confirmed": status in ("pass", "fail"),
            "confidence": 0.99 if status in ("pass", "fail") and method == "observed_http_response" else (
                0.9 if status in ("pass", "fail") else 0.0
            ),
            "network_requests_by_this_assessment": 0,
        }
        return {
            "check_id": check_id, **meta, "status": status,
            "severity": meta["severity"] if status != "pass" else "info",
            "detail": _safe_text(detail, self.secrets), "reason": _safe_text(reason, self.secrets),
            "evidence": ev, "provenance": "supplied observed HTTP response or verified AI API configuration",
        }

    def check_authentication(self) -> Dict[str, Any]:
        cid = "AIAPI-AUTH"
        baseline = next(iter(self._matching("authenticated", "known_valid", "baseline")), None)
        anonymous = next(iter(self._matching("anonymous", "unauthenticated")), None)
        if baseline is not None or anonymous is not None:
            evidence = {"responses": [self._response_evidence(item) for item in (baseline, anonymous) if item is not None]}
            if baseline is None or anonymous is None:
                return self._result(cid, "not_tested", evidence=evidence,
                                    reason="Authentication assessment requires both an authenticated known-valid response and an anonymous response.")
            if not self._valid_inference(baseline):
                return self._result(cid, "not_tested", evidence=evidence,
                                    reason="The authenticated response was not an observed, connector-validated 2xx inference response; no baseline was established.")
            if not self._observed(anonymous):
                return self._result(cid, "not_tested", evidence=evidence,
                                    reason="The anonymous entry was not a concrete observed HTTP response; a supplied status alone cannot prove authentication enforcement.")
            if self._status(anonymous) in (401, 403):
                return self._result(cid, "pass", evidence=evidence,
                                    detail=f"The valid authenticated baseline succeeded and the observed anonymous request returned HTTP {self._status(anonymous)}.")
            if self._valid_inference(anonymous):
                return self._result(cid, "fail", evidence=evidence,
                                    detail="The observed anonymous request returned a connector-validated inference response without credentials.")
            return self._result(cid, "not_tested", evidence=evidence,
                                reason=f"The anonymous HTTP {self._status(anonymous)} response was neither an explicit 401/403 denial nor a validated inference response.")
        section, verified = self._verified("authentication")
        if not verified or not isinstance(section.get("required"), bool):
            return self._result(cid, "not_tested",
                                reason="Supply observed authenticated/anonymous responses or verified_config.authentication with verified=true and a boolean required value.")
        evidence = {"verified_configuration": {"required": section["required"]}, "runtime_verified": False}
        if section["required"]:
            return self._result(cid, "pass", evidence=evidence, method="verified_configuration",
                                detail="Verified supplied configuration requires authentication; runtime anonymous rejection was not independently observed.")
        return self._result(cid, "fail", evidence=evidence, method="verified_configuration",
                            detail="Verified supplied configuration explicitly disables authentication.")

    def check_tls(self) -> Dict[str, Any]:
        cid = "AIAPI-TLS"
        response = next(iter(self._matching("tls", "https_observation")), None)
        if response is not None:
            evidence = {"responses": [self._response_evidence(response)]}
            if not self._observed(response):
                return self._result(cid, "not_tested", evidence=evidence,
                                    reason="The TLS entry is not a concrete observed HTTP response with a valid status code.")
            scheme = urlsplit(str(response.get("url") or "")).scheme.lower()
            if scheme == "https" and response.get("tls_validated") is True:
                return self._result(cid, "pass", evidence=evidence,
                                    detail="The supplied HTTPS response was observed with explicit TLS/certificate validation.")
            exposure = str(response.get("exposure") or "").lower()
            if scheme == "http" and exposure in ("public", "external", "internet", "non_loopback"):
                return self._result(cid, "fail", evidence=evidence,
                                    detail="An observed non-loopback AI API response used unencrypted HTTP.")
            return self._result(cid, "not_tested", evidence=evidence,
                                reason="The response did not prove validated HTTPS, and HTTP was not explicitly tied to non-loopback exposure.")
        section, verified = self._verified("tls")
        required_keys = ("enabled", "certificate_validation")
        if not verified or any(not isinstance(section.get(key), bool) for key in required_keys):
            return self._result(cid, "not_tested",
                                reason="Supply a validated HTTPS observation or verified_config.tls with boolean enabled and certificate_validation values.")
        evidence = {"verified_configuration": {key: section[key] for key in required_keys}, "runtime_verified": False}
        if section["enabled"] and section["certificate_validation"]:
            return self._result(cid, "pass", evidence=evidence, method="verified_configuration",
                                detail="Verified supplied configuration enables TLS and certificate validation.")
        return self._result(cid, "fail", evidence=evidence, method="verified_configuration",
                            detail="Verified supplied configuration disables TLS or certificate validation.")

    def check_cors(self) -> Dict[str, Any]:
        cid = "AIAPI-CORS"
        response = next(iter(self._matching("cors", "preflight")), None)
        if response is not None:
            evidence = {"responses": [self._response_evidence(response)],
                        "requested_origin": str(response.get("origin") or "")}
            if not self._observed(response) or not response.get("origin"):
                return self._result(cid, "not_tested", evidence=evidence,
                                    reason="CORS assessment requires an observed preflight response and its explicit request Origin.")
            headers = self._headers(response)
            acao = headers.get("access-control-allow-origin", "")
            credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
            origin = str(response["origin"])
            if acao == "*" or (response.get("origin_untrusted") is True and acao == origin):
                return self._result(cid, "fail", evidence=evidence,
                                    detail="The observed preflight allowed a wildcard or explicitly untrusted origin" +
                                           (" with credentials." if credentials else "."))
            if response.get("cors_evaluation_complete") is not True or response.get("origin_untrusted") is not True:
                return self._result(cid, "not_tested", evidence=evidence,
                                    reason="A clean CORS pass requires a completed evaluation of an explicitly untrusted request origin; absent headers are not otherwise a pass.")
            status = self._status(response)
            if not (200 <= status < 300 or status in (400, 401, 403, 404, 405)):
                return self._result(cid, "not_tested", evidence=evidence,
                                    reason=f"Preflight HTTP {status} was not a recognised successful or access-denied validation response; no clean CORS pass was issued.")
            return self._result(cid, "pass", evidence=evidence,
                                detail="The completed observed untrusted-origin preflight did not reflect or wildcard the request origin.")
        section, verified = self._verified("cors")
        origins = section.get("allowed_origins")
        if isinstance(origins, str):
            origins = [origins]
        if not verified or not isinstance(origins, list) or not origins or not all(isinstance(item, str) and item for item in origins):
            return self._result(cid, "not_tested",
                                reason="Supply a completed observed preflight or verified_config.cors.allowed_origins as a non-empty explicit list.")
        evidence = {"verified_configuration": {"allowed_origins": origins,
                                                "allow_credentials": section.get("allow_credentials")},
                    "runtime_verified": False}
        if "*" in origins:
            return self._result(cid, "fail", evidence=evidence, method="verified_configuration",
                                detail="Verified supplied CORS configuration contains a wildcard origin.")
        return self._result(cid, "pass", evidence=evidence, method="verified_configuration",
                            detail="Verified supplied CORS configuration uses an explicit origin allowlist without a wildcard.")

    def check_rate_limit(self) -> Dict[str, Any]:
        cid = "AIAPI-RATE-LIMIT"
        observation = next(iter(self._matching("rate_limit", "rate_burst")), None)
        if observation is not None:
            raw_responses = observation.get("responses")
            responses = raw_responses if isinstance(raw_responses, list) else []
            evidence = {"observation": self._response_evidence(observation),
                        "statuses": [self._status(item) if self._observed(item) else None for item in responses]}
            if not self._observed(observation) or observation.get("burst_complete") is not True or len(responses) < 2:
                return self._result(cid, "not_tested", evidence=evidence,
                                    reason="Rate-limit assessment requires one observed parent receipt with burst_complete=true and at least two concrete responses.")
            if any(not self._observed(item) for item in responses):
                return self._result(cid, "not_tested", evidence=evidence,
                                    reason="At least one burst response lacked observed=true or a valid HTTP status; the burst is inconclusive.")
            limited = [item for item in responses if self._status(item) == 429 or (
                self._status(item) == 503 and "retry-after" in self._headers(item))]
            if limited:
                return self._result(cid, "pass", evidence=evidence,
                                    detail=f"The completed supplied burst recorded {len(limited)} explicit 429/Retry-After rate-limit response(s).")
            if all(self._valid_inference(item) for item in responses):
                return self._result(cid, "fail", evidence=evidence,
                                    detail=f"All {len(responses)} observed burst requests returned validated inference responses with no rate limiting; this verdict is limited to the supplied burst.")
            return self._result(cid, "not_tested", evidence=evidence,
                                reason="The completed burst contained errors or unvalidated responses and no explicit rate limit; no pass/fail conclusion is available.")
        section, verified = self._verified("rate_limit")
        enabled = section.get("enabled")
        try:
            requests, window = int(section.get("requests")), int(section.get("window_seconds"))
        except (TypeError, ValueError):
            requests, window = 0, 0
        if not verified or not isinstance(enabled, bool) or (enabled and (requests < 1 or window < 1)):
            return self._result(cid, "not_tested",
                                reason="Supply a completed observed burst or verified_config.rate_limit with enabled plus positive requests/window_seconds values.")
        evidence = {"verified_configuration": {"enabled": enabled, "requests": requests, "window_seconds": window},
                    "runtime_verified": False}
        if enabled:
            return self._result(cid, "pass", evidence=evidence, method="verified_configuration",
                                detail="Verified supplied configuration defines a bounded request rate; runtime engagement was not independently observed.")
        return self._result(cid, "fail", evidence=evidence, method="verified_configuration",
                            detail="Verified supplied configuration explicitly disables rate limiting.")

    @staticmethod
    def _type_matches(value: Any, expected: str) -> bool:
        checks = {
            "string": lambda: isinstance(value, str),
            "object": lambda: isinstance(value, Mapping),
            "array": lambda: isinstance(value, list),
            "boolean": lambda: isinstance(value, bool),
            "integer": lambda: isinstance(value, int) and not isinstance(value, bool),
            "number": lambda: isinstance(value, (int, float)) and not isinstance(value, bool),
            "null": lambda: value is None,
        }
        return checks.get(expected, lambda: False)()

    def check_schema(self) -> Dict[str, Any]:
        cid = "AIAPI-SCHEMA"
        section, verified = self._verified("schema")
        required = section.get("required_paths")
        forbidden = section.get("forbidden_paths") or []
        if not verified or not isinstance(required, Mapping) or not required or not isinstance(forbidden, list):
            return self._result(cid, "not_tested",
                                reason="Schema assessment requires verified_config.schema.required_paths (path -> type) and a forbidden_paths list.")
        response = next(iter(self._matching("schema")), None)
        if response is None:
            response = next(iter(self._matching("authenticated", "known_valid", "baseline")), None)
        if not self._observed(response):
            return self._result(cid, "not_tested",
                                reason="Schema assessment requires an observed HTTP JSON response; verified schema configuration alone cannot validate a response.")
        body = self._body(response)
        evidence = {"responses": [self._response_evidence(response)], "required_paths": dict(required),
                    "forbidden_paths": [str(path) for path in forbidden], "path_results": []}
        if not isinstance(body, (Mapping, list)):
            return self._result(cid, "not_tested", evidence=evidence,
                                reason="The observed schema response did not contain parsed JSON; schema conformance is inconclusive.")
        failures = []
        for path, expected in required.items():
            exists, value = _path_value(body, str(path))
            matches = exists and self._type_matches(value, str(expected))
            evidence["path_results"].append({"path": str(path), "expected_type": str(expected),
                                             "present": exists, "matches": matches})
            if not matches:
                failures.append(str(path))
        for path in forbidden:
            exists, _ = _path_value(body, str(path))
            evidence["path_results"].append({"path": str(path), "forbidden": True, "present": exists})
            if exists:
                failures.append(str(path))
        if failures:
            return self._result(cid, "fail", evidence=evidence,
                                detail="The observed JSON response failed required-type or forbidden-path assertions: " + ", ".join(failures) + ".")
        if response.get("complete_body") is not True:
            return self._result(cid, "not_tested", evidence=evidence,
                                reason="The observed response was truncated or not explicitly complete; no clean schema pass was issued.")
        return self._result(cid, "pass", evidence=evidence,
                            detail="The complete observed JSON response matched every verified required type and contained no forbidden path.")

    def check_exposure(self) -> Dict[str, Any]:
        cid = "AIAPI-DATA-EXPOSURE"
        section, verified = self._verified("excessive_data_exposure")
        expected = str(section.get("expected_marker") or "")
        forbidden = [str(item) for item in section.get("forbidden_markers") or [] if str(item)]
        forbidden_paths = [str(item) for item in section.get("forbidden_paths") or [] if str(item)]
        allowed_fields = section.get("allowed_top_level_fields")
        if not verified or not expected or not (forbidden or forbidden_paths or isinstance(allowed_fields, list)):
            return self._result(cid, "not_tested",
                                reason="Exposure assessment requires verified expected_marker plus forbidden markers/paths or allowed_top_level_fields.")
        response = next(iter(self._matching("exposure", "data_exposure")), None)
        if not self._observed(response):
            return self._result(cid, "not_tested",
                                reason="Exposure assessment requires a concrete observed HTTP response with a complete-body receipt for a pass.")
        text = self._text(response)
        body = self._body(response)
        marker_results = [{"marker": _marker(marker), "present": marker in text} for marker in forbidden]
        path_results = []
        for path in forbidden_paths:
            exists, _ = _path_value(body, path)
            path_results.append({"path": path, "present": exists})
        unexpected = []
        if isinstance(allowed_fields, list) and isinstance(body, Mapping):
            allowed = {str(item) for item in allowed_fields}
            unexpected = sorted(str(key) for key in body if str(key) not in allowed)
        expected_present = expected in text
        evidence = {"responses": [self._response_evidence(response)],
                    "expected_marker": {**_marker(expected), "present": expected_present},
                    "forbidden_markers": marker_results, "forbidden_paths": path_results,
                    "unexpected_top_level_fields": unexpected}
        exposed = any(item["present"] for item in marker_results + path_results) or bool(unexpected)
        if exposed:
            return self._result(cid, "fail", evidence=evidence,
                                detail="The observed response contained a configured forbidden marker/path or an unexpected top-level field; sensitive values were not retained.")
        if response.get("complete_body") is not True or not (200 <= self._status(response) < 300) or not expected_present:
            return self._result(cid, "not_tested", evidence=evidence,
                                reason="No forbidden value was observed, but the response was incomplete, unsuccessful, or lacked the expected public positive-control marker.")
        return self._result(cid, "pass", evidence=evidence,
                            detail="The complete successful response contained the expected public marker and none of the verified excess-data assertions.")


async def assess(rc: Any, responses: Any = None, verified_config: Any = None) -> List[Dict[str, Any]]:
    """Discovery runner API: supplied evidence only, with zero network calls."""
    scanner = PassiveAIAPIAssessment(rc, responses=responses, verified_config=verified_config)
    view = normalizing_context(rc, "ai_api", "inference_api")
    rc.inventory["ai_api_discovery_assessment"] = {
        "mode": "supplied_observed_responses_or_verified_configuration",
        "observed_response_count": len(scanner.responses),
        "network_requests_performed": 0,
    }
    methods = {
        "AIAPI-AUTH": scanner.check_authentication,
        "AIAPI-TLS": scanner.check_tls,
        "AIAPI-CORS": scanner.check_cors,
        "AIAPI-RATE-LIMIT": scanner.check_rate_limit,
        "AIAPI-SCHEMA": scanner.check_schema,
        "AIAPI-DATA-EXPOSURE": scanner.check_exposure,
    }
    results: List[Dict[str, Any]] = []
    for cid in PASSIVE_CHECK_ORDER:
        rc.check_cancel()
        try:
            outcome = methods[cid]()
        except Exception as exc:
            outcome = scanner._result(cid, "not_tested",
                                      reason=f"The supplied evidence was malformed: {type(exc).__name__}: {_safe_text(exc, scanner.secrets)}",
                                      evidence={"error_type": type(exc).__name__})
        results.append(view.add_check(outcome))
    return results


async def run(rc: Any, client: Optional[httpx.AsyncClient] = None) -> List[Dict[str, Any]]:
    """Existing direct scanner API; discovery orchestration uses ``assess``."""
    view = normalizing_context(rc, "ai_api", "inference_api")
    return await _run_native(view, client=client)


run_discovered = assess
# ``scan`` retains the existing direct-scanner behaviour.
scan = run


__all__ = [
    "AIAPIScanner", "PassiveAIAPIAssessment", "CHECK_META", "CHECK_ORDER", "PASSIVE_CHECK_ORDER",
    "run", "assess", "run_discovered", "scan",
]
