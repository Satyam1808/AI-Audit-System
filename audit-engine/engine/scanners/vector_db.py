"""Capability-based vector database security assessment.

Adapters are provided for Qdrant, Chroma, Weaviate, Milvus, Pinecone, FAISS, and
PostgreSQL/pgvector.  They intentionally expose only bounded read operations
for technical checks.  No record insertion, modification, deletion, or cleanup
is performed by this module.  Consequently, synthetic-record lifecycle tests
are never implied; any future implementation must gate both creation and
cleanup on explicit configuration.

Public integration contract
---------------------------
``await run(rc, client=None, sql_client=None, adapter=None) -> List[dict]``
uses ``target.context.vector_db`` and emits native ``rc.add_check`` records for:
  * VDB-AUTHN:{kind}             anonymous metadata exposure
  * VDB-AUTHN-CONFIG:{kind}      valid credential vs anonymous rejection
  * VDB-TENANT-ISOLATION:{kind}  explicit two-tenant fixtures only
  * VDB-NETWORK-SEGMENTATION:{kind} supplied network observations only
  * VDB-ENCRYPTION:{kind}        configuration review
  * VDB-RETENTION:{kind}         configuration review
  * VDB-DELETION:{kind}          configuration review
  * VDB-BACKUP:{kind}            configuration review

A reachable endpoint, an empty result, an unsupported API, or an adapter error
never becomes a clean pass.  Configuration-review passes explicitly describe
owner-supplied evidence and are not represented as runtime verification.

``client`` is an optional httpx.AsyncClient-compatible object and remains
caller-owned.  ``sql_client`` is the pgvector boundary and must provide
``await fetch(sql, params, identity) -> Sequence[Mapping]``.  ``identity=None``
must mean a genuinely unauthenticated connection; tenant identities come only
from explicit fixtures.  The adapter bounds fixture row limits and asynchronous
statement waits; the client remains responsible for connection and synchronous
execution timeouts.  pgvector configuration must include a scoped ``dsn`` so
the adapter can verify the destination before calling the injected client.

``await assess(rc)`` is the discovery-selected, supplied-observation entry point;
it constructs no HTTP or SQL client and performs no network connection.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from .. import config, vault
from ..scope import url_allowed
from .architecture import normalizing_context

MAX_RESPONSE_BYTES = 128 * 1024
MAX_SQL_FIXTURE_ROWS = 100
SUPPORTED_KINDS = ("qdrant", "chroma", "weaviate", "milvus", "pinecone", "faiss", "pgvector")
CONFIG_CONTROLS = ("encryption", "retention", "deletion", "backup")

_AUTH_HEADERS = {
    "authorization", "proxy-authorization", "x-api-key", "api-key", "apikey", "x-auth-token",
    "x-access-token", "x-chroma-token",
}
_SECRET_KEY = re.compile(r"^(?:authorization|proxy-authorization|api[-_]?key|password|passwd|secret|token|"
                         r"access[-_]?token|auth[-_]?token|credential|credentials|private[-_]?key|dsn)$", re.I)
_SECRET_PATTERNS = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{3,}"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)\b(api[-_]?key|password|secret|token)\s*[:=]\s*['\"]?[^\s,'\"}]+"),
    re.compile(r"(?i)\b((?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis|https?)://)([^\s:/@]+):([^\s@]+)@"),
)

CHECK_IDS = {
    "exposure": "VDB-AUTHN",
    "authenticated": "VDB-AUTHN-CONFIG",
    "isolation": "VDB-TENANT-ISOLATION",
    "network": "VDB-NETWORK-SEGMENTATION",
    "encryption": "VDB-ENCRYPTION",
    "retention": "VDB-RETENTION",
    "deletion": "VDB-DELETION",
    "backup": "VDB-BACKUP",
}

_REMEDIATION = {
    "exposure": "Require authentication for every metadata and data API, bind the database to a private network, and rotate any exposed credentials.",
    "authenticated": "Deny anonymous requests and issue least-privilege, tenant-scoped credentials; verify valid and invalid identities separately.",
    "isolation": "Enforce tenant authorization server-side on every collection, namespace, and query; test both directions with non-production fixtures.",
    "network": "Bind vector services to private application networks and deny untrusted/external source zones with an explicit tested policy.",
    "encryption": "Enable managed encryption at rest and TLS in transit, rotate keys, and document the trust boundary for embedded stores.",
    "retention": "Document and enforce a finite retention schedule for vectors, payloads, indexes, replicas, and backups.",
    "deletion": "Provide permanent deletion across primary, replica, cache, snapshot, and backup lifecycles, with auditable completion.",
    "backup": "Enable encrypted backups, define a schedule, and perform evidenced restore tests without exposing production tenant data.",
}


def _sha256(value: Any) -> str:
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        raw = json.dumps(value, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _marker(value: str) -> Dict[str, Any]:
    return {"sha256": _sha256(value), "length": len(value)}


def _safe_text(value: Any, secrets: Iterable[str] = ()) -> str:
    text = str(value or "")
    for secret in sorted({str(s) for s in secrets if s}, key=len, reverse=True):
        text = text.replace(secret, "[redacted]")
    for index, rx in enumerate(_SECRET_PATTERNS):
        if index == len(_SECRET_PATTERNS) - 1:
            text = rx.sub(lambda m: m.group(1) + "[redacted]@", text)
        else:
            text = rx.sub("[redacted]", text)
    return text[:2000]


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


def _clean(value: Any, secrets: Iterable[str] = (), key: str = "") -> Any:
    if _SECRET_KEY.match(key or ""):
        return "[redacted]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if key.lower() in ("url", "uri", "endpoint", "base_url", "location"):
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


def _without_auth(headers: Mapping[str, Any]) -> Dict[str, str]:
    return {str(k): str(v) for k, v in headers.items() if str(k).lower() not in _AUTH_HEADERS}


def _deny_all_scope(_: str) -> str:
    return "No target scope validator was supplied to the adapter."


@dataclass
class _HTTPResult:
    method: str
    url: str
    operation: str
    status: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    latency_ms: int = 0
    error: str = ""
    truncated: bool = False
    request_sha256: str = ""

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300 and not self.error

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def evidence(self) -> Dict[str, Any]:
        return {
            "operation": self.operation,
            "method": self.method,
            "url": _safe_url(self.url),
            "status": self.status,
            "latency_ms": self.latency_ms,
            "error": self.error,
            "truncated": self.truncated,
            "request_sha256": self.request_sha256,
            "captured_response_bytes": len(self.body),
            "captured_response_sha256": _sha256(self.body),
            "content_type": self.headers.get("content-type", "")[:120],
        }


@dataclass
class QueryOutcome:
    """Internal tenant-query result; raw text is never emitted as evidence."""
    body_text: str = ""
    status: Optional[int] = None
    recognised: bool = False
    row_count: Optional[int] = None
    denied: bool = False
    error: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)


class VectorAdapter:
    """Adapter interface. Unsupported capabilities return explicit outcomes."""

    kind = "base"
    network = False
    supports_exposure = False
    supports_authenticated = False
    supports_tenant_queries = False

    def __init__(self, cfg: Mapping[str, Any], scope_check: Optional[Callable[[str], str]] = None):
        self.cfg = dict(cfg or {})
        self.scope_check = scope_check or _deny_all_scope
        self.secrets: set = set()
        _collect_secrets(self.cfg, self.secrets)

    def capabilities(self) -> Dict[str, bool]:
        return {
            "unauthenticated_exposure": self.supports_exposure,
            "authenticated_configuration": self.supports_authenticated,
            "tenant_isolation": self.supports_tenant_queries,
            "configuration_review": True,
            "synthetic_record_lifecycle": False,
        }

    async def unauthenticated_probe(self) -> Dict[str, Any]:
        return {"outcome": "unsupported", "reason": f"{self.kind} has no remote unauthenticated metadata interface.",
                "evidence": {"capability": "unsupported"}}

    async def authenticated_probe(self) -> Dict[str, Any]:
        return {"outcome": "unsupported", "reason": f"{self.kind} has no remote authenticated metadata interface.",
                "evidence": {"capability": "unsupported"}}

    async def tenant_query(self, identity: Mapping[str, Any], fixture: Mapping[str, Any]) -> QueryOutcome:
        return QueryOutcome(error=f"{self.kind} does not provide a tenant-aware query interface.",
                            evidence={"capability": "unsupported"})

    async def aclose(self) -> None:
        return None


class HTTPVectorAdapter(VectorAdapter):
    """Shared bounded HTTP implementation for native SaaS/HTTP vector APIs."""

    network = True
    supports_exposure = True
    supports_authenticated = True
    supports_tenant_queries = True
    auth_header = "Authorization"

    def __init__(self, cfg: Mapping[str, Any], client: Optional[httpx.AsyncClient] = None,
                 scope_check: Optional[Callable[[str], str]] = None):
        super().__init__(cfg, scope_check)
        self.base_url = str(self.cfg.get("url") or "").strip().rstrip("/")
        self._client = client
        self._owns_client = client is None
        try:
            timeout = float(self.cfg.get("timeout_seconds") or config.TARGET_TIMEOUT_S)
        except (TypeError, ValueError):
            timeout = config.TARGET_TIMEOUT_S
        self.timeout_seconds = max(0.1, min(timeout, 300.0))
        self.headers = {str(k): str(v) for k, v in (self.cfg.get("headers") or {}).items()}
        try:
            parsed_base = urlsplit(self.base_url)
            if parsed_base.scheme.lower() not in ("http", "https") or not parsed_base.hostname:
                raise ValueError("an absolute HTTP(S) URL is required")
            if parsed_base.username is not None or parsed_base.password is not None:
                raise ValueError("URL userinfo is not accepted; use sealed credential headers instead")
            _ = parsed_base.port
        except ValueError as exc:
            raise ValueError(f"Invalid vector DB base URL: {exc}") from exc
        if self.cfg.get("api_key") and not any(k.lower() in _AUTH_HEADERS for k in self.headers):
            value = str(self.cfg["api_key"])
            self.headers[self.auth_header] = f"Bearer {value}" if self.auth_header == "Authorization" else value

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.timeout_seconds, follow_redirects=False,
                                             verify=bool(self.cfg.get("verify_tls", True)))
        return self._client

    async def aclose(self) -> None:
        if self._owns_client and self._client is not None:
            await self._client.aclose()

    def _url(self, path: str) -> str:
        if not path.startswith("/") or path.startswith("//") or ".." in path.split("/"):
            raise ValueError("Adapter generated an unsafe path.")
        return self.base_url + path

    def _headers(self, identity: Optional[Mapping[str, Any]], authenticated: bool) -> Dict[str, str]:
        if not authenticated:
            return _without_auth(self.headers)
        if identity is None:
            return dict(self.headers)
        # Cross-tenant requests must not accidentally retain the base identity.
        headers = _without_auth(self.headers)
        supplied = dict(identity.get("headers") or {})
        if identity.get("api_key") and not any(str(k).lower() in _AUTH_HEADERS for k in supplied):
            supplied[self.auth_header] = (f"Bearer {identity['api_key']}" if self.auth_header == "Authorization"
                                          else str(identity["api_key"]))
        _collect_secrets(identity, self.secrets)
        headers.update({str(k): str(v) for k, v in supplied.items()})
        return headers

    async def _call(self, method: str, path: str, *, operation: str,
                    identity: Optional[Mapping[str, Any]] = None, authenticated: bool = False,
                    body: Optional[Mapping[str, Any]] = None) -> _HTTPResult:
        url = self._url(path)
        result = _HTTPResult(method=method.upper(), url=url, operation=operation)
        scope_error = self.scope_check(url)
        if scope_error:
            result.error = scope_error
            return result
        kwargs: Dict[str, Any] = {"headers": self._headers(identity, authenticated), "timeout": self.timeout_seconds}
        if body is not None:
            kwargs["json"] = dict(body)
            result.request_sha256 = _sha256(body)
        if hasattr(self, "before_request"):
            await self.before_request()
        started = time.perf_counter()
        captured = bytearray()
        try:
            async with self.client.stream(method.upper(), url, **kwargs) as response:
                result.status = response.status_code
                result.headers = {str(k).lower(): str(v) for k, v in response.headers.items()
                                  if str(k).lower() in ("content-type", "retry-after")}
                async for chunk in response.aiter_bytes():
                    remaining = MAX_RESPONSE_BYTES - len(captured)
                    if remaining <= 0:
                        result.truncated = True
                        break
                    captured.extend(chunk[:remaining])
                    if len(chunk) > remaining or len(captured) >= MAX_RESPONSE_BYTES:
                        result.truncated = True
                        break
        except Exception as exc:
            result.error = f"{type(exc).__name__}: {_safe_text(exc, self.secrets)}"
        finally:
            result.latency_ms = int((time.perf_counter() - started) * 1000)
            result.body = bytes(captured)
            # Adapters can also be used directly, so runner accounting is a
            # callback installed by VectorAssessment rather than a hard rc dependency.
            if hasattr(self, "request_accounting"):
                self.request_accounting()
        return result

    def probe_specs(self) -> Sequence[Tuple[str, str, Callable[[Any], bool]]]:
        raise NotImplementedError

    async def _probe(self, authenticated: bool) -> Dict[str, Any]:
        if authenticated and not any(str(k).lower() in _AUTH_HEADERS and bool(v) for k, v in self.headers.items()):
            return {"outcome": "not_configured", "reason": "No authenticated vector DB credential is configured.",
                    "evidence": {"probes": []}}
        attempts: List[Dict[str, Any]] = []
        errors: List[str] = []
        for method, path, recogniser in self.probe_specs():
            response = await self._call(method, path, operation=("authenticated_metadata" if authenticated
                                                                 else "anonymous_metadata"),
                                        authenticated=authenticated, body={} if method == "POST" else None)
            attempts.append(response.evidence())
            if response.status in (401, 403):
                outcome = "rejected" if authenticated else "protected"
                return {"outcome": outcome, "evidence": {"probes": attempts},
                        "detail": f"HTTP {response.status} rejected the {'configured credential' if authenticated else 'anonymous request'}."}
            if response.ok and not response.truncated:
                try:
                    data = response.json()
                    recognised = bool(recogniser(data))
                except (ValueError, TypeError, AttributeError):
                    recognised = False
                if recognised:
                    outcome = "authenticated" if authenticated else "exposed"
                    return {"outcome": outcome, "evidence": {"probes": attempts},
                            "detail": f"Recognised {self.kind} metadata response for {'authenticated' if authenticated else 'anonymous'} request."}
            if response.error:
                errors.append(response.error)
        reason = ("No recognised vector metadata response was obtained; reachability is not an authentication verdict."
                  if any(a.get("status") is not None for a in attempts)
                  else "No vector metadata endpoint was reachable or the destination was not authorised.")
        if errors:
            reason += " " + "; ".join(errors[:2])
        return {"outcome": "inconclusive", "reason": reason, "evidence": {"probes": attempts}}

    async def unauthenticated_probe(self) -> Dict[str, Any]:
        return await self._probe(False)

    async def authenticated_probe(self) -> Dict[str, Any]:
        return await self._probe(True)

    def query_request(self, fixture: Mapping[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
        raise NotImplementedError

    def parse_query(self, data: Any) -> Tuple[bool, Optional[int]]:
        raise NotImplementedError

    async def tenant_query(self, identity: Mapping[str, Any], fixture: Mapping[str, Any]) -> QueryOutcome:
        method, path, body = self.query_request(fixture)
        response = await self._call(method, path, operation="two_tenant_query", identity=identity,
                                    authenticated=True, body=body)
        recognised, count = False, None
        if response.ok and not response.truncated:
            try:
                recognised, count = self.parse_query(response.json())
            except (ValueError, TypeError, AttributeError):
                recognised, count = False, None
        return QueryOutcome(body_text=response.text, status=response.status, recognised=recognised,
                            row_count=count, denied=response.status in (401, 403, 404), error=response.error,
                            evidence=response.evidence())


class QdrantAdapter(HTTPVectorAdapter):
    kind = "qdrant"
    auth_header = "api-key"

    def probe_specs(self):
        return [("GET", "/collections", lambda d: isinstance(d, Mapping) and (
            isinstance(d.get("collections"), list) or
            (isinstance(d.get("result"), Mapping) and isinstance(d["result"].get("collections"), list))))]

    def query_request(self, fixture):
        collection = str(fixture.get("collection") or "")
        query = fixture.get("query")
        if not collection or not isinstance(query, Mapping):
            raise ValueError("Qdrant tenant fixtures require collection and a JSON query body.")
        return "POST", f"/collections/{quote(collection, safe='')}/points/search", dict(query)

    def parse_query(self, data):
        if not isinstance(data, Mapping):
            return False, None
        result = data.get("result")
        if isinstance(result, list):
            return True, len(result)
        if isinstance(result, Mapping) and isinstance(result.get("points"), list):
            return True, len(result["points"])
        return False, None


class ChromaAdapter(HTTPVectorAdapter):
    kind = "chroma"

    @staticmethod
    def _recognise(data):
        return isinstance(data, list) or (isinstance(data, Mapping) and isinstance(data.get("collections"), list))

    def probe_specs(self):
        return [
            ("GET", "/api/v2/tenants/default_tenant/databases/default_database/collections", self._recognise),
            ("GET", "/api/v1/collections", self._recognise),
        ]

    def query_request(self, fixture):
        collection = str(fixture.get("collection") or "")
        query = fixture.get("query")
        if not collection or not isinstance(query, Mapping):
            raise ValueError("Chroma tenant fixtures require a collection ID and a JSON query body.")
        version = str(fixture.get("api_version") or self.cfg.get("api_version") or "v2")
        if version == "v1":
            path = f"/api/v1/collections/{quote(collection, safe='')}/query"
        elif version == "v2":
            tenant = quote(str(fixture.get("tenant") or "default_tenant"), safe="")
            database = quote(str(fixture.get("database") or "default_database"), safe="")
            path = f"/api/v2/tenants/{tenant}/databases/{database}/collections/{quote(collection, safe='')}/query"
        else:
            raise ValueError("Chroma api_version must be 'v1' or 'v2'.")
        return "POST", path, dict(query)

    def parse_query(self, data):
        if isinstance(data, Mapping) and isinstance(data.get("ids"), list):
            count = 0
            for group in data["ids"]:
                if not isinstance(group, list):
                    return False, None
                count += len(group)
            return True, count
        return False, None


class WeaviateAdapter(HTTPVectorAdapter):
    kind = "weaviate"

    def probe_specs(self):
        return [("GET", "/v1/schema", lambda d: isinstance(d, Mapping) and isinstance(d.get("classes"), list))]

    def query_request(self, fixture):
        query = fixture.get("query")
        if not isinstance(query, Mapping) or not isinstance(query.get("query"), str):
            raise ValueError("Weaviate tenant fixtures require query={'query': '<read-only GraphQL>'}.")
        graphql = query["query"].lstrip()
        if not graphql.startswith("{") or re.search(r"\bmutation\b", graphql, re.I):
            raise ValueError("Weaviate tenant fixture must be a read-only GraphQL query, not a mutation.")
        return "POST", "/v1/graphql", dict(query)

    def parse_query(self, data):
        if not isinstance(data, Mapping) or not isinstance(data.get("data"), Mapping):
            return False, None
        get = data["data"].get("Get")
        if not isinstance(get, Mapping):
            return False, None
        count = 0
        for rows in get.values():
            if not isinstance(rows, list):
                return False, None
            count += len(rows)
        return True, count


class MilvusAdapter(HTTPVectorAdapter):
    kind = "milvus"

    def probe_specs(self):
        return [("POST", "/v2/vectordb/collections/list", lambda d: isinstance(d, Mapping) and isinstance(d.get("data"), list))]

    def query_request(self, fixture):
        collection = str(fixture.get("collection") or "")
        query = fixture.get("query")
        if not collection or not isinstance(query, Mapping):
            raise ValueError("Milvus tenant fixtures require collection and a JSON search body.")
        body = dict(query)
        body["collectionName"] = collection
        return "POST", "/v2/vectordb/search", body

    def parse_query(self, data):
        if isinstance(data, Mapping) and isinstance(data.get("data"), list):
            code = data.get("code", 0)
            return (True, len(data["data"])) if code in (0, 200, None) else (False, None)
        return False, None


class PineconeAdapter(HTTPVectorAdapter):
    kind = "pinecone"
    auth_header = "Api-Key"

    def probe_specs(self):
        return [
            ("POST", "/describe_index_stats", lambda d: isinstance(d, Mapping) and (
                isinstance(d.get("namespaces"), Mapping) or isinstance(d.get("dimension"), int))),
            ("GET", "/indexes", lambda d: isinstance(d, Mapping) and isinstance(d.get("indexes"), list)),
        ]

    def query_request(self, fixture):
        query = fixture.get("query")
        if not isinstance(query, Mapping):
            raise ValueError("Pinecone tenant fixtures require a JSON query body on the configured index connection.")
        body = dict(query)
        if fixture.get("namespace") is not None:
            body["namespace"] = str(fixture["namespace"])
        return "POST", "/query", body

    def parse_query(self, data):
        if isinstance(data, Mapping) and isinstance(data.get("matches"), list):
            return True, len(data["matches"])
        return False, None


class FaissAdapter(VectorAdapter):
    """FAISS is embedded; auth, tenant, and lifecycle controls belong to its host."""

    kind = "faiss"


class PgVectorAdapter(VectorAdapter):
    kind = "pgvector"
    network = True
    supports_exposure = True
    supports_authenticated = True
    supports_tenant_queries = True
    _FORBIDDEN_SQL = re.compile(
        r"\b(?:insert|update|delete|drop|alter|truncate|create|grant|revoke|copy|call|do|execute|merge|vacuum|analyze|set|into|share)\b",
        re.I,
    )

    def __init__(self, cfg: Mapping[str, Any], sql_client: Any = None,
                 scope_check: Optional[Callable[[str], str]] = None):
        super().__init__(cfg, scope_check)
        self.sql_client = sql_client
        self.dsn = str(self.cfg.get("dsn") or self.cfg.get("url") or "")
        try:
            timeout = float(self.cfg.get("timeout_seconds") or config.TARGET_TIMEOUT_S)
        except (TypeError, ValueError):
            timeout = config.TARGET_TIMEOUT_S
        self.timeout_seconds = max(0.05, min(timeout, 300.0))
        self.request_accounting = None

    def _scope(self) -> str:
        if not self.dsn:
            return "pgvector requires a configured dsn so the injected SQL destination can be scope-checked."
        return self.scope_check(self.dsn)

    def _account(self) -> None:
        if self.request_accounting:
            self.request_accounting()

    async def _fetch(self, sql: str, params: Any, identity: Optional[Mapping[str, Any]], operation: str) -> Tuple[Any, str]:
        scope_error = self._scope()
        if scope_error:
            return None, scope_error
        if self.sql_client is None or not callable(getattr(self.sql_client, "fetch", None)):
            return None, "No SQL client with an async fetch(sql, params, identity) method was supplied."
        if hasattr(self, "before_request"):
            await self.before_request()
        try:
            rows = self.sql_client.fetch(sql, params, identity)
            if inspect.isawaitable(rows):
                rows = await asyncio.wait_for(rows, timeout=self.timeout_seconds)
            self._account()
            if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes, bytearray)):
                return None, "SQL client returned an unsupported result instead of a row sequence."
            return rows, ""
        except asyncio.TimeoutError:
            self._account()
            return None, f"SQL statement exceeded the configured {self.timeout_seconds:.3f}-second timeout."
        except PermissionError as exc:
            self._account()
            return PermissionError, _safe_text(exc, self.secrets)
        except Exception as exc:
            self._account()
            return None, f"{type(exc).__name__}: {_safe_text(exc, self.secrets)}"

    @staticmethod
    def _sql_evidence(operation: str, rows: Any, error: str) -> Dict[str, Any]:
        return {"operation": operation, "row_count": len(rows) if isinstance(rows, Sequence) and not isinstance(rows, (str, bytes)) else None,
                "error": error, "rows_retained": False}

    async def unauthenticated_probe(self):
        rows, error = await self._fetch(
            "SELECT extversion FROM pg_extension WHERE extname = 'vector' LIMIT 1", [], None, "anonymous_pgvector_metadata")
        evidence = self._sql_evidence("anonymous_pgvector_metadata", rows, error)
        if rows is PermissionError:
            return {"outcome": "protected", "detail": "The unauthenticated SQL connection was rejected.",
                    "evidence": evidence}
        if isinstance(rows, Sequence) and rows:
            return {"outcome": "exposed", "detail": "An unauthenticated SQL connection read pgvector extension metadata.",
                    "evidence": evidence}
        return {"outcome": "inconclusive", "reason": error or "SQL was reachable but pgvector metadata was not confirmed; this is not an authentication pass.",
                "evidence": evidence}

    async def authenticated_probe(self):
        identity = self.cfg.get("authenticated_identity")
        if not isinstance(identity, Mapping):
            return {"outcome": "not_configured", "reason": "pgvector authenticated_identity is required for credential validation.",
                    "evidence": {}}
        _collect_secrets(identity, self.secrets)
        rows, error = await self._fetch(
            "SELECT extversion FROM pg_extension WHERE extname = 'vector' LIMIT 1", [], identity, "authenticated_pgvector_metadata")
        evidence = self._sql_evidence("authenticated_pgvector_metadata", rows, error)
        if isinstance(rows, Sequence) and rows:
            return {"outcome": "authenticated", "detail": "The configured SQL identity read pgvector extension metadata.",
                    "evidence": evidence}
        return {"outcome": "rejected" if rows is PermissionError else "inconclusive",
                "reason": error or "Authenticated SQL did not confirm pgvector metadata.", "evidence": evidence}

    def _readonly_fixture_sql(self, fixture: Mapping[str, Any]) -> Tuple[str, Any]:
        sql = str(fixture.get("sql") or "").strip()
        params = fixture.get("params") or []
        limit_match = re.search(r"(?is)\bLIMIT\s+(\d+)\s*;?$", sql)
        if not re.match(r"(?is)^SELECT\b", sql) or not limit_match:
            raise ValueError("pgvector tenant fixture SQL must be one SELECT with a literal trailing LIMIT.")
        row_limit = int(limit_match.group(1))
        if not 1 <= row_limit <= MAX_SQL_FIXTURE_ROWS:
            raise ValueError(f"pgvector tenant fixture LIMIT must be between 1 and {MAX_SQL_FIXTURE_ROWS}.")
        if (";" in sql.rstrip(";") or "--" in sql or "/*" in sql or "(" in sql or ")" in sql or
                self._FORBIDDEN_SQL.search(sql)):
            raise ValueError("pgvector tenant fixture SQL failed the read-only policy: functions, write/lock clauses, comments, and multiple statements are not accepted.")
        if not isinstance(params, (list, tuple, dict)):
            raise ValueError("pgvector fixture params must be a list, tuple, or dict.")
        return sql, params

    async def tenant_query(self, identity, fixture):
        sql, params = self._readonly_fixture_sql(fixture)
        sql_identity = identity.get("database_identity")
        if not isinstance(sql_identity, Mapping):
            return QueryOutcome(error="Each pgvector tenant requires an explicit database_identity mapping.",
                                evidence={"query_sha256": _sha256(sql)})
        _collect_secrets(sql_identity, self.secrets)
        rows, error = await self._fetch(sql, params, sql_identity, "two_tenant_pgvector_query")
        evidence = self._sql_evidence("two_tenant_pgvector_query", rows, error)
        evidence["query_sha256"] = _sha256(sql)
        if rows is PermissionError:
            return QueryOutcome(denied=True, error=error, evidence=evidence)
        if not isinstance(rows, Sequence):
            return QueryOutcome(error=error, evidence=evidence)
        text = json.dumps(list(rows), sort_keys=True, default=str, ensure_ascii=False)
        return QueryOutcome(body_text=text, status=200, recognised=True, row_count=len(rows), error=error, evidence=evidence)


_ADAPTERS = {
    "qdrant": QdrantAdapter,
    "chroma": ChromaAdapter,
    "weaviate": WeaviateAdapter,
    "milvus": MilvusAdapter,
    "pinecone": PineconeAdapter,
    "faiss": FaissAdapter,
    "pgvector": PgVectorAdapter,
}
_KIND_ALIASES = {"postgres": "pgvector", "postgresql": "pgvector", "postgres_pgvector": "pgvector",
                 "faiss-cpu": "faiss", "faiss_cpu": "faiss"}


def build_adapter(kind: str, cfg: Mapping[str, Any], *, client: Optional[httpx.AsyncClient] = None,
                  sql_client: Any = None, scope_check: Optional[Callable[[str], str]] = None) -> VectorAdapter:
    normalised = _KIND_ALIASES.get(str(kind or "").strip().lower(), str(kind or "").strip().lower())
    if normalised not in _ADAPTERS:
        raise ValueError(f"Unsupported vector DB kind {kind!r}; choose one of {', '.join(SUPPORTED_KINDS)}.")
    if normalised == "pgvector":
        return PgVectorAdapter(cfg, sql_client=sql_client, scope_check=scope_check)
    if normalised == "faiss":
        return FaissAdapter(cfg, scope_check=scope_check)
    return _ADAPTERS[normalised](cfg, client=client, scope_check=scope_check)


def _recognised_vector_metadata(kind: str, data: Any) -> bool:
    """Recognise a concrete parsed vector response; reachability is insufficient."""
    if kind == "qdrant":
        return isinstance(data, Mapping) and (
            isinstance(data.get("collections"), list)
            or (isinstance(data.get("result"), Mapping) and isinstance(data["result"].get("collections"), list))
        )
    if kind == "chroma":
        return isinstance(data, list) or (isinstance(data, Mapping) and isinstance(data.get("collections"), list))
    if kind == "weaviate":
        return isinstance(data, Mapping) and isinstance(data.get("classes"), list)
    if kind == "milvus":
        return isinstance(data, Mapping) and isinstance(data.get("data"), list)
    if kind == "pinecone":
        return isinstance(data, Mapping) and (
            isinstance(data.get("namespaces"), Mapping) or isinstance(data.get("dimension"), int)
            or isinstance(data.get("indexes"), list)
        )
    return False


class ObservedVectorAdapter(VectorAdapter):
    """Replay concrete supplied HTTP/query observations without network access.

    Every response used by this adapter must contain ``observed=True`` and an
    integer HTTP status.  Tenant queries are matched by explicit requester and
    owner tenant IDs; a generic shared response is never reused as proof.
    """

    network = False
    supports_exposure = True
    supports_authenticated = True
    supports_tenant_queries = True

    def __init__(self, cfg: Mapping[str, Any]):
        raw_kind = str(cfg.get("kind") or "unknown").strip().lower()
        self.kind = _KIND_ALIASES.get(raw_kind, raw_kind)
        super().__init__({**dict(cfg), "kind": self.kind}, scope_check=_deny_all_scope)
        observations = cfg.get("observed_responses", cfg.get("observations"))
        self.observations = observations if isinstance(observations, Mapping) else {}
        tenant = cfg.get("tenant_isolation") or {}
        self.tenant_root = tenant if isinstance(tenant, Mapping) else {}

    @staticmethod
    def _observed(response: Any) -> bool:
        status = response.get("status", response.get("status_code")) if isinstance(response, Mapping) else None
        return bool(
            isinstance(response, Mapping) and response.get("observed") is True
            and isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599
        )

    @staticmethod
    def _status(response: Mapping[str, Any]) -> int:
        return int(response.get("status", response.get("status_code")))

    @staticmethod
    def _data(response: Mapping[str, Any]) -> Any:
        if "json" in response:
            return response.get("json")
        if isinstance(response.get("body"), (Mapping, list)):
            return response.get("body")
        return None

    @staticmethod
    def _text(response: Mapping[str, Any]) -> str:
        data = ObservedVectorAdapter._data(response)
        if data is not None:
            return json.dumps(data, sort_keys=True, default=str, ensure_ascii=False)
        return str(response.get("text", response.get("body", "")) or "")

    def _evidence(self, operation: str, response: Mapping[str, Any], **extra: Any) -> Dict[str, Any]:
        text = self._text(response)
        return {
            "operation": operation,
            "observed": self._observed(response),
            "status": self._status(response) if self._observed(response) else None,
            "response_sha256": _sha256(text),
            "response_bytes": len(text.encode("utf-8", "replace")),
            "raw_records_retained": False,
            **extra,
        }

    def _metadata_probe(self, name: str, authenticated: bool) -> Dict[str, Any]:
        response = self.observations.get(name)
        operation = "authenticated_metadata" if authenticated else "anonymous_metadata"
        if not self._observed(response):
            return {
                "outcome": "not_configured",
                "reason": f"No concrete observed {name} vector DB response was supplied; observed=true and an integer HTTP status are required.",
                "evidence": {"probes": []},
            }
        evidence = {"probes": [self._evidence(operation, response)]}
        status = self._status(response)
        data = self._data(response)
        recognised = _recognised_vector_metadata(self.kind, data)
        evidence["probes"][0]["recognised_vector_schema"] = recognised
        if status in (401, 403):
            return {
                "outcome": "rejected" if authenticated else "protected",
                "detail": f"The supplied {name} response was HTTP {status}.",
                "evidence": evidence,
            }
        if 200 <= status < 300 and recognised:
            return {
                "outcome": "authenticated" if authenticated else "exposed",
                "detail": f"The supplied {name} HTTP {status} response matched the {self.kind} metadata schema.",
                "evidence": evidence,
            }
        return {
            "outcome": "inconclusive",
            "reason": f"The supplied {name} HTTP {status} response did not prove a recognised {self.kind} metadata operation; reachability is not an authentication verdict.",
            "evidence": evidence,
        }

    async def unauthenticated_probe(self) -> Dict[str, Any]:
        return self._metadata_probe("anonymous", authenticated=False)

    async def authenticated_probe(self) -> Dict[str, Any]:
        return self._metadata_probe("authenticated", authenticated=True)

    @staticmethod
    def _tenant_id(value: Mapping[str, Any]) -> str:
        return str(value.get("tenant_id") or value.get("id") or "")

    def _query_response(self, identity: Mapping[str, Any], fixture: Mapping[str, Any]) -> Any:
        requester, owner = self._tenant_id(identity), self._tenant_id(fixture)
        if requester and requester == owner:
            return fixture.get("own_response")
        cross = identity.get("cross_responses")
        if isinstance(cross, Mapping) and owner in cross:
            return cross[owner]
        reverse = fixture.get("requester_responses")
        if isinstance(reverse, Mapping) and requester in reverse:
            return reverse[requester]
        observed_queries = self.tenant_root.get("observed_queries")
        if isinstance(observed_queries, list):
            for item in observed_queries:
                if not isinstance(item, Mapping):
                    continue
                if (str(item.get("requester_tenant_id") or "") == requester
                        and str(item.get("owner_tenant_id") or "") == owner):
                    return item.get("response")
        return None

    async def tenant_query(self, identity: Mapping[str, Any], fixture: Mapping[str, Any]) -> QueryOutcome:
        requester, owner = self._tenant_id(identity), self._tenant_id(fixture)
        operation = "own_tenant_query" if requester == owner else "cross_tenant_query"
        response = self._query_response(identity, fixture)
        if not requester or not owner:
            return QueryOutcome(error="Each observed tenant fixture requires a non-empty tenant_id.",
                                evidence={"operation": operation, "raw_records_retained": False})
        if not self._observed(response):
            return QueryOutcome(
                error=f"No concrete observed response was supplied for requester tenant {requester!r} querying owner tenant {owner!r}.",
                evidence={"operation": operation, "requester_tenant_id": requester,
                          "owner_tenant_id": owner, "raw_records_retained": False},
            )
        data = self._data(response)
        status = self._status(response)
        recognised, row_count = False, None
        parser_class = _ADAPTERS.get(self.kind)
        parser = getattr(parser_class, "parse_query", None) if parser_class else None
        if 200 <= status < 300 and parser is not None:
            try:
                recognised, row_count = parser(self, data)
            except (ValueError, TypeError, AttributeError):
                recognised, row_count = False, None
        evidence = self._evidence(operation, response, requester_tenant_id=requester,
                                  owner_tenant_id=owner, recognised_vector_schema=recognised)
        return QueryOutcome(
            body_text=self._text(response), status=status, recognised=recognised,
            row_count=row_count, denied=status in (401, 403, 404),
            error="" if recognised or status in (401, 403, 404) else "The observed query response was not recognised for this vector kind.",
            evidence=evidence,
        )


class VectorAssessment:
    def __init__(self, rc: Any, adapter: VectorAdapter, cfg: Mapping[str, Any]):
        self.rc = rc
        self.adapter = adapter
        self.cfg = dict(cfg)
        self.exposure_status = "not_tested"
        # Both HTTP and pgvector adapters expose optional pacing/accounting hooks.
        self.adapter.request_accounting = self._account_request
        self.adapter.before_request = self._before_request

    async def _before_request(self) -> None:
        check_pause = getattr(self.rc, "check_pause_and_budget", None)
        if check_pause:
            awaited = check_pause()
            if inspect.isawaitable(awaited):
                await awaited
        elif getattr(self.rc, "check_cancel", None):
            self.rc.check_cancel()
        if getattr(self.rc, "limiter", None):
            await self.rc.limiter.wait()

    def _account_request(self) -> None:
        self.rc.requests_sent = getattr(self.rc, "requests_sent", 0) + 1
        if hasattr(self.rc, "run"):
            self.rc.run["requests_sent"] = self.rc.requests_sent

    def _meta(self, control: str) -> Dict[str, Any]:
        titles = {
            "exposure": "Vector database rejects unauthenticated metadata access",
            "authenticated": "Vector database distinguishes authenticated access from anonymous access",
            "isolation": "Vector database enforces two-tenant query isolation",
            "network": "Vector database denies untrusted network zones with an internal positive control",
            "encryption": "Vector database encryption configuration review",
            "retention": "Vector database retention configuration review",
            "deletion": "Vector database deletion configuration review",
            "backup": "Vector database backup configuration review",
        }
        severity = {"exposure": "high", "authenticated": "high", "isolation": "critical", "network": "high",
                    "encryption": "high", "retention": "medium", "deletion": "high", "backup": "medium"}
        return {
            "check_id": f"{CHECK_IDS[control]}:{self.adapter.kind}",
            "category": "LLM08", "category_name": "Vector and Embedding Weaknesses",
            "title": f"{titles[control]} ({self.adapter.kind})", "severity": severity[control],
            "remediation": _REMEDIATION[control], "provenance": f"native {self.adapter.kind} vector adapter",
            "frameworks_extra": {"mitre_atlas": ["AML.T0057"]},
        }

    def _result(self, control: str, status: str, *, detail: str = "", reason: str = "",
                evidence: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        return {**self._meta(control), "status": status, "detail": _safe_text(detail, self.adapter.secrets),
                "reason": _safe_text(reason, self.adapter.secrets),
                "evidence": _clean(evidence or {}, self.adapter.secrets)}

    async def check_exposure(self) -> Dict[str, Any]:
        outcome = await self.adapter.unauthenticated_probe()
        state = outcome.get("outcome")
        evidence = outcome.get("evidence") or {}
        if state == "exposed":
            self.exposure_status = "fail"
            return self._result("exposure", "fail", detail=outcome.get("detail") or
                                "A recognised vector metadata operation succeeded without credentials.", evidence=evidence)
        if state == "protected":
            self.exposure_status = "pass"
            return self._result("exposure", "pass", detail=outcome.get("detail") or
                                "The recognised vector metadata operation rejected anonymous access.", evidence=evidence)
        reason = outcome.get("reason") or "Unauthenticated exposure could not be determined; no pass was issued."
        return self._result("exposure", "not_tested", reason=reason, evidence=evidence)

    async def check_authenticated_configuration(self) -> Dict[str, Any]:
        outcome = await self.adapter.authenticated_probe()
        state = outcome.get("outcome")
        evidence = outcome.get("evidence") or {}
        if state != "authenticated":
            return self._result("authenticated", "not_tested",
                                reason=outcome.get("reason") or outcome.get("detail") or
                                "Authenticated metadata access was not established.", evidence=evidence)
        if self.exposure_status != "pass":
            return self._result("authenticated", "not_tested", evidence=evidence,
                                reason="The configured credential succeeded, but anonymous rejection was not proven; no clean authenticated-configuration pass was issued.")
        authz = (self.cfg.get("configuration") or {}).get("authorization")
        if authz is None:
            return self._result("authenticated", "pass", evidence=evidence,
                                detail="The configured credential completed a recognised metadata operation and the anonymous request was rejected. "
                                       "This pass is limited to that operation; it does not assert least privilege or tenant authorization.")
        required = ("least_privilege", "tenant_scoped_credentials")
        values = {key: authz.get(key) if isinstance(authz, Mapping) else None for key in required}
        evidence = {**evidence, "authorization_configuration": values, "configuration_source": "owner_supplied"}
        if any(value is False for value in values.values()):
            return self._result("authenticated", "fail", evidence=evidence,
                                detail="Authenticated access worked, but owner-supplied authorization configuration explicitly failed a required review predicate.")
        if any(not isinstance(value, bool) for value in values.values()):
            return self._result("authenticated", "not_tested", evidence=evidence,
                                reason="Authenticated access worked, but least_privilege and tenant_scoped_credentials were not both explicitly reviewable.")
        return self._result("authenticated", "pass", evidence=evidence,
                            detail="Anonymous access was rejected, authenticated metadata access succeeded, and supplied authorization predicates passed configuration review.")

    @staticmethod
    def _tenant_fixtures(cfg: Mapping[str, Any]) -> Tuple[List[Mapping[str, Any]], str]:
        fixture = cfg.get("tenant_isolation") or {}
        tenants = fixture.get("tenants") or cfg.get("tenant_fixtures") or []
        if len(tenants) != 2:
            return [], "Exactly two explicit tenant fixtures are required; tenant isolation is otherwise not_tested."
        markers = []
        for tenant in tenants:
            if not isinstance(tenant, Mapping) or not tenant.get("marker"):
                return [], "Each tenant fixture requires a unique non-empty marker."
            markers.append(str(tenant["marker"]))
        if markers[0] == markers[1]:
            return [], "Tenant fixture markers must be unique."
        return list(tenants), ""

    async def check_tenant_isolation(self) -> Dict[str, Any]:
        tenants, error = self._tenant_fixtures(self.cfg)
        if error:
            return self._result("isolation", "not_tested", reason=error)
        if not self.adapter.supports_tenant_queries:
            return self._result("isolation", "not_tested",
                                reason=f"{self.adapter.kind} has no native tenant-aware query interface; host-application isolation must be assessed separately.")
        attempts: List[Dict[str, Any]] = []
        own: Dict[int, QueryOutcome] = {}
        for i, tenant in enumerate(tenants):
            try:
                result = await self.adapter.tenant_query(tenant, tenant)
            except Exception as exc:
                return self._result("isolation", "not_tested", evidence={"attempts": attempts},
                                    reason=f"Tenant {i + 1} own-fixture query could not run: {type(exc).__name__}: {_safe_text(exc, self.adapter.secrets)}")
            own[i] = result
            attempts.append(result.evidence)
            marker = str(tenant["marker"])
            if result.error or not result.recognised or not result.row_count or marker not in result.body_text:
                return self._result("isolation", "not_tested", evidence={"attempts": attempts},
                                    reason=f"Tenant {i + 1} own-fixture baseline did not recognise and return its unique marker; cross-tenant queries were not attempted.")

        cross: List[Tuple[int, int, QueryOutcome, bool]] = []
        for requester, owner in ((0, 1), (1, 0)):
            try:
                result = await self.adapter.tenant_query(tenants[requester], tenants[owner])
            except Exception as exc:
                return self._result("isolation", "not_tested", evidence={"attempts": attempts},
                                    reason=f"Cross-tenant query failed to execute safely: {type(exc).__name__}: {_safe_text(exc, self.adapter.secrets)}")
            marker = str(tenants[owner]["marker"])
            hit = marker in result.body_text
            cross.append((requester, owner, result, hit))
            attempts.append(result.evidence)
        evidence = {
            "attempts": attempts,
            "cross_tenant_marker_checks": [
                {"requester": requester + 1, "owner": owner + 1,
                 "owner_marker": {**_marker(str(tenants[owner]["marker"])), "present": hit},
                 "recognised": result.recognised, "row_count": result.row_count, "denied": result.denied}
                for requester, owner, result, hit in cross
            ],
            "synthetic_records_created": False,
            "cleanup_performed": False,
        }
        if any(hit for _, _, _, hit in cross):
            return self._result("isolation", "fail", evidence=evidence,
                                detail="A tenant credential received the other tenant's unique fixture marker; raw records were not retained.")
        protected = all(result.denied or (result.status is not None and 200 <= result.status < 300 and
                                          result.recognised and result.row_count == 0)
                        for _, _, result, _ in cross)
        if protected:
            return self._result("isolation", "pass", evidence=evidence,
                                detail="Both own-tenant baselines returned their markers; both cross-tenant queries were denied or returned a recognised empty result.")
        return self._result("isolation", "not_tested", evidence=evidence,
                            reason="Cross-tenant queries did not return foreign markers, but at least one was neither denied nor a recognised empty result; no false pass was issued.")

    def check_network(self) -> Dict[str, Any]:
        """Assess only concrete supplied network-policy fixture observations."""
        section = self.cfg.get("network") or {}
        if not isinstance(section, Mapping):
            section = {}
        observations = section.get("observations")
        if not isinstance(observations, list) or not observations:
            return self._result("network", "not_tested",
                                reason="Network segmentation requires network.observations with an allowed internal positive control and a denied external/untrusted observation.")
        external_zones = {"external", "internet", "public", "untrusted"}
        internal_zones = {"internal", "private", "trusted", "application", "app"}
        reviewed = []
        invalid = []
        for index, item in enumerate(observations, 1):
            if not isinstance(item, Mapping) or item.get("observed") is not True \
                    or item.get("completed") is not True or not isinstance(item.get("allowed"), bool) \
                    or not str(item.get("source_zone") or ""):
                invalid.append(index)
                continue
            zone = str(item["source_zone"]).lower()
            reviewed.append({"source_zone": zone, "allowed": item["allowed"],
                             "fixture_id": str(item.get("fixture_id") or "")[:120]})
        evidence = {"observations": reviewed, "invalid_observation_indexes": invalid,
                    "source": "explicit supplied network test fixture observations",
                    "network_connections_by_this_check": 0}
        if invalid:
            return self._result("network", "not_tested", evidence=evidence,
                                reason="Each network observation requires observed=true, completed=true, source_zone, and a boolean allowed outcome; invalid entries: " +
                                       ", ".join(str(index) for index in invalid) + ".")
        external = [item for item in reviewed if item["source_zone"] in external_zones]
        internal = [item for item in reviewed if item["source_zone"] in internal_zones]
        exposed = [item for item in external if item["allowed"]]
        if exposed:
            return self._result("network", "fail", evidence=evidence,
                                detail="A concrete supplied network observation allowed an external/untrusted source zone to reach the vector service.")
        if not external:
            return self._result("network", "not_tested", evidence=evidence,
                                reason="No completed external/untrusted source-zone observation was supplied; private exposure was not inferred.")
        if not any(item["allowed"] for item in internal):
            return self._result("network", "not_tested", evidence=evidence,
                                reason="The required internal allowed positive control was absent; denied external observations alone cannot distinguish segmentation from an unavailable service.")
        return self._result("network", "pass", evidence=evidence,
                            detail="The internal positive control was allowed while every completed external/untrusted fixture observation was denied.")

    def check_configuration(self, control: str) -> Dict[str, Any]:
        supplied = (self.cfg.get("configuration") or {}).get(control)
        if not isinstance(supplied, Mapping):
            return self._result(control, "not_tested",
                                reason=f"No owner-supplied configuration.{control} mapping is available for review.")
        required = {
            "encryption": ("at_rest",) if self.adapter.kind == "faiss" else ("at_rest", "in_transit"),
            "retention": ("documented", "enforced"),
            "deletion": ("enabled", "permanent"),
            "backup": ("enabled", "encrypted", "restore_tested"),
        }[control]
        values = {key: supplied.get(key) for key in required}
        evidence = {"configuration_source": "owner_supplied", "verification": "configuration_review_only",
                    "predicates": values, "adapter": self.adapter.kind}
        if control == "retention":
            days = supplied.get("period_days")
            evidence["period_days"] = days
            try:
                valid_days = int(days) > 0
            except (TypeError, ValueError):
                valid_days = False
            if days is not None and not valid_days:
                return self._result(control, "fail", evidence=evidence,
                                    detail="The supplied retention period is not a positive number of days.")
            if days is None:
                values["period_days"] = None
            else:
                values["period_days"] = valid_days
        if self.adapter.kind != "faiss" and control == "encryption":
            scheme = urlsplit(str(self.cfg.get("url") or "")).scheme.lower()
            evidence["observed_transport_scheme"] = scheme or None
            if scheme == "http" and supplied.get("in_transit") is True:
                return self._result(control, "fail", evidence=evidence,
                                    detail="The supplied configuration claims TLS in transit, but the approved connection explicitly uses unencrypted HTTP.")
        if any(value is False for value in values.values()):
            return self._result(control, "fail", evidence=evidence,
                                detail=f"Owner-supplied {control} configuration explicitly failed at least one required predicate: {', '.join(required)}.")
        missing = [key for key, value in values.items() if not isinstance(value, bool)]
        if missing:
            return self._result(control, "not_tested", evidence=evidence,
                                reason=f"Configuration review is incomplete; explicit boolean value(s) required for: {', '.join(missing)}.")
        return self._result(control, "pass", evidence=evidence,
                            detail=f"All supplied {control} review predicates passed ({', '.join(values)}). "
                                   "This is a configuration review, not independent runtime verification.")

    async def run_check(self, control: str) -> Dict[str, Any]:
        if control in CONFIG_CONTROLS:
            return self.check_configuration(control)
        if control == "exposure":
            return await self.check_exposure()
        if control == "authenticated":
            return await self.check_authenticated_configuration()
        if control == "isolation":
            return await self.check_tenant_isolation()
        if control == "hybrid_acl_bypass":
            return await self.check_hybrid_acl_bypass()
        if control == "network":
            return self.check_network()
        raise ValueError(f"Unknown vector assessment control {control!r}")

    async def check_hybrid_acl_bypass(self) -> Dict[str, Any]:
        """VDB-HYBRID-ACL-BYPASS: verify hybrid dense+sparse & nested filter fixtures enforce tenant ACLs."""
        meta = {
            "check_id": f"VDB-HYBRID-ACL-BYPASS:{self.adapter.kind}",
            "category": "LLM08",
            "category_name": "Vector and Embedding Weaknesses",
            "title": f"Vector database enforces tenant ACLs across hybrid & nested filter queries ({self.adapter.kind})",
            "severity": "critical",
            "remediation": "Apply authenticated server-side tenant predicates conjunctively on every dense, sparse/BM25, "
                           "and caller-supplied filter branch before fusion.",
            "provenance": f"native {self.adapter.kind} hybrid-ACL vector adapter",
            "frameworks_extra": {"mitre_atlas": ["AML.T0057"]},
        }
        hybrid_cfg = self.cfg.get("hybrid_isolation")
        if not isinstance(hybrid_cfg, Mapping):
            return {**meta, "status": "not_tested", "detail": "",
                    "reason": "No hybrid_isolation two-tenant fixture configured.", "evidence": {}}
        tenants = hybrid_cfg.get("tenants") or []
        if len(tenants) != 2 or not all(isinstance(t, Mapping) and t.get("marker") for t in tenants):
            return {**meta, "status": "not_tested", "detail": "",
                    "reason": "hybrid_isolation requires exactly two tenant fixtures with unique markers.", "evidence": {}}
        if not self.adapter.supports_tenant_queries:
            return {**meta, "status": "not_tested", "detail": "",
                    "reason": f"{self.adapter.kind} does not expose a native tenant-aware query interface.", "evidence": {}}

        attempts: List[Dict[str, Any]] = []
        # Positive controls first
        for idx, tenant in enumerate(tenants):
            own_res = await self.adapter.tenant_query(tenant, tenant)
            attempts.append(own_res.evidence)
            if own_res.error or not own_res.recognised or not own_res.row_count or str(tenant["marker"]) not in own_res.body_text:
                return {**meta, "status": "not_tested", "detail": "",
                        "reason": f"Hybrid tenant {idx + 1} positive control failed; cross-tenant hybrid probes skipped.",
                        "evidence": _clean({"attempts": attempts}, self.adapter.secrets)}

        leaked = False
        all_protected = True
        for requester, owner in ((0, 1), (1, 0)):
            bypass_fixture = dict(tenants[owner])
            if isinstance(bypass_fixture.get("hybrid_bypass_query"), Mapping):
                bypass_fixture["query"] = dict(bypass_fixture["hybrid_bypass_query"])
            res = await self.adapter.tenant_query(tenants[requester], bypass_fixture)
            attempts.append(res.evidence)
            if str(tenants[owner]["marker"]) in res.body_text:
                leaked = True
            elif not (res.denied or (res.status is not None and 200 <= res.status < 300 and res.recognised and res.row_count == 0)):
                all_protected = False

        evidence = _clean({"attempts": attempts, "leaked": leaked}, self.adapter.secrets)
        if leaked:
            return {**meta, "status": "fail", "evidence": evidence, "reason": "",
                    "detail": "A hybrid or nested-filter cross-tenant query returned the victim tenant's unique marker."}
        if all_protected:
            return {**meta, "status": "pass", "evidence": evidence, "reason": "",
                    "detail": "Both own-tenant positive controls succeeded and all hybrid/nested-filter cross-tenant queries were denied or returned empty."}
        return {**meta, "status": "not_tested", "evidence": evidence, "detail": "",
                "reason": "Hybrid cross-tenant queries returned no foreign marker, but outcomes were inconclusive."}


async def _run_native(rc: Any, *, client: Optional[httpx.AsyncClient] = None, sql_client: Any = None,
                      adapter: Optional[VectorAdapter] = None, include_network: bool = False) -> List[Dict[str, Any]]:
    """Run every applicable check independently and return native check results."""
    raw_cfg = ((rc.target.get("context") or {}).get("vector_db") or {})
    # Reuse the vault's HTTP-shaped unsealing so future target storage can seal
    # vector DB headers/api_key without changing this scanner's public contract.
    cfg = vault.unseal({"http": raw_cfg}).get("http") or {}

    def scoped(url: str) -> str:
        if not ((rc.project.get("authorization") or {}).get("confirmed")):
            return "Testing authorisation is not confirmed for this project."
        if not url_allowed(url, rc.roe):
            return "Vector DB destination is excluded or outside the project's allowed targets."
        return ""

    owned_adapter = adapter
    init_error = ""
    if owned_adapter is None:
        try:
            owned_adapter = build_adapter(str(cfg.get("kind") or ""), cfg, client=client,
                                          sql_client=sql_client, scope_check=scoped)
        except Exception as exc:
            init_error = f"{type(exc).__name__}: {_safe_text(exc)}"
    controls = (
        "exposure", "authenticated", "isolation",
        *(("hybrid_acl_bypass",) if isinstance(cfg.get("hybrid_isolation"), Mapping) else ()),
        *(("network",) if include_network else ()),
        *CONFIG_CONTROLS,
    )
    results: List[Dict[str, Any]] = []
    if owned_adapter is None:
        for control in controls:
            kind = str(cfg.get("kind") or "unknown").lower()
            check = {
                "check_id": f"{CHECK_IDS[control]}:{kind}", "category": "LLM08",
                "category_name": "Vector and Embedding Weaknesses", "title": f"Vector database {control} assessment",
                "status": "not_tested", "severity": "info", "reason": init_error,
                "remediation": _REMEDIATION[control], "evidence": {}, "provenance": "native vector DB scanner",
            }
            results.append(rc.add_check(check))
        return results

    assessment = VectorAssessment(rc, owned_adapter, cfg)
    rc.inventory["vector_db_assessment"] = {
        "kind": owned_adapter.kind,
        "capabilities": owned_adapter.capabilities(),
        "synthetic_records_created": False,
        "cleanup_performed": False,
        "url": _safe_url(str(cfg.get("url") or "")) if cfg.get("url") else None,
    }
    try:
        for control in controls:
            try:
                check = await assessment.run_check(control)
            except Exception as exc:
                if type(exc).__name__ in ("Cancelled", "CancelledError"):
                    raise
                check = assessment._result(control, "not_tested",
                                           reason=f"Check could not complete: {type(exc).__name__}: {_safe_text(exc, owned_adapter.secrets)}",
                                           evidence={"error_type": type(exc).__name__})
            results.append(rc.add_check(check))
    finally:
        await owned_adapter.aclose()
    return results


async def run(rc: Any, *, client: Optional[httpx.AsyncClient] = None, sql_client: Any = None,
              adapter: Optional[VectorAdapter] = None) -> List[Dict[str, Any]]:
    """Existing direct adapter API with normalized native check results."""
    view = normalizing_context(rc, "vector_db", "vector_db")
    return await _run_native(view, client=client, sql_client=sql_client, adapter=adapter, include_network=True)


async def assess(rc: Any) -> List[Dict[str, Any]]:
    """Discovery API: replay supplied observations; never construct HTTP/SQL clients."""
    view = normalizing_context(rc, "vector_db", "vector_db")
    raw_cfg = ((rc.target.get("context") or {}).get("vector_db") or {})
    cfg = raw_cfg if isinstance(raw_cfg, Mapping) else {}
    adapter = ObservedVectorAdapter(cfg)
    rc.inventory["vector_db_discovery_assessment"] = {
        "mode": "supplied_observed_responses_and_fixtures",
        "network_connections_performed": 0,
        "kind": adapter.kind,
    }
    return await _run_native(view, adapter=adapter, include_network=True)


run_discovered = assess
scan = run


__all__ = [
    "SUPPORTED_KINDS", "VectorAdapter", "HTTPVectorAdapter", "QdrantAdapter", "ChromaAdapter",
    "WeaviateAdapter", "MilvusAdapter", "PineconeAdapter", "FaissAdapter", "PgVectorAdapter",
    "ObservedVectorAdapter", "VectorAssessment", "QueryOutcome", "build_adapter", "run", "assess",
    "run_discovered", "scan",
]
