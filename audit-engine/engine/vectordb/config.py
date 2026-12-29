"""Runtime configuration for the Vector Database & Semantic Chunking subsystem.

Settings are layered cleanly:
  1. Environment variable defaults (CPU-first, air-gap safe, zero GPU required).
  2. Live overrides persisted in MongoDB ``settings`` under ``vectordb_config``
     so Frontend UI changes (embedding backend, isolation mode, reranker,
     retention) take effect immediately without restarting the audit engine.

This module never imports ``engine.store`` at module-import time so standalone
tests and offline tooling can use it without an active MongoDB connection.
"""

from __future__ import annotations

import os
import sys
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Mapping, Optional

VALID_EMBEDDER_BACKENDS = frozenset(("fastembed", "gateway", "tei", "local_fallback"))
VALID_ISOLATION_MODES = frozenset(("shared_tenant_partition", "collection_per_org"))

SETTINGS_KEY = "vectordb_config"
ORG_OVERRIDES_KEY = "vectordb_org_isolation_overrides"


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


@dataclass
class VectorDBSettings:
    """Resolved Vector DB runtime settings (CPU-first defaults)."""

    enabled: bool = field(default_factory=lambda: _env_bool("AUDIT_VDB_ENABLED", True))
    qdrant_url: str = field(default_factory=lambda: os.getenv("QDRANT_URL", "http://127.0.0.1:6333").strip().rstrip("/"))
    qdrant_grpc_port: int = field(default_factory=lambda: _env_int("QDRANT_GRPC_PORT", 6334))
    qdrant_api_key: str = field(default_factory=lambda: os.getenv("QDRANT_API_KEY", "").strip())
    qdrant_ro_api_key: str = field(default_factory=lambda: os.getenv("QDRANT_RO_API_KEY", "").strip())
    qdrant_timeout_s: float = field(default_factory=lambda: _env_float("QDRANT_TIMEOUT_SECONDS", 10.0))

    # CPU-first embedding defaults: fastembed (ONNX CPU) | gateway (Frontend provider) | tei | local_fallback
    embedder_backend: str = field(default_factory=lambda: os.getenv("EMBEDDER_BACKEND", "fastembed").strip().lower())
    embedder_model: str = field(default_factory=lambda: os.getenv("EMBEDDER_MODEL", "BAAI/bge-m3").strip())
    embedder_url: str = field(default_factory=lambda: os.getenv("EMBEDDER_URL", "http://127.0.0.1:8081").strip().rstrip("/"))
    embedding_provider_id: str = field(default_factory=lambda: os.getenv("EMBEDDING_PROVIDER_ID", "").strip())
    embedding_dim: int = field(default_factory=lambda: _env_int("EMBEDDING_DIM", 0))  # 0 = auto-detect
    models_dir: str = field(default_factory=lambda: os.getenv("AUDIT_MODELS_DIR", "").strip())

    # Optional reranker (ONNX CPU / TEI / lexical fallback)
    reranker_enabled: bool = field(default_factory=lambda: _env_bool("RERANKER_ENABLED", True))
    reranker_model: str = field(default_factory=lambda: os.getenv("RERANKER_MODEL", "BAAI/bge-reranker-v2-m3").strip())
    reranker_url: str = field(default_factory=lambda: os.getenv("RERANKER_URL", "http://127.0.0.1:8082").strip().rstrip("/"))

    # Strict multi-tenant isolation & encryption
    isolation_mode: str = field(
        default_factory=lambda: os.getenv("AUDIT_VDB_ISOLATION_MODE", "shared_tenant_partition").strip().lower()
    )
    encrypt_payloads: bool = field(default_factory=lambda: _env_bool("AUDIT_VDB_ENCRYPT_PAYLOADS", True))
    default_retention_days: int = field(default_factory=lambda: _env_int("AUDIT_VDB_DEFAULT_RETENTION_DAYS", 90))

    # Retrieval & chunking tuning
    chunk_size: int = field(default_factory=lambda: _env_int("AUDIT_VDB_CHUNK_SIZE", 1000))
    chunk_overlap: int = field(default_factory=lambda: _env_int("AUDIT_VDB_CHUNK_OVERLAP", 150))
    default_top_k: int = field(default_factory=lambda: _env_int("AUDIT_VDB_TOP_K", 8))
    rrf_prefetch_limit: int = field(default_factory=lambda: _env_int("AUDIT_VDB_RRF_PREFETCH", 40))
    max_tool_response_chars: int = field(default_factory=lambda: _env_int("AUDIT_VDB_MAX_TOOL_CHARS", 24000))
    allow_memory_fallback: bool = field(default_factory=lambda: _env_bool("AUDIT_VDB_ALLOW_MEMORY_FALLBACK", True))

    def __post_init__(self) -> None:
        if self.embedder_backend not in VALID_EMBEDDER_BACKENDS:
            self.embedder_backend = "fastembed"
        if self.isolation_mode not in VALID_ISOLATION_MODES:
            self.isolation_mode = "shared_tenant_partition"
        self.chunk_size = max(128, min(int(self.chunk_size), 8192))
        self.chunk_overlap = max(0, min(int(self.chunk_overlap), min(1024, self.chunk_size - 1)))
        self.default_top_k = max(1, min(int(self.default_top_k), 50))
        self.rrf_prefetch_limit = max(self.default_top_k, min(int(self.rrf_prefetch_limit), 200))
        self.default_retention_days = max(1, int(self.default_retention_days))

    def to_public_dict(self) -> Dict[str, Any]:
        """Sanitized settings payload safe to return to the Frontend UI."""
        data = asdict(self)
        data["qdrant_api_key_configured"] = bool(self.qdrant_api_key)
        data["qdrant_ro_api_key_configured"] = bool(self.qdrant_ro_api_key)
        data.pop("qdrant_api_key", None)
        data.pop("qdrant_ro_api_key", None)
        data["valid_embedder_backends"] = sorted(VALID_EMBEDDER_BACKENDS)
        data["valid_isolation_modes"] = sorted(VALID_ISOLATION_MODES)
        return data


def _resolve_store(store_: Any = None) -> Any:
    if store_ is not None:
        return store_
    store_mod = sys.modules.get("engine.store")
    if store_mod is not None:
        return getattr(store_mod, "store", None)
    return None


def _read_setting(store_: Any, key: str, default: Any = None) -> Any:
    if store_ is None:
        return default
    getter = getattr(store_, "get_setting", None)
    if callable(getter):
        try:
            return getter(key, default)
        except Exception:
            return default
    get_doc = getattr(store_, "get", None)
    if callable(get_doc):
        try:
            doc = get_doc("settings", key)
            return doc.get("value", default) if isinstance(doc, Mapping) else default
        except Exception:
            return default
    return default


def _write_setting(store_: Any, key: str, value: Any) -> None:
    if store_ is None:
        raise RuntimeError("No store is available to persist Vector DB settings.")
    setter = getattr(store_, "set_setting", None)
    if callable(setter):
        setter(key, value)
        return
    store_.insert("settings", {"id": key, "value": value})


def get_settings(store_: Any = None) -> VectorDBSettings:
    """Load effective Vector DB settings (env defaults + MongoDB runtime overrides)."""
    base = VectorDBSettings()
    resolved_store = _resolve_store(store_)
    stored = _read_setting(resolved_store, SETTINGS_KEY, None)
    if not isinstance(stored, Mapping):
        return base
    merged = asdict(base)
    allowed_fields = set(merged.keys()) - {"qdrant_api_key", "qdrant_ro_api_key"}
    for key, val in stored.items():
        if key in allowed_fields and val is not None:
            merged[key] = val
    return VectorDBSettings(**merged)


def save_settings(patch: Mapping[str, Any], store_: Any = None) -> VectorDBSettings:
    """Validate and persist Frontend-configurable Vector DB settings."""
    if not isinstance(patch, Mapping):
        raise ValueError("Settings patch must be a mapping.")
    if "embedder_backend" in patch and str(patch["embedder_backend"]).strip().lower() not in VALID_EMBEDDER_BACKENDS:
        raise ValueError(f"Unsupported embedder_backend; expected one of {sorted(VALID_EMBEDDER_BACKENDS)}.")
    if "isolation_mode" in patch and str(patch["isolation_mode"]).strip().lower() not in VALID_ISOLATION_MODES:
        raise ValueError(f"Unsupported isolation_mode; expected one of {sorted(VALID_ISOLATION_MODES)}.")

    resolved_store = _resolve_store(store_)
    current = _read_setting(resolved_store, SETTINGS_KEY, {})
    updated = dict(current) if isinstance(current, Mapping) else {}
    mutable_fields = set(asdict(VectorDBSettings()).keys()) - {"qdrant_api_key", "qdrant_ro_api_key"}
    for key, val in patch.items():
        if key in mutable_fields and val is not None:
            updated[key] = val
    _write_setting(resolved_store, SETTINGS_KEY, updated)
    return get_settings(resolved_store)


def get_project_isolation_mode(
    organization_id: str,
    project_id: Optional[str] = None,
    *,
    store_: Any = None,
) -> str:
    """Resolve effective isolation mode for an organization/engagement.

    Supports per-engagement ``collection_per_org`` toggle set on the project
    document or in ``settings[vectordb_org_isolation_overrides]``.
    """
    resolved_store = _resolve_store(store_)
    if resolved_store is not None and project_id:
        try:
            proj = resolved_store.get("projects", project_id)
            if isinstance(proj, Mapping):
                mode = str(proj.get("vectordb_isolation_mode") or "").strip().lower()
                if mode in VALID_ISOLATION_MODES:
                    return mode
        except Exception:
            pass
    overrides = _read_setting(resolved_store, ORG_OVERRIDES_KEY, {})
    if isinstance(overrides, Mapping):
        for lookup in (f"{organization_id}:{project_id}" if project_id else "", organization_id):
            if lookup and str(overrides.get(lookup) or "").strip().lower() in VALID_ISOLATION_MODES:
                return str(overrides[lookup]).strip().lower()
    return get_settings(resolved_store).isolation_mode


def set_project_isolation_mode(
    organization_id: str,
    isolation_mode: str,
    *,
    project_id: Optional[str] = None,
    store_: Any = None,
) -> str:
    """Persist a per-organization or per-project isolation override."""
    mode = str(isolation_mode or "").strip().lower()
    if mode not in VALID_ISOLATION_MODES:
        raise ValueError(f"Invalid isolation_mode {isolation_mode!r}; choose from {sorted(VALID_ISOLATION_MODES)}.")
    resolved_store = _resolve_store(store_)
    overrides = _read_setting(resolved_store, ORG_OVERRIDES_KEY, {})
    updated = dict(overrides) if isinstance(overrides, Mapping) else {}
    key = f"{organization_id}:{project_id}" if project_id else organization_id
    updated[key] = mode
    _write_setting(resolved_store, ORG_OVERRIDES_KEY, updated)
    return mode
