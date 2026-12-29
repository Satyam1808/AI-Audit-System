"""Vector Database & Semantic Chunking subsystem for the AI System Audit Engine.

Provides Qdrant-backed (with automatic in-memory hybrid RRF fallback) semantic
retrieval, AST/document/OpenAPI/model-card chunking, strict multi-tenant
isolation with per-project AES-256-GCM envelope encryption, 5-step verifiable
cryptographic purge, cross-asset finding correlation, and canonical LangGraph
RAG tools.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, Optional

from .client import CrossTenantVectorAccessError, VectorPoint, VectorStoreClient, VectorStoreUnavailableError
from .config import (
    VALID_EMBEDDER_BACKENDS,
    VALID_ISOLATION_MODES,
    VectorDBSettings,
    get_project_isolation_mode,
    get_settings,
    save_settings,
    set_project_isolation_mode,
)
from .correlator import correlate_project_findings
from .crypto import DekNotFoundError, DekShreddedError, KeyManager, PayloadDecryptionError, VectorCryptoError
from .embeddings import EmbeddingProvider, EmbeddingResult, RerankerProvider, SparseVector, cosine_similarity
from .ingest import (
    index_finding,
    ingest_artifact_text,
    ingest_attack_library,
    ingest_attack_methodology_seeds,
    ingest_chunks,
    ingest_directory,
    ingest_regulatory_seeds,
    record_memory,
)
from .langgraph_tools import CANONICAL_TOOL_NAMES, BoundAsyncTool, build_vectordb_tools
from .purge import purge_organization_collections, purge_project_vectors
from .retriever import HybridRetriever, wrap_untrusted_data
from .schemas import (
    ALL_COLLECTIONS,
    COLL_ATTACK_PATTERNS,
    COLL_REGULATORY_KB,
    COLL_TENANT_ARTIFACTS,
    COLL_TENANT_FINDINGS,
    COLL_TENANT_MEMORY,
    GLOBAL_COLLECTIONS,
    TENANT_COLLECTIONS,
    check_embedding_profile,
    collection_spec,
    resolve_collection_name,
)

_lock = threading.RLock()
_default_client: Optional[VectorStoreClient] = None
_default_embedder: Optional[EmbeddingProvider] = None


def get_client(*, store_: Any = None, force_refresh: bool = False) -> VectorStoreClient:
    """Return a lazily initialized process-wide VectorStoreClient."""
    global _default_client
    with _lock:
        if _default_client is None or force_refresh:
            settings = get_settings(store_)
            _default_client = VectorStoreClient(settings=settings, store_=store_)
        return _default_client


def get_embedder(*, store_: Any = None, force_refresh: bool = False) -> EmbeddingProvider:
    """Return a lazily initialized process-wide EmbeddingProvider."""
    global _default_embedder
    with _lock:
        if _default_embedder is None or force_refresh:
            settings = get_settings(store_)
            _default_embedder = EmbeddingProvider(settings=settings)
        return _default_embedder


def health(*, store_: Any = None) -> Dict[str, Any]:
    client = get_client(store_=store_)
    embedder = get_embedder(store_=store_)
    info = client.health()
    info["active_embedder_backend"] = embedder.backend
    info["active_embedder_model"] = embedder.model_id
    info["active_vector_dim"] = embedder.vector_dim
    return info


__all__ = [
    "ALL_COLLECTIONS",
    "BoundAsyncTool",
    "CANONICAL_TOOL_NAMES",
    "COLL_ATTACK_PATTERNS",
    "COLL_REGULATORY_KB",
    "COLL_TENANT_ARTIFACTS",
    "COLL_TENANT_FINDINGS",
    "COLL_TENANT_MEMORY",
    "CrossTenantVectorAccessError",
    "DekNotFoundError",
    "DekShreddedError",
    "EmbeddingProvider",
    "EmbeddingResult",
    "GLOBAL_COLLECTIONS",
    "HybridRetriever",
    "KeyManager",
    "PayloadDecryptionError",
    "RerankerProvider",
    "SparseVector",
    "TENANT_COLLECTIONS",
    "VALID_EMBEDDER_BACKENDS",
    "VALID_ISOLATION_MODES",
    "VectorCryptoError",
    "VectorDBSettings",
    "VectorPoint",
    "VectorStoreClient",
    "VectorStoreUnavailableError",
    "build_vectordb_tools",
    "check_embedding_profile",
    "collection_spec",
    "correlate_project_findings",
    "cosine_similarity",
    "get_client",
    "get_embedder",
    "get_project_isolation_mode",
    "get_settings",
    "health",
    "index_finding",
    "ingest_artifact_text",
    "ingest_attack_library",
    "ingest_chunks",
    "ingest_directory",
    "ingest_regulatory_seeds",
    "purge_organization_collections",
    "purge_project_vectors",
    "record_memory",
    "resolve_collection_name",
    "save_settings",
    "set_project_isolation_mode",
    "wrap_untrusted_data",
]
