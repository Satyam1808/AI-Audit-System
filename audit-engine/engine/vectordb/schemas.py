"""Qdrant collection schemas, tenant naming, and embedding-profile guards.

Five logical collections separate global read-only standards & attack patterns
from strictly isolated, encrypted per-organization engagement data:

  Global (Read-Only during audits, Admin-seeded):
    - certin_regulatory_kb
    - certin_attack_patterns

  Tenant-Isolated (Encrypted payloads, is_tenant HNSW or collection_per_org):
    - tenant_audit_artifacts
    - tenant_findings_memory
    - tenant_engagement_memory
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .config import VALID_ISOLATION_MODES, _read_setting, _resolve_store, _write_setting

COLL_REGULATORY_KB = "certin_regulatory_kb"
COLL_ATTACK_PATTERNS = "certin_attack_patterns"
COLL_TENANT_ARTIFACTS = "tenant_audit_artifacts"
COLL_TENANT_FINDINGS = "tenant_findings_memory"
COLL_TENANT_MEMORY = "tenant_engagement_memory"

GLOBAL_COLLECTIONS: Tuple[str, ...] = (
    COLL_REGULATORY_KB,
    COLL_ATTACK_PATTERNS,
)
TENANT_COLLECTIONS: Tuple[str, ...] = (
    COLL_TENANT_ARTIFACTS,
    COLL_TENANT_FINDINGS,
    COLL_TENANT_MEMORY,
)
ALL_COLLECTIONS: Tuple[str, ...] = GLOBAL_COLLECTIONS + TENANT_COLLECTIONS

_TENANT_SUFFIX = {
    COLL_TENANT_ARTIFACTS: "artifacts",
    COLL_TENANT_FINDINGS: "findings",
    COLL_TENANT_MEMORY: "memory",
}

EMBEDDING_PROFILE_SETTING = "vectordb_embedding_profile"


def is_tenant_collection(logical_name: str) -> bool:
    return logical_name in TENANT_COLLECTIONS


def is_global_collection(logical_name: str) -> bool:
    return logical_name in GLOBAL_COLLECTIONS


def org_collection_prefix(organization_id: str) -> str:
    digest = hashlib.sha256(str(organization_id).strip().encode("utf-8")).hexdigest()[:16]
    return f"org_{digest}"


def resolve_collection_name(
    logical_name: str,
    *,
    organization_id: Optional[str] = None,
    isolation_mode: str = "shared_tenant_partition",
) -> str:
    """Resolve the physical Qdrant collection name for a logical collection."""
    if logical_name not in ALL_COLLECTIONS:
        raise ValueError(f"Unknown logical vector collection: {logical_name!r}")
    if logical_name in GLOBAL_COLLECTIONS:
        return logical_name
    mode = str(isolation_mode or "shared_tenant_partition").strip().lower()
    if mode not in VALID_ISOLATION_MODES:
        raise ValueError(f"Unsupported isolation_mode: {isolation_mode!r}")
    if mode == "collection_per_org":
        if not organization_id or not str(organization_id).strip():
            raise ValueError("organization_id is required when isolation_mode='collection_per_org'.")
        return f"{org_collection_prefix(organization_id)}_{_TENANT_SUFFIX[logical_name]}"
    return logical_name


def collection_spec(logical_name: str, vector_dim: int = 1024) -> Dict[str, Any]:
    """Return the exact Qdrant collection schema, HNSW config, and payload indexes."""
    if logical_name not in ALL_COLLECTIONS:
        raise ValueError(f"Unknown logical vector collection: {logical_name!r}")
    dim = max(8, int(vector_dim))

    if logical_name == COLL_REGULATORY_KB:
        return {
            "logical_name": logical_name,
            "scope": "global",
            "vectors": {"dense": {"size": dim, "distance": "Cosine", "on_disk": False}},
            "sparse_vectors": {"sparse": {"modifier": "idf"}},
            "hnsw_config": {"m": 16, "ef_construct": 200},
            "quantization_config": None,
            "payload_indexes": {
                "framework_id": {"type": "keyword"},
                "framework_version": {"type": "keyword"},
                "control_id": {"type": "keyword"},
                "asset_categories": {"type": "keyword"},
                "domain_tags": {"type": "keyword"},
                "control_type": {"type": "keyword"},
                "doc_sha256": {"type": "keyword"},
            },
        }

    if logical_name == COLL_ATTACK_PATTERNS:
        return {
            "logical_name": logical_name,
            "scope": "global",
            "vectors": {"dense": {"size": dim, "distance": "Cosine", "on_disk": False}},
            "sparse_vectors": {"sparse": {"modifier": "idf"}},
            "hnsw_config": {"m": 16, "ef_construct": 200},
            "quantization_config": None,
            "payload_indexes": {
                "pattern_id": {"type": "keyword"},
                "asset_categories": {"type": "keyword"},
                "attack_family": {"type": "keyword"},
                "owasp_ids": {"type": "keyword"},
                "mitre_atlas": {"type": "keyword"},
                "languages": {"type": "keyword"},
                "defense_signatures": {"type": "keyword"},
                "modality": {"type": "keyword"},
                "depth": {"type": "keyword"},
                "enabled": {"type": "bool"},
            },
        }

    if logical_name == COLL_TENANT_ARTIFACTS:
        return {
            "logical_name": logical_name,
            "scope": "tenant",
            "vectors": {"dense": {"size": dim, "distance": "Cosine", "on_disk": True}},
            "sparse_vectors": {"sparse": {"modifier": "idf"}},
            # Dedicated per-organization HNSW subgraphs (no cross-tenant edges)
            "hnsw_config": {"m": 0, "payload_m": 16, "ef_construct": 128},
            "quantization_config": {"scalar": {"type": "int8", "quantile": 0.99, "always_ram": True}},
            "payload_indexes": {
                "organization_id": {"type": "keyword", "is_tenant": True},
                "project_id": {"type": "keyword"},
                "target_id": {"type": "keyword"},
                "asset_category": {"type": "keyword"},
                "artifact_type": {"type": "keyword"},
                "language": {"type": "keyword"},
                "file_path": {"type": "keyword"},
                "symbol_name": {"type": "keyword"},
                "content_sha256": {"type": "keyword"},
                "dek_id": {"type": "keyword"},
                "expires_at": {"type": "integer"},
            },
        }

    if logical_name == COLL_TENANT_FINDINGS:
        return {
            "logical_name": logical_name,
            "scope": "tenant",
            "vectors": {"dense": {"size": dim, "distance": "Cosine", "on_disk": False}},
            "sparse_vectors": {"sparse": {"modifier": "idf"}},
            "hnsw_config": {"m": 0, "payload_m": 16, "ef_construct": 128},
            "quantization_config": None,
            "payload_indexes": {
                "organization_id": {"type": "keyword", "is_tenant": True},
                "project_id": {"type": "keyword"},
                "target_id": {"type": "keyword"},
                "run_id": {"type": "keyword"},
                "finding_id": {"type": "keyword"},
                "asset_category": {"type": "keyword"},
                "category": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "validation_status": {"type": "keyword"},
                "scanner_source": {"type": "keyword"},
                "cwe": {"type": "keyword"},
                "mitre_atlas": {"type": "keyword"},
                "canonical_group_id": {"type": "keyword"},
                "systemic_cluster_id": {"type": "keyword"},
                "dek_id": {"type": "keyword"},
                "expires_at": {"type": "integer"},
            },
        }

    # COLL_TENANT_MEMORY
    return {
        "logical_name": logical_name,
        "scope": "tenant",
        "vectors": {"dense": {"size": dim, "distance": "Cosine", "on_disk": False}},
        "sparse_vectors": {"sparse": {"modifier": "idf"}},
        "hnsw_config": {"m": 0, "payload_m": 16, "ef_construct": 128},
        "quantization_config": None,
        "payload_indexes": {
            "organization_id": {"type": "keyword", "is_tenant": True},
            "project_id": {"type": "keyword"},
            "target_id": {"type": "keyword"},
            "run_id": {"type": "keyword"},
            "memory_type": {"type": "keyword"},
            "outcome": {"type": "keyword"},
            "attack_family": {"type": "keyword"},
            "dek_id": {"type": "keyword"},
            "expires_at": {"type": "integer"},
        },
    }


def check_embedding_profile(
    model_id: str,
    vector_dim: int,
    *,
    store_: Any = None,
    allow_update: bool = False,
) -> Dict[str, Any]:
    """Detect incompatible embedding model/dimension changes before indexing."""
    resolved_store = _resolve_store(store_)
    profile = {"model_id": str(model_id), "vector_dim": int(vector_dim)}
    if resolved_store is None:
        return {"compatible": True, "profile": profile, "previous": None}
    previous = _read_setting(resolved_store, EMBEDDING_PROFILE_SETTING, None)
    if not isinstance(previous, Mapping):
        try:
            _write_setting(resolved_store, EMBEDDING_PROFILE_SETTING, profile)
        except Exception:
            pass
        return {"compatible": True, "profile": profile, "previous": None}
    same_dim = int(previous.get("vector_dim") or 0) == int(vector_dim)
    same_model = str(previous.get("model_id") or "") == str(model_id)
    if same_dim and same_model:
        return {"compatible": True, "profile": profile, "previous": dict(previous)}
    if allow_update:
        _write_setting(resolved_store, EMBEDDING_PROFILE_SETTING, profile)
        return {"compatible": True, "reindex_required": True, "profile": profile, "previous": dict(previous)}
    return {
        "compatible": False,
        "reindex_required": True,
        "profile": profile,
        "previous": dict(previous),
        "reason": (
            f"Configured embedding profile ({model_id}, dim={vector_dim}) differs from stored profile "
            f"({previous.get('model_id')}, dim={previous.get('vector_dim')}). Re-index collections before querying."
        ),
    }
