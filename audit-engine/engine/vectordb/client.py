"""Tenant-enforced Qdrant client with in-memory hybrid RRF fallback.

Security guarantees:
  1. Every access to ``TENANT_COLLECTIONS`` REQUIRES a validated ``actor`` with
     a non-empty ``organization_id`` (duck-typed to ``engine.access.Actor``).
  2. Caller/LLM-supplied filters containing any foreign ``organization_id`` are
     rejected immediately with :class:`CrossTenantVectorAccessError` (HTTP 403)
     and recorded as a security alert in ``audit_log``.
  3. Server-side ``organization_id`` (and ``project_id`` when provided) filters
     are unconditionally injected as Qdrant ``must`` predicates.
  4. Sensitive tenant payload fields are AES-256-GCM encrypted before write and
     authenticated/decrypted in memory with strict AAD binding on read.
"""

from __future__ import annotations

import copy
import logging
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .config import VectorDBSettings, get_project_isolation_mode, get_settings
from .crypto import KeyManager
from .embeddings import SparseVector, cosine_similarity
from .schemas import (
    ALL_COLLECTIONS,
    GLOBAL_COLLECTIONS,
    TENANT_COLLECTIONS,
    collection_spec,
    is_global_collection,
    is_tenant_collection,
    resolve_collection_name,
)

logger = logging.getLogger(__name__)


class CrossTenantVectorAccessError(PermissionError):
    """Raised when an actor or filter attempts to read/write another tenant's vectors."""

    status_code = 403
    code = "CROSS_TENANT_VECTOR_ACCESS_DENIED"


class VectorStoreUnavailableError(RuntimeError):
    """Raised when Qdrant is unreachable and memory fallback is explicitly disabled."""


@dataclass
class VectorPoint:
    id: str
    dense: List[float]
    sparse: SparseVector = field(default_factory=lambda: SparseVector([], []))
    payload: Dict[str, Any] = field(default_factory=dict)
    score: float = 0.0


def _sparse_dot(a: SparseVector, b: SparseVector) -> float:
    if not a.indices or not b.indices:
        return 0.0
    b_map = dict(zip(b.indices, b.values))
    return float(sum(val * b_map[idx] for idx, val in zip(a.indices, a.values) if idx in b_map))


def _matches_filter(payload: Mapping[str, Any], must: Mapping[str, Any]) -> bool:
    for key, expected in must.items():
        if expected is None:
            continue
        actual = payload.get(key)
        if isinstance(expected, (list, tuple, set)):
            expected_set = set(expected)
            if not expected_set:
                continue
            if isinstance(actual, (list, tuple, set)):
                if not expected_set.intersection(actual):
                    return False
            elif actual not in expected_set:
                return False
        else:
            if isinstance(actual, (list, tuple, set)):
                if expected not in actual:
                    return False
            elif actual != expected:
                return False
    return True


class _InMemoryVectorBackend:
    """Exact Qdrant-compatible hybrid Dense+Sparse RRF engine for tests & degraded mode."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._collections: Dict[str, Dict[str, Any]] = {}
        self._points: Dict[str, Dict[str, VectorPoint]] = {}
        self._compactions: Dict[str, int] = {}

    def ensure_collection(self, physical_name: str, spec: Mapping[str, Any]) -> None:
        with self._lock:
            if physical_name not in self._collections:
                self._collections[physical_name] = copy.deepcopy(dict(spec))
                self._points[physical_name] = {}

    def list_collections(self) -> List[str]:
        with self._lock:
            return sorted(self._collections.keys())

    def upsert(self, physical_name: str, points: Sequence[VectorPoint]) -> int:
        with self._lock:
            bucket = self._points.setdefault(physical_name, {})
            for pt in points:
                bucket[str(pt.id)] = VectorPoint(
                    id=str(pt.id),
                    dense=list(pt.dense),
                    sparse=SparseVector(list(pt.sparse.indices), list(pt.sparse.values)),
                    payload=copy.deepcopy(pt.payload),
                )
            return len(points)

    def hybrid_search(
        self,
        physical_name: str,
        dense: Sequence[float],
        sparse: SparseVector,
        must_filters: Mapping[str, Any],
        prefetch_limit: int = 40,
        top_k: int = 10,
        rrf_k: int = 60,
    ) -> List[VectorPoint]:
        with self._lock:
            bucket = self._points.get(physical_name)
            if not bucket:
                return []
            candidates = [pt for pt in bucket.values() if _matches_filter(pt.payload, must_filters)]

        if not candidates:
            return []

        dense_ranked = sorted(
            ((pt.id, cosine_similarity(dense, pt.dense)) for pt in candidates),
            key=lambda item: (-item[1], item[0]),
        )[:prefetch_limit]

        sparse_ranked = sorted(
            ((pt.id, _sparse_dot(sparse, pt.sparse)) for pt in candidates),
            key=lambda item: (-item[1], item[0]),
        )[:prefetch_limit]

        # Standard Reciprocal Rank Fusion matching Qdrant Fusion.RRF
        rrf_scores: Dict[str, float] = {}
        for rank, (pid, score) in enumerate(dense_ranked, start=1):
            if score > 0.0:
                rrf_scores[pid] = rrf_scores.get(pid, 0.0) + 1.0 / (rrf_k + rank)
        for rank, (pid, score) in enumerate(sparse_ranked, start=1):
            if score > 0.0:
                rrf_scores[pid] = rrf_scores.get(pid, 0.0) + 1.0 / (rrf_k + rank)

        if not rrf_scores:
            # Return top dense candidates even if cosine <= 0 so callers see deterministic scores
            for rank, (pid, _) in enumerate(dense_ranked[:top_k], start=1):
                rrf_scores[pid] = 1.0 / (rrf_k + rank)

        by_id = {pt.id: pt for pt in candidates}
        ordered = sorted(rrf_scores.items(), key=lambda item: (-item[1], item[0]))[:top_k]
        out: List[VectorPoint] = []
        for pid, score in ordered:
            pt = by_id[pid]
            out.append(VectorPoint(
                id=pt.id, dense=list(pt.dense), sparse=pt.sparse,
                payload=copy.deepcopy(pt.payload), score=round(float(score), 6),
            ))
        return out

    def scroll(
        self,
        physical_name: str,
        must_filters: Mapping[str, Any],
        limit: int = 500,
    ) -> List[VectorPoint]:
        with self._lock:
            bucket = self._points.get(physical_name)
            if not bucket:
                return []
            matched = [
                VectorPoint(id=pt.id, dense=list(pt.dense), sparse=pt.sparse, payload=copy.deepcopy(pt.payload))
                for pt in bucket.values()
                if _matches_filter(pt.payload, must_filters)
            ]
        return matched[:limit]

    def delete(self, physical_name: str, must_filters: Mapping[str, Any]) -> int:
        with self._lock:
            bucket = self._points.get(physical_name)
            if not bucket:
                return 0
            to_delete = [pid for pid, pt in bucket.items() if _matches_filter(pt.payload, must_filters)]
            for pid in to_delete:
                del bucket[pid]
            return len(to_delete)

    def count(self, physical_name: str, must_filters: Mapping[str, Any]) -> int:
        with self._lock:
            bucket = self._points.get(physical_name)
            if not bucket:
                return 0
            return sum(1 for pt in bucket.values() if _matches_filter(pt.payload, must_filters))

    def compact(self, physical_name: str) -> bool:
        with self._lock:
            if physical_name not in self._collections:
                return False
            self._compactions[physical_name] = self._compactions.get(physical_name, 0) + 1
            return True

    def drop_collection(self, physical_name: str) -> bool:
        with self._lock:
            existed = physical_name in self._collections or physical_name in self._points
            self._collections.pop(physical_name, None)
            self._points.pop(physical_name, None)
            return existed


class VectorStoreClient:
    """Tenant-safe vector client wrapping Qdrant with automatic in-memory fallback."""

    def __init__(
        self,
        settings: Optional[VectorDBSettings] = None,
        *,
        store_: Any = None,
        key_manager: Optional[KeyManager] = None,
        force_memory: bool = False,
        vector_dim: int = 1024,
    ) -> None:
        self.settings = settings or get_settings(store_)
        self._store = store_
        self._vector_dim = vector_dim
        self.key_manager = key_manager or KeyManager(store_=store_, allow_ephemeral_memory=(store_ is None))
        self._qdrant = None
        self._memory = _InMemoryVectorBackend()
        self._backend_mode = "memory_fallback"
        self._ensured: set = set()

        if not force_memory and self.settings.enabled:
            self._try_connect_qdrant()

    def _try_connect_qdrant(self) -> None:
        try:
            from qdrant_client import QdrantClient
            client = QdrantClient(
                url=self.settings.qdrant_url,
                api_key=self.settings.qdrant_api_key or None,
                timeout=self.settings.qdrant_timeout_s,
            )
            client.get_collections()
            self._qdrant = client
            self._backend_mode = "qdrant"
        except Exception as exc:
            if not self.settings.allow_memory_fallback:
                raise VectorStoreUnavailableError(f"Qdrant at {self.settings.qdrant_url} is unavailable: {exc}") from exc
            logger.info("Qdrant unavailable (%s); using in-memory hybrid RRF backend.", type(exc).__name__)
            self._qdrant = None
            self._backend_mode = "memory_fallback"

    @property
    def backend_mode(self) -> str:
        return self._backend_mode

    def _audit_security_alert(
        self,
        actor: Any,
        action: str,
        detail: Dict[str, Any],
        project_id: Optional[str] = None,
    ) -> None:
        if self._store is None:
            return
        try:
            self._store.insert("audit_log", {
                "id": f"log_{uuid.uuid4().hex[:12]}",
                "project_id": project_id,
                "run_id": None,
                "organization_id": getattr(actor, "organization_id", None),
                "actor": getattr(actor, "sub", None) or "unknown",
                "actor_type": "security_guard",
                "action": action,
                "object_type": "vectordb",
                "object_id": str(detail.get("collection") or ""),
                "detail": detail,
                "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            })
        except Exception:
            pass

    def _require_actor_org(self, actor: Any) -> str:
        org_id = getattr(actor, "organization_id", None) if actor is not None else None
        if not isinstance(org_id, str) or not org_id.strip():
            raise CrossTenantVectorAccessError("A valid authenticated Actor with organization_id is required.")
        return org_id.strip()

    def _enforce_tenant_filter(
        self,
        logical_name: str,
        actor: Any,
        *,
        project_id: Optional[str] = None,
        target_id: Optional[str] = None,
        extra_filters: Optional[Mapping[str, Any]] = None,
        action: str = "search",
    ) -> Dict[str, Any]:
        filters = dict(extra_filters or {})
        if is_global_collection(logical_name):
            return filters

        org_id = self._require_actor_org(actor)
        # Reject any explicit cross-tenant attempt loudly instead of silently returning empty.
        for alias in ("organization_id", "organizationId", "org_id"):
            supplied = filters.pop(alias, None)
            if supplied is not None and str(supplied).strip() != org_id:
                self._audit_security_alert(
                    actor,
                    "cross_tenant_vector_access_denied",
                    {
                        "collection": logical_name,
                        "action": action,
                        "actor_org": org_id,
                        "requested_org": str(supplied),
                    },
                    project_id=project_id,
                )
                raise CrossTenantVectorAccessError(
                    f"Cross-tenant vector {action} denied for collection '{logical_name}'."
                )

        filters["organization_id"] = org_id
        if project_id:
            supplied_proj = filters.get("project_id")
            if supplied_proj is not None and str(supplied_proj) != str(project_id):
                self._audit_security_alert(
                    actor,
                    "cross_project_vector_access_denied",
                    {"collection": logical_name, "action": action, "project_id": project_id, "requested": supplied_proj},
                    project_id=project_id,
                )
                raise CrossTenantVectorAccessError("Cross-project vector filter mismatch denied.")
            filters["project_id"] = str(project_id)
        if target_id:
            filters["target_id"] = str(target_id)
        return filters

    def _physical_name(
        self,
        logical_name: str,
        *,
        organization_id: Optional[str] = None,
        project_id: Optional[str] = None,
        isolation_mode: Optional[str] = None,
    ) -> str:
        if is_global_collection(logical_name):
            return logical_name
        mode = isolation_mode or (
            get_project_isolation_mode(organization_id, project_id, store_=self._store)
            if organization_id else self.settings.isolation_mode
        )
        return resolve_collection_name(logical_name, organization_id=organization_id, isolation_mode=mode)

    def ensure_collection(
        self,
        logical_name: str,
        *,
        vector_dim: Optional[int] = None,
        organization_id: Optional[str] = None,
        project_id: Optional[str] = None,
        isolation_mode: Optional[str] = None,
    ) -> str:
        dim = vector_dim or self._vector_dim
        physical = self._physical_name(
            logical_name, organization_id=organization_id, project_id=project_id, isolation_mode=isolation_mode,
        )
        cache_key = (physical, dim)
        if cache_key in self._ensured:
            return physical
        spec = collection_spec(logical_name, vector_dim=dim)
        if self._qdrant is not None:
            self._ensure_qdrant_collection(physical, spec)
        else:
            self._memory.ensure_collection(physical, spec)
        self._ensured.add(cache_key)
        return physical

    def _ensure_qdrant_collection(self, physical: str, spec: Mapping[str, Any]) -> None:
        from qdrant_client import models
        existing = {c.name for c in self._qdrant.get_collections().collections}
        if physical not in existing:
            dense_cfg = spec["vectors"]["dense"]
            hnsw_raw = spec["hnsw_config"]
            quant_cfg = None
            if spec.get("quantization_config") and "scalar" in spec["quantization_config"]:
                sc = spec["quantization_config"]["scalar"]
                quant_cfg = models.ScalarQuantization(
                    scalar=models.ScalarQuantizationConfig(
                        type=models.ScalarType.INT8,
                        quantile=float(sc.get("quantile", 0.99)),
                        always_ram=bool(sc.get("always_ram", True)),
                    )
                )
            self._qdrant.create_collection(
                collection_name=physical,
                vectors_config={
                    "dense": models.VectorParams(
                        size=int(dense_cfg["size"]),
                        distance=models.Distance.COSINE,
                        on_disk=bool(dense_cfg.get("on_disk", False)),
                    )
                },
                sparse_vectors_config={
                    "sparse": models.SparseVectorParams(modifier=models.Modifier.IDF)
                },
                hnsw_config=models.HnswConfigDiff(
                    m=int(hnsw_raw.get("m", 16)),
                    payload_m=int(hnsw_raw["payload_m"]) if "payload_m" in hnsw_raw else None,
                    ef_construct=int(hnsw_raw.get("ef_construct", 128)),
                ),
                quantization_config=quant_cfg,
            )
            for field_name, idx_spec in (spec.get("payload_indexes") or {}).items():
                idx_type = idx_spec.get("type", "keyword")
                if idx_type == "keyword":
                    schema: Any = models.KeywordIndexParams(
                        type=models.KeywordIndexType.KEYWORD,
                        is_tenant=bool(idx_spec.get("is_tenant", False)),
                    )
                elif idx_type == "integer":
                    schema = models.PayloadSchemaType.INTEGER
                elif idx_type == "bool":
                    schema = models.PayloadSchemaType.BOOL
                else:
                    schema = models.PayloadSchemaType.KEYWORD
                self._qdrant.create_payload_index(
                    collection_name=physical, field_name=field_name, field_schema=schema,
                )

    def _build_qdrant_filter(self, must_filters: Mapping[str, Any]) -> Any:
        from qdrant_client import models
        conditions = []
        for key, value in must_filters.items():
            if value is None:
                continue
            if isinstance(value, (list, tuple, set)):
                vals = list(value)
                if not vals:
                    continue
                conditions.append(models.FieldCondition(key=key, match=models.MatchAny(any=vals)))
            else:
                conditions.append(models.FieldCondition(key=key, match=models.MatchValue(value=value)))
        return models.Filter(must=conditions) if conditions else None

    def upsert_points(
        self,
        logical_name: str,
        points: Sequence[VectorPoint],
        *,
        actor: Any = None,
        project_id: Optional[str] = None,
        target_id: str = "",
        encrypt_fields: Sequence[str] = (),
        isolation_mode: Optional[str] = None,
    ) -> int:
        if not points:
            return 0
        dim = len(points[0].dense) if points[0].dense else self._vector_dim
        self._vector_dim = dim
        org_id: Optional[str] = None

        if is_tenant_collection(logical_name):
            org_id = self._require_actor_org(actor)
            if not project_id:
                raise CrossTenantVectorAccessError("project_id is required when writing to a tenant collection.")
        elif actor is not None and getattr(actor, "role", "admin") != "admin":
            raise CrossTenantVectorAccessError("Only admin actors may write to global knowledge collections.")

        physical = self.ensure_collection(
            logical_name, vector_dim=dim, organization_id=org_id, project_id=project_id, isolation_mode=isolation_mode,
        )

        prepared: List[VectorPoint] = []
        for pt in points:
            payload = dict(pt.payload)
            if is_tenant_collection(logical_name):
                # Reject any embedded foreign org inside the point payload
                if payload.get("organization_id") and payload["organization_id"] != org_id:
                    self._audit_security_alert(
                        actor,
                        "cross_tenant_vector_write_denied",
                        {"collection": logical_name, "actor_org": org_id, "payload_org": payload["organization_id"]},
                        project_id=project_id,
                    )
                    raise CrossTenantVectorAccessError("Refusing to upsert vector point tagged with another organization.")
                payload["organization_id"] = org_id
                payload["project_id"] = str(project_id)
                eff_target = str(payload.get("target_id") or target_id or "")
                payload["target_id"] = eff_target
                if self.settings.encrypt_payloads and encrypt_fields:
                    payload = self.key_manager.encrypt_payload_fields(
                        payload,
                        encrypt_fields,
                        organization_id=org_id,
                        project_id=str(project_id),
                        target_id=eff_target,
                        point_id=str(pt.id),
                    )
            prepared.append(VectorPoint(id=str(pt.id), dense=list(pt.dense), sparse=pt.sparse, payload=payload))

        if self._qdrant is not None:
            from qdrant_client import models
            qpoints = [
                models.PointStruct(
                    id=pt.id,
                    vector={
                        "dense": pt.dense,
                        "sparse": models.SparseVector(indices=pt.sparse.indices, values=pt.sparse.values),
                    },
                    payload=pt.payload,
                )
                for pt in prepared
            ]
            self._qdrant.upsert(collection_name=physical, points=qpoints, wait=True)
            return len(qpoints)

        return self._memory.upsert(physical, prepared)

    def hybrid_search(
        self,
        logical_name: str,
        dense: Sequence[float],
        sparse: SparseVector,
        *,
        actor: Any = None,
        project_id: Optional[str] = None,
        target_id: Optional[str] = None,
        extra_filters: Optional[Mapping[str, Any]] = None,
        prefetch_limit: Optional[int] = None,
        top_k: Optional[int] = None,
        decrypt_fields: Sequence[str] = (),
        isolation_mode: Optional[str] = None,
    ) -> List[VectorPoint]:
        must = self._enforce_tenant_filter(
            logical_name, actor, project_id=project_id, target_id=target_id, extra_filters=extra_filters, action="search",
        )
        org_id = must.get("organization_id") if is_tenant_collection(logical_name) else None
        physical = self._physical_name(
            logical_name, organization_id=org_id, project_id=project_id, isolation_mode=isolation_mode,
        )
        k = top_k or self.settings.default_top_k
        prefetch = max(k, prefetch_limit or self.settings.rrf_prefetch_limit)

        if self._qdrant is not None:
            from qdrant_client import models
            existing = {c.name for c in self._qdrant.get_collections().collections}
            if physical not in existing:
                return []
            qfilter = self._build_qdrant_filter(must)
            prefetches = [
                models.Prefetch(query=list(dense), using="dense", limit=prefetch, filter=qfilter),
            ]
            if sparse.indices:
                prefetches.append(
                    models.Prefetch(
                        query=models.SparseVector(indices=sparse.indices, values=sparse.values),
                        using="sparse",
                        limit=prefetch,
                        filter=qfilter,
                    )
                )
            resp = self._qdrant.query_points(
                collection_name=physical,
                prefetch=prefetches,
                query=models.FusionQuery(fusion=models.Fusion.RRF),
                limit=k,
                with_payload=True,
                with_vectors=False,
            )
            hits = [
                VectorPoint(id=str(pt.id), dense=[], payload=dict(pt.payload or {}), score=float(pt.score or 0.0))
                for pt in resp.points
            ]
        else:
            hits = self._memory.hybrid_search(physical, dense, sparse, must, prefetch_limit=prefetch, top_k=k)

        if is_tenant_collection(logical_name):
            verified: List[VectorPoint] = []
            for hit in hits:
                # Belt-and-suspenders post-filter check + authenticated decryption
                if hit.payload.get("organization_id") != org_id:
                    continue
                if self.settings.encrypt_payloads and decrypt_fields:
                    hit.payload = self.key_manager.decrypt_payload_fields(
                        hit.payload,
                        decrypt_fields,
                        organization_id=str(org_id),
                        project_id=str(hit.payload.get("project_id") or project_id or ""),
                        target_id=str(hit.payload.get("target_id") or ""),
                        point_id=str(hit.id),
                    )
                verified.append(hit)
            return verified
        return hits

    def scroll_points(
        self,
        logical_name: str,
        *,
        actor: Any = None,
        project_id: Optional[str] = None,
        target_id: Optional[str] = None,
        extra_filters: Optional[Mapping[str, Any]] = None,
        limit: int = 500,
        decrypt_fields: Sequence[str] = (),
        isolation_mode: Optional[str] = None,
    ) -> List[VectorPoint]:
        must = self._enforce_tenant_filter(
            logical_name, actor, project_id=project_id, target_id=target_id, extra_filters=extra_filters, action="scroll",
        )
        org_id = must.get("organization_id") if is_tenant_collection(logical_name) else None
        physical = self._physical_name(
            logical_name, organization_id=org_id, project_id=project_id, isolation_mode=isolation_mode,
        )
        if self._qdrant is not None:
            existing = {c.name for c in self._qdrant.get_collections().collections}
            if physical not in existing:
                return []
            qfilter = self._build_qdrant_filter(must)
            records, _ = self._qdrant.scroll(
                collection_name=physical, scroll_filter=qfilter, limit=limit, with_payload=True, with_vectors=True,
            )
            pts = [
                VectorPoint(
                    id=str(r.id),
                    dense=list((r.vector or {}).get("dense") or []) if isinstance(r.vector, Mapping) else [],
                    payload=dict(r.payload or {}),
                )
                for r in records
            ]
        else:
            pts = self._memory.scroll(physical, must, limit=limit)

        if is_tenant_collection(logical_name) and self.settings.encrypt_payloads and decrypt_fields:
            for pt in pts:
                pt.payload = self.key_manager.decrypt_payload_fields(
                    pt.payload,
                    decrypt_fields,
                    organization_id=str(org_id),
                    project_id=str(pt.payload.get("project_id") or project_id or ""),
                    target_id=str(pt.payload.get("target_id") or ""),
                    point_id=str(pt.id),
                )
        return pts

    def delete_by_filter(
        self,
        logical_name: str,
        *,
        actor: Any,
        project_id: Optional[str] = None,
        extra_filters: Optional[Mapping[str, Any]] = None,
        isolation_mode: Optional[str] = None,
    ) -> int:
        if is_global_collection(logical_name) and getattr(actor, "role", "") != "admin":
            raise CrossTenantVectorAccessError("Only admin actors may delete from global knowledge collections.")
        must = self._enforce_tenant_filter(
            logical_name, actor, project_id=project_id, extra_filters=extra_filters, action="delete",
        )
        org_id = must.get("organization_id") if is_tenant_collection(logical_name) else None
        physical = self._physical_name(
            logical_name, organization_id=org_id, project_id=project_id, isolation_mode=isolation_mode,
        )
        before = self.count(logical_name, actor=actor, project_id=project_id, extra_filters=extra_filters,
                            isolation_mode=isolation_mode)
        if self._qdrant is not None:
            existing = {c.name for c in self._qdrant.get_collections().collections}
            if physical not in existing:
                return 0
            qfilter = self._build_qdrant_filter(must)
            self._qdrant.delete(collection_name=physical, points_selector=qfilter, wait=True)
            return before
        return self._memory.delete(physical, must)

    def count(
        self,
        logical_name: str,
        *,
        actor: Any = None,
        project_id: Optional[str] = None,
        extra_filters: Optional[Mapping[str, Any]] = None,
        isolation_mode: Optional[str] = None,
    ) -> int:
        must = self._enforce_tenant_filter(
            logical_name, actor, project_id=project_id, extra_filters=extra_filters, action="count",
        )
        org_id = must.get("organization_id") if is_tenant_collection(logical_name) else None
        physical = self._physical_name(
            logical_name, organization_id=org_id, project_id=project_id, isolation_mode=isolation_mode,
        )
        if self._qdrant is not None:
            existing = {c.name for c in self._qdrant.get_collections().collections}
            if physical not in existing:
                return 0
            qfilter = self._build_qdrant_filter(must)
            res = self._qdrant.count(collection_name=physical, count_filter=qfilter, exact=True)
            return int(res.count)
        return self._memory.count(physical, must)

    def compact_collection(self, physical_name: str) -> bool:
        if self._qdrant is not None:
            from qdrant_client import models
            existing = {c.name for c in self._qdrant.get_collections().collections}
            if physical_name not in existing:
                return False
            self._qdrant.update_collection(
                collection_name=physical_name,
                optimizer_config=models.OptimizersConfigDiff(deleted_threshold=0.01, vacuum_min_vector_number=1),
            )
            return True
        return self._memory.compact(physical_name)

    def drop_collection(self, physical_name: str) -> bool:
        self._ensured = {k for k in self._ensured if k[0] != physical_name}
        if self._qdrant is not None:
            existing = {c.name for c in self._qdrant.get_collections().collections}
            if physical_name not in existing:
                return False
            self._qdrant.delete_collection(collection_name=physical_name)
            return True
        return self._memory.drop_collection(physical_name)

    def list_collections(self) -> List[str]:
        if self._qdrant is not None:
            return sorted(c.name for c in self._qdrant.get_collections().collections)
        return self._memory.list_collections()

    def health(self) -> Dict[str, Any]:
        return {
            "enabled": self.settings.enabled,
            "backend": self._backend_mode,
            "status": "healthy" if self._backend_mode == "qdrant" else "degraded_memory_fallback",
            "qdrant_url": self.settings.qdrant_url,
            "collections": self.list_collections(),
            "isolation_mode": self.settings.isolation_mode,
            "encrypt_payloads": self.settings.encrypt_payloads,
            "embedder_backend": self.settings.embedder_backend,
            "embedder_model": self.settings.embedder_model,
        }
