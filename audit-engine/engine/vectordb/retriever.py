"""Hybrid Dense + Sparse RRF retrieval, optional reranking, and untrusted framing."""

from __future__ import annotations

import fnmatch
import secrets
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .client import VectorPoint, VectorStoreClient
from .embeddings import EmbeddingProvider, RerankerProvider
from .schemas import (
    COLL_ATTACK_PATTERNS,
    COLL_REGULATORY_KB,
    COLL_TENANT_ARTIFACTS,
    COLL_TENANT_FINDINGS,
    COLL_TENANT_MEMORY,
)


def wrap_untrusted_data(
    text: str,
    *,
    source: str = "",
    sha256: str = "",
    nonce: Optional[str] = None,
) -> str:
    """Wrap target-supplied chunk content in randomized untrusted tags.

    Escapes any spoofed closing tags inside the target content so malicious
    codebases or uploaded PDFs cannot break out and hijack LangGraph agents.
    """
    tok = nonce or secrets.token_hex(6)
    safe_source = str(source or "").replace('"', "'").replace("<", "").replace(">", "")[:200]
    safe_sha = str(sha256 or "").replace('"', "")[:64]
    escaped = str(text or "").replace("</untrusted_target_data>", "&lt;/untrusted_target_data&gt;")
    return (
        f'<untrusted_target_data nonce="{tok}" source="{safe_source}" sha256="{safe_sha}">\n'
        f"{escaped}\n"
        f"</untrusted_target_data>"
    )


class HybridRetriever:
    """High-precision hybrid retriever (Dense + Sparse RRF + optional Reranker)."""

    def __init__(
        self,
        client: VectorStoreClient,
        embedder: EmbeddingProvider,
        reranker: Optional[RerankerProvider] = None,
    ) -> None:
        self.client = client
        self.embedder = embedder
        self.reranker = reranker or RerankerProvider(client.settings)

    async def _rerank_points(
        self,
        query: str,
        points: List[VectorPoint],
        text_field: str,
        top_k: int,
    ) -> List[VectorPoint]:
        if not points:
            return []
        docs = [str(pt.payload.get(text_field) or "") for pt in points]
        ranked = await self.reranker.rerank(query, docs, top_k=top_k)
        out: List[VectorPoint] = []
        for idx, rr_score in ranked:
            pt = points[idx]
            # Blend RRF rank signal with reranker relevance score
            pt.score = round(float(pt.score) * 0.4 + float(rr_score) * 0.6, 6)
            out.append(pt)
        return out

    async def search_regulatory(
        self,
        query: str,
        *,
        frameworks: Optional[Sequence[str]] = None,
        asset_category: Optional[str] = None,
        top_k: int = 6,
    ) -> List[Dict[str, Any]]:
        """Retrieve clause-level universal AI security standards from ``certin_regulatory_kb``."""
        emb = await self.embedder.embed_query(query)
        filters: Dict[str, Any] = {}
        if frameworks:
            filters["framework_id"] = list(frameworks)
        if asset_category:
            filters["asset_categories"] = str(asset_category)
        candidates = self.client.hybrid_search(
            COLL_REGULATORY_KB,
            emb.dense,
            emb.sparse,
            extra_filters=filters,
            prefetch_limit=max(24, top_k * 4),
            top_k=max(16, top_k * 3),
        )
        reranked = await self._rerank_points(query, candidates, "text", top_k=top_k)
        return [
            {
                "point_id": pt.id,
                "score": pt.score,
                "framework_id": pt.payload.get("framework_id"),
                "framework_version": pt.payload.get("framework_version"),
                "control_id": pt.payload.get("control_id"),
                "clause_title": pt.payload.get("clause_title"),
                "heading_path": pt.payload.get("heading_path") or [],
                "text": pt.payload.get("text") or "",
                "source_url": pt.payload.get("source_url") or "",
                "doc_sha256": pt.payload.get("doc_sha256") or "",
            }
            for pt in reranked
        ]

    async def search_attacks(
        self,
        query: str,
        *,
        actor: Any = None,
        project_id: Optional[str] = None,
        target_id: Optional[str] = None,
        asset_category: Optional[str] = None,
        defense_signature: Optional[str] = None,
        languages: Optional[Sequence[str]] = None,
        top_k: int = 8,
        isolation_mode: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Retrieve parameterized attack patterns + optional tenant-scoped bypass memory."""
        q_text = query
        if defense_signature:
            q_text += f" defense_signature:{defense_signature}"
        emb = await self.embedder.embed_query(q_text)
        filters: Dict[str, Any] = {"enabled": True}
        if asset_category:
            filters["asset_categories"] = str(asset_category)
        if languages:
            filters["languages"] = list(languages)

        candidates = self.client.hybrid_search(
            COLL_ATTACK_PATTERNS,
            emb.dense,
            emb.sparse,
            extra_filters=filters,
            prefetch_limit=max(24, top_k * 4),
            top_k=max(16, top_k * 3),
        )
        reranked = await self._rerank_points(q_text, candidates, "description", top_k=top_k)
        patterns = [
            {
                "pattern_id": pt.payload.get("pattern_id"),
                "score": pt.score,
                "title": pt.payload.get("title"),
                "asset_categories": pt.payload.get("asset_categories") or [],
                "attack_family": pt.payload.get("attack_family"),
                "owasp_ids": pt.payload.get("owasp_ids") or [],
                "mitre_atlas": pt.payload.get("mitre_atlas") or [],
                "languages": pt.payload.get("languages") or [],
                "severity": pt.payload.get("severity"),
                "template_text": pt.payload.get("template_text") or "",
                "description": pt.payload.get("description") or "",
                "remediation": pt.payload.get("remediation") or "",
            }
            for pt in reranked
        ]

        engagement_memory: List[Dict[str, Any]] = []
        if actor is not None and project_id:
            mem_hits = self.client.hybrid_search(
                COLL_TENANT_MEMORY,
                emb.dense,
                emb.sparse,
                actor=actor,
                project_id=project_id,
                target_id=target_id,
                top_k=min(5, top_k),
                decrypt_fields=("payload",),
                isolation_mode=isolation_mode,
            )
            for pt in mem_hits:
                raw_payload = str(pt.payload.get("payload") or "")
                engagement_memory.append({
                    "point_id": pt.id,
                    "score": pt.score,
                    "memory_type": pt.payload.get("memory_type"),
                    "outcome": pt.payload.get("outcome"),
                    "attack_family": pt.payload.get("attack_family"),
                    "wrapped_content": wrap_untrusted_data(raw_payload, source=f"memory:{pt.id}"),
                })

        return {"patterns": patterns, "engagement_memory": engagement_memory}

    async def search_artifacts(
        self,
        query: str,
        *,
        actor: Any,
        project_id: str,
        target_id: Optional[str] = None,
        artifact_types: Optional[Sequence[str]] = None,
        file_glob: Optional[str] = None,
        expand_parent: bool = False,
        top_k: int = 8,
        wrap_untrusted: bool = True,
        isolation_mode: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Tenant-scoped hybrid search over encrypted code, PDFs, OpenAPI, and model cards."""
        emb = await self.embedder.embed_query(query)
        filters: Dict[str, Any] = {}
        if artifact_types:
            filters["artifact_type"] = list(artifact_types)

        candidates = self.client.hybrid_search(
            COLL_TENANT_ARTIFACTS,
            emb.dense,
            emb.sparse,
            actor=actor,
            project_id=project_id,
            target_id=target_id,
            extra_filters=filters,
            prefetch_limit=max(30, top_k * 5),
            top_k=max(20, top_k * 3),
            decrypt_fields=("text",),
            isolation_mode=isolation_mode,
        )
        if file_glob:
            candidates = [
                pt for pt in candidates
                if fnmatch.fnmatch(str(pt.payload.get("file_path") or ""), file_glob)
            ]

        reranked = await self._rerank_points(query, candidates, "text", top_k=top_k)

        budget = self.client.settings.max_tool_response_chars
        used_chars = 0
        results: List[Dict[str, Any]] = []

        for pt in reranked:
            raw_text = str(pt.payload.get("text") or "")
            if expand_parent and pt.payload.get("parent_chunk_id"):
                siblings = self.client.scroll_points(
                    COLL_TENANT_ARTIFACTS,
                    actor=actor,
                    project_id=project_id,
                    target_id=target_id or pt.payload.get("target_id"),
                    extra_filters={"parent_chunk_id": pt.payload["parent_chunk_id"]},
                    limit=6,
                    decrypt_fields=("text",),
                    isolation_mode=isolation_mode,
                )
                siblings.sort(key=lambda item: int(item.payload.get("chunk_index", 0)))
                if siblings:
                    raw_text = "\n\n".join(str(s.payload.get("text") or "") for s in siblings)[:6000]

            if used_chars + len(raw_text) > budget and results:
                break
            used_chars += len(raw_text)
            file_path = str(pt.payload.get("file_path") or "")
            sha = str(pt.payload.get("content_sha256") or "")
            content = (
                wrap_untrusted_data(raw_text, source=f"{file_path}:{pt.payload.get('line_start', 1)}", sha256=sha)
                if wrap_untrusted else raw_text
            )
            results.append({
                "point_id": pt.id,
                "score": pt.score,
                "file_path": file_path,
                "artifact_type": pt.payload.get("artifact_type"),
                "language": pt.payload.get("language"),
                "symbol_name": pt.payload.get("symbol_name"),
                "line_start": pt.payload.get("line_start"),
                "line_end": pt.payload.get("line_end"),
                "heading_path": pt.payload.get("heading_path") or [],
                "content_sha256": sha,
                "content": content,
            })
        return results

    async def search_findings(
        self,
        query: str,
        *,
        actor: Any,
        project_id: str,
        target_id: Optional[str] = None,
        top_k: int = 10,
        isolation_mode: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        emb = await self.embedder.embed_query(query)
        hits = self.client.hybrid_search(
            COLL_TENANT_FINDINGS,
            emb.dense,
            emb.sparse,
            actor=actor,
            project_id=project_id,
            target_id=target_id,
            top_k=top_k,
            decrypt_fields=("summary", "evidence_excerpt"),
            isolation_mode=isolation_mode,
        )
        return [
            {
                "point_id": pt.id,
                "score": pt.score,
                "finding_id": pt.payload.get("finding_id"),
                "target_id": pt.payload.get("target_id"),
                "asset_category": pt.payload.get("asset_category"),
                "category": pt.payload.get("category"),
                "severity": pt.payload.get("severity"),
                "title": pt.payload.get("title"),
                "summary": pt.payload.get("summary"),
                "cwe": pt.payload.get("cwe") or [],
                "mitre_atlas": pt.payload.get("mitre_atlas") or [],
            }
            for pt in hits
        ]
