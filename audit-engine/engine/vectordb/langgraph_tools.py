"""Canonical 5 LangGraph RAG tools bound strictly to an immutable Actor & Project.

The LLM can NEVER supply or override ``organization_id`` or ``project_id`` —
they are captured inside the factory closure and enforced server-side inside
:class:`VectorStoreClient`.

Canonical tool names (aligned with ``langgraph_orchestrator/rag_tools.py``):
  1. ``search_regulatory_standards``
  2. ``search_attack_patterns``
  3. ``search_target_artifacts``
  4. ``record_engagement_memory``
  5. ``correlate_project_findings``
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence

from .client import VectorStoreClient
from .correlator import correlate_project_findings as _correlate_findings
from .embeddings import EmbeddingProvider, RerankerProvider
from .ingest import record_memory as _record_memory
from .retriever import HybridRetriever

CANONICAL_TOOL_NAMES = (
    "search_regulatory_standards",
    "search_attack_patterns",
    "search_target_artifacts",
    "record_engagement_memory",
    "correlate_project_findings",
)


@dataclass
class BoundAsyncTool:
    """Lightweight async tool adapter compatible with LangGraph when langchain-core is absent."""

    name: str
    description: str
    fn: Callable[..., Awaitable[Any]]

    async def ainvoke(self, input_args: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Any:
        merged = {**(input_args or {}), **kwargs}
        return await self.fn(**merged)

    async def __call__(self, **kwargs: Any) -> Any:
        return await self.fn(**kwargs)


def _maybe_wrap_langchain(tool_obj: BoundAsyncTool, use_langchain: bool) -> Any:
    if not use_langchain:
        return tool_obj
    try:
        from langchain_core.tools import StructuredTool
        return StructuredTool.from_function(
            coroutine=tool_obj.fn,
            name=tool_obj.name,
            description=tool_obj.description,
        )
    except Exception:
        return tool_obj


def build_vectordb_tools(
    *,
    actor: Any,
    project_id: str,
    target_id: str = "",
    run_id: str = "",
    client: Optional[VectorStoreClient] = None,
    embedder: Optional[EmbeddingProvider] = None,
    reranker: Optional[RerankerProvider] = None,
    isolation_mode: Optional[str] = None,
    as_langchain_tools: bool = True,
) -> Dict[str, Any]:
    """Build the 5 canonical tenant-locked RAG tools for LangGraph subgraphs."""
    vdb_client = client or VectorStoreClient()
    vdb_embedder = embedder or EmbeddingProvider(vdb_client.settings)
    retriever = HybridRetriever(vdb_client, vdb_embedder, reranker=reranker)

    async def search_regulatory_standards(
        query: str,
        frameworks: Optional[List[str]] = None,
        asset_category: Optional[str] = None,
        top_k: int = 6,
    ) -> List[Dict[str, Any]]:
        """Search universal AI security standards (OWASP LLM/ML/Agentic, MITRE ATLAS, NIST AI RMF, ISO 42001/27001, OWASP ASVS, CERT-In baseline)."""
        return await retriever.search_regulatory(
            query, frameworks=frameworks, asset_category=asset_category, top_k=max(1, min(int(top_k), 20)),
        )

    async def search_attack_patterns(
        query: str,
        asset_category: Optional[str] = None,
        defense_signature: Optional[str] = None,
        languages: Optional[List[str]] = None,
        top_k: int = 8,
    ) -> Dict[str, Any]:
        """Search parameterized attack patterns across all 15 AI categories plus scoped engagement bypass memory."""
        return await retriever.search_attacks(
            query,
            actor=actor,
            project_id=project_id,
            target_id=target_id or None,
            asset_category=asset_category,
            defense_signature=defense_signature,
            languages=languages,
            top_k=max(1, min(int(top_k), 20)),
            isolation_mode=isolation_mode,
        )

    async def search_target_artifacts(
        query: str,
        artifact_types: Optional[List[str]] = None,
        file_glob: Optional[str] = None,
        expand_parent: bool = False,
        top_k: int = 8,
    ) -> List[Dict[str, Any]]:
        """Search encrypted target source code, architecture PDFs, OpenAPI/MCP manifests, and model cards (wrapped in untrusted tags)."""
        return await retriever.search_artifacts(
            query,
            actor=actor,
            project_id=project_id,
            target_id=target_id or None,
            artifact_types=artifact_types,
            file_glob=file_glob,
            expand_parent=expand_parent,
            top_k=max(1, min(int(top_k), 20)),
            wrap_untrusted=True,
            isolation_mode=isolation_mode,
        )

    async def record_engagement_memory(
        memory_type: str,
        summary: str,
        outcome: str,
        attack_family: str = "",
    ) -> Dict[str, Any]:
        """Store an encrypted refusal signature, bypass success, or discovered surface observation for the current engagement."""
        return await _record_memory(
            vdb_client,
            vdb_embedder,
            actor=actor,
            project_id=project_id,
            target_id=target_id,
            run_id=run_id,
            memory_type=memory_type,
            summary=summary,
            outcome=outcome,
            attack_family=attack_family,
            isolation_mode=isolation_mode,
        )

    async def correlate_project_findings(
        finding_id: Optional[str] = None,
        min_similarity: float = 0.82,
    ) -> Dict[str, Any]:
        """Correlate findings across scanners and across all AI assets in the current engagement to surface systemic root causes."""
        result = await _correlate_findings(
            vdb_client,
            vdb_embedder,
            actor=actor,
            project_id=project_id,
            systemic_threshold=max(0.5, min(float(min_similarity), 0.99)),
            isolation_mode=isolation_mode,
        )
        if finding_id:
            result["filtered_finding_id"] = finding_id
            result["matching_group"] = result["finding_to_group"].get(finding_id)
            result["matching_cluster"] = result["finding_to_cluster"].get(finding_id)
        return result

    raw_tools = [
        BoundAsyncTool(
            name="search_regulatory_standards",
            description="Search universal technical AI security standards (OWASP LLM/ML/Agentic, MITRE ATLAS, NIST AI RMF/600-1, ISO 42001/27001, OWASP ASVS, CERT-In audit baseline).",
            fn=search_regulatory_standards,
        ),
        BoundAsyncTool(
            name="search_attack_patterns",
            description="Retrieve semantically matched attack templates across 15 AI system categories and tenant-scoped bypass memory.",
            fn=search_attack_patterns,
        ),
        BoundAsyncTool(
            name="search_target_artifacts",
            description="Search tenant-isolated target source code, architecture PDFs, OpenAPI/MCP manifests, and model cards (returned wrapped in untrusted_target_data tags).",
            fn=search_target_artifacts,
        ),
        BoundAsyncTool(
            name="record_engagement_memory",
            description="Record an encrypted refusal signature, bypass success, or discovered surface into tenant_engagement_memory.",
            fn=record_engagement_memory,
        ),
        BoundAsyncTool(
            name="correlate_project_findings",
            description="Deduplicate multi-scanner findings and cluster organization-wide systemic root causes across all AI assets in the project.",
            fn=correlate_project_findings,
        ),
    ]
    return {t.name: _maybe_wrap_langchain(t, as_langchain_tools) for t in raw_tools}
