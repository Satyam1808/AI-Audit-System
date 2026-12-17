"""Synthetic two-tenant RAG isolation assessment adapter.

Only the existing side-effect-free RAG fixture protocol is used: tenant ACL,
malicious metadata-filter, ingestion-provenance, and citation-integrity checks.
No live RAG connector, ingest endpoint, or vector database is contacted.
"""

from __future__ import annotations

from typing import Any, List, Mapping

from . import rag
from .architecture import CheckResult, normalizing_context


def _target_with_fixture(rc: Any, fixture: Any = None) -> Mapping[str, Any]:
    context = dict(rc.target.get("context") or {})
    config = context.get("rag_isolation")
    if fixture is not None:
        config = {**(dict(config) if isinstance(config, Mapping) else {}), "fixture": fixture}
    if config is not None:
        context["rag_isolation"] = config
    return {**rc.target, "context": context}


async def run(rc: Any, fixture: Any = None) -> List[CheckResult]:
    """Run the four deterministic RAG checks, or record exact fixture gaps."""
    target = _target_with_fixture(rc, fixture)
    view = normalizing_context(rc, "rag_isolation", "rag_application", target=target)
    config = (target.get("context") or {}).get("rag_isolation")
    rc.inventory["rag_isolation_assessment"] = {
        "fixture_supplied": isinstance(config, Mapping) and config.get("fixture") is not None,
        "live_connector_used": False,
        "live_ingest_used": False,
        "source": "target.context.rag_isolation",
    }
    return await rag.synthetic_isolation_checks(view)


scan = run
run_discovered = run


__all__ = ["run", "scan", "run_discovered"]
