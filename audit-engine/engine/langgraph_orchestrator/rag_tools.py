"""Lazy bridge to the 5 canonical Vector DB RAG tools (engine.vectordb.langgraph_tools).

Loaded lazily to prevent circular imports during Wave 1 and to degrade gracefully
when Vector DB indexing is disabled or unavailable.
"""

from __future__ import annotations

import inspect
from typing import Any, Callable, Dict, List, Optional

CANONICAL_RAG_TOOLS = (
    "search_regulatory_standards",
    "search_attack_patterns",
    "search_target_artifacts",
    "record_engagement_memory",
    "correlate_project_findings",
)


def _load_vectordb_tools_module() -> Optional[Any]:
    try:
        from ..vectordb import langgraph_tools  # type: ignore[import-not-found]

        return langgraph_tools
    except Exception:
        return None


def get_rag_tool_map() -> Dict[str, Callable[..., Any]]:
    """Return mapping of canonical tool names -> callables when vectordb is present."""
    mod = _load_vectordb_tools_module()
    if mod is None:
        return {}
    found: Dict[str, Callable[..., Any]] = {}
    for name in CANONICAL_RAG_TOOLS:
        fn = getattr(mod, name, None)
        if callable(fn):
            found[name] = fn
    return found


async def invoke_rag_tool(
    tool_name: str,
    *,
    organization_id: str,
    project_id: Optional[str] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Invoke one canonical RAG tool safely with mandatory tenant scoping."""
    if tool_name not in CANONICAL_RAG_TOOLS:
        return {"ok": False, "available": False, "error": f"Unknown RAG tool '{tool_name}'", "items": []}
    tools = get_rag_tool_map()
    fn = tools.get(tool_name)
    if fn is None:
        return {
            "ok": False,
            "available": False,
            "error": "Vector DB retrieval layer is not active in this environment.",
            "items": [],
        }
    call_kwargs = dict(kwargs)
    sig = inspect.signature(fn)
    if "organization_id" in sig.parameters:
        call_kwargs["organization_id"] = organization_id
    if "project_id" in sig.parameters and project_id is not None:
        call_kwargs["project_id"] = project_id
    try:
        res = fn(**call_kwargs)
        if inspect.isawaitable(res):
            res = await res
        if isinstance(res, dict):
            return {"ok": True, "available": True, **res}
        if isinstance(res, list):
            return {"ok": True, "available": True, "items": res}
        return {"ok": True, "available": True, "result": res, "items": []}
    except Exception as exc:
        return {
            "ok": False,
            "available": True,
            "error": f"{type(exc).__name__}: {str(exc)[:300]}",
            "items": [],
        }
