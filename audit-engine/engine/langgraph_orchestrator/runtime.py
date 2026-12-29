"""High-level runtime API for native LangGraph audit lifecycle management."""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Dict, List, Optional

from ..store import new_id
from .checkpointer import CompatMongoCheckpointer, make_thread_id
from .master_graph import AuditGraphDependencies, HAS_LANGGRAPH, ResumeCommand, build_master_graph
from .state import BudgetLedger
from .streaming import LangGraphStreamEmitter

_active_graphs: Dict[str, Dict[str, Any]] = {}


async def run_langgraph_audit(
    *,
    project: Dict[str, Any],
    targets: List[Dict[str, Any]],
    actor: str,
    organization_id: Optional[str] = None,
    options: Optional[Dict[str, Any]] = None,
    run_id: Optional[str] = None,
    db_store: Any = None,
    checkpointer: Optional[CompatMongoCheckpointer] = None,
    dom_snapshot_provider: Optional[Callable[[str], Any]] = None,
    http_json_prober: Optional[Callable[[str], Any]] = None,
    target_connectors: Optional[Dict[str, Any]] = None,
    external_scanner_runner: Optional[Callable[..., Any]] = None,
    judge_evaluator: Optional[Callable[..., Any]] = None,
    llm_models: Optional[Dict[str, Any]] = None,
    enable_active_recon: bool = True,
    enable_rag: bool = True,
    crash_after_node: Optional[str] = None,
) -> Dict[str, Any]:
    """Create and advance a native LangGraph audit run until approval interrupt or terminal state."""
    org_id = str(organization_id or project.get("organization_id") or "").strip()
    rid = run_id or new_id("lgrun_")
    thread_id = make_thread_id(org_id, rid)
    cancel_event = asyncio.Event()
    emitter = LangGraphStreamEmitter(rid)
    cp = checkpointer or CompatMongoCheckpointer(db_store=db_store)

    deps = AuditGraphDependencies(
        project=project,
        targets=targets,
        db_store=db_store,
        checkpointer=cp,
        emitter=emitter,
        cancel_event=cancel_event,
        dom_snapshot_provider=dom_snapshot_provider,
        http_json_prober=http_json_prober,
        target_connectors=dict(target_connectors or {}),
        external_scanner_runner=external_scanner_runner,
        judge_evaluator=judge_evaluator,
        llm_models=dict(llm_models or {}),
        enable_active_recon=enable_active_recon,
        enable_rag=enable_rag,
        crash_after_node=crash_after_node,
    )
    graph = build_master_graph(deps)
    opts = dict(options or {})
    budget_cap = float(opts.get("budget_usd") or project.get("budget_usd") or 0.0)
    initial_state: Dict[str, Any] = {
        "run_id": rid,
        "thread_id": thread_id,
        "organization_id": org_id,
        "project_id": str(project["id"]),
        "actor": actor,
        "target_ids": [str(t["id"]) for t in targets],
        "audit_mode": str(opts.get("audit_mode") or project.get("audit_mode") or "grey-box"),
        "options": opts,
        "phase": "authenticate",
        "budget": BudgetLedger(budget_cap_usd=budget_cap),
        "cancel_requested": False,
        "recon_profiles": {},
        "rag_context_refs": [],
        "specialist_recommendations": [],
        "approved_jobs": [],
        "artifact_refs": [],
        "candidate_findings": [],
        "verified_findings": [],
        "check_results": [],
        "coverage_gaps": [],
        "node_trace": [],
        "consecutive_transport_errors": {},
    }

    _active_graphs[rid] = {
        "thread_id": thread_id,
        "organization_id": org_id,
        "cancel_event": cancel_event,
        "execution_engine": graph.execution_engine,
    }
    try:
        return await graph.run(initial_state, organization_id=org_id, thread_id=thread_id)
    finally:
        _active_graphs.pop(rid, None)


async def resume_langgraph_audit(
    *,
    run_id: str,
    project: Dict[str, Any],
    targets: List[Dict[str, Any]],
    organization_id: Optional[str] = None,
    resume_payload: Optional[Dict[str, Any]] = None,
    db_store: Any = None,
    checkpointer: Optional[CompatMongoCheckpointer] = None,
    target_connectors: Optional[Dict[str, Any]] = None,
    external_scanner_runner: Optional[Callable[..., Any]] = None,
    judge_evaluator: Optional[Callable[..., Any]] = None,
    llm_models: Optional[Dict[str, Any]] = None,
    crash_after_node: Optional[str] = None,
) -> Dict[str, Any]:
    """Resume an interrupted or crashed native LangGraph audit from its last durable checkpoint."""
    org_id = str(organization_id or project.get("organization_id") or "").strip()
    thread_id = make_thread_id(org_id, run_id)
    cancel_event = asyncio.Event()
    emitter = LangGraphStreamEmitter(run_id)
    cp = checkpointer or CompatMongoCheckpointer(db_store=db_store)

    deps = AuditGraphDependencies(
        project=project,
        targets=targets,
        db_store=db_store,
        checkpointer=cp,
        emitter=emitter,
        cancel_event=cancel_event,
        target_connectors=dict(target_connectors or {}),
        external_scanner_runner=external_scanner_runner,
        judge_evaluator=judge_evaluator,
        llm_models=dict(llm_models or {}),
        crash_after_node=crash_after_node,
    )
    graph = build_master_graph(deps)
    cmd = ResumeCommand(resume=resume_payload) if resume_payload is not None else None
    _active_graphs[run_id] = {
        "thread_id": thread_id,
        "organization_id": org_id,
        "cancel_event": cancel_event,
        "execution_engine": graph.execution_engine,
    }
    try:
        return await graph.run(None, organization_id=org_id, thread_id=thread_id, resume_command=cmd)
    finally:
        _active_graphs.pop(run_id, None)


def get_graph_status(
    *,
    run_id: str,
    organization_id: str,
    db_store: Any = None,
    checkpointer: Optional[CompatMongoCheckpointer] = None,
) -> Dict[str, Any]:
    """Return tenant-verified graph checkpoint status, node trace, and pending interrupt."""
    thread_id = make_thread_id(organization_id, run_id)
    cp = checkpointer or CompatMongoCheckpointer(db_store=db_store)
    latest = cp.load_latest(organization_id=organization_id, thread_id=thread_id)
    if latest is None:
        return {"found": False, "run_id": run_id, "thread_id": thread_id}
    state = latest.get("state") or {}
    return {
        "found": True,
        "run_id": run_id,
        "thread_id": thread_id,
        "execution_engine": latest.get("execution_engine") or ("native_langgraph" if HAS_LANGGRAPH else "compat_loop"),
        "checkpoint_id": latest.get("checkpoint_id"),
        "last_node": latest.get("node"),
        "next_nodes": latest.get("next_nodes") or [],
        "phase": state.get("phase"),
        "pending_interrupt": latest.get("pending_interrupt"),
        "plan_sha256": state.get("plan_sha256"),
        "approval_hash": state.get("approval_hash"),
        "verified_findings_count": len(state.get("verified_findings") or []),
        "coverage_gaps_count": len(state.get("coverage_gaps") or []),
        "node_trace": state.get("node_trace") or [],
        "active": run_id in _active_graphs,
    }


def cancel_langgraph_audit(run_id: str) -> bool:
    entry = _active_graphs.get(run_id)
    if not entry:
        return False
    entry["cancel_event"].set()
    return True
