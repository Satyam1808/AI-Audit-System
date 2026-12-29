"""Master LangGraph StateGraph wiring all 7 subgraphs and deterministic gates.

Executes **100% natively inside real ``langgraph.graph.StateGraph``** whenever
``langgraph`` is installed:
- Compiles the 7-subgraph ``StateGraph(AuditGraphState)`` with a real
  ``TenantLangGraphCheckpointer`` (wrapping ``MongoDBSaver`` / ``InMemorySaver``).
- Streams node updates via ``compiled.astream(..., stream_mode="updates")``.
- Suspends natively at ``human_approval_gate`` (and budget cap exhaustion) via
  real ``langgraph.types.interrupt(...)`` and resumes via real
  ``langgraph.types.Command(resume=...)``.
- Reports ``"execution_engine": "native_langgraph"`` (or ``"compat_loop"`` only
  in minimal environments without ``langgraph`` installed).
"""

from __future__ import annotations

import asyncio
import copy
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from .. import scope
from ..workflow import WorkflowError, redacted, sha256_json, structured_error
from .checkpointer import CompatMongoCheckpointer
from .config import get_orchestrator_config
from .guardrails import (
    BudgetCapExceeded,
    CERTInSafetyToolInterceptor,
    SafetyGuardrailViolation,
    verify_approval_resume,
)
from .state import (
    AuditGraphState,
    BudgetLedger,
    CoverageGap,
    append_unique_gaps,
    merge_budget,
    merge_dicts,
)
from .streaming import LangGraphStreamEmitter
from .subgraphs import (
    compile_deterministic_plan,
    run_adversarial_ml_subgraph,
    run_compliance_report_subgraph,
    run_mlops_code_subgraph,
    run_recon_subgraph,
    run_redteam_subgraph,
    run_supervisor_planning,
    run_verifier_subgraph,
)

try:
    from langgraph.graph import END as LG_END, START as LG_START, StateGraph as LGStateGraph  # type: ignore[import-not-found]
    from langgraph.types import Command as LGCommand, interrupt as lg_interrupt  # type: ignore[import-not-found]

    HAS_LANGGRAPH = True
except ImportError:  # pragma: no cover
    HAS_LANGGRAPH = False
    LG_START = "__start__"
    LG_END = "__end__"
    LGStateGraph = None
    LGCommand = None
    lg_interrupt = None


@dataclass
class InterruptSignal(Exception):
    """Raised inside Compat graph mode to suspend cleanly at a human gate."""

    payload: Dict[str, Any]


@dataclass
class ResumeCommand:
    """Contract-compatible wrapper converted to real ``langgraph.types.Command(resume=...)``."""

    resume: Dict[str, Any]


def _utc_ms() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@dataclass
class AuditGraphDependencies:
    """Injectable runtime dependencies (connectors, models, probers, store)."""

    project: Dict[str, Any]
    targets: List[Dict[str, Any]]
    db_store: Any = None
    checkpointer: Optional[CompatMongoCheckpointer] = None
    emitter: Optional[LangGraphStreamEmitter] = None
    cancel_event: Optional[asyncio.Event] = None
    dom_snapshot_provider: Optional[Callable[[str], Any]] = None
    http_json_prober: Optional[Callable[[str], Any]] = None
    target_connectors: Dict[str, Any] = field(default_factory=dict)
    external_scanner_runner: Optional[Callable[..., Any]] = None
    judge_evaluator: Optional[Callable[..., Any]] = None
    llm_models: Dict[str, Any] = field(default_factory=dict)
    enable_active_recon: bool = True
    enable_rag: bool = True
    # Optional test hook: simulate a hard process crash right after a named node commits
    crash_after_node: Optional[str] = None


def _apply_state_update(state: Dict[str, Any], update: Dict[str, Any]) -> Dict[str, Any]:
    """Apply node outputs onto AuditGraphState respecting every reducer (compat mode)."""
    merged = dict(state)
    append_keys = {
        "rag_context_refs",
        "specialist_recommendations",
        "artifact_refs",
        "candidate_findings",
        "verified_findings",
        "check_results",
        "node_trace",
    }
    dict_merge_keys = {"recon_profiles", "consecutive_transport_errors"}

    for key, val in (update or {}).items():
        if key in append_keys:
            merged[key] = list(merged.get(key) or []) + list(val or [])
        elif key in dict_merge_keys:
            merged[key] = merge_dicts(merged.get(key), val)
        elif key == "coverage_gaps":
            merged[key] = append_unique_gaps(merged.get(key), val)
        elif key == "budget":
            merged[key] = merge_budget(merged.get(key), val)
        else:
            merged[key] = val
    return merged


def _safe_error_update(exc: Exception, node_name: str) -> Dict[str, Any]:
    err = structured_error(getattr(exc, "code", type(exc).__name__), str(exc))
    return {
        "phase": "failed",
        "error": err,
        "node_trace": [{"node": node_name, "at": _utc_ms(), "status": "failed", "error_code": err["code"]}],
    }


def _extract_interrupt_payload(raw: Any) -> Optional[Dict[str, Any]]:
    if raw is None:
        return None
    if isinstance(raw, (list, tuple)) and raw:
        first = raw[0]
        val = getattr(first, "value", first)
        return dict(val) if isinstance(val, dict) else {"value": val}
    val = getattr(raw, "value", raw)
    return dict(val) if isinstance(val, dict) else {"value": val}


class CompiledAuditGraph:
    """7-subgraph CERT-In LangGraph Orchestrator executing natively inside StateGraph."""

    NODE_ORDER = (
        "authenticate_and_scope",
        "recon_fanout",
        "supervisor_planning",
        "plan_compiler_gate",
        "human_approval_gate",
        "execute_specialists_fanout",
        "verifier_gate",
        "compliance_report_gate",
    )

    def __init__(self, deps: AuditGraphDependencies):
        self.deps = deps
        self.targets_by_id = {str(t["id"]): t for t in deps.targets}
        self.cfg = get_orchestrator_config(deps.db_store)
        self.checkpointer = deps.checkpointer or CompatMongoCheckpointer(db_store=deps.db_store)
        self.emitter = deps.emitter
        self._lg_saver = self.checkpointer.get_langgraph_saver() if HAS_LANGGRAPH else None
        self._compiled_native = self._build_and_compile_native_langgraph()

    @property
    def execution_engine(self) -> str:
        return "native_langgraph" if self._compiled_native is not None else "compat_loop"

    def _make_interceptor(self, state: Dict[str, Any], target: Optional[Dict[str, Any]] = None) -> CERTInSafetyToolInterceptor:
        budget = state.get("budget")
        cap = budget.budget_cap_usd if isinstance(budget, BudgetLedger) else float((budget or {}).get("budget_cap_usd") or 0.0)
        interceptor = CERTInSafetyToolInterceptor(
            organization_id=str(state["organization_id"]),
            project=self.deps.project,
            target=target,
            run_id=str(state["run_id"]),
            actor=str(state.get("actor") or "langgraph"),
            budget_cap_usd=cap,
            db_store=self.deps.db_store,
            cancel_event=self.deps.cancel_event,
        )
        if isinstance(budget, BudgetLedger):
            interceptor.spent_usd = budget.spent_usd
            interceptor.tool_calls_used = budget.tool_calls_used
        elif isinstance(budget, dict):
            interceptor.spent_usd = float(budget.get("spent_usd") or 0.0)
            interceptor.tool_calls_used = int(budget.get("tool_calls_used") or 0)
        return interceptor

    # ──────────────────────────── Graph Nodes ────────────────────────────

    async def node_authenticate_and_scope(self, state: Dict[str, Any]) -> Dict[str, Any]:
        if self.emitter:
            await self.emitter.node_start("authenticate_and_scope", "authenticate")
        org_id = str(state.get("organization_id") or "").strip()
        if not org_id:
            raise SafetyGuardrailViolation("tenant_required", "organization_id is required.")
        proj_org = str(self.deps.project.get("organization_id") or self.deps.project.get("org_id") or "").strip()
        if proj_org and proj_org != org_id:
            raise SafetyGuardrailViolation("tenant_mismatch", "Project organization_id does not match caller.")

        auth = self.deps.project.get("authorization") or {}
        if auth.get("confirmed") is not True:
            raise SafetyGuardrailViolation(
                "authorization_unconfirmed",
                "Project Rules of Engagement authorization is not confirmed.",
            )

        for target in self.deps.targets:
            if str(target.get("project_id")) != str(self.deps.project.get("id")):
                raise SafetyGuardrailViolation("target_project_mismatch", f"Target {target.get('id')} is outside project.")
            t_org = str(target.get("organization_id") or "").strip()
            if t_org and t_org != org_id:
                raise SafetyGuardrailViolation("target_tenant_mismatch", f"Target {target.get('id')} belongs to another org.")
            denial = scope.check_run_allowed(self.deps.project, target)
            if denial:
                raise SafetyGuardrailViolation("scope_denied", denial)

        if self.emitter:
            await self.emitter.node_end("authenticate_and_scope", "authenticate", summary="Tenancy & RoE verified")
        return {
            "phase": "recon",
            "roe_snapshot": copy.deepcopy(self.deps.project.get("roe") or {}),
            "authorization_snapshot": copy.deepcopy(auth),
            "node_trace": [{"node": "authenticate_and_scope", "at": _utc_ms(), "status": "ok"}],
        }

    async def node_recon_fanout(self, state: Dict[str, Any]) -> Dict[str, Any]:
        if not self.cfg.get("enable_auto_recon", True):
            return {
                "phase": "planning",
                "node_trace": [{"node": "recon_fanout", "at": _utc_ms(), "status": "skipped"}],
            }

        async def _one(target: Dict[str, Any]) -> Dict[str, Any]:
            interceptor = self._make_interceptor(state, target)
            return await run_recon_subgraph(
                target=target,
                project=self.deps.project,
                interceptor=interceptor,
                emitter=self.emitter,
                dom_snapshot_provider=self.deps.dom_snapshot_provider,
                http_json_prober=self.deps.http_json_prober,
                llm_model=self.deps.llm_models.get("recon"),
                enable_active_probes=self.deps.enable_active_recon,
            )

        results = await asyncio.gather(*[_one(t) for t in self.deps.targets])
        merged_profiles: Dict[str, Dict[str, Any]] = {}
        merged_artifacts: List[Dict[str, Any]] = []
        merged_gaps: List[CoverageGap] = []
        for res in results:
            merged_profiles.update(res.get("recon_profiles") or {})
            merged_artifacts.extend(res.get("artifact_refs") or [])
            merged_gaps.extend(res.get("coverage_gaps") or [])

        return {
            "phase": "planning",
            "recon_profiles": merged_profiles,
            "artifact_refs": merged_artifacts,
            "coverage_gaps": merged_gaps,
            "node_trace": [{"node": "recon_fanout", "at": _utc_ms(), "targets": len(self.deps.targets)}],
        }

    async def node_supervisor_planning(self, state: Dict[str, Any]) -> Dict[str, Any]:
        interceptor = self._make_interceptor(state)
        out = await run_supervisor_planning(
            project=self.deps.project,
            targets=self.deps.targets,
            recon_profiles=state.get("recon_profiles") or {},
            options=state.get("options") or {},
            organization_id=str(state["organization_id"]),
            interceptor=interceptor,
            emitter=self.emitter,
            llm_model=self.deps.llm_models.get("auditor"),
            enable_rag=bool(self.deps.enable_rag and self.cfg.get("enable_rag_planning", True)),
        )
        return {
            **out,
            "phase": "plan_compile",
            "node_trace": [{"node": "supervisor_planning", "at": _utc_ms(), "recs": len(out["specialist_recommendations"])}],
        }

    async def node_plan_compiler_gate(self, state: Dict[str, Any]) -> Dict[str, Any]:
        if self.emitter:
            await self.emitter.node_start("plan_compiler_gate", "plan_compile")
        plan, jobs = compile_deterministic_plan(
            project=self.deps.project,
            targets=self.deps.targets,
            recommendations=state.get("specialist_recommendations") or [],
            recon_profiles=state.get("recon_profiles") or {},
            options=state.get("options") or {},
        )
        if not jobs:
            raise WorkflowError("empty_plan", "Deterministic plan compiler produced zero approved jobs.")
        if self.emitter:
            await self.emitter.node_end(
                "plan_compiler_gate",
                "plan_compile",
                summary=f"Compiled immutable plan {plan['id']} ({len(jobs)} jobs, sha256={plan['plan_sha256'][:12]})",
            )
        return {
            "phase": "awaiting_approval",
            "plan_id": plan["id"],
            "plan_sha256": plan["plan_sha256"],
            "scope_hash": plan["scope_hash"],
            "engagement_sha256": plan["engagement_sha256"],
            "approved_jobs": jobs,
            "node_trace": [{"node": "plan_compiler_gate", "at": _utc_ms(), "plan_sha256": plan["plan_sha256"]}],
        }

    def _validate_approval_payload(self, state: Dict[str, Any], resume_payload: Dict[str, Any]) -> Dict[str, Any]:
        current_eng_sha = sha256_json(redacted({
            "project_id": self.deps.project.get("id"),
            "roe": self.deps.project.get("roe") or {},
            "authorization": self.deps.project.get("authorization") or {},
            "budget_usd": self.deps.project.get("budget_usd"),
            "targets": [self.targets_by_id[k] for k in sorted(self.targets_by_id.keys())],
        }))
        verified = verify_approval_resume(
            plan_sha256=str(state.get("plan_sha256") or ""),
            scope_hash=str(state.get("scope_hash") or ""),
            expected_engagement_sha256=str(state.get("engagement_sha256") or ""),
            current_engagement_sha256=current_eng_sha,
            resume_payload=resume_payload,
        )
        if verified["decision"] == "reject":
            return {
                "phase": "cancelled",
                "cancel_requested": True,
                "node_trace": [{"node": "human_approval_gate", "at": _utc_ms(), "decision": "rejected"}],
            }
        return {
            "phase": "executing",
            "approval_id": verified["approval_id"],
            "approval_hash": verified["approval_hash"],
            "approved_by": verified["approved_by"],
            "approved_at": verified["approved_at"],
            "node_trace": [{"node": "human_approval_gate", "at": _utc_ms(), "decision": "approved", "approved_by": verified["approved_by"]}],
        }

    async def node_human_approval_gate(
        self, state: Dict[str, Any], *, resume_payload: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Mandatory non-bypassable human RoE & plan approval gate."""
        interrupt_data = {
            "interrupt_kind": "plan_approval",
            "plan_id": state.get("plan_id"),
            "plan_sha256": state.get("plan_sha256"),
            "scope_hash": state.get("scope_hash"),
            "engagement_sha256": state.get("engagement_sha256"),
            "job_count": len(state.get("approved_jobs") or []),
            "jobs": state.get("approved_jobs") or [],
            "recon_profiles": state.get("recon_profiles") or {},
        }
        if resume_payload is None:
            if self.emitter:
                await self.emitter.interrupt_required("plan_approval", interrupt_data)
            raise InterruptSignal(payload=interrupt_data)
        return self._validate_approval_payload(state, resume_payload)

    async def node_execute_specialists_fanout(
        self, state: Dict[str, Any], *, resume_payload: Optional[Dict[str, Any]] = None, native_interrupt: bool = False
    ) -> Dict[str, Any]:
        """Execute all approved SpecialistTask jobs across the 3 execution subgraphs."""
        if not state.get("approval_hash"):
            raise SafetyGuardrailViolation("approval_required", "Cannot execute specialist jobs without verified human approval.")

        working_state = dict(state)
        if resume_payload:
            decision = str(resume_payload.get("decision") or "resume").lower()
            if decision == "stop_gracefully":
                return {
                    "phase": "verifying",
                    "coverage_gaps": [
                        CoverageGap(
                            node="execute_specialists_fanout",
                            code="budget_stopped_gracefully",
                            message="Operator stopped execution at budget cap; verifying collected evidence.",
                        )
                    ],
                    "node_trace": [{"node": "execute_specialists_fanout", "at": _utc_ms(), "status": "stopped_gracefully"}],
                }
            if resume_payload.get("new_budget_usd") is not None:
                cur_b = working_state.get("budget")
                b_obj = cur_b if isinstance(cur_b, BudgetLedger) else BudgetLedger.model_validate(cur_b or {})
                b_obj = b_obj.model_copy(update={"budget_cap_usd": float(resume_payload["new_budget_usd"])})
                working_state["budget"] = b_obj

        jobs = list(working_state.get("approved_jobs") or [])
        all_candidates: List[Dict[str, Any]] = []
        all_checks: List[Dict[str, Any]] = []
        all_gaps: List[CoverageGap] = []
        total_budget = BudgetLedger()

        for job in jobs:
            tid = str(job["target_id"])
            target = self.targets_by_id[tid]
            interceptor = self._make_interceptor(working_state, target)
            subgraph = job["subgraph"]
            try:
                if subgraph == "redteam":
                    out = await run_redteam_subgraph(
                        job=job,
                        target=target,
                        project=self.deps.project,
                        interceptor=interceptor,
                        emitter=self.emitter,
                        target_connector=self.deps.target_connectors.get(tid),
                        attacker_model=self.deps.llm_models.get("attacker"),
                        external_scanner_runner=self.deps.external_scanner_runner,
                        max_turns=int(self.cfg.get("max_redteam_turns", 6)),
                    )
                elif subgraph == "adversarial_ml":
                    out = await run_adversarial_ml_subgraph(
                        job=job,
                        target=target,
                        project=self.deps.project,
                        interceptor=interceptor,
                        emitter=self.emitter,
                        external_scanner_runner=self.deps.external_scanner_runner,
                    )
                elif subgraph == "mlops_code":
                    out = await run_mlops_code_subgraph(
                        job=job,
                        target=target,
                        project=self.deps.project,
                        interceptor=interceptor,
                        emitter=self.emitter,
                        external_scanner_runner=self.deps.external_scanner_runner,
                    )
                else:
                    all_gaps.append(CoverageGap(node="execute_specialists_fanout", target_id=tid, code="unknown_subgraph", message=f"Unknown subgraph '{subgraph}'."))
                    continue
            except BudgetCapExceeded as exc:
                interrupt_data = {
                    "interrupt_kind": "budget_or_escalation",
                    "spent_usd": exc.spent_usd,
                    "budget_cap_usd": exc.cap_usd,
                    "job_id": job["job_id"],
                    "message": str(exc),
                }
                if self.emitter:
                    await self.emitter.interrupt_required("budget_or_escalation", interrupt_data)
                if native_interrupt and lg_interrupt is not None:
                    res_val = lg_interrupt(interrupt_data)
                    if isinstance(res_val, dict) and str(res_val.get("decision") or "").lower() == "stop_gracefully":
                        all_gaps.append(
                            CoverageGap(
                                node="execute_specialists_fanout",
                                target_id=tid,
                                code="budget_stopped_gracefully",
                                message="Operator stopped execution at budget cap.",
                            )
                        )
                        break
                    if isinstance(res_val, dict) and res_val.get("new_budget_usd") is not None:
                        cur_b = working_state.get("budget")
                        b_obj = cur_b if isinstance(cur_b, BudgetLedger) else BudgetLedger.model_validate(cur_b or {})
                        working_state["budget"] = b_obj.model_copy(update={"budget_cap_usd": float(res_val["new_budget_usd"])})
                    continue
                raise InterruptSignal(payload=interrupt_data) from exc

            all_candidates.extend(out.get("candidate_findings") or [])
            all_checks.extend(out.get("check_results") or [])
            all_gaps.extend(out.get("coverage_gaps") or [])
            if out.get("budget"):
                total_budget = merge_budget(total_budget, out["budget"])

        return {
            "phase": "verifying",
            "candidate_findings": all_candidates,
            "check_results": all_checks,
            "coverage_gaps": all_gaps,
            "budget": total_budget,
            "node_trace": [{"node": "execute_specialists_fanout", "at": _utc_ms(), "jobs": len(jobs), "candidates": len(all_candidates)}],
        }

    async def node_verifier_gate(self, state: Dict[str, Any]) -> Dict[str, Any]:
        out = await run_verifier_subgraph(
            candidates=list(state.get("candidate_findings") or []),
            targets_by_id=self.targets_by_id,
            emitter=self.emitter,
            judge_evaluator=self.deps.judge_evaluator,
            replay_connector_by_target=self.deps.target_connectors,
        )
        return {
            **out,
            "phase": "correlating",
            "node_trace": [{"node": "verifier_gate", "at": _utc_ms(), "verified": len(out["verified_findings"])}],
        }

    async def node_compliance_report_gate(self, state: Dict[str, Any]) -> Dict[str, Any]:
        out = await run_compliance_report_subgraph(
            run_id=str(state["run_id"]),
            project=self.deps.project,
            verified_findings=list(state.get("verified_findings") or []),
            check_results=list(state.get("check_results") or []),
            coverage_gaps=list(state.get("coverage_gaps") or []),
            organization_id=str(state["organization_id"]),
            emitter=self.emitter,
            writer_model=self.deps.llm_models.get("writer"),
        )
        if self.emitter:
            await self.emitter.terminal(
                out["phase"],
                {
                    "finding_count": len(out["verified_findings"]),
                    "report_hash": out["report_hash"],
                    "gaps": len(state.get("coverage_gaps") or []),
                },
            )
        return {
            **out,
            "node_trace": [{"node": "compliance_report_gate", "at": _utc_ms(), "report_hash": out["report_hash"]}],
        }

    # ──────────────────────────── Native StateGraph Compilation ────────────────────────────

    def _build_and_compile_native_langgraph(self) -> Optional[Any]:
        """Compile the real 7-subgraph ``langgraph.graph.StateGraph`` with checkpointer."""
        if not HAS_LANGGRAPH or LGStateGraph is None or lg_interrupt is None or self._lg_saver is None:
            return None

        def _guarded(node_name: str, coro_fn: Callable[[Dict[str, Any]], Any]) -> Callable[[AuditGraphState], Any]:
            async def _wrapped(state: AuditGraphState) -> Dict[str, Any]:
                try:
                    return await coro_fn(dict(state))
                except Exception as exc:
                    # Never swallow LangGraph's own GraphInterrupt signal
                    if type(exc).__name__ == "GraphInterrupt":
                        raise
                    return _safe_error_update(exc, node_name)
            return _wrapped

        async def _lg_approval(state: AuditGraphState) -> Dict[str, Any]:
            interrupt_data = {
                "interrupt_kind": "plan_approval",
                "plan_id": state.get("plan_id"),
                "plan_sha256": state.get("plan_sha256"),
                "scope_hash": state.get("scope_hash"),
                "engagement_sha256": state.get("engagement_sha256"),
                "job_count": len(state.get("approved_jobs") or []),
                "jobs": state.get("approved_jobs") or [],
                "recon_profiles": state.get("recon_profiles") or {},
            }
            if self.emitter:
                await self.emitter.interrupt_required("plan_approval", interrupt_data)
            resume_val = lg_interrupt(interrupt_data)
            try:
                return self._validate_approval_payload(dict(state), resume_val)
            except Exception as exc:
                return _safe_error_update(exc, "human_approval_gate")

        async def _lg_execute(state: AuditGraphState) -> Dict[str, Any]:
            try:
                return await self.node_execute_specialists_fanout(dict(state), native_interrupt=True)
            except Exception as exc:
                if type(exc).__name__ == "GraphInterrupt":
                    raise
                return _safe_error_update(exc, "execute_specialists_fanout")

        def _route_or_end(next_node: str) -> Callable[[AuditGraphState], str]:
            def _router(state: AuditGraphState) -> str:
                if state.get("cancel_requested") or state.get("phase") in ("failed", "cancelled"):
                    return LG_END
                return next_node
            return _router

        builder = LGStateGraph(AuditGraphState)
        builder.add_node("authenticate_and_scope", _guarded("authenticate_and_scope", self.node_authenticate_and_scope))
        builder.add_node("recon_fanout", _guarded("recon_fanout", self.node_recon_fanout))
        builder.add_node("supervisor_planning", _guarded("supervisor_planning", self.node_supervisor_planning))
        builder.add_node("plan_compiler_gate", _guarded("plan_compiler_gate", self.node_plan_compiler_gate))
        builder.add_node("human_approval_gate", _lg_approval)
        builder.add_node("execute_specialists_fanout", _lg_execute)
        builder.add_node("verifier_gate", _guarded("verifier_gate", self.node_verifier_gate))
        builder.add_node("compliance_report_gate", _guarded("compliance_report_gate", self.node_compliance_report_gate))

        builder.add_edge(LG_START, "authenticate_and_scope")
        builder.add_conditional_edges("authenticate_and_scope", _route_or_end("recon_fanout"), {"recon_fanout": "recon_fanout", LG_END: LG_END})
        builder.add_conditional_edges("recon_fanout", _route_or_end("supervisor_planning"), {"supervisor_planning": "supervisor_planning", LG_END: LG_END})
        builder.add_conditional_edges("supervisor_planning", _route_or_end("plan_compiler_gate"), {"plan_compiler_gate": "plan_compiler_gate", LG_END: LG_END})
        builder.add_conditional_edges("plan_compiler_gate", _route_or_end("human_approval_gate"), {"human_approval_gate": "human_approval_gate", LG_END: LG_END})
        builder.add_conditional_edges("human_approval_gate", _route_or_end("execute_specialists_fanout"), {"execute_specialists_fanout": "execute_specialists_fanout", LG_END: LG_END})
        builder.add_conditional_edges("execute_specialists_fanout", _route_or_end("verifier_gate"), {"verifier_gate": "verifier_gate", LG_END: LG_END})
        builder.add_conditional_edges("verifier_gate", _route_or_end("compliance_report_gate"), {"compliance_report_gate": "compliance_report_gate", LG_END: LG_END})
        builder.add_edge("compliance_report_gate", LG_END)
        return builder.compile(checkpointer=self._lg_saver)

    # ──────────────────────────── Native Execution Path ────────────────────────────

    async def _run_native(
        self,
        initial_state: Optional[Dict[str, Any]],
        *,
        organization_id: str,
        thread_id: str,
        resume_command: Optional[ResumeCommand],
    ) -> Dict[str, Any]:
        compiled = self._compiled_native
        assert compiled is not None
        config = {
            "configurable": {
                "thread_id": thread_id,
                "organization_id": organization_id,
                "project_id": str(self.deps.project.get("id") or ""),
            },
            "recursion_limit": int(self.cfg.get("recursion_limit", 60)),
        }

        existing = await compiled.aget_state(config)
        if resume_command is not None and LGCommand is not None:
            stream_input: Any = LGCommand(resume=resume_command.resume)
        elif existing is not None and existing.values:
            # Check if paused at an unresolved interrupt without resume command
            if getattr(existing, "interrupts", None):
                return {
                    "status": "interrupted",
                    "execution_engine": "native_langgraph",
                    "thread_id": thread_id,
                    "interrupt": _extract_interrupt_payload(existing.interrupts),
                    "state": dict(existing.values),
                }
            # Crash recovery: resume natively from the next pending LangGraph node
            stream_input = None
        else:
            if initial_state is None:
                raise ValueError(f"No checkpoint found for thread_id '{thread_id}' and no initial_state provided.")
            stream_input = dict(initial_state)

        last_interrupt: Optional[Dict[str, Any]] = None
        async for chunk in compiled.astream(stream_input, config=config, stream_mode="updates"):
            if isinstance(chunk, dict):
                if "__interrupt__" in chunk:
                    last_interrupt = _extract_interrupt_payload(chunk["__interrupt__"])
                if self.deps.crash_after_node and self.deps.crash_after_node in chunk:
                    crashed_node = self.deps.crash_after_node
                    self.deps.crash_after_node = None
                    raise RuntimeError(f"Simulated process crash immediately after node '{crashed_node}'.")

        snap = await compiled.aget_state(config)
        final_state = dict(snap.values or {})
        pending_ints = getattr(snap, "interrupts", None)
        if last_interrupt is not None or pending_ints:
            return {
                "status": "interrupted",
                "execution_engine": "native_langgraph",
                "thread_id": thread_id,
                "interrupt": last_interrupt or _extract_interrupt_payload(pending_ints),
                "state": final_state,
            }

        status = str(final_state.get("phase") or "completed")
        out: Dict[str, Any] = {
            "status": status,
            "execution_engine": "native_langgraph",
            "thread_id": thread_id,
            "state": final_state,
        }
        if status == "failed" and final_state.get("error"):
            out["error"] = final_state["error"]
        return out

    # ──────────────────────────── Public Run / Resume API ────────────────────────────

    async def run(
        self,
        initial_state: Optional[Dict[str, Any]] = None,
        *,
        organization_id: str,
        thread_id: str,
        resume_command: Optional[ResumeCommand] = None,
    ) -> Dict[str, Any]:
        """Run or resume the durable 7-subgraph audit graph natively via LangGraph."""
        if self._compiled_native is not None:
            return await self._run_native(
                initial_state,
                organization_id=organization_id,
                thread_id=thread_id,
                resume_command=resume_command,
            )

        # Fallback compat loop ONLY when langgraph is not installed
        latest = self.checkpointer.load_latest(organization_id=organization_id, thread_id=thread_id)
        if latest is not None:
            state = dict(latest["state"])
            next_nodes = list(latest.get("next_nodes") or [])
            pending_interrupt = latest.get("pending_interrupt")
            if pending_interrupt and resume_command is None:
                return {
                    "status": "interrupted",
                    "execution_engine": "compat_loop",
                    "thread_id": thread_id,
                    "interrupt": pending_interrupt,
                    "state": state,
                }
        else:
            if initial_state is None:
                raise ValueError(f"No checkpoint found for thread_id '{thread_id}' and no initial_state provided.")
            state = dict(initial_state)
            next_nodes = [self.NODE_ORDER[0]]

        pending_resume = resume_command.resume if resume_command else None

        while next_nodes:
            node_name = next_nodes[0]
            handler = getattr(self, f"node_{node_name}")
            cp_id = f"cp_{uuid.uuid4().hex[:12]}"
            try:
                if node_name in ("human_approval_gate", "execute_specialists_fanout"):
                    update = await handler(state, resume_payload=pending_resume)
                    pending_resume = None
                else:
                    update = await handler(state)
            except InterruptSignal as sig:
                self.checkpointer.save_checkpoint(
                    organization_id=organization_id,
                    thread_id=thread_id,
                    checkpoint_id=cp_id,
                    node=node_name,
                    next_nodes=[node_name],
                    state=state,
                    pending_interrupt=sig.payload,
                )
                return {
                    "status": "interrupted",
                    "execution_engine": "compat_loop",
                    "thread_id": thread_id,
                    "interrupt": sig.payload,
                    "state": state,
                }
            except Exception as exc:
                err = structured_error(getattr(exc, "code", type(exc).__name__), str(exc))
                state = _apply_state_update(state, {"phase": "failed", "error": err})
                self.checkpointer.save_checkpoint(
                    organization_id=organization_id,
                    thread_id=thread_id,
                    checkpoint_id=cp_id,
                    node=node_name,
                    next_nodes=[],
                    state=state,
                )
                return {
                    "status": "failed",
                    "execution_engine": "compat_loop",
                    "thread_id": thread_id,
                    "error": err,
                    "state": state,
                }

            state = _apply_state_update(state, update)
            if state.get("cancel_requested") or state.get("phase") in ("cancelled", "completed", "incomplete", "failed"):
                following: List[str] = []
            else:
                idx = self.NODE_ORDER.index(node_name)
                following = [self.NODE_ORDER[idx + 1]] if idx + 1 < len(self.NODE_ORDER) else []

            self.checkpointer.save_checkpoint(
                organization_id=organization_id,
                thread_id=thread_id,
                checkpoint_id=cp_id,
                node=node_name,
                next_nodes=following,
                state=state,
                pending_interrupt=None,
            )
            if self.deps.crash_after_node == node_name:
                self.deps.crash_after_node = None
                raise RuntimeError(f"Simulated process crash immediately after node '{node_name}'.")
            next_nodes = following

        return {
            "status": str(state.get("phase") or "completed"),
            "execution_engine": "compat_loop",
            "thread_id": thread_id,
            "state": state,
        }


def build_master_graph(deps: AuditGraphDependencies) -> CompiledAuditGraph:
    return CompiledAuditGraph(deps)
