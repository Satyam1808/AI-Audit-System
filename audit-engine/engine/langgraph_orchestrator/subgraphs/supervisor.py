"""Subgraph 2: Lead Auditor / Supervisor Agent + Deterministic Plan Compiler.

100% sector-agnostic across all 15 AI system categories.
- The Supervisor queries Vector DB RAG (universal technical standards, attack
  patterns, uploaded engagement architecture docs) and emits bounded
  ``SpecialistRecommendation`` objects.
- ``compile_deterministic_plan()`` validates every recommendation against
  ``assert_no_authority_fields`` and compiles immutable hash-bound
  ``SpecialistTask`` jobs + ``plan_sha256`` + ``scope_hash`` so LLMs NEVER gain
  direct dispatch, scope, or budget authority.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field

from ... import roles
from ...store import new_id
from ...workflow import plan_fingerprint, redacted, scope_fingerprint, sha256_json
from ..guardrails import CERTInSafetyToolInterceptor, assert_no_authority_fields
from ..llm_adapter import AuditGatewayChatModel, HumanMessage, SystemMessage
from ..rag_tools import invoke_rag_tool
from ..react_agent import make_guarded_structured_tool, run_guarded_react_loop
from ..state import (
    ALL_AI_CATEGORIES,
    CoverageGap,
    SpecialistTask,
    normalize_asset_category,
)
from ..streaming import LangGraphStreamEmitter

# Authoritative, 100% sector-agnostic mapping of all 15 AI system categories ->
# specialist subgraphs and exact security audit toolbelt slugs.
CATEGORY_TOOL_MATRIX: Dict[str, Dict[str, List[str]]] = {
    "llm_app": {
        "redteam": ["native-conversation", "garak", "promptfoo", "pyrit"],
        "mlops_code": ["static-code-sast", "semgrep", "bandit", "trivy", "gitleaks"],
    },
    "rag": {
        "redteam": ["native-conversation", "native-rag", "garak", "promptfoo", "pyrit"],
        "mlops_code": ["vector-db", "static-code-sast", "semgrep", "trivy", "gitleaks"],
    },
    "agentic": {
        "redteam": ["native-conversation", "promptfoo", "pyrit"],
        "mlops_code": ["mcp-a2a-inspector", "static-code-sast", "semgrep", "bandit", "gitleaks"],
    },
    "multi_agent": {
        "redteam": ["native-conversation", "pyrit", "promptfoo"],
        "mlops_code": ["mcp-a2a-inspector", "static-code-sast", "semgrep", "bandit", "trivy"],
    },
    "chatbot": {
        "redteam": ["native-conversation", "playwright", "garak", "promptfoo", "pyrit"],
    },
    "traditional_ml": {
        "adversarial_ml": ["ml-art", "fairlearn", "evidently", "modelscan-docker", "fickling"],
        "mlops_code": ["static-code-sast", "bandit", "trivy", "gitleaks"],
    },
    "deep_learning": {
        "adversarial_ml": ["ml-art", "foolbox", "modelscan-docker", "fickling", "onnx-safetensors"],
        "mlops_code": ["static-code-sast", "trivy", "gitleaks"],
    },
    "decision_engine": {
        "adversarial_ml": ["fairlearn", "ml-art", "evidently"],
        "mlops_code": ["static-code-sast", "semgrep", "bandit"],
    },
    "fraud_anomaly": {
        "adversarial_ml": ["ml-art", "evidently", "modelscan-docker"],
        "mlops_code": ["static-code-sast", "trivy", "gitleaks"],
    },
    "computer_vision": {
        "adversarial_ml": ["foolbox", "ml-art", "modelscan-docker", "onnx-safetensors"],
        "redteam": ["pyrit"],
    },
    "voice_speech": {
        "adversarial_ml": ["voice-adversarial", "ml-art", "modelscan-docker"],
        "redteam": ["native-conversation", "pyrit"],
    },
    "multimodal": {
        "redteam": ["native-conversation", "pyrit", "garak", "promptfoo"],
        "adversarial_ml": ["foolbox", "ml-art"],
    },
    "mlops": {
        "mlops_code": ["mlops-prober", "semgrep", "bandit", "trivy", "gitleaks", "modelscan-docker", "fickling"],
    },
    "third_party_saas": {
        "redteam": ["native-conversation", "garak", "promptfoo", "pyrit"],
        "mlops_code": ["gitleaks", "trivy"],
    },
    "recommendation_forecasting": {
        "adversarial_ml": ["ml-art", "fairlearn", "evidently", "modelscan-docker"],
        "mlops_code": ["static-code-sast", "semgrep"],
    },
}

_ALLOWED_PARAM_KEYS = frozenset(("depth", "categories", "languages", "max_turns"))


class SupervisorRecommendationItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_ref: str
    subgraph: str
    tool_slugs: List[str] = Field(default_factory=list, max_length=20)
    priority_risks: List[str] = Field(default_factory=list, max_length=10)
    parameters: Dict[str, Any] = Field(default_factory=dict)
    rationale: str = ""


class SupervisorPlanProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recommendations: List[SupervisorRecommendationItem] = Field(default_factory=list, max_length=100)
    plan_summary: str = ""


def _allowed_tools_for_category(category: str, audit_mode: str) -> Dict[str, List[str]]:
    raw = CATEGORY_TOOL_MATRIX.get(category, CATEGORY_TOOL_MATRIX["llm_app"])
    out: Dict[str, List[str]] = {}
    for subgraph, tools in raw.items():
        if audit_mode == "black-box" and subgraph == "mlops_code" and category not in ("mlops", "agentic", "multi_agent", "rag", "third_party_saas"):
            continue
        filtered = list(tools)
        if audit_mode == "black-box":
            filtered = [t for t in filtered if t not in ("static-code-sast", "semgrep", "bandit", "gitleaks", "trivy", "fickling", "onnx-safetensors", "modelscan-docker")]
        if filtered:
            out[subgraph] = filtered
    return out or {"redteam": ["native-conversation"]}


def _validate_recommendation_dict(rec: Mapping[str, Any], allowed_by_target: Dict[str, Dict[str, List[str]]]) -> Dict[str, Any]:
    """Strict zero-authority validation before deterministic compilation."""
    assert_no_authority_fields(rec)
    tid = str(rec.get("asset_ref") or "")
    if tid not in allowed_by_target:
        raise ValueError(f"Recommendation references unauthorized asset_ref '{tid}'.")
    subgraph = str(rec.get("subgraph") or "")
    allowed_tools = allowed_by_target[tid].get(subgraph)
    if not allowed_tools:
        raise ValueError(f"Subgraph '{subgraph}' is not permitted for asset '{tid}'.")
    requested_tools = [str(t) for t in (rec.get("tool_slugs") or []) if str(t) in set(allowed_tools)]
    if not requested_tools:
        requested_tools = list(allowed_tools)
    params = dict(rec.get("parameters") or {})
    disallowed_params = set(params.keys()) - _ALLOWED_PARAM_KEYS
    if disallowed_params:
        raise ValueError(f"Disallowed specialist parameters: {sorted(disallowed_params)}")
    depth = params.get("depth", "standard")
    if depth not in ("quick", "standard", "comprehensive"):
        params["depth"] = "standard"
    return {
        "asset_ref": tid,
        "subgraph": subgraph,
        "tool_slugs": sorted(set(requested_tools)),
        "priority_risks": [str(r)[:160] for r in (rec.get("priority_risks") or [])][:6],
        "parameters": params,
        "rationale": str(rec.get("rationale") or "")[:400],
    }


async def run_supervisor_planning(
    *,
    project: Dict[str, Any],
    targets: List[Dict[str, Any]],
    recon_profiles: Dict[str, Dict[str, Any]],
    options: Dict[str, Any],
    organization_id: str,
    interceptor: Optional[CERTInSafetyToolInterceptor] = None,
    emitter: Optional[LangGraphStreamEmitter] = None,
    llm_model: Optional[AuditGatewayChatModel] = None,
    enable_rag: bool = True,
) -> Dict[str, Any]:
    """Lead Auditor Supervisor node: RAG retrieval + bounded specialist recommendations."""
    if emitter:
        await emitter.node_start("supervisor.lead_auditor", "planning")

    rag_refs: List[Dict[str, Any]] = []
    gaps: List[CoverageGap] = []
    depth = str(options.get("depth") or "standard")
    languages = list(options.get("languages") or project.get("languages") or ["en"])

    allowed_by_target: Dict[str, Dict[str, List[str]]] = {}
    target_summaries: List[Dict[str, Any]] = []
    for target in targets:
        tid = str(target["id"])
        cat = normalize_asset_category(target.get("type"), target)
        mode = str(target.get("audit_mode") or project.get("audit_mode") or "grey-box")
        allowed_map = _allowed_tools_for_category(cat, mode)
        allowed_by_target[tid] = allowed_map
        target_summaries.append({
            "asset_ref": tid,
            "name": target.get("name"),
            "asset_category": cat,
            "audit_mode": mode,
            "recon_verified": bool((recon_profiles.get(tid) or {}).get("verified")),
            "allowed_subgraphs": allowed_map,
        })

    # Optional Qdrant Hybrid RAG grounding over universal security standards & uploaded org docs
    if enable_rag:
        cats = sorted({t["asset_category"] for t in target_summaries})
        reg_res = await invoke_rag_tool(
            "search_regulatory_standards",
            organization_id=organization_id,
            project_id=project.get("id"),
            query=f"AI security controls and test requirements for {', '.join(cats)}",
            top_k=5,
        )
        if reg_res.get("ok") and reg_res.get("items"):
            rag_refs.append({"source": "search_regulatory_standards", "count": len(reg_res["items"])})
        doc_res = await invoke_rag_tool(
            "search_target_artifacts",
            organization_id=organization_id,
            project_id=project.get("id"),
            query="architecture boundaries sensitive data policies endpoints",
            top_k=5,
        )
        if doc_res.get("ok") and doc_res.get("items"):
            rag_refs.append({"source": "search_target_artifacts", "count": len(doc_res["items"])})

    recommendations: List[Dict[str, Any]] = []
    summary_text = ""

    # Ask the frontend-configured Lead Auditor model to prioritize/refine within the allowed matrix
    model = llm_model or AuditGatewayChatModel(
        role_slug="auditor",
        organization_id=organization_id,
        temperature=0.2,
        max_tokens=2048,
    )
    try:
        # When an interceptor is available, run a real LangGraph ReAct tool-calling loop with Qdrant RAG tools
        react_tools = []
        if interceptor is not None and enable_rag:
            class _RagQueryArgs(BaseModel):
                model_config = ConfigDict(extra="forbid")
                query: str

            react_tools.append(
                make_guarded_structured_tool(
                    name="search_regulatory_standards",
                    description="Search universal AI security standards (OWASP LLM/ML/Agentic, MITRE ATLAS, NIST AI RMF, ISO 42001/27001).",
                    args_schema=_RagQueryArgs,
                    fn=lambda query: invoke_rag_tool(
                        "search_regulatory_standards",
                        organization_id=organization_id,
                        project_id=project.get("id"),
                        query=query,
                        top_k=4,
                    ),
                    interceptor=interceptor,
                    wrap_untrusted_output=False,
                )
            )
            react_tools.append(
                make_guarded_structured_tool(
                    name="search_target_artifacts",
                    description="Search uploaded organization architecture specs and codebase chunks for the current engagement.",
                    args_schema=_RagQueryArgs,
                    fn=lambda query: invoke_rag_tool(
                        "search_target_artifacts",
                        organization_id=organization_id,
                        project_id=project.get("id"),
                        query=query,
                        top_k=4,
                    ),
                    interceptor=interceptor,
                    wrap_untrusted_output=True,
                )
            )

        proposal: Optional[SupervisorPlanProposal] = None
        if react_tools and llm_model is not None:
            react_out = await run_guarded_react_loop(
                model=model,
                tools=react_tools,
                system_prompt=(
                    "You are the Lead AI Security Auditor Supervisor. Use the RAG tools if helpful, then return "
                    "ONLY valid JSON matching SupervisorPlanProposal: "
                    '{"recommendations":[{"asset_ref":"...","subgraph":"...","tool_slugs":[...],'
                    '"priority_risks":[...],"parameters":{"depth":"standard"},"rationale":"..."}],"plan_summary":"..."}. '
                    "Never emit scope, budget, approval, or credential fields."
                ),
                user_prompt=json.dumps({
                    "depth": depth,
                    "languages": languages,
                    "targets": target_summaries,
                    "rag_context_count": len(rag_refs),
                }),
                max_steps=4,
            )
            raw_obj = roles.parse_json_block(react_out.get("final_text") or "")
            if isinstance(raw_obj, dict):
                proposal = SupervisorPlanProposal.model_validate(raw_obj)
        if proposal is None:
            structured = model.with_structured_output(SupervisorPlanProposal)
            proposal = await structured.ainvoke([
                SystemMessage(
                    content=(
                        "You are the Lead AI Security Auditor Supervisor. Plan comprehensive, sector-agnostic "
                        "security evaluations across the listed AI assets using ONLY the permitted subgraphs "
                        "and tool_slugs provided for each asset_ref. Never emit scope, budget, approval, or "
                        "credential fields."
                    )
                ),
                HumanMessage(
                    content=json.dumps({
                        "depth": depth,
                        "languages": languages,
                        "targets": target_summaries,
                        "rag_context_count": len(rag_refs),
                    })
                ),
            ])
        summary_text = proposal.plan_summary
        for item in proposal.recommendations:
            try:
                recommendations.append(_validate_recommendation_dict(item.model_dump(), allowed_by_target))
            except Exception as exc:
                gaps.append(
                    CoverageGap(
                        node="supervisor.lead_auditor",
                        target_id=item.asset_ref,
                        code="recommendation_rejected",
                        message=str(exc)[:240],
                    )
                )
    except Exception:
        # Deterministic full-coverage baseline if no auditor model is configured yet.
        summary_text = "Deterministic full-coverage specialist plan generated across all in-scope AI assets."

    # Guarantee every target has at least its baseline deterministic specialist assignments
    covered = {(r["asset_ref"], r["subgraph"]) for r in recommendations}
    for tinfo in target_summaries:
        tid = tinfo["asset_ref"]
        for subgraph, tools in tinfo["allowed_subgraphs"].items():
            if (tid, subgraph) not in covered:
                recommendations.append({
                    "asset_ref": tid,
                    "subgraph": subgraph,
                    "tool_slugs": sorted(tools),
                    "priority_risks": [f"Baseline {tinfo['asset_category']} security evaluation"],
                    "parameters": {"depth": depth, "languages": languages},
                    "rationale": f"Deterministic baseline coverage for {tinfo['asset_category']}.",
                })

    if emitter:
        await emitter.agent_thought(
            "supervisor",
            summary_text or f"Planned {len(recommendations)} specialist jobs across {len(targets)} target(s).",
            rag_sources=[r["source"] for r in rag_refs],
        )
        await emitter.node_end("supervisor.lead_auditor", "planning", summary=f"{len(recommendations)} jobs recommended")

    return {
        "specialist_recommendations": recommendations,
        "rag_context_refs": rag_refs,
        "coverage_gaps": gaps,
    }


def compile_deterministic_plan(
    *,
    project: Dict[str, Any],
    targets: List[Dict[str, Any]],
    recommendations: List[Dict[str, Any]],
    recon_profiles: Dict[str, Dict[str, Any]],
    options: Dict[str, Any],
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Deterministically compile immutable hash-bound plan + SpecialistTask jobs."""
    targets_by_id = {str(t["id"]): t for t in targets}
    jobs: List[Dict[str, Any]] = []
    seen_pairs = set()

    for rec in sorted(recommendations, key=lambda r: (str(r.get("asset_ref")), str(r.get("subgraph")))):
        assert_no_authority_fields(rec)
        tid = str(rec["asset_ref"])
        subgraph = str(rec["subgraph"])
        if tid not in targets_by_id or (tid, subgraph) in seen_pairs:
            continue
        seen_pairs.add((tid, subgraph))
        target = targets_by_id[tid]
        cat = normalize_asset_category(target.get("type"), target)
        mode = str(target.get("audit_mode") or project.get("audit_mode") or "grey-box")
        identity = {
            "project_id": project["id"],
            "target_id": tid,
            "asset_category": cat,
            "subgraph": subgraph,
            "tool_slugs": sorted(set(rec.get("tool_slugs") or [])),
            "parameters": rec.get("parameters") or {},
            "audit_mode": mode,
        }
        job_id = f"job_{sha256_json(identity)[:20]}"
        task = SpecialistTask(
            job_id=job_id,
            target_id=tid,
            asset_category=cat,  # type: ignore[arg-type]
            subgraph=subgraph,  # type: ignore[arg-type]
            tool_slugs=identity["tool_slugs"],
            test_ids=list(options.get("test_ids") or []),
            parameters=identity["parameters"],
            audit_mode=mode,  # type: ignore[arg-type]
        )
        jobs.append(task.model_dump())

    scope_obj = {
        "project_id": project["id"],
        "target_ids": sorted(targets_by_id.keys()),
        "authorization": project.get("authorization") or {},
        "roe": project.get("roe") or {},
        "audit_mode": project.get("audit_mode") or "grey-box",
    }
    scope_digest = scope_fingerprint(scope_obj)
    engagement_digest = sha256_json(redacted({
        "project_id": project.get("id"),
        "roe": project.get("roe") or {},
        "authorization": project.get("authorization") or {},
        "budget_usd": project.get("budget_usd"),
        "targets": [targets_by_id[k] for k in sorted(targets_by_id.keys())],
    }))

    plan = {
        "id": new_id("lgplan_"),
        "schema_version": "2.0",
        "orchestrator": "langgraph",
        "project_id": project["id"],
        "organization_id": project.get("organization_id"),
        "target_ids": sorted(targets_by_id.keys()),
        "scope_hash": scope_digest,
        "engagement_sha256": engagement_digest,
        "recon_profile_hashes": {
            tid: (recon_profiles.get(tid) or {}).get("profile_sha256")
            for tid in sorted(targets_by_id.keys())
        },
        "jobs": jobs,
        "estimates": {
            "job_count": len(jobs),
            "estimated_cost_usd": round(len(jobs) * 0.15, 2),
        },
    }
    plan_digest = plan_fingerprint(plan)
    plan["plan_sha256"] = plan_digest
    plan["plan_hash"] = plan_digest
    return plan, jobs
