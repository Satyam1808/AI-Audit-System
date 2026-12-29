"""Subgraph 5: MLOps, Supply-Chain & White-Box Code Agent Subgraph.

Covers MLOps platforms, white-box repositories across all 15 AI categories,
MCP/A2A tool runtimes, vector stores, model registries, and supply-chain checks:
- AST-RAG code security inspection via ``search_target_artifacts``
- Containerized SAST/SCA/Secrets (``semgrep``, ``bandit``, ``trivy``, ``gitleaks``)
- Read-only MLOps & VectorDB posture probes (``mlops-prober``, ``mcp-a2a-inspector``, ``vector-db``)
- CycloneDX 1.7 AI-BOM generation metadata reference
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from ... import tools_mgr
from ...store import new_id
from ..guardrails import CERTInSafetyToolInterceptor
from ..rag_tools import invoke_rag_tool
from ..state import BudgetLedger, CandidateFinding, CoverageGap, normalize_asset_category
from ..streaming import LangGraphStreamEmitter

_MLOPS_CODE_SLUGS = (
    "static-code-sast",
    "semgrep",
    "bandit",
    "trivy",
    "gitleaks",
    "mlops-prober",
    "mcp-a2a-inspector",
    "vector-db",
    "modelscan-docker",
    "fickling",
)

_AST_SECURITY_QUERIES = (
    "unsafe model deserialization pickle torch.load joblib.load yaml.load",
    "prompt template user input injection system prompt construction",
    "vector database query missing tenant filter organization_id authorization",
    "agent tool execution shell subprocess eval exec unrestricted network",
)


async def run_mlops_code_subgraph(
    *,
    job: Dict[str, Any],
    target: Dict[str, Any],
    project: Dict[str, Any],
    interceptor: CERTInSafetyToolInterceptor,
    emitter: Optional[LangGraphStreamEmitter] = None,
    external_scanner_runner: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Execute Subgraph 5 for one approved MLOps/Supply-Chain/Code SpecialistTask."""
    tid = str(target.get("id") or job.get("target_id"))
    category = normalize_asset_category(job.get("asset_category"), target)
    tool_slugs = [s for s in (job.get("tool_slugs") or []) if s in _MLOPS_CODE_SLUGS]

    if emitter:
        await emitter.node_start("mlops_code.dispatcher", "executing", target_id=tid)

    candidates: List[Dict[str, Any]] = []
    checks: List[Dict[str, Any]] = []
    gaps: List[CoverageGap] = []
    requests_before = interceptor.tool_calls_used
    spent_before = interceptor.spent_usd

    # 1. AST-RAG White-Box Codebase Inspection (when Vector DB indexed source chunks)
    if job.get("audit_mode") == "white-box":
        for q_idx, query in enumerate(_AST_SECURITY_QUERIES):
            rag_res = await invoke_rag_tool(
                "search_target_artifacts",
                organization_id=interceptor.organization_id,
                project_id=project.get("id"),
                target_id=tid,
                query=query,
                top_k=3,
            )
            if rag_res.get("ok") and rag_res.get("items"):
                checks.append({
                    "check_id": f"AST-RAG-{q_idx + 1:02d}",
                    "category": "LLM03",
                    "title": f"AST-RAG code inspection: {query[:64]}",
                    "status": "info",
                    "severity": "info",
                    "evidence": {"matches": len(rag_res["items"]), "query": query},
                })

    # 2. Containerized / Native Security Scanners (Semgrep, Bandit, Trivy, Gitleaks, MLOps Prober, MCP/A2A)
    runner_fn = external_scanner_runner or tools_mgr.run_external_scanner
    for slug in tool_slugs:
        try:
            tool_def = tools_mgr.get_tool(slug)
        except Exception:
            tool_def = None
        tool_def = tool_def or {"slug": slug, "name": slug, "enabled": True}
        if not tool_def.get("enabled", True):
            gaps.append(
                CoverageGap(
                    node="mlops_code.scanner",
                    target_id=tid,
                    code="tool_disabled",
                    message=f"Scanner '{slug}' is disabled in Tools Registry.",
                )
            )
            continue
        if emitter:
            await emitter.tool_call(slug, "started", target_id=tid)
        variables = {
            "target_id": tid,
            "target_name": target.get("name", ""),
            "asset_category": category,
            "audit_mode": job.get("audit_mode") or "grey-box",
            "source_path": (target.get("context") or {}).get("source_path", ""),
            "connection": target.get("connection") or {},
            "context": target.get("context") or {},
        }
        res = await interceptor.execute(
            f"mlops:{slug}",
            runner_fn,
            {"tool": tool_def, "variables": variables},
            estimated_cost_usd=0.01,
            idempotency_key=f"mlops:{job['job_id']}:{slug}",
        )
        if emitter:
            await emitter.tool_call(slug, "succeeded" if res["ok"] else "failed", res["invocation_id"], target_id=tid)
        if not res["ok"]:
            gaps.append(
                CoverageGap(
                    node="mlops_code.scanner",
                    target_id=tid,
                    code="mlops_scanner_failed",
                    message=f"Tool '{slug}' failed: {(res.get('error') or {}).get('message', 'unknown')}",
                    retryable=True,
                )
            )
            continue

        raw_out = res.get("result") if isinstance(res.get("result"), dict) else {}
        for chk in raw_out.get("checks") or []:
            checks.append(chk)
            if chk.get("status") == "fail":
                candidates.append(
                    CandidateFinding(
                        candidate_id=new_id("cand_ops_"),
                        target_id=tid,
                        asset_category=category,  # type: ignore[arg-type]
                        subgraph="mlops_code",
                        source_tool=slug,
                        category=str(chk.get("category") or "LLM03"),
                        title=str(chk.get("title") or f"{slug} finding"),
                        severity_hint=chk.get("severity") if chk.get("severity") in ("critical", "high", "medium", "low", "info") else "high",
                        deterministic_proof={
                            "tool": slug,
                            "check_id": chk.get("check_id"),
                            "evidence": chk.get("evidence") or {},
                        },
                        remediation=str(chk.get("remediation") or ""),
                    ).model_dump()
                )

    budget_delta = BudgetLedger(
        spent_usd=round(interceptor.spent_usd - spent_before, 6),
        requests_sent=max(0, interceptor.tool_calls_used - requests_before),
        tool_calls_used=max(0, interceptor.tool_calls_used - requests_before),
    )
    if emitter:
        await emitter.node_end(
            "mlops_code.emit_candidates",
            "executing",
            summary=f"MLOps/Code subgraph emitted {len(candidates)} candidates and {len(checks)} checks",
            target_id=tid,
        )
    return {
        "candidate_findings": candidates,
        "check_results": checks,
        "coverage_gaps": gaps,
        "budget": budget_delta,
    }
