"""Subgraph 7: Cross-Asset Correlation, Universal Compliance & Grounded Report Writer.

100% sector-agnostic: maps verified findings strictly to universal technical AI
security standards (OWASP LLM Top 10, OWASP ML Security Top 10, OWASP Agentic AI,
MITRE ATLAS, NIST AI RMF / AI 600-1, ISO/IEC 42001 & 27001, OWASP ASVS, and
general CERT-In audit best practices).

Deterministically enforces ``grounded_report_verifier`` so every finding_id and
evidence_sha256 cited in the final report exists in ``verified_findings``.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional

from ...workflow import WorkflowError, sha256_json
from ..llm_adapter import AuditGatewayChatModel, HumanMessage, SystemMessage
from ..rag_tools import invoke_rag_tool
from ..state import CoverageGap, UNIVERSAL_FRAMEWORK_KEYS
from ..streaming import LangGraphStreamEmitter

_CITED_FINDING_RE = re.compile(r"\b(find_[A-Za-z0-9]+)\b")


def _correlate_deterministic(verified_findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Group findings sharing root category across >= 2 targets into systemic clusters."""
    by_cat: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for f in verified_findings:
        by_cat[str(f.get("category") or "OTHER")].append(f)

    clusters: List[Dict[str, Any]] = []
    idx = 1
    for cat, items in sorted(by_cat.items()):
        target_ids = sorted({str(i.get("target_id")) for i in items})
        if len(items) >= 2 or len(target_ids) >= 2:
            cluster_id = f"SYS-{idx:02d}"
            idx += 1
            for it in items:
                it["correlation_cluster_id"] = cluster_id
            clusters.append({
                "cluster_id": cluster_id,
                "category": cat,
                "affected_targets": target_ids,
                "finding_ids": [i["finding_id"] for i in items],
                "count": len(items),
                "summary": f"Shared {cat} weakness observed across {len(target_ids)} asset(s) ({len(items)} verified findings).",
            })
    return clusters


def _build_universal_compliance_matrix(verified_findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    matrix: Dict[str, Dict[str, List[str]]] = {fw: {} for fw in UNIVERSAL_FRAMEWORK_KEYS}
    for f in verified_findings:
        fid = f["finding_id"]
        for fw, controls in (f.get("frameworks") or {}).items():
            if fw not in matrix:
                continue
            for ctrl in controls:
                matrix[fw].setdefault(str(ctrl), []).append(fid)
    return {
        fw: [
            {"control_id": cid, "status": "gap", "finding_ids": sorted(set(fids))}
            for cid, fids in sorted(ctrl_map.items())
        ]
        for fw, ctrl_map in matrix.items()
        if ctrl_map
    }


def verify_grounded_report(
    report: Dict[str, Any],
    verified_findings: List[Dict[str, Any]],
) -> str:
    """Deterministic grounding check matching workflow.py's ungrounded_report invariant."""
    if report.get("grounded") is not True:
        raise WorkflowError("ungrounded_report", "Report must explicitly assert grounded=True.")
    valid_finding_ids = {f["finding_id"] for f in verified_findings}
    valid_finding_hashes = {f["finding_sha256"] for f in verified_findings if f.get("finding_sha256")}
    valid_evidence_hashes = {f["evidence_sha256"] for f in verified_findings if f.get("evidence_sha256")}

    if not set(report.get("finding_hashes") or []).issubset(valid_finding_hashes):
        raise WorkflowError("ungrounded_report", "Report references unknown finding hashes.")
    if not set(report.get("evidence_hashes") or []).issubset(valid_evidence_hashes):
        raise WorkflowError("ungrounded_report", "Report references unknown evidence hashes.")

    # Ensure AI narrative never hallucinates nonexistent finding IDs
    narrative = f"{report.get('executive_summary', '')}\n{report.get('technical_narrative', '')}"
    cited_ids = set(_CITED_FINDING_RE.findall(narrative))
    unknown_citations = cited_ids - valid_finding_ids
    if unknown_citations:
        raise WorkflowError(
            "ungrounded_report",
            f"Report narrative cited non-existent finding IDs: {sorted(unknown_citations)}",
        )
    return sha256_json(report)


async def run_compliance_report_subgraph(
    *,
    run_id: str,
    project: Dict[str, Any],
    verified_findings: List[Dict[str, Any]],
    check_results: List[Dict[str, Any]],
    coverage_gaps: List[CoverageGap],
    organization_id: str,
    emitter: Optional[LangGraphStreamEmitter] = None,
    writer_model: Optional[AuditGatewayChatModel] = None,
) -> Dict[str, Any]:
    """Execute Subgraph 7: Correlate -> Map Universal Standards -> Draft -> Verify Grounding."""
    if emitter:
        await emitter.node_start("compliance_report.correlator", "correlating")

    findings_copy = [dict(f) for f in verified_findings]
    clusters = _correlate_deterministic(findings_copy)

    # Enrich with Qdrant semantic cross-asset correlation when Vector DB is active
    rag_corr = await invoke_rag_tool(
        "correlate_project_findings",
        organization_id=organization_id,
        project_id=project.get("id"),
        findings=findings_copy,
    )
    if rag_corr.get("ok") and isinstance(rag_corr.get("clusters"), list) and rag_corr["clusters"]:
        clusters = rag_corr["clusters"]

    compliance_matrix = _build_universal_compliance_matrix(findings_copy)
    severity_counts = {sev: 0 for sev in ("critical", "high", "medium", "low", "info")}
    for f in findings_copy:
        sev = str(f.get("severity") or "info")
        if sev in severity_counts:
            severity_counts[sev] += 1

    facts = {
        "run_id": run_id,
        "project_name": project.get("name"),
        "confirmed_findings_count": len(findings_copy),
        "severity_counts": severity_counts,
        "systemic_clusters": clusters,
        "findings": [
            {
                "finding_id": f["finding_id"],
                "target_id": f["target_id"],
                "asset_category": f["asset_category"],
                "category": f["category"],
                "severity": f["severity"],
                "title": f["title"],
                "verification_method": f["verification_method"],
                "asr": f.get("asr"),
            }
            for f in findings_copy[:50]
        ],
        "coverage_gaps_count": len(coverage_gaps),
        "frameworks_with_gaps": sorted(compliance_matrix.keys()),
    }

    exec_summary = ""
    tech_narrative = ""
    if emitter:
        await emitter.node_start("compliance_report.writer", "reporting")

    model = writer_model or AuditGatewayChatModel(
        role_slug="writer",
        organization_id=organization_id,
        temperature=0.2,
        max_tokens=1800,
    )
    try:
        msg = await model.ainvoke([
            SystemMessage(
                content=(
                    "You are the AI Security Audit Report Writer Agent. Write a concise, sector-agnostic "
                    "executive summary and technical posture analysis using ONLY the verified JSON facts supplied. "
                    "Cite exact finding_id values in brackets (e.g. [find_abc123]). Never invent finding IDs, "
                    "counts, or unsupported claims. Explicitly state if coverage_gaps_count > 0."
                )
            ),
            HumanMessage(content=json.dumps(facts)),
        ])
        exec_summary = str(msg.content or "").strip()[:3000]
        tech_narrative = f"Verified {len(findings_copy)} finding(s) across {len(compliance_matrix)} universal standard(s)."
    except Exception:
        exec_summary = (
            f"Audit run {run_id} verified {len(findings_copy)} confirmed finding(s) "
            f"(critical={severity_counts['critical']}, high={severity_counts['high']}, "
            f"medium={severity_counts['medium']}, low={severity_counts['low']}) "
            f"with {len(coverage_gaps)} coverage gap(s)."
        )
        tech_narrative = (
            f"Cross-asset correlation identified {len(clusters)} systemic cluster(s) mapped against "
            f"universal AI security standards ({', '.join(sorted(compliance_matrix.keys())) or 'none triggered'})."
        )

    report = {
        "grounded": True,
        "run_id": run_id,
        "project_id": project.get("id"),
        "severity_counts": severity_counts,
        "finding_count": len(findings_copy),
        "finding_hashes": sorted({f["finding_sha256"] for f in findings_copy if f.get("finding_sha256")}),
        "evidence_hashes": sorted({f["evidence_sha256"] for f in findings_copy if f.get("evidence_sha256")}),
        "correlation_clusters": clusters,
        "compliance_matrix": compliance_matrix,
        "executive_summary": exec_summary,
        "technical_narrative": tech_narrative,
        "gaps": [g.model_dump() if hasattr(g, "model_dump") else dict(g) for g in coverage_gaps],
        "status": "incomplete" if coverage_gaps else "completed",
    }

    # Deterministic grounding verifier — raises WorkflowError if ungrounded
    report_hash = verify_grounded_report(report, findings_copy)

    if emitter:
        await emitter.node_end(
            "compliance_report.grounded_verifier",
            "reporting",
            summary=f"Grounded report verified (hash={report_hash[:12]}, status={report['status']})",
        )

    return {
        "verified_findings": findings_copy,
        "correlation_clusters": clusters,
        "compliance_matrix": compliance_matrix,
        "report_draft": report,
        "report_hash": report_hash,
        "phase": "incomplete" if coverage_gaps else "completed",
    }
