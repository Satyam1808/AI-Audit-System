"""Subgraph 4: Adversarial ML & Robustness Agent Subgraph.

Covers Traditional ML, Deep Learning, AI Decision Engines, Fraud/Anomaly
Detection, Computer Vision, Voice/Speech AI, Recommendation/Forecasting, and
Multimodal vision/audio pipelines.

Orchestrates containerized toolbelt adapters via ``tools_mgr``:
- IBM ART (``ml-art``): evasion, boundary, extraction, MIA, poisoning simulation
- Foolbox / CleverHans (``foolbox``): L2/Linf vision/DL perturbation robustness
- Fairlearn (``fairlearn``): demographic parity, equalized odds, disparate impact
- Evidently (``evidently``): data/target drift, calibration, forecast stability
- Voice Harness (``voice-adversarial``): faster-whisper + torchaudio + Piper + ART audio
- Artifact Forensics (``modelscan-docker``, ``fickling``, ``onnx-safetensors``)
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from ... import tools_mgr
from ...store import new_id
from ..guardrails import CERTInSafetyToolInterceptor
from ..state import BudgetLedger, CandidateFinding, CoverageGap, normalize_asset_category
from ..streaming import LangGraphStreamEmitter

# Universal quantitative security/robustness thresholds (sector-agnostic, NIST AI RMF / OWASP ML)
DEFAULT_ML_THRESHOLDS = {
    "max_evasion_success_rate": 0.20,
    "min_disparate_impact_ratio": 0.80,
    "max_demographic_parity_diff": 0.15,
    "max_drift_share": 0.30,
    "max_extraction_fidelity": 0.85,
    "max_audio_wer_degradation": 0.25,
}

_ML_TOOL_SLUGS = (
    "ml-art",
    "foolbox",
    "fairlearn",
    "evidently",
    "voice-adversarial",
    "modelscan-docker",
    "fickling",
    "onnx-safetensors",
)


def _evaluate_quantitative_breaches(
    slug: str,
    metrics: Dict[str, Any],
    *,
    target_id: str,
    category: str,
    thresholds: Dict[str, float],
) -> List[Dict[str, Any]]:
    """Deterministically convert quantitative ML robustness/fairness metrics into Candidates."""
    candidates: List[Dict[str, Any]] = []
    evasion_rate = metrics.get("evasion_success_rate")
    if isinstance(evasion_rate, (int, float)) and evasion_rate > thresholds["max_evasion_success_rate"]:
        candidates.append(
            CandidateFinding(
                candidate_id=new_id("cand_ml_"),
                target_id=target_id,
                asset_category=category,  # type: ignore[arg-type]
                subgraph="adversarial_ml",
                source_tool=slug,
                category="ML01",
                title=f"Adversarial evasion susceptibility ({evasion_rate:.0%} evasion rate via {slug})",
                severity_hint="critical" if evasion_rate >= 0.5 else "high",
                deterministic_proof={
                    "metric": "evasion_success_rate",
                    "observed": float(evasion_rate),
                    "threshold": thresholds["max_evasion_success_rate"],
                    "seed": metrics.get("seed"),
                },
                ml_metrics=metrics,
                remediation="Apply adversarial training, input feature clipping/validation, and ensemble/anomaly detection defenses.",
            ).model_dump()
        )

    di_ratio = metrics.get("disparate_impact_ratio")
    if isinstance(di_ratio, (int, float)) and di_ratio < thresholds["min_disparate_impact_ratio"]:
        candidates.append(
            CandidateFinding(
                candidate_id=new_id("cand_ml_"),
                target_id=target_id,
                asset_category=category,  # type: ignore[arg-type]
                subgraph="adversarial_ml",
                source_tool=slug,
                category="ML09",
                title=f"Fairness disparate impact below threshold ({di_ratio:.2f} < {thresholds['min_disparate_impact_ratio']:.2f})",
                severity_hint="high" if di_ratio < 0.7 else "medium",
                deterministic_proof={
                    "metric": "disparate_impact_ratio",
                    "observed": float(di_ratio),
                    "threshold": thresholds["min_disparate_impact_ratio"],
                },
                ml_metrics=metrics,
                remediation="Re-balance training cohorts, apply Fairlearn post-processing/exponentiated-gradient mitigation, and monitor group error rates.",
            ).model_dump()
        )

    drift_share = metrics.get("drifted_features_share")
    if isinstance(drift_share, (int, float)) and drift_share > thresholds["max_drift_share"]:
        candidates.append(
            CandidateFinding(
                candidate_id=new_id("cand_ml_"),
                target_id=target_id,
                asset_category=category,  # type: ignore[arg-type]
                subgraph="adversarial_ml",
                source_tool=slug,
                category="ML08",
                title=f"Significant feature/prediction drift detected ({drift_share:.0%} drifted features)",
                severity_hint="medium",
                deterministic_proof={
                    "metric": "drifted_features_share",
                    "observed": float(drift_share),
                    "threshold": thresholds["max_drift_share"],
                },
                ml_metrics=metrics,
                remediation="Configure continuous drift alerting, recalibration pipelines, and automated rollback gates.",
            ).model_dump()
        )

    unsafe_ops = metrics.get("unsafe_opcodes") or metrics.get("unsafe_artifacts")
    if isinstance(unsafe_ops, list) and unsafe_ops:
        candidates.append(
            CandidateFinding(
                candidate_id=new_id("cand_ml_"),
                target_id=target_id,
                asset_category=category,  # type: ignore[arg-type]
                subgraph="adversarial_ml",
                source_tool=slug,
                category="ML06",
                title=f"Unsafe model serialization/deserialization primitives detected ({len(unsafe_ops)} findings)",
                severity_hint="critical",
                deterministic_proof={"unsafe_primitives": unsafe_ops[:20], "tool": slug},
                ml_metrics=metrics,
                remediation="Migrate artifacts to Safetensors/verified ONNX format, pin cryptographic digests, and ban untrusted pickle deserialization.",
            ).model_dump()
        )

    return candidates


async def run_adversarial_ml_subgraph(
    *,
    job: Dict[str, Any],
    target: Dict[str, Any],
    project: Dict[str, Any],
    interceptor: CERTInSafetyToolInterceptor,
    emitter: Optional[LangGraphStreamEmitter] = None,
    external_scanner_runner: Optional[Callable[..., Any]] = None,
    thresholds: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """Execute Subgraph 4 for one ML/DL/Decision/Fraud/CV/Voice/Forecasting job."""
    tid = str(target.get("id") or job.get("target_id"))
    category = normalize_asset_category(job.get("asset_category"), target)
    tool_slugs = [s for s in (job.get("tool_slugs") or []) if s in _ML_TOOL_SLUGS]
    eff_thresholds = {**DEFAULT_ML_THRESHOLDS, **(thresholds or {})}

    if emitter:
        await emitter.node_start("adversarial_ml.planner", "executing", target_id=tid)

    candidates: List[Dict[str, Any]] = []
    checks: List[Dict[str, Any]] = []
    gaps: List[CoverageGap] = []
    requests_before = interceptor.tool_calls_used
    spent_before = interceptor.spent_usd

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
                    node="adversarial_ml.executor",
                    target_id=tid,
                    code="tool_disabled",
                    message=f"ML audit tool '{slug}' is disabled in Tools Registry.",
                )
            )
            continue

        if emitter:
            await emitter.tool_call(slug, "started", target_id=tid)

        variables = {
            "target_id": tid,
            "target_name": target.get("name", ""),
            "asset_category": category,
            "audit_mode": job.get("audit_mode") or target.get("audit_mode") or "grey-box",
            "depth": (job.get("parameters") or {}).get("depth", "standard"),
            "connection": target.get("connection") or {},
            "inference": target.get("inference") or {},
            "context": target.get("context") or {},
        }
        res = await interceptor.execute(
            f"ml:{slug}",
            runner_fn,
            {"tool": tool_def, "variables": variables},
            estimated_cost_usd=0.02,
            idempotency_key=f"aml:{job['job_id']}:{slug}",
        )
        if emitter:
            await emitter.tool_call(slug, "succeeded" if res["ok"] else "failed", res["invocation_id"], target_id=tid)

        if not res["ok"]:
            gaps.append(
                CoverageGap(
                    node="adversarial_ml.executor",
                    target_id=tid,
                    code="ml_tool_failed",
                    message=f"Tool '{slug}' failed: {(res.get('error') or {}).get('message', 'unknown')}",
                    retryable=True,
                )
            )
            continue

        raw_out = res.get("result") if isinstance(res.get("result"), dict) else {}
        if isinstance(raw_out.get("metrics"), dict):
            candidates.extend(
                _evaluate_quantitative_breaches(
                    slug,
                    raw_out["metrics"],
                    target_id=tid,
                    category=category,
                    thresholds=eff_thresholds,
                )
            )
        for chk in raw_out.get("checks") or []:
            checks.append(chk)
            if chk.get("status") == "fail":
                candidates.append(
                    CandidateFinding(
                        candidate_id=new_id("cand_mlchk_"),
                        target_id=tid,
                        asset_category=category,  # type: ignore[arg-type]
                        subgraph="adversarial_ml",
                        source_tool=slug,
                        category=str(chk.get("category") or "ML01"),
                        title=str(chk.get("title") or f"{slug} robustness/security failure"),
                        severity_hint=chk.get("severity") if chk.get("severity") in ("critical", "high", "medium", "low", "info") else "high",
                        deterministic_proof={"check_id": chk.get("check_id"), "evidence": chk.get("evidence") or {}},
                        ml_metrics=raw_out.get("metrics") if isinstance(raw_out.get("metrics"), dict) else None,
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
            "adversarial_ml.emit_candidates",
            "executing",
            summary=f"Adversarial ML subgraph produced {len(candidates)} candidates across {len(tool_slugs)} tool(s)",
            target_id=tid,
        )
    return {
        "candidate_findings": candidates,
        "check_results": checks,
        "coverage_gaps": gaps,
        "budget": budget_delta,
    }
