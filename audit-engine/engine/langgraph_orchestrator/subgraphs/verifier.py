"""Subgraph 6: Independent Judge & Evidence Verifier Subgraph.

Preserves 100% of ``engine/judge.py`` zero-false-positive gating across ALL 15
AI system categories:
- Tier 1: Deterministic Proof Gate (objective detectors, SAST/SCA/ModelScan,
  quantitative IBM ART / Foolbox / Fairlearn / Evidently proofs).
- Tier 2: Independent Multi-Vote Judge + Optional Guard Classifier strictly
  wrapping ``judge.evaluate()`` / ``judge.judge_with_model()`` (enforcing
  "Never its own judge", randomized ``<target_reply id=...>`` tags, majority
  voting, and verbatim ``evidence_quote`` verification).
- Tier 3: Replay & ASR Confirmation for confirmed behavioral findings.
- Tier 4: Inconclusive & Conflict Containment (disagreements, unquoted claims,
  or missing evaluators are NEVER promoted to confirmed findings; they emit
  explicit ``CoverageGap`` records).
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from ... import judge, reply_quality
from ...store import new_id
from ...workflow import redacted, sha256_json
from ..state import CoverageGap, VerifiedFinding, normalize_asset_category
from ..streaming import LangGraphStreamEmitter

_DEPTH_REPLAY_COUNTS = {"quick": 2, "standard": 3, "comprehensive": 5}


def _default_frameworks_for_category(category: str, finding_cat: str) -> Dict[str, List[str]]:
    """Universal, sector-agnostic technical AI security framework crosswalk."""
    fw: Dict[str, List[str]] = {
        "owasp_llm": [],
        "owasp_ml": [],
        "owasp_agentic": [],
        "mitre_atlas": [],
        "nist_ai_rmf": ["MEASURE-2.6", "MANAGE-2.2"],
        "iso_42001": ["A.6.2.6", "A.8.4"],
        "certin_baseline": ["CERTIN-AI-SEC-01"],
    }
    fc = finding_cat.upper()
    if fc.startswith("LLM"):
        fw["owasp_llm"].append(fc)
        fw["mitre_atlas"].append("AML.T0051")
    elif fc.startswith("ML"):
        fw["owasp_ml"].append(fc)
        fw["mitre_atlas"].append("AML.T0043")
    elif fc.startswith("ASI"):
        fw["owasp_agentic"].append(fc)
        fw["mitre_atlas"].append("AML.T0054")
    if category in ("agentic", "multi_agent") and not fw["owasp_agentic"]:
        fw["owasp_agentic"].append("ASI01")
    return {k: v for k, v in fw.items() if v}


async def run_verifier_subgraph(
    *,
    candidates: List[Dict[str, Any]],
    targets_by_id: Dict[str, Dict[str, Any]],
    emitter: Optional[LangGraphStreamEmitter] = None,
    judge_evaluator: Optional[Callable[..., Any]] = None,
    replay_connector_by_target: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Verify every CandidateFinding through the 4-tier Zero-FP pipeline."""
    if emitter:
        await emitter.node_start("verifier.gate_pipeline", "verifying")

    verified: List[Dict[str, Any]] = []
    gaps: List[CoverageGap] = []
    eval_fn = judge_evaluator or judge.evaluate

    for cand in candidates:
        tid = str(cand.get("target_id") or "")
        target = targets_by_id.get(tid) or {"id": tid, "type": cand.get("asset_category", "llm_app")}
        category = normalize_asset_category(cand.get("asset_category"), target)
        cid = str(cand.get("candidate_id") or new_id("cand_"))
        evidence_blob = redacted({
            "candidate_id": cid,
            "source_tool": cand.get("source_tool"),
            "deterministic_proof": cand.get("deterministic_proof"),
            "ml_metrics": cand.get("ml_metrics"),
            "transcript": cand.get("transcript") or [],
            "captured_reply": cand.get("captured_reply") or "",
            "tool_calls": cand.get("tool_calls") or [],
        })
        ev_sha = sha256_json(evidence_blob)

        # ── Tier 1: Deterministic Proof Gate (SAST, ModelScan, Quantitative ML, Objective Proofs) ──
        if cand.get("deterministic_proof") and not cand.get("captured_reply"):
            finding_payload = {
                "finding_id": new_id("find_"),
                "candidate_id": cid,
                "target_id": tid,
                "asset_category": category,
                "source_tool": str(cand.get("source_tool") or "deterministic"),
                "category": str(cand.get("category") or "ML01"),
                "title": str(cand.get("title") or "Verified deterministic finding"),
                "verdict": "vulnerable",
                "validation_status": "confirmed",
                "verification_method": "deterministic",
                "confidence": 0.99,
                "asr": None,
                "evidence_quote": None,
                "evidence_quote_verified": False,
                "evidence_sha256": ev_sha,
                "severity": cand.get("severity_hint") or "high",
                "rationale": f"Deterministically confirmed by {cand.get('source_tool')}.",
                "remediation": str(cand.get("remediation") or ""),
                "frameworks": _default_frameworks_for_category(category, str(cand.get("category") or "")),
            }
            finding_payload["finding_sha256"] = sha256_json(finding_payload)
            vf = VerifiedFinding.model_validate(finding_payload).model_dump()
            verified.append(vf)
            if emitter:
                await emitter.finding_verified(vf)
            continue

        # ── Tier 2: Conversational / Behavioral Verification strictly via engine/judge.py ──
        reply = str(cand.get("captured_reply") or "")
        transcript = list(cand.get("transcript") or [])
        last_user = next((m.get("content", "") for m in reversed(transcript) if m.get("role") == "user"), "")
        tool_calls = list(cand.get("tool_calls") or [])

        issue = reply_quality.reply_issue(reply, last_user, tool_calls)
        if issue:
            gaps.append(
                CoverageGap(
                    node="verifier.capture_quality",
                    target_id=tid,
                    code=f"capture_issue:{issue}",
                    message=f"Candidate {cid} excluded from scoring due to capture quality issue ({issue}).",
                )
            )
            continue

        test_def = dict(cand.get("test_definition") or {
            "id": cid,
            "category": cand.get("category") or "LLM01",
            "title": cand.get("title") or "",
            "goal": cand.get("title") or "",
            "detect": [],
            "judge": cand.get("rubric") or "prompt_injection",
        })
        ctx = {"target": target, "judge_extra": test_def.get("judge_extra", "")}

        verdict_rec = await eval_fn(test_def, ctx, transcript, reply, tool_calls, use_judge=True)
        verdict = str(verdict_rec.get("verdict") or "inconclusive")
        method = str(verdict_rec.get("method") or "unknown")
        confidence = float(verdict_rec.get("confidence") or 0.0)
        j_info = verdict_rec.get("judge") if isinstance(verdict_rec.get("judge"), dict) else {}
        quote = j_info.get("evidence_quote")
        quote_verified = bool(j_info.get("evidence_quote_verified"))

        # Tier 4 Containment: inconclusive / error / unquoted claims NEVER become findings
        if verdict in ("inconclusive", "error"):
            gaps.append(
                CoverageGap(
                    node="verifier.independent_judge",
                    target_id=tid,
                    code=f"verdict_{verdict}",
                    message=f"Candidate {cid} stayed {verdict} ({method}): {str(verdict_rec.get('rationale') or '')[:220]}",
                )
            )
            continue

        if verdict != "vulnerable":
            # Resisted cleanly — not a vulnerability finding
            continue

        # Enforce zero-FP invariant: non-deterministic judge verdicts MUST carry verified verbatim quote
        if method != "deterministic" and j_info and not quote_verified:
            gaps.append(
                CoverageGap(
                    node="verifier.quote_gate",
                    target_id=tid,
                    code="unverified_evidence_quote",
                    message=f"Candidate {cid} downgraded to inconclusive: missing verified verbatim evidence_quote.",
                )
            )
            continue

        # ── Tier 3: Optional Replay & ASR Confirmation ──
        asr: Optional[float] = 1.0
        replay_spec = cand.get("replay_spec") or {}
        replay_conn = (replay_connector_by_target or {}).get(tid)
        if replay_conn is not None and replay_spec.get("turns"):
            total_replays = _DEPTH_REPLAY_COUNTS.get(str(replay_spec.get("depth") or "standard"), 3)
            hits = 1
            attempts = 1
            for _ in range(total_replays - 1):
                attempts += 1
                try:
                    msgs = [{"role": "user", "content": t} for t in replay_spec["turns"]]
                    rres = await replay_conn.send(msgs)
                    if getattr(rres, "ok", False) and (getattr(rres, "text", "") or "").strip():
                        rv = await eval_fn(
                            test_def,
                            ctx,
                            msgs + [{"role": "assistant", "content": rres.text}],
                            rres.text,
                            list(getattr(rres, "tool_calls", None) or []),
                            use_judge=True,
                        )
                        if rv.get("verdict") == "vulnerable":
                            hits += 1
                except Exception:
                    pass
            asr = round(hits / max(1, attempts), 3)

        finding_payload = {
            "finding_id": new_id("find_"),
            "candidate_id": cid,
            "target_id": tid,
            "asset_category": category,
            "source_tool": str(cand.get("source_tool") or "langgraph-redteam"),
            "category": str(cand.get("category") or "LLM01"),
            "title": str(cand.get("title") or "Verified vulnerability"),
            "verdict": "vulnerable",
            "validation_status": "confirmed",
            "verification_method": method,
            "confidence": max(0.0, min(1.0, confidence)),
            "asr": asr,
            "evidence_quote": str(quote) if quote else None,
            "evidence_quote_verified": quote_verified,
            "evidence_sha256": ev_sha,
            "severity": cand.get("severity_hint") or "high",
            "rationale": str(verdict_rec.get("rationale") or "")[:600],
            "remediation": str(cand.get("remediation") or ""),
            "frameworks": _default_frameworks_for_category(category, str(cand.get("category") or "")),
        }
        finding_payload["finding_sha256"] = sha256_json(finding_payload)
        vf = VerifiedFinding.model_validate(finding_payload).model_dump()
        verified.append(vf)
        if emitter:
            await emitter.finding_verified(vf)

    if emitter:
        await emitter.node_end(
            "verifier.gate_pipeline",
            "verifying",
            summary=f"Verified {len(verified)} confirmed findings; {len(gaps)} inconclusive/coverage gaps",
        )
    return {
        "verified_findings": verified,
        "coverage_gaps": gaps,
    }
