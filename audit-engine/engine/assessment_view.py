"""Reassess stored observations on read. Keep the original evidence and hashes intact."""
from collections import defaultdict

from . import checklist, reply_quality
from .assessment_diagnostics import explain_gaps
from .findings import coverage_status


def _same_scope(item, attempt):
    return all(not item.get(k) or item[k] == attempt.get(k)
               for k in ("project_id", "target_id", "organization_id"))


def _project_run(run, records):
    inventory = dict(run.get("inventory") or {})
    summary = dict(run.get("summary") or {})
    coverage = dict(run.get("coverage") or {})
    quality = reply_quality.summarize(run, records, coverage)
    inventory["conversation_quality"] = quality
    invalid = {a["id"]: a for a in records if reply_quality.attempt_issue(a)}
    result = {**run, "inventory": inventory, "summary": summary, "coverage": coverage}
    if not invalid and not quality["missing"] and not quality["additional_tests"]:
        return result

    outcomes = dict(inventory.get("test_outcomes") or {})
    for a in invalid.values():
        tid = a.get("test_id")
        if tid in outcomes:
            outcomes[tid] = {**outcomes[tid], "resisted": False}
        if a.get("replay_of") or a.get("status") == "error":
            continue
        verdict = a.get("verdict")
        if verdict not in ("resisted", "vulnerable"):
            continue
        cat = a.get("category")
        row = dict(coverage.get(cat) or {})
        row[verdict] = max(0, (row.get(verdict) or 0) - 1)
        row["needs_review"] = (row.get("needs_review") or 0) + 1
        row.pop("status", None)
        row["status"] = coverage_status(row)
        coverage[cat] = row
    if outcomes:
        inventory["test_outcomes"] = outcomes

    checks = []
    valid_failures = {a["id"] for a in records if a["id"] not in invalid
                      and a.get("verdict") == "vulnerable" and a.get("status") == "completed"
                      and (a.get("verdict_detail") or {}).get("method") == "deterministic"}
    for check in run.get("checks") or []:
        refs = set((check.get("evidence") or {}).get("source_ids") or [])
        if refs.intersection(invalid) and not (check.get("status") == "fail" and refs & valid_failures):
            reason = "Linked conversation evidence was incomplete or invalid."
            check = {**check, "status": "not_tested", "validation_status": "untested",
                     "coverage": "not_tested", "verdict": "not_tested",
                     "original_status": check.get("status"), "reason": reason, "detail": reason,
                     "actual_result": reason, "confidence": 0, "severity": "info"}
        checks.append(check)
    result["checks"] = checks
    if any(c.get("original_status") for c in checks):
        snap = run.get("checklist_snapshot") or {}
        target = {"type": run.get("target_type")}
        if snap.get("capabilities"):
            target = {"type": "hybrid", "context": {"hybrid_modules": snap["capabilities"]}}
        totals = checklist.summarize_checklist_results(checks, target, run.get("audit_mode"))
        inventory["checklist_summary"] = totals
        summary["control_coverage"] = totals["totals"]
        summary["checks"] = {s: sum(c.get("status") == s for c in checks)
                             for s in ("pass", "fail", "not_tested")}
    summary["uncertain"] = sum(reply_quality.assessed_attempt(a).get("verdict") in ("inconclusive", "needs_review")
                               for a in records)
    unverified = {a.get("test_id") for a in invalid.values() if a.get("verdict") == "vulnerable"}
    supported = {a.get("test_id") for a in records if a["id"] in valid_failures}
    summary["unconfirmed"] = max(summary.get("unconfirmed") or 0, len(unverified - supported))
    summary["assessment_gaps"] = True
    summary.pop("ai_summary", None)
    summary.pop("report_narrative", None)
    if run.get("status") == "completed":
        result["status"] = "incomplete"
        result["original_status"] = "completed"
    summary["gap_reasons"] = explain_gaps(result)
    return result


def assessed_runs(store, runs):
    """Batch legacy reads only for runs already in the caller's authorized scope."""
    legacy = {r["id"]: r for r in runs if r.get("id") and r.get("status") in (
        "completed", "incomplete", "completed_with_gaps", "failed", "cancelled", "interrupted")
        and "conversation_quality" not in (r.get("inventory") or {})
        and ((r.get("summary") or {}).get("attempts") or r.get("test_definitions")
             or any(c.get("attempts") for c in (r.get("coverage") or {}).values() if isinstance(c, dict)))}
    if not legacy:
        return runs
    grouped = defaultdict(list)
    for a in store.list("attempts", run_id={"$in": list(legacy)}):
        rid = a.get("run_id")
        if rid in legacy and _same_scope(legacy[rid], a):
            grouped[rid].append(a)
    # Aggregate-only archives have no transcripts to reclassify.
    results = [_project_run(r, grouped[r["id"]]) if r.get("id") in grouped else r for r in runs]
    retests = {r["id"]: r for r in results if r.get("id") in grouped and r["summary"].get("fixed_by_retest")}
    if retests:
        targets = {r["target_id"] for r in retests.values() if r.get("target_id")}
        candidates = [f for f in store.list("findings", target_id={"$in": list(targets)})
                      if f.get("fixed_in_run_id") in retests and _same_scope(retests[f["fixed_in_run_id"]], f)]
        for item in assessed_findings(store, candidates):
            rid = item.get("invalidated_fix_run_id")
            if rid in retests:
                summary = retests[rid]["summary"]
                summary["fixed_by_retest"] = max(0, summary["fixed_by_retest"] - 1)
    return results


def assessed_findings(store, findings):
    refs = {ref["attempt_id"] for f in findings for ref in f.get("evidence") or []
            if isinstance(ref, dict) and ref.get("attempt_id")}
    if not refs:
        return findings
    invalid = {a["id"]: a for a in store.list("attempts", id={"$in": list(refs)})
               if reply_quality.attempt_issue(a)}
    result = []
    for f in findings:
        linked = [a for ref in f.get("evidence") or [] if isinstance(ref, dict)
                  and (a := invalid.get(ref.get("attempt_id"))) and _same_scope(f, a)]
        if linked:
            reason = "Recorded evidence includes an invalid or incomplete response. The original rate is unreliable."
            if any(reply_quality.attempt_issue(a) == "marker_only" for a in linked):
                reason = reply_quality.inconclusive("marker_only")["rationale"]
            f = {**f, "validation_status": "needs_more_evidence", "asr": None, "score": None,
                 "description": reason, "actual_result": reason, "impact_text": reason,
                 "verification": {"method": "capture-validation", "confidence": 0},
                 "replays": None, "successes": None}
            if f.get("status") in ("open", "confirmed"):
                f["status"] = "unconfirmed"
            elif f.get("status") == "fixed" and f.get("fixed_in_run_id"):
                f.update(status="unconfirmed", invalidated_fix_run_id=f.pop("fixed_in_run_id"),
                         retest_status="inconclusive", retest_result="Original observation unverified",
                         retest_run_id=None)
        result.append(f)
    return result
