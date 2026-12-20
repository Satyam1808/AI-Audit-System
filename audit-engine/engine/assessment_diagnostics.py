"""Explain incomplete coverage using only the selected run's recorded metadata."""

from collections import Counter


def plan_readiness(snapshot, evaluator=None):
    """Count potential sources once per control. Never predict a passing result."""
    pack = snapshot.get("offline") or {}
    results = pack.get("results") or {}
    missing = []
    incomplete = []
    imported = []
    native = []
    for row in snapshot["controls"]:
        cid = row["id"]
        if cid in results:
            result = results[cid]
            if result.get("status") in ("pass", "fail") and not result.get("missing"):
                imported.append(cid)
            else:
                # An incomplete comparison takes precedence over a native pass.
                incomplete.append(cid)
        elif row.get("native_source"):
            native.append(cid)
        else:
            missing.append(cid)
    return {
        "evaluator": evaluator, "missing": missing, "incomplete": incomplete,
        "imported": imported, "native_candidates": native,
        "possible_count": len(imported) + len(native),
    }


def explain_gaps(run):
    summary = run.get("summary") or {}
    inventory = run.get("inventory") or {}
    snapshot = run.get("checklist_snapshot") or {}
    pack = snapshot.get("offline") or {}
    checklist = inventory.get("checklist_summary") or {}
    totals = checklist.get("totals") or summary.get("control_coverage") or {}
    statuses = checklist.get("control_statuses") or {}
    messages = []
    evaluator = (snapshot.get("readiness") or {}).get("evaluator")
    if evaluator and not evaluator.get("selected") and summary.get("uncertain"):
        messages.append("No independent evaluator was configured at planning time.")
    if totals.get("not_tested"):
        assessed = (totals.get("passed") or 0) + (totals.get("failed") or 0)
        messages.append(f"Checklist assessed {assessed} of {totals.get('applicable', '?')} applicable controls. "
                        f"{totals['not_tested']} untested.")
        pending = [c for c in snapshot.get("controls") or [] if isinstance(c, dict) and c.get("id")
                   and statuses.get(c["id"], "not_tested") == "not_tested"]
        if len(pending) == totals["not_tested"]:
            mapped = [c["id"] for c in pending if c.get("native_source")]
            if mapped:
                messages.append("No decisive result for controls with a built-in evidence source: "
                                + ", ".join(mapped) + ".")
            counts = Counter(c.get("method") for c in pending if not c.get("native_source"))
            for method, label in (("external_attestation", "external attestations"),
                                  ("configuration", "configuration evidence"),
                                  ("recorded_cases", "recorded test cases")):
                if counts[method]:
                    count = counts[method]
                    messages.append(f"{count} untested controls require {label}." if count != 1
                                    else f"1 untested control requires {label}.")
    if pack.get("state") in ("missing", "invalid_or_expired") or (
            totals.get("not_tested") and pack.get("state") == "not_configured"):
        messages.append("Baseline and observation files: " + pack["state"].replace("_", " ") + ".")
    for field, label in (("attempt_errors", "Attempts with errors"), ("uncertain", "Inconclusive attempts"),
                         ("unconfirmed", "Unconfirmed findings")):
        if summary.get(field):
            messages.append(f"{label}: {summary[field]}.")
    checks = {c["id"]: c for c in run.get("checks") or [] if c.get("id")}
    for item in inventory.get("external_scanner_executions") or []:
        name = item.get("slug") or "External tool"
        if item.get("execution") != "succeeded":
            messages.append(f"{name} execution status: {item.get('execution') or 'unknown'}.")
        elif item.get("parse_recognized") is False:
            messages.append(f"{name} finished without a recognized report.")
        else:
            ids = item.get("check_result_ids") or []
            missing = sum(checks.get(cid, {}).get("status") not in ("pass", "fail") for cid in ids)
            if not ids:
                messages.append(f"{name} recorded no checks.")
            elif missing or item.get("partial"):
                messages.append(f"{name} returned partial results ({missing} of {len(ids)} checks undecided).")
    if (inventory.get("discovery_assessments") or {}).get("coverage_complete") is False:
        messages.append("Component assessment coverage was incomplete.")
    return messages
