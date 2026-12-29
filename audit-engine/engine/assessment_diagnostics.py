"""Explain incomplete coverage using only the selected run's recorded metadata."""

from collections import Counter


def module_input_gaps(target, selected):
    """Identify absent inputs for the passive discovery adapters without contacting targets."""
    ctx = target.get("context") or {}
    gaps = {}
    for name, key, fields, message in (
        ("architecture", "architecture", (), "Architecture checks require an explicit component and data-flow graph."),
        ("ai_api", "ai_api", ("observed_responses", "responses", "verified_config", "configuration"),
         "API checks require recorded HTTP observations or verified configuration. A connection alone is insufficient."),
        ("vector_db", "vector_db", ("observed_responses", "observations"),
         "Vector database checks require recorded observations and tenant fixtures."),
        ("model_infrastructure", "model_infrastructure", (),
         "Serving checks require deployment or registry configuration."),
    ):
        data = ctx.get(key)
        if name in selected and (not isinstance(data, dict) or not data or (fields and not any(data.get(k) for k in fields))):
            gaps[name] = message
    for name, key, field, label in (
        ("agent_security", "agent_security", "broker", "Agent scenarios"),
        ("chatbot_isolation", "conversation_isolation", "fixture", "Chat session isolation"),
        ("rag_isolation", "rag_isolation", "fixture", "Retrieval isolation"),
    ):
        if name not in selected:
            continue
        data = ctx.get(key)
        obj = data.get(field) if isinstance(data, dict) else None
        if getattr(obj, "is_test_fixture", False) is not True or getattr(obj, "side_effect_free", False) is not True:
            gaps[name] = f"{label} requires a side-effect-free test integration. Form fields alone cannot supply it."
    return gaps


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
    quality = inventory.get("conversation_quality") or {}
    if quality.get("missing"):
        messages.append(f"{len(quality['missing'])} approved conversation tests have no recorded attempt.")
    if quality.get("additional_tests"):
        messages.append(f"{len(quality['additional_tests'])} recorded tests have no matching plan definition.")
    if quality.get("issues"):
        counts = ", ".join(f"{key} {count}" for key, count in sorted(quality["issues"].items()))
        messages.append(f"Excluded conversation evidence ({counts}).")
    source = inventory.get("model_source") or {}
    if source.get("kind") == "huggingface":
        messages.append(
            f"Hub source {source.get('repo_id')} at {source.get('revision')}. "
            f"{source.get('downloaded_files', 0)} files downloaded, {len(inventory.get('model_files') or [])} "
            f"weight files inventoried, {len(source.get('skipped_large_files') or [])} weights excluded, "
            f"{len(source.get('failed_downloads') or [])} downloads failed."
        )
    direct = Counter(c.get("status") for c in run.get("checks") or []
                     if not c.get("derived") and not c.get("checklist_id"))
    if direct:
        messages.append(f"Checks outside the checklist: {direct['pass']} passed, {direct['fail']} failed, "
                        f"{direct['not_tested']} untested, {direct['not_applicable']} not applicable.")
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
        messages.extend((snapshot.get("module_input_gaps") or {}).values())
    return messages
