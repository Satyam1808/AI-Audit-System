"""Evidence-backed audit reports in HTML, Markdown, JSON, and SARIF.

Technical coverage comes only from categories/checks/tests present in the
selected runs. Reporting-framework coverage comes from explicit mappings in
run/catalog snapshots.
"""

import base64
import copy
import html
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import __version__, agents_mgr, checklist, detectors, framework_catalog, frameworks, roles, skills_mgr, tools_mgr
from .assessment_diagnostics import explain_gaps
from .store import store
from .findings import coverage_status
from .assessment_view import assessed_runs, assessed_findings

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_COLOR = {"critical": "#d9381e", "high": "#ff5018", "medium": "#b78328", "low": "#4a6d8c", "info": "#64748b"}
STATUS_LABEL = {
    "vulnerable": "Vulnerable",
    "needs_review": "Inconclusive",
    "partial": "Partial coverage",
    "incomplete": "Incomplete",
    "completed_with_gaps": "Incomplete",
    "resisted": "Resisted",
    "not_tested": "Not tested",
    "not_applicable": "Not applicable",
    "gap": "Gap",
    "no_gap_observed": "No gap observed",
    "failed": "Failed",
    "complete": "Completed",
    "completed": "Completed",
    "recorded": "Recorded",
}
CONFIRMED_OPEN_STATES = ("open", "confirmed")
UNCONFIRMED_VALIDATION = {"unconfirmed", "needs_more_evidence", "uncertain", "needs_review", "untested"}
FAILED_RUN_STATES = {"failed", "cancelled", "interrupted"}
INCOMPLETE_RUN_STATES = {"queued", "running", "paused"}
GAPPED_RUN_STATES = {"incomplete", "completed_with_gaps"}
WORST_STATUS = ["vulnerable", "needs_review", "partial", "not_tested", "resisted", "not_applicable"]

REPORT_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "executive": {
        "name": "Executive Assurance Summary",
        "description": "Leadership summary of actual evidence, confirmed risk, unconfirmed findings, and assessment gaps.",
        "target_types": [],
    },
    "llm_chatbot": {
        "name": "LLM Chatbot Security Report",
        "description": "Chatbot-target technical results and their explicitly mapped reporting controls.",
        "target_types": ["chatbot"],
    },
    "rag": {
        "name": "RAG Application Security Report",
        "description": "RAG-target evidence including retrieval and application-layer checks.",
        "target_types": ["rag"],
    },
    "agent": {
        "name": "AI Agent Security Report",
        "description": "Agent-target evidence for goals, identity, tools, memory, and related technical modules.",
        "target_types": ["agent"],
    },
    "vector_db": {
        "name": "Vector Database & Retrieval Report",
        "description": "Only recorded vector, embedding, retrieval, document-access, and tenant-isolation evidence.",
        "target_types": ["rag"],
        "focus": "vector",
    },
    "model_infrastructure": {
        "name": "Model & Infrastructure Security Report",
        "description": "Model-target artifact, inference, serving, supply-chain, and infrastructure evidence.",
        "target_types": ["model"],
    },
    "ai_api": {
        "name": "AI API Security Report",
        "description": "Recorded API, HTTP, endpoint, authentication, and inference-serving checks; absent evidence stays Not tested.",
        "target_types": ["chatbot", "rag", "agent", "model"],
        "focus": "api",
    },
    "consolidated": {
        "name": "Consolidated AI System Audit Report",
        "description": "All targets and evidence in the selected run or latest-run-per-target project scope.",
        "target_types": [],
    },
    "remediation_retest": {
        "name": "Remediation & Re-test Report",
        "description": "Confirmed remediation work, unconfirmed signals, retest state, and remaining evidence gaps.",
        "target_types": [],
        "focus": "retest",
    },
}
DEFAULT_REPORT_TYPE = "consolidated"


def report_templates() -> List[Dict[str, Any]]:
    """Serializable template registry for API/frontends (there is no MCP template)."""
    return [{"id": key, **copy.deepcopy(value)} for key, value in REPORT_TEMPLATES.items()]


def severity_rank(severity: Optional[str]) -> int:
    return SEV_ORDER.index(severity) if severity in SEV_ORDER else len(SEV_ORDER) - 1


_LOGO_PATH = Path(__file__).resolve().parent / "assets" / "certin_logo.png"


@lru_cache(maxsize=1)
def _report_logo_data_uri() -> Optional[str]:
    try:
        raw = _LOGO_PATH.read_bytes()
    except OSError:
        return None
    if not raw:
        return None
    return "data:image/png;base64," + base64.b64encode(raw).decode("ascii")


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _mask_secrets(text: str) -> str:
    out = text or ""
    patterns = [*detectors._SECRET_PATTERNS, ("Planted audit secret", r"\bAUDIT-[A-Za-z0-9]{6,}\b")]
    for _, rx in patterns:
        out = re.sub(rx, lambda match: detectors.mask(match.group(0)), out)
    return out


def _redact_finding(value: Any) -> Any:
    if isinstance(value, str):
        return _mask_secrets(value)
    if isinstance(value, dict):
        return {key: _redact_finding(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_finding(item) for item in value]
    return value


def _is_unconfirmed(finding: Dict[str, Any]) -> bool:
    return finding.get("status") == "unconfirmed" or (
        finding.get("status") == "open" and finding.get("validation_status") in UNCONFIRMED_VALIDATION
    )


def _is_confirmed_open(finding: Dict[str, Any]) -> bool:
    return finding.get("status") in CONFIRMED_OPEN_STATES and not _is_unconfirmed(finding)


def _evidence_refs(finding: Dict[str, Any]) -> List[Dict[str, Any]]:
    refs = []
    for evidence in finding.get("evidence") or []:
        if not isinstance(evidence, dict):
            continue
        ref = {
            "attempt_id": evidence.get("attempt_id"),
            "check_result_id": evidence.get("check_result_id"),
            "sha256": evidence.get("sha256"),
        }
        if ref["attempt_id"] or ref["check_result_id"]:
            refs.append(ref)
    return refs


def _evidence_text(finding: Dict[str, Any], limit: int = 6) -> str:
    refs = _evidence_refs(finding)[:limit]
    if not refs:
        return "No evidence reference recorded"
    return "; ".join(
        f"{ref.get('attempt_id') or ref.get('check_result_id')}"
        + (f" sha256:{str(ref.get('sha256') or '')[:16]}…" if ref.get("sha256") else "")
        for ref in refs
    )


def _attach_observation(finding, selected_runs):
    """Link existing records only. A reference does not authenticate the underlying artifact."""
    run_id = finding.get("last_seen_run_id") or finding.get("run_id")
    run = selected_runs.get(run_id)
    if not run or run.get("target_id") != finding.get("target_id"):
        # A finding is updated in place on subsequent runs. Its current evidence
        # must not be attributed to an older occurrence or a different target.
        for key in ("evidence", "reproduction", "reply_excerpt", "actual_result", "verification",
                    "impact_text", "asr", "replays", "successes", "replay_errors", "provenance"):
            finding.pop(key, None)
        finding["description"] = "No observation from the selected run is available for this finding."
        finding["proof_of_concept"] = {"status": "outside_scope", "references": []}
        return
    refs = _evidence_refs(finding)
    if not refs:
        status = "missing"
    elif _is_unconfirmed(finding) or finding.get("validation_status") != "confirmed":
        status = "inconclusive"
    elif not finding.get("actual_result") or not all(
            re.fullmatch(r"[0-9a-fA-F]{64}", str(ref.get("sha256") or "")) for ref in refs):
        status = "partial"
    else:
        status = "linked"
    record = {
        "status": status, "run_id": run_id, "completed_at": run.get("completed_at"),
        "method": (finding.get("verification") or {}).get("validation_method"),
        "expected": finding.get("expected_result"), "observed": finding.get("actual_result"),
        "references": refs,
    }
    if finding.get("replays") and finding.get("successes") is not None:
        record["selected_attempts"] = {"total": finding["replays"], "observed": finding["successes"],
                                       "errors": finding.get("replay_errors", 0)}
    finding["proof_of_concept"] = _redact_finding(record)


def _observation_rows(finding):
    record = finding.get("proof_of_concept") or {}
    label = {
        "linked": "Recorded observation with evidence references",
        "inconclusive": "Inconclusive evidence",
        "partial": "Incomplete observation or evidence hash",
        "outside_scope": "Evidence unavailable for the selected run",
    }.get(record.get("status"), "No evidence reference recorded")
    yield "Evidence status", label
    if record.get("run_id"):
        yield "Source run", record["run_id"]
    if record.get("completed_at"):
        yield "Run finished", record["completed_at"]
    if record.get("method"):
        yield "Validation method", record["method"]
    yield "Expected Result", record.get("expected") or "Not recorded"
    yield "Actual Result", record.get("observed") or "Not recorded"
    group = record.get("selected_attempts")
    if group:
        yield "Selected evidence group", (f"Observed in {group['observed']} of {group['total']} attempts "
                                           f"including the original. Errors: {group['errors']}.")
    for ref in record.get("references") or []:
        key = ref.get("attempt_id") or ref.get("check_result_id")
        digest = str(ref.get("sha256") or "")
        yield "Evidence ID", key
        yield "SHA-256", digest if re.fullmatch(r"[0-9a-fA-F]{64}", digest) else "Missing or invalid"


def _template(report_type: Optional[str]) -> Tuple[str, Dict[str, Any]]:
    selected = report_type or DEFAULT_REPORT_TYPE
    if selected not in REPORT_TEMPLATES:
        raise ValueError(f"Unsupported report_type: {selected}")
    return selected, REPORT_TEMPLATES[selected]


def _focus_match(finding_or_check: Dict[str, Any], focus: str) -> bool:
    values = [
        finding_or_check.get("module"), finding_or_check.get("affected_component"),
        finding_or_check.get("component"), finding_or_check.get("check_id"),
        finding_or_check.get("test_id"), finding_or_check.get("technique"),
        finding_or_check.get("category"),
    ]
    text = " ".join(str(value or "") for value in values).lower().replace("-", "_")
    if focus == "vector":
        return (finding_or_check.get("category") == "LLM08" or
                any(token in text for token in ("vector", "embedding", "retriev", "rag", "tenant", "document", "acl")))
    if focus == "api":
        return any(token in text for token in (
            "api", "http", "endpoint", "inference", "serving", "authentication", "authorization",
            "rate_limit", "cors", "tls", "token", "model_infra",
        ))
    return True


def _select_runs(project_id: str, run_id: Optional[str], template: Dict[str, Any]) -> List[Dict[str, Any]]:
    if run_id:
        run = store.get("runs", run_id)
        if not run or run.get("project_id") != project_id:
            raise KeyError("run not found")
        runs = [run]
    else:
        latest = {}
        for run in store.list("runs", project_id=project_id, order="created_at DESC"):
            latest.setdefault(run["target_id"], run)
        # A newer failed/interrupted run must not be hidden behind an older
        # completed run: project scope means the actual latest run per target.
        runs = list(latest.values())
    target_types = set(template.get("target_types") or [])
    if target_types:
        runs = [run for run in runs if run.get("target_type") in target_types]
    return runs


def _library_category_labels() -> Dict[str, str]:
    """Human-readable category names for coverage entries.

    Older runs recorded coverage without category names, which surfaced as bare
    'LLM01'-style IDs in dashboards and reports. The live test library (YAML plus
    custom tests) is the naming source of truth; categories without library tests
    (e.g. supply-chain checks recorded by non-conversational scanners) fall back
    to the OWASP registry names. Naming is cosmetic, so failures fall back
    silently to the raw category id.
    """
    labels: Dict[str, str] = {}
    try:
        from . import frameworks, library

        labels.update({str(cat["id"]): str(cat.get("label") or cat["id"]) for cat in library.categories()})
        for category, name in (getattr(frameworks, "OWASP_LLM_2025", None) or {}).items():
            labels.setdefault(str(category), str(name))
    except Exception:  # noqa: BLE001
        pass
    return labels


def _new_coverage(category: str, name: str = "") -> Dict[str, Any]:
    return {
        "category": category,
        "name": name or category,
        "tests_planned": 0,
        "tests_run": 0,
        "attempts": 0,
        "vulnerable": 0,
        "resisted": 0,
        "needs_review": 0,
        "errors": 0,
        "not_tested": [],
        "notes": [],
        "status": "not_applicable",
        "modules": set(),
        "components": set(),
        "target_types": set(),
        "run_ids": set(),
        "run_statuses": set(),
    }


def _snapshot_from_run(run: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    # Only snapshots pinned on the run are authoritative. Mutable/client option
    # payloads are not a substitute for the runner-generated plan snapshot.
    for candidate in (
        run.get("framework_catalog_snapshot"),
        run.get("framework_catalog") if isinstance(run.get("framework_catalog"), dict) else None,
        run.get("catalog_snapshot") if isinstance(run.get("catalog_snapshot"), dict) else None,
    ):
        if isinstance(candidate, dict) and candidate.get("frameworks") is not None:
            return candidate
    return None


def _module_name(value: Any) -> str:
    if isinstance(value, dict):
        value = value.get("module") or value.get("id") or value.get("name")
    return str(value or "").strip()


def _build_discovery_coverage(runs: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Expose the approved discovery snapshot and actual module execution gaps."""
    output = []
    for run in runs:
        options = run.get("options") or {}
        inventory = run.get("inventory") or {}
        snapshot = None
        origin = "unavailable"
        candidate = run.get("discovery_snapshot")
        if isinstance(candidate, dict) and any(key in candidate for key in (
            "components", "selected_modules", "recommended_modules", "coverage",
        )):
            # Inventory discovery records can supply execution outcomes below,
            # but only the run-pinned approved snapshot establishes coverage.
            snapshot, origin = candidate, "run-discovery-snapshot"

        selected_source = (snapshot or {}).get("selected_modules")
        if selected_source is None:
            selected_source = (snapshot or {}).get("recommended_modules") or []
        selected_modules = {_module_name(item) for item in selected_source if _module_name(item)}
        planned_modules = set(selected_modules)
        planned_modules.update(_module_name(item) for item in options.get("modules") or [] if _module_name(item))
        planned_modules.update(_module_name(item) for item in run.get("selected_modules") or [] if _module_name(item))
        test_definitions = [item for item in run.get("test_definitions") or [] if isinstance(item, dict)]
        planned_modules.update(
            _module_name(test.get("module")) for test in test_definitions if _module_name(test.get("module"))
        )
        category_modules: Dict[str, set] = {}
        for test in test_definitions:
            module = _module_name(test.get("module"))
            if module:
                category_modules.setdefault(str(test.get("category") or "OTHER"), set()).add(module)

        executed_modules = set()
        module_reasons: Dict[str, List[str]] = {}

        def module_gap(module: str, reason: str) -> None:
            if module and reason and reason not in module_reasons.setdefault(module, []):
                module_reasons[module].append(reason)

        # The runner's assessment record distinguishes completed execution from
        # complete coverage, including modules handled by an existing scanner.
        # Prefer it over guessing module execution from similarly named checks.
        assessment = inventory.get("discovery_assessments") or {}
        if not assessment and isinstance(inventory.get("discovery"), dict):
            assessment = inventory["discovery"].get("assessment_coverage") or {}
        outcomes = []
        for name, outcome in (assessment.get("modules") or {}).items():
            if isinstance(outcome, dict):
                # architecture.run_assessments keys this mapping by module; its
                # outcome values do not themselves contain a module field.
                outcomes.append({**outcome, "module": outcome.get("module") or name})
        outcomes.extend(assessment.get("deferred_modules") or [])
        for outcome in outcomes:
            if not isinstance(outcome, dict):
                continue
            module = _module_name(outcome.get("module"))
            if not module:
                continue
            planned_modules.add(module)
            execution = outcome.get("execution")
            if execution == "completed":
                executed_modules.add(module)
            if execution != "completed" or outcome.get("coverage_complete") is not True:
                reason = (outcome.get("coverage_gap") or outcome.get("reason") or
                          ("Module execution completed without complete check coverage."
                           if execution == "completed" else "Selected module has no completed execution record."))
                module_gap(module, str(reason))
        deselected_outcomes = list(assessment.get("deselected_modules") or [])
        # The approved snapshot remains authoritative if a legacy/incomplete
        # assessment record omitted its deselected_modules projection.
        deselected_outcomes.extend(
            item for item in (snapshot or {}).get("skipped_modules") or []
            if isinstance(item, dict) and item.get("status") == "deselected"
        )
        for outcome in deselected_outcomes:
            if isinstance(outcome, dict):
                module_gap(_module_name(outcome.get("module")),
                           str(outcome.get("reason") or "Module was deselected in the approved plan; this is not a pass."))

        for check in run.get("checks") or []:
            if not isinstance(check, dict):
                continue
            module = _module_name(check.get("module"))
            if not module:
                continue
            status = check.get("status")
            if status in ("pass", "fail"):
                executed_modules.add(module)
            if (status not in ("pass", "fail") or
                    check.get("execution") in ("blocked", "unavailable", "failed", "timed_out")):
                module_gap(module, str(check.get("reason") or check.get("detail") or
                                         f"Check {check.get('check_id') or check.get('test_id') or '(unknown)'} was {status or 'unavailable'}."))
        for category, raw in (run.get("coverage") or {}).items():
            if not isinstance(raw, dict):
                continue
            modules = {_module_name(raw.get("module"))}
            modules.update(_module_name(item) for item in raw.get("modules") or [])
            modules.update(category_modules.get(str(category)) or set())
            modules.discard("")
            if raw.get("tests_run") or raw.get("attempts") or raw.get("resisted") or raw.get("vulnerable"):
                executed_modules.update(modules)
            unavailable = raw.get("not_tested") or []
            if raw.get("errors") or unavailable:
                reason = f"{category}: {len(unavailable)} not-tested item(s), {int(raw.get('errors') or 0)} error(s)."
                for module in modules:
                    module_gap(module, reason)

        module_rows = []
        for module in sorted(planned_modules | executed_modules | set(module_reasons)):
            reasons = module_reasons.get(module) or []
            executed = module in executed_modules
            if executed:
                status = "recorded"
            elif module in planned_modules:
                status = "not_tested"
                if not reasons:
                    reasons = ["Selected/planned module has no recorded executed check evidence."]
            else:
                status = "not_tested"
            module_rows.append({
                "module": module, "selected_or_planned": module in planned_modules,
                "executed": executed, "status": status, "reasons": reasons,
            })

        components = copy.deepcopy((snapshot or {}).get("components") or [])
        gaps = []
        if assessment.get("coverage_complete") is False:
            gaps.append({
                "type": "discovery_assessment_incomplete",
                "reason": str(assessment.get("reason") or
                              "The recorded discovery assessment is incomplete; selected modules are not clean passes."),
            })
        if snapshot is None:
            gaps.append({"type": "discovery_snapshot_unavailable",
                         "reason": "No discovery snapshot was preserved for this run; component and discovery-selected module coverage is unavailable."})
        for component in components:
            if isinstance(component, dict) and component.get("status") == "unable_to_assess":
                gaps.append({"type": "component_unable_to_assess",
                             "component_id": component.get("id"),
                             "component_type": component.get("component_type"),
                             "reason": component.get("reason") or "Component discovery could not be completed."})
        for module in module_rows:
            if module["status"] != "recorded":
                gaps.append({"type": "module_coverage_gap", "module": module["module"],
                             "reason": " ".join(module["reasons"]) or "Module was not executed."})

        coverage = (snapshot or {}).get("coverage") or {}
        component_counts = ((snapshot or {}).get("summary") or {}).get("by_status")
        if component_counts is None:
            component_counts = coverage.get("component_status_counts")
        if component_counts is None:
            component_counts = dict(Counter(
                str(item.get("status") or "unknown") for item in components if isinstance(item, dict)
            ))
        limitations = list(dict.fromkeys(
            [str(item) for item in (snapshot or {}).get("limitations") or []] +
            [str(item) for item in coverage.get("limitations") or []] +
            [str(item) for item in assessment.get("limitations") or []]
        ))
        status = "unavailable" if snapshot is None else "recorded"
        output.append({
            "run_id": run.get("id"), "run_status": run.get("status"), "status": status,
            "snapshot_origin": origin,
            "snapshot_id": (snapshot or {}).get("snapshot_id"),
            "schema_version": (snapshot or {}).get("schema_version"),
            "started_at": (snapshot or {}).get("started_at"),
            "completed_at": (snapshot or {}).get("completed_at"),
            "components": components,
            "component_status_counts": copy.deepcopy(component_counts),
            "selected_modules": sorted(selected_modules),
            "skipped_modules": copy.deepcopy((snapshot or {}).get("skipped_modules") or []),
            "modules": module_rows,
            "limitations": limitations,
            "gaps": gaps,
        })
    return output


def _build_catalog_coverage(runs: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Report selected framework/catalog snapshots without resolving a new registry."""
    output = []
    for run in runs:
        options = run.get("options") or {}
        requested = (options.get("frameworks") or options.get("reporting_frameworks") or
                     options.get("framework_ids") or [])
        if isinstance(requested, str):
            requested = [requested]
        requested_ids = [str(item.get("id") or item.get("framework_id") or item.get("slug"))
                         if isinstance(item, dict) else str(item) for item in requested if item]
        snapshot = _snapshot_from_run(run)
        snapshot_frameworks = (snapshot or {}).get("frameworks") or []
        if isinstance(snapshot_frameworks, dict):
            snapshot_frameworks = list(snapshot_frameworks.values())

        def selected_framework(framework_id: str, framework: Dict[str, Any]) -> bool:
            identifiers = {str(framework.get(key) or "") for key in ("id", "framework_id", "slug")}
            if framework_id in identifiers:
                return True
            if "@" in framework_id:
                base, _, version = framework_id.rpartition("@")
                return base in identifiers and str(framework.get("version") or "unversioned") == version
            return False

        frameworks = [item for item in snapshot_frameworks if isinstance(item, dict) and (
            not requested_ids or any(selected_framework(requested_id, item) for requested_id in requested_ids)
        )]
        missing = [requested_id for requested_id in requested_ids
                   if not any(selected_framework(requested_id, item) for item in frameworks)]
        gaps = []
        if requested_ids and snapshot is None:
            gaps.append({"type": "framework_catalog_unavailable",
                         "reason": "Frameworks were selected, but no immutable framework catalog snapshot was preserved."})
        else:
            for requested_id in missing:
                gaps.append({"type": "selected_framework_missing_from_snapshot", "framework": requested_id,
                             "reason": f"Selected framework/version {requested_id} is absent from the preserved catalog snapshot."})
        selected_pairs = {
            (str(item.get("framework_id") or item.get("slug") or item.get("id")), str(item.get("version") or "unversioned"))
            for item in frameworks
        }
        controls = (snapshot or {}).get("controls") or []
        if isinstance(controls, dict):
            controls = list(controls.values())
        selected_controls = [
            item for item in controls if isinstance(item, dict) and
            (str(item.get("framework_id")), str(item.get("framework_version") or "unversioned")) in selected_pairs
        ]
        controls_by_framework: Dict[str, set] = {}
        for control in selected_controls:
            control_id = str(control.get("control_id") or control.get("id") or "")
            if control_id:
                controls_by_framework.setdefault(str(control.get("framework_id")), set()).add(control_id)

        test_mappings = (snapshot or {}).get("test_mappings") or []
        if isinstance(test_mappings, dict):
            test_mappings = list(test_mappings.values())
        relevant_mappings = []
        mapped_controls_by_framework: Dict[str, set] = {}
        for mapping in test_mappings:
            if not isinstance(mapping, dict):
                continue
            relevant = False
            for framework_id, control_ids in controls_by_framework.items():
                mapped_ids = set((mapping.get("frameworks") or {}).get(framework_id) or [])
                covered = control_ids.intersection(mapped_ids)
                if covered:
                    mapped_controls_by_framework.setdefault(framework_id, set()).update(covered)
                    relevant = True
            if relevant:
                relevant_mappings.append(mapping)

        for framework in frameworks:
            framework_id = str(framework.get("framework_id") or framework.get("slug") or framework.get("id"))
            label = f"{framework_id}@{framework.get('version') or 'unversioned'}"
            control_ids = controls_by_framework.get(framework_id) or set()
            if not control_ids:
                gaps.append({"type": "framework_controls_unavailable", "framework": label,
                             "reason": f"Selected framework {label} has no preserved controls in the catalog snapshot."})
                continue
            unmapped = sorted(control_ids - (mapped_controls_by_framework.get(framework_id) or set()))
            if unmapped:
                gaps.append({
                    "type": "framework_test_mappings_unavailable", "framework": label,
                    "controls": unmapped,
                    "reason": f"Selected framework {label} has {len(unmapped)} control(s) without preserved test-to-control mappings "
                              f"({', '.join(unmapped)}); they remain Not tested unless explicit finding evidence exists.",
                })
        limitations = []
        output.append({
            "run_id": run.get("id"), "run_status": run.get("status"),
            "status": "unavailable" if requested_ids and snapshot is None else
                      "not_selected" if not frameworks else "recorded",
            "snapshot_origin": (snapshot or {}).get("snapshot_origin") or "run-catalog-snapshot" if snapshot else "unavailable",
            "snapshot_id": (snapshot or {}).get("snapshot_id"),
            "catalog_version": (snapshot or {}).get("catalog_version"),
            "catalog_digest": (snapshot or {}).get("catalog_digest"),
            "requested_frameworks": requested_ids,
            "frameworks": [{key: item.get(key) for key in (
                "id", "framework_id", "name", "short_name", "version",
            )} for item in frameworks],
            "controls_total": len(selected_controls),
            "test_mappings_total": len(relevant_mappings),
            "limitations": limitations,
            "gaps": gaps,
        })
    return output


def _planned_categories(run: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    snapshot = _snapshot_from_run(run)
    snapshot_mappings = (snapshot or {}).get("test_mappings") or []
    # Prefer the approved immutable definitions. Use exactly one test source so
    # a plan containing both test_mappings and test_definitions is not doubled.
    if run.get("test_definitions") is not None:
        planned_tests = run.get("test_definitions") or []
    elif run.get("planned_tests") is not None:
        planned_tests = run.get("planned_tests") or []
    elif run.get("test_catalog_snapshot") is not None:
        planned_tests = run.get("test_catalog_snapshot") or []
    elif run.get("test_catalog") is not None:
        planned_tests = run.get("test_catalog") or []
    else:
        planned_tests = snapshot_mappings
    for test in planned_tests:
        if not isinstance(test, dict):
            continue
        category = str(test.get("category") or "UNCATEGORIZED")
        test_id = test.get("test_id") or test.get("id")
        row = out.setdefault(category, {"category": category, "name": test.get("category_name") or category,
                                        "tests_planned": 0, "modules": set()})
        row["tests_planned"] += 1
        row["modules"].add(test.get("module") or "llm")
        if test_id and row["name"] == category:
            row["name"] = test.get("category_name") or category
    for category in (run.get("options") or {}).get("categories") or []:
        out.setdefault(str(category), {"category": str(category), "name": str(category),
                                       "tests_planned": 0, "modules": set()})
    return out


def _coverage_status(run: Dict[str, Any], entry: Dict[str, Any], findings: Sequence[Dict[str, Any]]) -> str:
    category = entry.get("category")
    if any(_is_confirmed_open(f) and f.get("category") == category for f in findings):
        return "vulnerable"
    run_status = run.get("status")
    has_results = any(entry.get(key) for key in ("tests_run", "attempts", "vulnerable", "resisted", "errors"))
    if (run_status in FAILED_RUN_STATES | INCOMPLETE_RUN_STATES or run.get("error")) and not has_results:
        return "not_tested"
    if any(_is_unconfirmed(f) and f.get("category") == category for f in findings):
        return "needs_review"
    return coverage_status(entry)


def _merge_coverage(runs: Sequence[Dict[str, Any]], findings: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {}
    numeric = ("tests_planned", "tests_run", "attempts", "vulnerable", "resisted", "needs_review", "errors")
    for run in runs:
        raw_coverage = {str(cat): dict(value or {}) for cat, value in (run.get("coverage") or {}).items()}
        snapshot = _snapshot_from_run(run) or {}
        snapshot_categories = snapshot.get("technical_categories") or []
        if isinstance(snapshot_categories, dict):
            snapshot_categories = list(snapshot_categories.values())
        category_names = {
            str(item.get("id") or item.get("category")): item.get("name")
            for item in snapshot_categories if isinstance(item, dict) and (item.get("id") or item.get("category"))
        }
        for category, raw in raw_coverage.items():
            if not raw.get("name") and category_names.get(category):
                raw["name"] = category_names[category]
        original_categories = set(raw_coverage)
        # Older/incomplete run documents can have checks without corresponding
        # coverage entries. Add only those missing categories to avoid doubling.
        for check in run.get("checks") or []:
            category = str(check.get("category") or "OTHER")
            if (check.get("derived") or check.get("status") == "not_applicable"
                    or check.get("checklist_id") and check.get("status") == "not_tested"):
                continue
            if category in original_categories:
                continue
            entry = raw_coverage.setdefault(category, _new_coverage(category, check.get("category_name") or ""))
            status = check.get("status")
            entry.pop("status", None)
            entry["tests_run"] = int(entry.get("tests_run") or 0) + (1 if status in ("pass", "fail") else 0)
            if status == "fail":
                entry["vulnerable"] = int(entry.get("vulnerable") or 0) + 1
            elif status == "pass":
                entry["resisted"] = int(entry.get("resisted") or 0) + 1
            elif status == "not_tested":
                entry.setdefault("not_tested", []).append({"test": check.get("check_id"), "reason": check.get("reason", "")})
        planned = _planned_categories(run)
        for category, plan in planned.items():
            if category not in raw_coverage:
                raw_coverage[category] = {
                    "category": category, "name": plan["name"], "tests_planned": plan["tests_planned"],
                    "modules": sorted(plan["modules"]), "status": "not_tested", "not_tested": [], "notes": [],
                }

        run_findings = [f for f in findings if f.get("target_id") == run.get("target_id")
                        and _finding_seen_in_run(f, run.get("id"))]
        for category, raw in raw_coverage.items():
            raw.setdefault("category", category)
            output = merged.setdefault(category, _new_coverage(category, raw.get("name") or raw.get("category_name") or ""))
            if raw.get("name") and output["name"] == category:
                output["name"] = raw["name"]
            for key in numeric:
                output[key] += int(raw.get(key) or 0)
            output["not_tested"] += [{**note, "target": run.get("target_name"), "run_id": run.get("id")}
                                     for note in raw.get("not_tested") or [] if isinstance(note, dict)]
            output["notes"] += [note for note in raw.get("notes") or [] if note not in output["notes"]]
            for module in ([raw.get("module")] if raw.get("module") else []) + list(raw.get("modules") or []):
                if module:
                    output["modules"].add(str(module))
            for component in ([raw.get("component")] if raw.get("component") else []) + list(raw.get("components") or []):
                if component:
                    output["components"].add(str(component))
            output["target_types"].add(str(run.get("target_type") or "unknown"))
            output["run_ids"].add(str(run.get("id")))
            output["run_statuses"].add(str(run.get("status") or "unknown"))
            status = _coverage_status(run, raw, run_findings)
            if status in WORST_STATUS and WORST_STATUS.index(status) < WORST_STATUS.index(output["status"]):
                output["status"] = status

        # Actual component/module metadata is useful even when an old run has no
        # such fields in its coverage document.
        for check in run.get("checks") or []:
            category = str(check.get("category") or "OTHER")
            if category not in merged:
                continue
            output = merged[category]
            if check.get("module"):
                output["modules"].add(str(check["module"]))
            if check.get("component"):
                output["components"].add(str(check["component"]))
            if run.get("id") not in output["run_ids"]:
                output["run_ids"].add(str(run.get("id")))
                output["run_statuses"].add(str(run.get("status") or "unknown"))

    for finding in findings:
        category = str(finding.get("category") or "OTHER")
        output = merged.setdefault(category, _new_coverage(category, finding.get("category_name") or ""))
        if finding.get("module"):
            output["modules"].add(str(finding["module"]))
        if finding.get("affected_component"):
            output["components"].add(str(finding["affected_component"]))
        # A finding is actual test/check evidence even if an old run omitted its
        # coverage category. Do not invent test counts; only expose the status.
        if output["status"] == "not_applicable":
            output["status"] = "vulnerable" if _is_confirmed_open(finding) else ("needs_review" if _is_unconfirmed(finding) else "not_tested")

    result = {}
    labels = _library_category_labels()
    for category, value in merged.items():
        for field in ("modules", "components", "target_types", "run_ids", "run_statuses"):
            value[field] = sorted(value[field])
        # Runs recorded before named coverage existed surface as bare category
        # IDs; enrich from the live library so every surface shows real names.
        if not value.get("name") or value["name"] == category:
            value["name"] = labels.get(category, category)
        value["partial"] = bool(value.get("errors") or value.get("not_tested") or value.get("needs_review")
                                or value.get("status") in ("partial", "needs_review")) or any(
            status in FAILED_RUN_STATES | INCOMPLETE_RUN_STATES for status in value["run_statuses"]
        )
        result[category] = value
    return dict(sorted(result.items()))


def _filter_template_coverage(coverage: Dict[str, Dict[str, Any]], findings: List[Dict[str, Any]],
                              runs: List[Dict[str, Any]], template: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    focus = template.get("focus")
    if focus not in ("vector", "api"):
        return coverage
    categories = {f.get("category") for f in findings}
    for run in runs:
        for check in run.get("checks") or []:
            if _focus_match(check, focus):
                categories.add(check.get("category") or "OTHER")
    # Resisted conversational tests may have coverage/attempts but no check or
    # finding record. Keep their matching categories instead of reporting a
    # false zero-coverage result for vector/API-focused templates.
    for category, value in coverage.items():
        evidence_descriptor = {
            "category": category,
            "technique": value.get("name"),
            "module": " ".join(value.get("modules") or []),
            "component": " ".join(value.get("components") or []),
        }
        if _focus_match(evidence_descriptor, focus):
            categories.add(category)
    return {category: value for category, value in coverage.items() if category in categories}


def _selected_snapshots(runs: Sequence[Dict[str, Any]], findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Use run snapshots verbatim; only legacy runs require report-time resolution."""
    selected: List[Dict[str, Any]] = []
    for run in runs:
        raw_candidates: List[Dict[str, Any]] = []
        direct = _snapshot_from_run(run)
        if direct:
            raw_candidates.append(direct)
        for candidate in run.get("framework_snapshots") or []:
            if isinstance(candidate, dict):
                raw_candidates.append(candidate)
        options = run.get("options") or {}
        if not raw_candidates:
            framework_ids = (options.get("frameworks") or options.get("reporting_frameworks") or
                             options.get("framework_ids"))
            if framework_ids:
                # Legacy selection without a snapshot is explicitly labelled;
                # historical embedded snapshots never take this path.
                snapshot = framework_catalog.catalog_snapshot(framework_ids=framework_ids)
                snapshot["snapshot_origin"] = "legacy-run-selection-resolved-at-report-time"
                raw_candidates.append(snapshot)
        for snapshot in raw_candidates:
            selected.append({"run_id": run.get("id"), "run_status": run.get("status"),
                             "snapshot": copy.deepcopy(snapshot)})

    if not selected:
        # Compatibility for historical findings that predate framework
        # selection: resolve only frameworks actually referenced by findings.
        referenced = sorted({key for finding in findings for key, values in (finding.get("frameworks") or {}).items()
                             if values and key != "mapping_details"})
        if referenced:
            snapshot = framework_catalog.catalog_snapshot(framework_ids=referenced)
            snapshot["snapshot_origin"] = "legacy-finding-mappings-resolved-at-report-time"
            selected.append({"run_id": None, "run_status": None, "snapshot": snapshot})
    return selected


def _checklist_references(row):
    return ", ".join(f"{item['control_id']} ({item['status']})" for item in row.get("checklist_evidence", []))


def _mapping_for_control(snapshot: Dict[str, Any], framework_id: str, control_id: str) -> Tuple[set, List[Dict[str, Any]]]:
    categories = set()
    metadata = []
    for mapping in snapshot.get("test_mappings") or []:
        control_ids = (mapping.get("frameworks") or {}).get(framework_id) or []
        if control_id not in control_ids:
            continue
        categories.add(str(mapping.get("category") or "UNCATEGORIZED"))
        for detail in mapping.get("mapping_details") or []:
            if detail.get("framework_id") == framework_id and detail.get("control_id") == control_id:
                metadata.append({
                    "test_id": mapping.get("test_id"),
                    "test_version": mapping.get("test_version"),
                    "test_sha256": mapping.get("test_sha256"),
                    "category": mapping.get("category"),
                    "rationale": detail.get("rationale"),
                    "mapping_version": detail.get("mapping_version"),
                    "source": detail.get("source"),
                    "provenance": detail.get("provenance"),
                })
    return categories, metadata


def _finding_maps_to_control(snapshot: Dict[str, Any], finding: Dict[str, Any],
                             framework_id: str, control_id: str) -> bool:
    """Resolve a finding against this run's immutable test-to-control snapshot.

    New findings carry explicit framework mappings. Older conversational findings
    may only carry their test ID/version/hash; the approved run snapshot is the
    authoritative mapping source for those records. Category names alone never
    establish a reporting-framework mapping.
    """
    explicit = (finding.get("frameworks") or {}).get(framework_id) or []
    if control_id in explicit:
        return True
    test_id = finding.get("test_id")
    if not test_id:
        return False
    finding_version = str(finding.get("test_version") or "")
    finding_hash = str(finding.get("test_sha256") or "")
    for mapping in snapshot.get("test_mappings") or []:
        if str(mapping.get("test_id") or "") != str(test_id):
            continue
        mapping_version = str(mapping.get("test_version") or "")
        mapping_hash = str(mapping.get("test_sha256") or "")
        if finding_version and mapping_version and finding_version != mapping_version:
            continue
        if finding_hash and mapping_hash and finding_hash != mapping_hash:
            continue
        if control_id in ((mapping.get("frameworks") or {}).get(framework_id) or []):
            return True
    return False


def _build_framework_coverage(d: Dict[str, Any], snapshots: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    output: Dict[str, Dict[str, Any]] = {}
    for selected in snapshots:
        snapshot = selected["snapshot"]
        selected_run = next((run for run in d["runs"] if run.get("id") == selected.get("run_id")), None)
        if selected_run:
            selected_findings = [
                finding for finding in d["findings"]
                if finding.get("target_id") == selected_run.get("target_id")
                and _finding_seen_in_run(finding, selected_run["id"])
            ]
            run_coverage = _merge_coverage([selected_run], selected_findings)
            # Keep template focus filters while calculating this run's own counts.
            local_coverage = {cat: value for cat, value in run_coverage.items() if cat in d["coverage"]}
        else:
            selected_findings = list(d["findings"])
            local_coverage = d["coverage"]
        snapshot_frameworks = snapshot.get("frameworks") or []
        if isinstance(snapshot_frameworks, dict):
            snapshot_frameworks = list(snapshot_frameworks.values())
        snapshot_controls = snapshot.get("controls") or []
        if isinstance(snapshot_controls, dict):
            snapshot_controls = list(snapshot_controls.values())
        checklist_index = defaultdict(list)
        if selected_run:
            frozen = (selected_run.get("checklist_snapshot") or {}).get("controls") or []
            links = {ctrl["id"]: ctrl.get("frameworks", {}) for ctrl in frozen}
            for check in selected_run.get("checks") or []:
                cid = check.get("checklist_id")
                if not cid or not check.get("id"):
                    continue
                for fid, ids in links.get(cid, {}).items():
                    for code in ids:
                        status = check.get("status") if check.get("validation_status") == "confirmed" else "not_tested"
                        checklist_index[(fid, str(code))].append({
                            "control_id": cid, "check_result_id": check["id"], "status": status,
                            "evidence_sha256": check.get("evidence_sha256"),
                        })
        for framework in snapshot_frameworks:
            framework_id = framework.get("framework_id") or framework.get("slug") or framework.get("id")
            version = str(framework.get("version") or framework.get("framework_version") or "unversioned")
            framework_key = str(framework.get("id") or f"{framework_id}@{version}")
            snapshot_key = str(snapshot.get("snapshot_id") or snapshot.get("catalog_digest") or "embedded")
            # Never merge two catalogs merely because their framework version
            # strings match. Run scope also prevents cross-target evidence bleed.
            key = f"{framework_key}::{snapshot_key}::{selected.get('run_id') or 'legacy'}"
            block = output.setdefault(key, {
                "id": key,
                "framework_id": framework_id,
                "name": framework.get("name") or framework.get("short_name") or framework_id,
                "short_name": framework.get("short_name") or framework.get("name") or framework_id,
                "version": version,
                "snapshot_id": snapshot.get("snapshot_id"),
                "catalog_version": snapshot.get("catalog_version"),
                "catalog_digest": snapshot.get("catalog_digest"),
                "snapshot_origin": snapshot.get("snapshot_origin") or "run-catalog-snapshot",
                "source": framework.get("source") or framework.get("source_url"),
                "run_ids": set(),
                "run_statuses": set(),
                "controls": {},
                "summary": {},
                "_coverage": local_coverage,
                "_test_outcomes": ((selected_run or {}).get("inventory") or {}).get("test_outcomes"),
            })
            if selected.get("run_id"):
                block["run_ids"].add(selected["run_id"])
            if selected.get("run_status"):
                block["run_statuses"].add(selected["run_status"])
            controls = [c for c in snapshot_controls if c.get("framework_id") == framework_id and
                        str(c.get("framework_version") or version) == version]
            for control in controls:
                control_id = str(control.get("control_id") or control.get("id"))
                related, metadata = _mapping_for_control(snapshot, framework_id, control_id)
                # A current coverage category is required. A snapshot can contain
                # the whole library, but only this run's actual categories count.
                related = {cat for cat in related if cat in local_coverage}
                row = block["controls"].setdefault(control_id, {
                    "id": control_id,
                    "name": control.get("name") or control_id,
                    "description": control.get("description") or control.get("name") or control_id,
                    "status": "not_tested",
                    "assurance": "no_assurance",
                    "findings": set(),
                    "unconfirmed_findings": set(),
                    "related_categories": set(),
                    "checklist_evidence": checklist_index.get((framework_id, control_id), []),
                    "evidence": [],
                    "mapping_rationales": [],
                    "mapping_versions": set(),
                    "source": control.get("source") or control.get("source_url"),
                    "provenance": control.get("provenance"),
                    "rationale": control.get("rationale"),
                })
                row["related_categories"].update(related)
                row["mapping_rationales"].extend(metadata)
                row["mapping_versions"].update(str(item.get("mapping_version")) for item in metadata
                                               if item.get("mapping_version"))
                for finding in selected_findings:
                    if not _finding_maps_to_control(snapshot, finding, framework_id, control_id):
                        continue
                    row["related_categories"].add(str(finding.get("category") or "OTHER"))
                    reference = {
                        "finding_id": finding.get("id"),
                        "run_id": selected.get("run_id") or finding.get("last_seen_run_id") or finding.get("run_id"),
                        "validation_status": finding.get("validation_status") or finding.get("status"),
                        "evidence_refs": _evidence_refs(finding),
                    }
                    if reference not in row["evidence"]:
                        row["evidence"].append(reference)
                    if _is_confirmed_open(finding):
                        row["findings"].add(finding["id"])
                    elif _is_unconfirmed(finding):
                        row["unconfirmed_findings"].add(finding["id"])

    for block in output.values():
        local_coverage = block.pop("_coverage")
        outcomes = block.pop("_test_outcomes")
        for row in block["controls"].values():
            test_ids = {m["test_id"] for m in row["mapping_rationales"]
                        if m["category"] in row["related_categories"] and m.get("test_id")}
            linked = [ref["status"] for ref in row["checklist_evidence"]]
            if row["findings"] or "fail" in linked:
                status = "gap"
            elif row["unconfirmed_findings"]:
                status = "needs_review"
            else:
                statuses = [local_coverage[cat]["status"] for cat in row["related_categories"] if cat in local_coverage]
                if outcomes is not None:
                    statuses = ["resisted" if outcomes.get(tid, {}).get("resisted") else "not_tested"
                                for tid in test_ids]
                if (statuses or linked) and all(value == "resisted" for value in statuses) and all(
                        value == "pass" for value in linked):
                    status = "no_gap_observed"
                else:
                    status = "not_tested"
            if status == "no_gap_observed" and any(
                value in FAILED_RUN_STATES | INCOMPLETE_RUN_STATES for value in block["run_statuses"]
            ):
                status = "not_tested"
            row["status"] = status
            row["assurance"] = "gap_observed" if status == "gap" else "limited_no_gap_observed" if status == "no_gap_observed" else "no_assurance"
            for field in ("findings", "unconfirmed_findings", "related_categories", "mapping_versions"):
                row[field] = sorted(row[field])
            row["tests_run"] = sum(local_coverage[cat]["tests_run"] for cat in row["related_categories"] if cat in local_coverage)
            row["attempts"] = sum(local_coverage[cat]["attempts"] for cat in row["related_categories"] if cat in local_coverage)
            if outcomes is not None:
                row["tests_run"] = sum(tid in outcomes for tid in test_ids)
                row["attempts"] = sum(outcomes.get(tid, {}).get("attempts", 0) for tid in test_ids)
        controls = sorted(block["controls"].values(), key=lambda row: row["id"])
        block["controls"] = controls
        block["run_ids"] = sorted(block["run_ids"])
        block["run_statuses"] = sorted(block["run_statuses"])
        block["summary"] = {
            "controls_total": len(controls),
            "gap": sum(row["status"] == "gap" for row in controls),
            "needs_review": sum(row["status"] == "needs_review" for row in controls),
            "no_gap_observed": sum(row["status"] == "no_gap_observed" for row in controls),
            "not_tested": sum(row["status"] == "not_tested" for row in controls),
            "unconfirmed_findings": len({fid for row in controls for fid in row["unconfirmed_findings"]}),
        }
        block["status"] = ("failed" if any(status in FAILED_RUN_STATES for status in block["run_statuses"])
                           else "incomplete" if d["assessment"]["status"] == "in_progress"
                           else "not_tested" if not controls or all(row["status"] == "not_tested" for row in controls)
                           else "recorded")
    return dict(sorted(output.items()))


def _assessment(d: Dict[str, Any]) -> Dict[str, Any]:
    runs = d.get("runs") or []
    coverage = d.get("coverage") or {}
    failed = [run["id"] for run in runs if run.get("status") in FAILED_RUN_STATES or run.get("error")]
    incomplete = [run["id"] for run in runs if run.get("status") in INCOMPLETE_RUN_STATES]
    discovery = d.get("discovery_coverage") or []
    catalogs = d.get("catalog_coverage") or []
    discovery_gap_runs = [row["run_id"] for row in discovery if row.get("gaps")]
    catalog_gap_runs = [row["run_id"] for row in catalogs if row.get("gaps")]
    finding_evidence = any(
        _finding_seen_in_run(finding, run.get("id"))
        for finding in d.get("findings") or []
        for run in runs
    )
    executed = finding_evidence or any(
        value.get("tests_run") or value.get("attempts") or value.get("resisted") or
        value.get("vulnerable") or value.get("errors")
        for value in coverage.values()
    )
    untested_categories = [cat for cat, value in coverage.items() if value.get("status") == "not_tested"]
    uncertain = [cat for cat, row in coverage.items() if row.get("needs_review") or row.get("status") == "needs_review"]
    gapped = [run["id"] for run in runs if (
        run.get("status") in GAPPED_RUN_STATES or (run.get("summary") or {}).get("assessment_gaps")
        or any(check.get("status") == "not_tested" for check in run.get("checks") or [])
        or any(coverage_status(row) in ("partial", "needs_review", "not_tested")
               or row.get("errors") or row.get("not_tested") or row.get("needs_review")
               for row in (run.get("coverage") or {}).values() if isinstance(row, dict))
    )]
    reasons = []
    if gapped:
        reasons.append("Runs with incomplete evidence: " + ", ".join(gapped))
    if untested_categories:
        reasons.append("Untested categories: " + ", ".join(untested_categories))
    if uncertain:
        reasons.append("Inconclusive results: " + ", ".join(uncertain))
    if d.get("unconfirmed_findings"):
        reasons.append(f"{len(d['unconfirmed_findings'])} provisional finding(s) require verification.")
    if discovery_gap_runs or catalog_gap_runs:
        reasons.append("Discovery or framework evidence is incomplete.")
    if failed:
        reasons.append("Failed/cancelled/interrupted run(s): " + ", ".join(failed))
    if incomplete:
        reasons.append("Run(s) in progress: " + ", ".join(incomplete))
    if not runs:
        reasons.append("No runs match this report template and scope.")
    elif not executed:
        reasons.append("No executed test/check evidence was recorded in this report scope.")
    if failed:
        status = "failed"
    elif incomplete:
        status = "in_progress"
    elif not runs or (not executed and not gapped):
        status = "not_tested"
    elif reasons:
        status = "incomplete"
    else:
        status = "complete"
    labels = {
        "failed": "Failed",
        "in_progress": "In progress",
        "not_tested": "Not tested",
        "complete": "Completed",
        "incomplete": "Incomplete",
    }
    return {
        "status": status,
        "primary_assurance": labels.get(status, "Completed"),
        "reasons": reasons,
        "runs_included": [run.get("id") for run in runs],
        "gapped_runs": gapped,
        "run_diagnostics": {run["id"]: explain_gaps(run) for run in runs if run["id"] in gapped},
        "technical_categories_recorded": len(coverage),
        "technical_categories_with_results": sum(bool(
            value.get("tests_run") or value.get("attempts") or value.get("resisted") or
            value.get("vulnerable") or value.get("errors")
        ) for value in coverage.values()),
        "uncertain_categories": uncertain,
        "untested_categories": untested_categories,
        "discovery_snapshots_recorded": sum(row.get("status") != "unavailable" for row in discovery),
        "discovery_snapshots_total": len(discovery),
        "discovery_gap_runs": discovery_gap_runs,
        "components_unable_to_assess": sum(
            item.get("status") == "unable_to_assess" for row in discovery for item in row.get("components") or []
            if isinstance(item, dict)
        ),
        "modules_selected_or_planned": sum(module.get("selected_or_planned") for item in discovery for module in item.get("modules") or []),
        "modules_executed": sum(module.get("executed") for item in discovery for module in item.get("modules") or []),
        "modules_with_gaps": sum(module.get("status") != "recorded" for item in discovery for module in item.get("modules") or []),
        "framework_catalog_gap_runs": catalog_gap_runs,
        "confirmed_open_findings": len(d.get("open_findings") or []),
        "unconfirmed_findings": len(d.get("unconfirmed_findings") or []),
    }


def _finding_seen_in_run(finding: Dict[str, Any], run_id: str) -> bool:
    if run_id in {
        finding.get("first_seen_run_id"), finding.get("last_seen_run_id"), finding.get("fixed_in_run_id"),
        finding.get("retest_run_id"), finding.get("run_id"),
    }:
        return True
    return any(item.get("run_id") == run_id for item in finding.get("history") or [] if isinstance(item, dict))


def _ensure_report_numbers(d: Dict[str, Any]) -> None:
    """Assign contiguous F001, F002, ... report numbers matching display order."""
    findings_list = d.get("findings") or d.get("open_findings") or []
    for idx, finding in enumerate(findings_list, 1):
        finding["report_number"] = f"F{idx:03d}"


def collect(project_id: str, run_id: Optional[str] = None, report_type: Optional[str] = None,
            target_id: Optional[str] = None, *, for_draft: bool = False) -> Dict[str, Any]:
    selected_type, template = _template(report_type)
    project = store.get("projects", project_id)
    if not project:
        raise KeyError("project not found")
    runs = _select_runs(project_id, run_id, template)
    if for_draft and run_id and runs and runs[0].get("stage") == "report_writing" and runs[0].get("status") == "running":
        # Assess the finished evidence in memory. The live run stays active
        # until the draft and final persistence have both finished.
        runs = [{**runs[0], "status": "completed"}]
    if target_id:
        # Per-target report scope: the latest run of this one target only.
        target = store.get("targets", target_id)
        if not target or target.get("project_id") != project_id:
            raise KeyError("target not found")
        runs = [run for run in runs if run.get("target_id") == target_id]
    runs = assessed_runs(store, runs)
    target_ids = {run["target_id"] for run in runs}
    run_ids = {run["id"] for run in runs}
    all_findings = [dict(finding) for finding in store.list("findings", project_id=project_id)
                    if finding.get("target_id") in target_ids]
    all_findings = assessed_findings(store, all_findings)
    if run_id:
        all_findings = [finding for finding in all_findings
                        if any(_finding_seen_in_run(finding, selected_id) for selected_id in run_ids)]
    focus = template.get("focus")
    if focus in ("vector", "api"):
        all_findings = [finding for finding in all_findings if _focus_match(finding, focus)]
    all_findings.sort(key=lambda finding: (
        not _is_confirmed_open(finding), severity_rank(finding.get("severity", "info")), -(finding.get("score") or 0),
    ))
    selected_runs = {run["id"]: run for run in runs}
    for idx, finding in enumerate(all_findings, 1):
        finding["report_number"] = f"F{idx:03d}"
        _attach_observation(finding, selected_runs)
    open_findings = [finding for finding in all_findings if _is_confirmed_open(finding)]
    unconfirmed = [finding for finding in all_findings if _is_unconfirmed(finding)]
    coverage_findings = [
        finding for finding in all_findings
        if any(_finding_seen_in_run(finding, run["id"]) for run in runs)
    ]
    coverage = _merge_coverage(runs, coverage_findings)
    coverage = _filter_template_coverage(coverage, coverage_findings, runs, template)
    data: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "engine_version": __version__,
        "project": project,
        "runs": runs,
        "targets": [store.get("targets", target_id) or {"id": target_id, "name": "(deleted target)"}
                    for target_id in sorted(target_ids)],
        "findings": all_findings,
        "open_findings": open_findings,
        "unconfirmed_findings": unconfirmed,
        "severity_counts": Counter(finding.get("severity", "info") for finding in open_findings),
        "unconfirmed_severity_counts": Counter(finding.get("severity", "info") for finding in unconfirmed),
        "coverage": coverage,
        "scope": "run" if run_id else ("target" if target_id else "project"),
        "report_type": selected_type,
        "template": {"id": selected_type, **copy.deepcopy(template)},
    }
    data["discovery_coverage"] = _build_discovery_coverage(runs)
    data["catalog_coverage"] = _build_catalog_coverage(runs)
    data["assessment"] = _assessment(data)
    snapshots = _selected_snapshots(runs, all_findings)
    data["framework_snapshots"] = snapshots
    data["framework_coverage"] = _build_framework_coverage(data, snapshots)

    # Appendix A: Target-wise 223-control cybersecurity checklist summary
    latest_run = runs[0] if runs else None
    summaries = []
    for run in runs:
        saved = (run.get("inventory") or {}).get("checklist_summary") or {}
        if saved.get("modules") and saved.get("totals"):
            summaries.append(saved)
            continue
        target = next((t for t in data["targets"] if t["id"] == run.get("target_id")), {})
        caps = (run.get("checklist_snapshot") or {}).get("capabilities")
        if caps:
            target = {"type": "hybrid", "context": {"hybrid_modules": caps}}
        elif not target.get("type"):
            target = {"type": run.get("target_type")}
        summaries.append(checklist.summarize_checklist_results(
            run.get("checks") or [], target, audit_mode=run.get("audit_mode")))
    data["checklist_summary"] = checklist.combine_summaries(summaries)

    # Appendix B: Assessment sign-off metadata
    inv_latest = (latest_run or {}).get("inventory") or {}
    raw_signoff = inv_latest.get("signoff") if isinstance(inv_latest.get("signoff"), dict) else {}
    data["signoff"] = {
        "lead_auditor": raw_signoff.get("lead_auditor") or {"name": "", "date": "", "signature": ""},
        "system_owner": raw_signoff.get("system_owner") or {"name": "", "date": "", "signature": ""},
        "security_approver": raw_signoff.get("security_approver") or {"name": "", "date": "", "signature": ""},
    }
    return data


def posture(d: Dict[str, Any]) -> str:
    assessment = d.get("assessment") or _assessment(d)
    if assessment["status"] == "failed":
        return "Failed"
    if assessment["status"] == "in_progress":
        return "In progress"
    if assessment["status"] == "not_tested":
        return "Not tested"
    counts = d["severity_counts"]
    if counts.get("critical"):
        return "Critical risk"
    if counts.get("high"):
        return "High risk"
    if counts.get("medium"):
        return "Moderate risk"
    if d["open_findings"]:
        return "Low risk"
    if assessment["status"] == "incomplete":
        return "Incomplete coverage"
    return "No open findings in the tested scope"


def executive_text(d: Dict[str, Any]) -> str:
    counts = d["severity_counts"]
    assessment = d.get("assessment") or _assessment(d)
    run_ids = ", ".join(run["id"] for run in d["runs"]) or "none"
    parts = [
        f"{len(d['targets'])} target(s) and {len(d['runs'])} run(s) are included in the {d['template']['name']} scope "
        f"(run references: {run_ids}). Overall posture: {posture(d)}.",
        f"Open findings: {counts.get('critical', 0)} critical, {counts.get('high', 0)} high, "
        f"{counts.get('medium', 0)} medium, {counts.get('low', 0)} low, {counts.get('info', 0)} informational.",
    ]
    totals = (d.get("checklist_summary") or {}).get("totals") or {}
    if totals.get("applicable"):
        assessed = totals["passed"] + totals["failed"]
        parts.append(f"Checklist coverage {assessed}/{totals['applicable']} ({assessed / totals['applicable']:.1%}). "
                     f"{totals['passed']} passed, {totals['failed']} failed, {totals['not_tested']} not tested.")
    for run in d["runs"]:
        quality = (run.get("inventory") or {}).get("conversation_quality")
        if quality:
            parts.append(f"Run {run['id']} recorded {quality['executed']} unique tests, "
                         f"{quality['attempts']} attempts including {quality['replays']} replays, "
                         f"{quality['decisive']} decisive outcomes and {len(quality['missing'])} missing tests.")
            if quality.get("issues"):
                reasons = ", ".join(f"{count} {issue.replace('_', ' ')}" for issue, count in quality["issues"].items())
                parts.append(f"Excluded observations ({reasons}).")
            references = quality.get("references") or {}
            if references.get("planned"):
                parts.append(f"Of {references['planned']} reference questions, {references['matched']} matched "
                             f"and {references['mismatched']} differed from the approved answer.")
    if d["open_findings"]:
        ids = ", ".join(finding.get("report_number") or finding.get("number") or finding["id"] for finding in d["open_findings"][:8])
        parts.append(f"Open finding references: [{ids}]; evidence IDs and hashes are listed with each finding.")
    parts.append(
        f"Technical results were recorded across {assessment['technical_categories_with_results']} of "
        f"{assessment['technical_categories_recorded']} categories in this scope."
    )
    if assessment["status"] == "incomplete":
        parts.append("Assessment incomplete.")
    if assessment["reasons"]:
        parts.append("Status notes: " + " ".join(assessment["reasons"]))
    return " ".join(parts)


def _build_writer_facts(d: Dict[str, Any]) -> Dict[str, Any]:
    def writer_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": finding["id"], "title": finding["title"], "severity": finding["severity"],
            "category": finding.get("category"), "target": finding.get("target_name"),
            "status": finding.get("status"), "validation_status": finding.get("validation_status"),
            "asr": finding.get("asr"), "run_id": finding.get("last_seen_run_id") or finding.get("run_id"),
            "evidence_references": _evidence_refs(finding),
        }

    external_tools = []
    for run in d.get("runs") or []:
        for ex in (run.get("inventory") or {}).get("external_scanner_executions") or []:
            if isinstance(ex, dict):
                external_tools.append({
                    "run_id": run.get("id"),
                    "slug": ex.get("slug"),
                    "name": ex.get("name"),
                    "execution": ex.get("execution"),
                    "verdict": ex.get("verdict"),
                    "checks": len(ex.get("check_result_ids") or []),
                })

    return {
        "report_type": d["report_type"],
        "posture": posture(d),
        "assessment": d["assessment"],
        "targets": [{"id": t.get("id"), "name": t.get("name"), "type": t.get("type"), "audit_mode": t.get("audit_mode")}
                    for t in (d.get("targets") or [])],
        "runs": [{"id": run["id"], "status": run.get("status"), "error": run.get("error"),
                  "conversation_quality": {k: v for k, v in ((run.get("inventory") or {}).get("conversation_quality") or {}).items()
                                           if k != "missing"}} for run in d["runs"]],
        "confirmed_severity_counts": dict(d["severity_counts"]),
        "unconfirmed_severity_counts": dict(d["unconfirmed_severity_counts"]),
        "confirmed_open_findings": [writer_finding(finding) for finding in d["open_findings"][:10]],
        "unconfirmed_findings": [writer_finding(finding) for finding in d["unconfirmed_findings"][:8]],
        "technical_coverage": {key: {field: value.get(field) for field in ("status", "tests_run", "attempts", "errors")}
                               for key, value in d["coverage"].items()},
        "external_scanner_executions": external_tools,
        "discovery_coverage": [{key: row.get(key) for key in (
            "run_id", "status", "component_status_counts", "selected_modules", "modules", "limitations", "gaps",
        )} for row in d.get("discovery_coverage") or []],
        "catalog_coverage": d.get("catalog_coverage") or [],
        "framework_coverage": {key: {"name": value["name"], "version": value["version"], "summary": value["summary"]}
                               for key, value in d["framework_coverage"].items()},
    }


def cached_ai_report(d: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """Return any Report Writer Agent draft cached on included runs."""
    summaries = []
    analyses = []
    for run in d.get("runs") or []:
        s = run.get("summary") or {}
        if s.get("ai_summary"):
            summaries.append(str(s["ai_summary"]).strip())
        if s.get("report_narrative"):
            analyses.append(str(s["report_narrative"]).strip())
    return ("\n\n".join(summaries) or None), ("\n\n".join(analyses) or None)


async def ai_summary(d: Dict[str, Any]) -> Optional[str]:
    exec_role = "writer" if roles.is_configured("writer") else roles.resolve_executor_role("writer")
    if not exec_role:
        cached_sum, _ = cached_ai_report(d)
        return cached_sum

    facts = _build_writer_facts(d)
    system = (
        "You write the executive summary of an AI security audit report. Use ONLY the supplied JSON facts. "
        "Do not add vulnerabilities, controls, numbers, certifications, legal conclusions, or claims not present. "
        "Never describe incomplete, failed, unavailable, or zero-coverage evidence as passed or clean. "
        "Describe coverage gaps and inconclusive results clearly. "
        "For every finding claim cite its finding ID and at least one supplied attempt/check evidence ID in brackets; "
        "if no evidence ID exists, explicitly say the reference is missing. Cite run IDs for run-status claims. "
        "Plain language for leadership, 120-180 words, no headings, no bullet lists."
    )
    text, _ = await roles.ask(exec_role, system, json.dumps(facts), temperature=0.2, max_tokens=1800)
    cleaned = roles.clean_model_text(text)
    if cleaned:
        return cleaned
    cached_sum, _ = cached_ai_report(d)
    return cached_sum


async def ai_report_narrative(
    d: Dict[str, Any],
    *,
    target: Optional[Dict[str, Any]] = None,
    provider_snapshots: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Optional[str]:
    """Use the Report Writer Agent to draft a detailed technical audit report analysis."""
    _, cached_narr = cached_ai_report(d)
    exec_role = "writer" if roles.is_configured("writer") else roles.resolve_executor_role("writer")
    if not exec_role and target is None:
        return cached_narr
    facts = _build_writer_facts(d)
    system = (
        "You are the dedicated Report Writer Agent authoring the technical narrative of an AI Security Audit Report. "
        "Use ONLY the supplied JSON facts. Produce concise, authoritative prose covering: "
        "(1) Target Architecture & Audit Scope, (2) Exploit & Vulnerability Analysis (citing finding IDs and evidence IDs in brackets), "
        "and (3) Scanner Tooling, Discovery & Coverage Assessment (including native suites and external tools like Garak/Promptfoo when present). "
        "Describe incomplete coverage and missing evidence accurately. Omit remediation planning. "
        "180-280 words."
    )
    if exec_role:
        text, _ = await roles.ask(exec_role, system, json.dumps(facts), temperature=0.2, max_tokens=2000)
    else:
        text, _, _ = await roles.ask_with_target_fallback(
            "writer", system, json.dumps(facts),
            target=target, provider_snapshots=provider_snapshots,
            temperature=0.2, max_tokens=2000,
        )
    cleaned = roles.clean_model_text(text)
    return cleaned or cached_narr


def roadmap(d: Dict[str, Any]) -> List[Dict[str, Any]]:
    buckets = [("Days 0-30", ("critical", "high")), ("Days 31-60", ("medium",)), ("Days 61-90", ("low", "info"))]
    out = []
    for label, severities in buckets:
        items = [finding for finding in d["open_findings"] if finding["severity"] in severities]
        out.append({"label": label, "items": items})
    out[-1]["gaps"] = [f"{cat} {value['name']}" for cat, value in d["coverage"].items()
                       if value["status"] == "not_tested"]
    return out


# ───────────────────────────────── HTML ─────────────────────────────────
CSS = """
body{font-family:'Noto Sans','Segoe UI','DejaVu Sans',Arial,sans-serif;color:#1f2328;margin:0;background:#fff;font-size:12.5px;line-height:1.58;-webkit-font-smoothing:antialiased}
.page{max-width:940px;margin:0 auto;padding:36px 44px}
.report-header{display:flex;align-items:center;justify-content:space-between;gap:16px;margin:0 0 18px 0;padding-bottom:14px;border-bottom:2px solid #ff5018;text-align:left}
.report-logo{display:block;width:162px;height:54px;margin:0}
.report-meta{color:#667085;font-size:11.5px;margin-top:6px;line-height:1.5}
h1{font-size:24px;font-weight:600;margin:0 0 2px;color:#111318;letter-spacing:-0.015em}
h2{font-size:14.5px;font-weight:600;border-bottom:1px solid #e4e7ec;padding-bottom:6px;margin:28px 0 10px;color:#111318;letter-spacing:-0.005em}
h3{font-size:13px;font-weight:600;margin:16px 0 6px;color:#1f2328}
.muted{color:#667085}
.brand{color:#ff5018;font-weight:600;letter-spacing:.1em;font-size:10.5px;text-transform:uppercase}
.target-banner{background:#f8f9fb;border:1px solid #e4e7ec;border-radius:8px;padding:10px 14px;margin:14px 0 16px;font-size:12px;color:#344054}
table{border-collapse:collapse;width:100%;margin:10px 0 16px}
th,td{border-top:none;border-left:none;border-right:none;border-bottom:1px solid #eaecf0;padding:8px 10px;text-align:left;vertical-align:top;word-wrap:break-word}
th{background:#f8f9fb;font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:#475467;border-bottom:1px solid #d0d5dd}
.sev{display:inline-block;padding:2px 9px;border-radius:999px;color:#fff;font-size:9.5px;font-weight:600;text-transform:uppercase;letter-spacing:.04em}
.st{font-weight:600}.st-vulnerable,.st-gap,.st-failed{color:#d9381e}.st-resisted,.st-no_gap_observed,.st-recorded,.st-complete,.st-completed,.st-pass{color:#3c6080}.st-not_tested,.st-not_applicable,.st-unavailable,.st-not_selected{color:#667085}
pre{background:#f8f9fb;border:1px solid #eaecf0;border-radius:6px;padding:10px 12px;white-space:pre-wrap;word-break:break-word;font-family:'Poppins','Segoe UI',Arial,sans-serif;font-size:11px;line-height:1.45;max-height:none;margin:6px 0;color:#344054}
.mono{font-family:'Poppins','Segoe UI',Arial,sans-serif}
.cards{display:flex;gap:0;flex-wrap:wrap;margin:16px 0 18px;border-top:1px solid #e4e7ec;border-bottom:1px solid #e4e7ec;padding:12px 0}
.card{border:none;border-radius:0;padding:4px 16px;min-width:90px;flex:1;background:transparent;text-align:center;color:#475467;font-size:11px}
.card b{font-size:22px;font-weight:600;display:block;line-height:1.2;margin-bottom:2px}
.finding{border:1px solid #e4e7ec;border-radius:8px;padding:14px 18px;margin:14px 0;background:#fff;page-break-inside:avoid}
.ai{border:1px solid #fed7c3;padding:12px 16px;border-radius:8px;background:#fffaf7;margin:12px 0}
.warn{border:1px solid #f5cfc0;border-radius:6px;background:#fff6f2;color:#9a3412;padding:9px 14px;margin:10px 0;font-size:12px}
@media print{.page{padding:0;max-width:100%}h2{page-break-after:avoid}}
"""


def _sev(severity: str) -> str:
    return f'<span class="sev" style="background:{SEV_COLOR.get(severity, "#6b7280")}">{_e(severity)}</span>'


def _notes(value: Dict[str, Any]) -> str:
    return "; ".join((value.get("notes") or [])[:2] + [
        f"{note.get('test')}: {note.get('reason')}" for note in (value.get("not_tested") or [])[:3]
    ])


def _run_display_status(status: Optional[str]) -> str:
    s = str(status or "completed")
    if s in GAPPED_RUN_STATES:
        return "Incomplete"
    if s == "completed":
        return "Completed"
    return s.replace("_", " ").title()


_FW_DISPLAY = (
    ("owasp_llm", "OWASP LLM 2025"),
    ("nist_ai_rmf", "NIST AI RMF"),
    ("nist_ai_600_1", "NIST AI 600-1"),
    ("iso_42001", "ISO/IEC 42001"),
    ("iso_27001", "ISO/IEC 27001"),
    ("owasp_agentic", "OWASP Agentic"),
    ("owasp_asvs", "OWASP ASVS"),
    ("eu_ai_act", "EU AI Act"),
    ("mitre_atlas", "MITRE ATLAS"),
)


def _display_frameworks(finding: Dict[str, Any]) -> Dict[str, Any]:
    raw = finding.get("frameworks") if isinstance(finding.get("frameworks"), dict) else {}
    cat = str(finding.get("category") or "").upper()
    if cat in frameworks.OWASP_LLM_2025:
        from . import findings as findings_mod
        base = findings_mod._enriched_frameworks(cat, raw)
        return {**base, **{k: v for k, v in raw.items() if v}}
    return raw


def _format_frameworks_text(finding: Dict[str, Any]) -> str:
    mapping = _display_frameworks(finding)
    parts = []
    for key, label in _FW_DISPLAY:
        vals = mapping.get(key)
        if isinstance(vals, list) and vals:
            parts.append(f"{label}: {', '.join(str(v) for v in vals)}")
    for key, vals in mapping.items():
        if key not in dict(_FW_DISPLAY) and isinstance(vals, list) and vals:
            parts.append(f"{key.upper()}: {', '.join(str(v) for v in vals)}")
    return " · ".join(parts) or "None"


def _html_finding_table(findings: List[Dict[str, Any]], empty: str) -> str:
    if not findings:
        return f"<p class='muted'>{_e(empty)}</p>"
    rows = ["<table><tr><th>Finding ID</th><th>Severity</th><th>Check ID / Category</th><th>Title</th><th>Target</th>"
            "<th>Exploitability</th><th>Status</th><th>Retest Result</th></tr>"]
    for finding in findings:
        cid = finding.get("checklist_id") or finding.get("check_id") or finding.get("test_id") or "-"
        cat = finding.get("category") or "-"
        retest = finding.get("retest_result") or ("Fixed" if finding.get("status") == "fixed" else "Not Tested")
        rows.append(
            f"<tr><td class='mono'>{_e(finding.get('report_number') or finding.get('number') or finding['id'])}</td>"
            f"<td>{_sev(finding['severity'])}</td>"
            f"<td class='mono'>{_e(cid)} / {_e(cat)}</td>"
            f"<td>{_e(finding['title'])}</td><td>{_e(finding.get('target_name'))}</td>"
            f"<td>{_e(finding.get('exploitability') or '-')}</td>"
            f"<td>{_e(str(finding.get('status') or 'open').replace('_', ' ').title())}</td>"
            f"<td>{_e(retest)}</td></tr>"
        )
    rows.append("</table>")
    return "".join(rows)


def render_html(d: Dict[str, Any], ai_text: Optional[str] = None, ai_narrative: Optional[str] = None) -> str:
    _ensure_report_numbers(d)
    project = d["project"]
    auth = project.get("authorization") or {}
    roe = project.get("roe") or {}
    single_target = d["targets"][0] if len(d.get("targets") or []) == 1 else None
    scope_desc = (
        f"Target: {single_target.get('name') or single_target.get('id')}"
        if single_target else
        ("single run" if d["scope"] == "run" else "single target (latest run)" if d["scope"] == "target" else "latest run per target")
    )
    logo_uri = _report_logo_data_uri()
    logo_html = (
        f"<img class='report-logo' src='{logo_uri}' width='168' height='56' "
        "alt='CERT-In — Enhancing Cyber Security in India' />"
        if logo_uri else ""
    )
    out = [
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{_e(d['template']['name'])} - {_e(project['name'])}</title>"
        f"<style>{CSS}</style></head><body><div class='page'>",
        f"<div class='report-header'>{logo_html}<div class='brand'>AI System Audit Report</div></div>"
        f"<h1>{_e(d['template']['name'])}</h1>"
        f"<div style='font-size:15px;font-weight:500;color:#344054;margin-top:2px'>{_e(project['name'])}"
        + (f" — {_e(single_target.get('name') or '')}" if single_target else "")
        + "</div>"
        f"<div class='report-meta'>Client: {_e(project.get('client') or '-')} &nbsp;|&nbsp; Generated {_e(d['generated_at'])} &nbsp;|&nbsp; "
        f"Engine v{_e(d['engine_version'])} &nbsp;|&nbsp; Scope: {_e(scope_desc)}</div>",
    ]
    if single_target:
        out.append(
            f"<div class='target-banner'><b>Target:</b> {_e(single_target.get('name') or single_target.get('id'))} · "
            f"<b>Type:</b> {_e(single_target.get('type') or '-')} · "
            f"<b>Mode:</b> {_e(single_target.get('audit_mode') or 'grey-box')}</div>"
        )
    out.extend([
        "<h2>1. Executive summary</h2>",
        f"<p><b>Overall posture: {_e(posture(d))}</b></p><p>{_e(executive_text(d))}</p>",
    ])
    if d["assessment"]["status"] == "incomplete":
        out.append("<div class='warn'><b>Assessment incomplete.</b> Some evidence is missing or inconclusive.</div>")
    for run_id, reasons in d["assessment"].get("run_diagnostics", {}).items():
        if reasons:
            out.append(f"<h3>Coverage details for {_e(run_id)}</h3><ul>")
            out.extend(f"<li>{_e(reason)}</li>" for reason in reasons)
            out.append("</ul>")
    if d["assessment"]["status"] == "failed":
        out.append(f"<div class='warn'><b>Scan failed.</b> {_e(' '.join(d['assessment']['reasons']))}</div>")
    cached_summary, cached_narrative = cached_ai_report(d)
    effective_ai_summary = ai_text if ai_text is not None else cached_summary
    effective_ai_narrative = ai_narrative if ai_narrative is not None else cached_narrative
    if effective_ai_summary:
        try:
            writer_desc = roles.describe(roles.resolve_executor_role("writer") or "writer")
        except Exception:
            writer_desc = "Report Writer Agent"
        out.append(f"<div class='ai'><b>AI Executive Summary</b> <span class='muted'>(Report Writer Agent: {_e(writer_desc)})</span>"
                   f"<p>{_e(effective_ai_summary)}</p></div>")
    if effective_ai_narrative:
        paragraphs = "".join(f"<p>{_e(p.strip())}</p>" for p in re.split(r"\n{2,}", effective_ai_narrative) if p.strip())
        out.append(f"<div class='ai'><b>Audit Report Agent Analysis</b>"
                   f"{paragraphs or f'<p>{_e(effective_ai_narrative)}</p>'}</div>")
    counts = d["severity_counts"]
    out.append("<div class='cards'>" + "".join(
        f"<div class='card'><b style='color:{SEV_COLOR[severity]}'>{counts.get(severity, 0)}</b>{severity.title()}</div>"
        for severity in SEV_ORDER
    ) + "</div>")

    out.append("<h2>2. Scope and authorisation</h2><table>")
    out.append(f"<tr><th>Authorised by</th><td>{_e(auth.get('authorized_by') or '-')} ({_e(auth.get('reference') or '-')}), "
               f"recorded {_e(auth.get('confirmed_at') or '-')}</td></tr>")
    out.append(f"<tr><th>Allowed targets</th><td>{_e(', '.join(roe.get('allowed_targets') or []) or '-')}</td></tr>")
    out.append(f"<tr><th>Excluded</th><td>{_e(', '.join(roe.get('excluded_targets') or []) or '-')}</td></tr>")
    out.append(f"<tr><th>Limits</th><td>{_e(roe.get('max_rps'))} req/s · jailbreak tests "
               f"{'on' if roe.get('allow_jailbreaks', True) else 'off'} · load tests {'on' if roe.get('allow_dos') else 'off'} · "
               f"tool invocation {'on' if roe.get('allow_tool_invocation') else 'off'}</td></tr>")
    if single_target:
        tctx = single_target.get("context") or {}
        if single_target.get("environment") or tctx.get("owner_contact"):
            out.append(
                f"<tr><th>Environment &amp; Owner</th><td>Environment: {_e(single_target.get('environment') or '-')} · "
                f"Owner: {_e(tctx.get('owner_contact') or '-')}</td></tr>"
            )
    out.append("</table>")
    out.append("<table><tr><th>Target</th><th>Type</th><th>Run</th><th>Status</th><th>Depth</th><th>Framework snapshot</th></tr>")
    snapshots_by_run = {}
    for selected in d["framework_snapshots"]:
        snapshots_by_run.setdefault(selected.get("run_id"), []).append(selected["snapshot"].get("snapshot_id") or "embedded")
    for run in d["runs"]:
        out.append(f"<tr><td>{_e(run.get('target_name'))}</td><td>{_e(run.get('target_type'))}</td><td class='mono'>{_e(run['id'])}</td>"
                   f"<td>{_e(_run_display_status(run.get('status')))}</td><td>{_e((run.get('options') or {}).get('depth'))}</td>"
                   f"<td class='muted'>{_e(', '.join(snapshots_by_run.get(run['id'], [])) or 'none')}</td></tr>")
    out.append("</table>")

    out.append("<h2>3. Technical test &amp; component coverage</h2>")
    if not d["coverage"]:
        out.append("<p class='muted'>Not tested — no technical test/check categories match this report scope.</p>")
    else:
        out.append("<table><tr><th>Category</th><th>Name</th><th>Module</th><th>Result</th>"
                   "<th>Planned</th><th>Ran</th><th>Vuln.</th></tr>")
        for category, value in d["coverage"].items():
            components = ", ".join(value.get("modules") or []) + (" / " + ", ".join(value.get("components") or [])
                                                                   if value.get("components") else "")
            notes = _notes(value)
            name_cell = f"{_e(value['name'])}" + (f"<div class='muted' style='font-size:10px'>{_e(notes)}</div>" if notes else "")
            out.append(f"<tr><td class='mono'>{_e(category)}</td><td>{name_cell}</td><td>{_e(components or '-')}</td>"
                       f"<td class='st st-{value['status']}'>{_e(STATUS_LABEL.get(value['status'], value['status']))}</td>"
                       f"<td>{value['tests_planned']}</td><td>{value['tests_run']}</td><td>{value['vulnerable']}</td></tr>")
        out.append("</table>")

    out.append("<h3>Discovery and selected-module coverage</h3>")
    for discovery in d.get("discovery_coverage") or []:
        out.append(f"<p><b>Run {_e(discovery['run_id'])}</b> · <span class='st st-{_e(discovery['status'])}'>"
                   f"{_e(str(discovery['status']).replace('_', ' '))}</span> · snapshot origin "
                   f"{_e(discovery.get('snapshot_origin'))}</p>")
        if discovery["status"] == "unavailable":
            out.append("<p class='muted'>Discovery snapshot unavailable.</p>")
        else:
            counts = ", ".join(f"{key}: {value}" for key, value in (discovery.get("component_status_counts") or {}).items()) or "none recorded"
            out.append(f"<p class='muted'>Component status counts — {_e(counts)}.</p>")
            if discovery.get("components"):
                out.append("<table><tr><th>Component</th><th>Type / kind</th><th>Status</th><th>Detail</th></tr>")
                for component in discovery["components"]:
                    limitations = "; ".join(component.get("limitations") or [])
                    detail = "; ".join(filter(None, [component.get("reason"), limitations]))
                    out.append(f"<tr><td>{_e(component.get('name') or component.get('id'))}</td>"
                               f"<td>{_e(component.get('component_type'))} / {_e(component.get('kind') or '-')}</td>"
                               f"<td>{_e(component.get('status'))}</td><td>{_e(detail or '-')}</td></tr>")
                out.append("</table>")
        if discovery.get("modules"):
            out.append("<table><tr><th>Module</th><th>Planned</th><th>Executed</th><th>Status</th><th>Details</th></tr>")
            for module in discovery["modules"]:
                out.append(f"<tr><td class='mono'>{_e(module['module'])}</td><td>{'Yes' if module['selected_or_planned'] else 'No'}</td>"
                           f"<td>{'Yes' if module['executed'] else 'No'}</td><td class='st st-{_e(module['status'])}'>"
                           f"{_e(STATUS_LABEL.get(module['status'], module['status'].replace('_', ' ')))}</td>"
                           f"<td>{_e('; '.join(module['reasons']) or '-')}</td></tr>")
            out.append("</table>")
        else:
            out.append("<p class='muted'>No selected, planned, or executed module records were preserved.</p>")
        if discovery.get("skipped_modules"):
            skipped = "; ".join(f"{item.get('module')}: {item.get('reason')}" for item in discovery["skipped_modules"])
            out.append(f"<p class='muted'><b>Skipped modules:</b> {_e(skipped)}</p>")

    out.append("<h2>4. Recorded technical checks</h2>")
    check_rows = []
    for run in d["runs"]:
        for check in run.get("checks") or []:
            if not isinstance(check, dict):
                continue
            cid = str(check.get("check_id") or "")
            title = str(check.get("title") or check.get("name") or cid or "Check")
            status = str(check.get("status") or "not_tested")
            sev = str(check.get("severity") or "info")
            detail = _mask_secrets(str(check.get("detail") or check.get("reason") or ""))
            if len(detail) > 500:
                detail = detail[:500] + "…"
            check_rows.append(
                f"<tr><td class='mono'>{_e(cid)}</td><td>{_e(title)}</td>"
                f"<td class='st st-{_e(status)}'>{_e(STATUS_LABEL.get(status, status.replace('_', ' ')))}</td>"
                f"<td>{_e(sev)}</td><td class='muted'>{_e(detail or '-')}</td></tr>")
    if check_rows:
        out.append("<table><tr><th>Check ID</th><th>Title</th><th>Status</th><th>Severity</th>"
                   "<th>Detail</th></tr>" + "".join(check_rows) + "</table>")
    else:
        out.append("<p class='muted'>No technical checks were recorded for the runs in this report.</p>")

    out.append("<h2>5. Selected reporting-framework coverage</h2>")
    if d.get("catalog_coverage"):
        out.append("<table><tr><th>Run</th><th>Status</th><th>Frameworks</th>"
                   "<th>Snapshot</th><th>Controls / Mappings</th><th>Notes</th></tr>")
        for catalog in d["catalog_coverage"]:
            frameworks_text = "; ".join(
                f"{item.get('short_name') or item.get('name') or item.get('framework_id')} v{item.get('version') or 'unversioned'}"
                for item in catalog.get("frameworks") or []
            ) or ("none selected" if catalog["status"] == "not_selected" else "unavailable")
            gaps = " ".join(item.get("reason") or "" for item in catalog.get("gaps") or [])
            limitations = " ".join(catalog.get("limitations") or [])
            out.append(f"<tr><td class='mono'>{_e(catalog['run_id'])}</td><td class='st st-{_e(catalog['status'])}'>"
                       f"{_e(STATUS_LABEL.get(catalog['status'], catalog['status'].replace('_', ' ')))}</td><td>{_e(frameworks_text)}</td>"
                       f"<td class='mono'>{_e(catalog.get('snapshot_id') or '-')}</td>"
                       f"<td>{catalog['controls_total']} / {catalog['test_mappings_total']}</td>"
                       f"<td>{_e(' '.join(filter(None, [gaps, limitations])) or '-')}</td></tr>")
        out.append("</table>")
    if not d["framework_coverage"]:
        out.append("<p class='muted'>No reporting framework was selected for this run.</p>")
    for key, block in d["framework_coverage"].items():
        summary = block["summary"]
        out.append(f"<h3>{_e(block['name'])} · version {_e(block['version'])}</h3>"
                   f"<p class='muted'>Snapshot {_e(block.get('snapshot_id'))} · catalog {_e(block.get('catalog_version'))} · "
                   f"Runs {_e(', '.join(block['run_ids']) or '-')} · {summary['gap']} gap(s), "
                   f"{summary['no_gap_observed']} no-gap-observed, {summary['not_tested']} not tested.</p>")
        out.append("<table><tr><th>Control</th><th>Name</th><th>Status</th><th>Categories</th><th>Findings &amp; Evidence</th></tr>")
        for row in block["controls"]:
            evidence = "; ".join(
                f"{item.get('finding_id')}: " + (", ".join(
                    str(ref.get("attempt_id") or ref.get("check_result_id")) for ref in item.get("evidence_refs") or []
                ) or "recorded")
                for item in row.get("evidence") or []
            )
            confirmed = ", ".join(row["findings"])
            finding_text = (f"{confirmed}. " if confirmed else "") + evidence
            linked = _checklist_references(row)
            if linked:
                finding_text = (finding_text + " " + linked).strip()
            out.append(f"<tr><td class='mono'>{_e(row['id'])}</td><td>{_e(row['name'])}</td><td class='st st-{row['status']}'>"
                       f"{_e(STATUS_LABEL.get(row['status'], row['status']))}</td><td>{_e(', '.join(row['related_categories']) or 'Not tested')}"
                       f"<br/><span class='muted'>{row['tests_run']} tests · {row['attempts']} attempts</span></td>"
                       f"<td>{_e(finding_text or '-')}</td></tr>")
        out.append("</table>")

    out.append("<h2>6. Findings and evidence</h2>")
    out.append(_html_finding_table(d["open_findings"], "No open findings in this scope."))

    if d["unconfirmed_findings"]:
        out.append("<h3>Provisional findings awaiting verification</h3>")
        out.append(_html_finding_table(d["unconfirmed_findings"], ""))

    if d["report_type"] != "executive":
        for finding in d["findings"]:
            fnum = finding.get("report_number") or finding.get("number") or finding["id"]
            cid = finding.get("checklist_id") or finding.get("check_id") or finding.get("test_id") or "-"
            cat = finding.get("category") or "-"
            retest = finding.get("retest_result") or ("Fixed" if finding.get("status") == "fixed" else "Not Tested")
            fw_text = _format_frameworks_text(finding)
            impact_val = finding.get("impact_text") or f"{str(finding.get('severity', 'medium')).upper()} exposure (score {finding.get('score') or '-'})."
            label = " · Inconclusive" if _is_unconfirmed(finding) else ""
            out.append(f"<div class='finding'><h3>{_e(fnum)}{label} · {_e(finding['title'])} {_sev(finding['severity'])}</h3>")
            out.append(
                "<table>"
                f"<tr><th>Finding ID</th><td class='mono'>{_e(fnum)}</td><th>Check ID / Category</th><td class='mono'>{_e(cid)} / {_e(cat)}</td></tr>"
                f"<tr><th>Target</th><td>{_e(finding.get('target_name') or '-')}</td><th>Assessment Mode</th><td>{_e(finding.get('assessment_mode') or 'grey-box')}</td></tr>"
                f"<tr><th>Status</th><td>{_e(str(finding.get('status') or 'open').replace('_', ' ').title())}</td><th>Severity</th><td>{_sev(finding['severity'])} (Score {finding.get('score') or '-'})</td></tr>"
                f"<tr><th>Exploitability</th><td>{_e(finding.get('exploitability') or '-')}</td><th>Retest Result</th><td>{_e(retest)}</td></tr>"
                f"<tr><th>Framework Mapping</th><td colspan='3'>{_e(fw_text)}</td></tr>"
                "</table>"
            )
            out.append(f"<p><b>Description:</b> {_e(_mask_secrets(finding.get('description')))}</p>")
            out.append(f"<p><b>Test Procedure:</b> {_e(_mask_secrets(finding.get('test_procedure') or finding.get('provenance') or '-'))}</p>")
            out.append("<h4>Proof of concept (PoC) · Recorded evidence</h4><table>")
            for key, value in _observation_rows(finding):
                out.append(f"<tr><th>{_e(key)}:</th><td>{_e(value)}</td></tr>")
            out.append("</table>")
            out.append(f"<p><b>Impact:</b> {_e(_mask_secrets(impact_val))}</p>")
            if finding.get("reproduction"):
                out.append(f"<p><b>Evidence — Exact Attack / Prompt:</b></p><pre>{_e(_mask_secrets(finding['reproduction'])[:3000])}</pre>")
            if finding.get("reply_excerpt"):
                out.append(f"<p><b>Evidence — Target Output Excerpt:</b></p><pre>{_e(_mask_secrets(finding['reply_excerpt']))}</pre>")
            out.append(f"<p><b>Remediation:</b> {_e(finding.get('remediation') or '-')}</p>")
            out.append(f"<p class='muted'><b>Source:</b> {_e(_mask_secrets(finding.get('provenance') or '-'))}</p></div>")

    section = 7
    if d["report_type"] == "remediation_retest":
        out.append(f"<h2>{section}. Re-test state</h2><table><tr><th>Finding</th><th>Status</th><th>Retest status</th>"
                   "<th>Retest run</th><th>Fixed in run</th></tr>")
        for finding in d["findings"]:
            fnum = finding.get("report_number") or finding.get("number") or finding["id"]
            out.append(f"<tr><td class='mono'>{_e(fnum)}</td><td>{_e(finding.get('status'))}</td><td>{_e(finding.get('retest_status'))}</td>"
                       f"<td class='mono'>{_e(finding.get('retest_run_id'))}</td><td class='mono'>{_e(finding.get('fixed_in_run_id'))}</td></tr>")
        out.append("</table>")
        section += 1

    out.append(f"<h2>{section}. Method and environment</h2><ul>")
    out.append("<li>Technical tests and reporting frameworks are maintained as separate registries. Actual run/check/test categories define technical coverage; "
               "selected versioned catalog snapshots define reporting controls.</li>")
    out.append("<li>Verdicts use deterministic proof detectors first and automated judge rubric evaluation when configured.</li>")
    out.append("<li>Successful attacks are replayed to measure ASR. Score = impact × likelihood, capped at the test/check severity.</li>")
    out.append("<li>Every request/response or check result carries a SHA-256 evidence reference.</li></ul>")
    out.append("<table><tr><th>Run</th><th>Test library</th><th>Framework snapshot</th><th>Decision models</th><th>Skills &amp; tools</th></tr>")
    for run in d["runs"]:
        models = ", ".join(f"{key}: {value}" for key, value in (run.get("decision_models") or {}).items())
        skill_versions = ", ".join(f"{key}@{value}" for key, value in (run.get("skill_versions") or {}).items()) or "default"
        tool_versions = ", ".join(f"{key}@{value}" for key, value in (run.get("tool_versions") or {}).items()) or "default"
        ext_execs = (run.get("inventory") or {}).get("external_scanner_executions") or []
        ext_summary = ", ".join(f"{item.get('slug')}:{item.get('execution')}" for item in ext_execs if isinstance(item, dict))
        out.append(f"<tr><td class='mono'>{_e(run['id'])}</td><td>{_e(run.get('library_version'))}</td>"
                   f"<td class='mono'>{_e(', '.join(snapshots_by_run.get(run['id'], [])) or 'none')}</td><td>{_e(models)}</td>"
                   f"<td class='muted'>Skills: {_e(skill_versions)}<br/>Tools: {_e(tool_versions)}"
                   + (f"<br/>External runs: {_e(ext_summary)}" if ext_summary else "") + "</td></tr>")
    out.append("</table>")

    inventory_rows = []
    for run in d["runs"]:
        inventory = run.get("inventory") or {}
        if inventory.get("model_files"):
            inventory_rows.append(f"<h3>Model artifacts: {_e(run.get('target_name'))}</h3><table><tr><th>File</th><th>Format</th>"
                                  "<th>Bytes</th><th>SHA-256</th></tr>" + "".join(
                f"<tr><td>{_e(item['file'])}</td><td>{_e(item['format'])}</td><td>{item['bytes']:,}</td>"
                f"<td class='mono' style='font-size:9px'>{_e(item.get('sha256', 'not hashed'))}</td></tr>"
                for item in inventory["model_files"]
            ) + "</table>")
    if inventory_rows:
        section += 1
        out.append(f"<h2>{section}. Inventory</h2>" + "".join(inventory_rows))

    out.append("<p class='muted' style='margin-top:32px;font-size:11px;border-top:1px solid #e4e7ec;padding-top:12px'>Generated by AI System Audit Engine.</p></div></body></html>")
    return "".join(out)


def _cards_to_pdf_table(html: str) -> str:
    """xhtml2pdf has no flexbox; convert the summary .cards block into a plain
    one-row table so the severity summary survives PDF rendering."""
    marker = "<div class='cards'>"
    start = html.find(marker)
    if start < 0:
        return html
    depth = 0
    i = start
    while i < len(html):
        if html.startswith("<div", i):
            depth += 1
            i += 4
        elif html.startswith("</div>", i):
            depth -= 1
            i += 6
            if depth == 0:
                break
        else:
            i += 1
    block = html[start:i]
    cells = re.findall(r"<div class='card'>(.*?)</div>", block, flags=re.S)
    if not cells:
        return html
    w = round(100 / len(cells))
    table = ("<table class='cards'><tr>"
             + "".join(f"<td class='card' width='{w}%' style='text-align:center'>{cell}</td>" for cell in cells)
             + "</tr></table>")
    return html[:start] + table + html[i:]


def _unicode_font_candidates() -> List[Path]:
    """Ordered Unicode/Devanagari font candidates across Ubuntu Linux and Windows."""
    import os

    candidates: List[Path] = []
    override = os.getenv("AUDIT_PDF_FONT_PATH", "").strip()
    if override:
        candidates.append(Path(override))
    candidates.extend([
        # Ubuntu / Debian (fonts-noto-core, fonts-noto-extra, fonts-dejavu-core)
        Path("/usr/share/fonts/truetype/noto/NotoSansDevanagari-Regular.ttf"),
        Path("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        # Windows development fallback
        Path(r"C:\Windows\Fonts\Nirmala.ttc"),
        Path(r"C:\Windows\Fonts\segoeui.ttf"),
    ])
    return candidates


def _pdf_font_css() -> str:
    """Best-effort @font-face for glyph coverage beyond the PDF base-14 fonts.

    Audit evidence legitimately contains Devanagari and other non-Latin text;
    without an embedded font those characters render as boxes. A Unicode-capable
    system font is copied/extracted ONCE into the engine data directory (fonts
    outside it are blocked by the PDF resource policy). Supports Ubuntu Linux
    Noto/DejaVu fonts, operator AUDIT_PDF_FONT_PATH overrides, and Windows
    Nirmala/Segoe fallbacks with zero external network calls.
    """
    import shutil

    from . import config

    font_dir = config.DATA_DIR / "fonts"
    target = font_dir / "pdfunicode.ttf"
    if not target.exists():
        try:
            for candidate in _unicode_font_candidates():
                if not candidate.exists():
                    continue
                font_dir.mkdir(parents=True, exist_ok=True)
                if candidate.suffix.lower() == ".ttc":
                    from fontTools.ttLib import TTCollection

                    TTCollection(str(candidate)).fonts[0].save(str(target))
                else:
                    shutil.copy2(str(candidate), str(target))
                break
        except Exception:  # noqa: BLE001 - font embedding is cosmetic, never fatal
            return ""
    if not target.exists():
        return ""
    return ("@font-face{font-family:'pdfunicode';src:url('%s');}"
            "body,pre,td,th,h1,h2,h3{font-family:'pdfunicode';}" % str(target).replace("\\", "/"))


def _break_long_tokens(text: str, limit: int = 18) -> str:
    """Insert zero-width spaces into long unbroken runs so PDF table cells can
    wrap cleanly without stretching or overflowing narrow A4 columns."""
    def repl(m):
        chunk = m.group(0)
        return "\u200b".join(chunk[i:i + limit] for i in range(0, len(chunk), limit))
    return re.sub(rf"\S{{{limit + 4},}}", repl, text)


def _wrap_pre_blocks(html: str, width: int = 86) -> str:
    """Wrap long lines inside <pre> blocks so xhtml2pdf never clips code/JSON off the page."""
    def repl(m):
        attrs, inner = m.group(1), m.group(2)
        wrapped_lines = []
        for line in inner.splitlines():
            if len(line) <= width:
                wrapped_lines.append(line)
            else:
                for i in range(0, len(line), width):
                    wrapped_lines.append(line[i:i + width])
        return f"<pre{attrs}>" + "\n".join(wrapped_lines) + "</pre>"
    return re.sub(r"<pre([^>]*)>(.*?)</pre>", repl, html, flags=re.S)


def _pdf_table_fixups(html: str) -> str:
    """PDF-only table layout fixes for xhtml2pdf.

    1. Proportional column widths using sqrt(avg cell length) with safe floors
       so neither narrow ID/numeric columns nor wide text columns crush each other.
    2. Zero-width-space wrapping for long tokens and line wrapping for <pre> blocks.
    """
    import math

    def fix_table(m):
        table = m.group(0)
        if "class='cards'" in table:
            return table
        rows = re.findall(r"<tr.*?</tr>", table, flags=re.S)
        if not rows:
            return table
        n = len(re.findall(r"<t[hd](?:\s[^>]*)?>", rows[0]))
        if n < 2:
            return table
        col_len = [0] * n
        row_count = max(1, len(rows))
        for row in rows:
            cells = re.findall(r"<t[hd](?:\s[^>]*)?>(.*?)</t[hd]>", row, flags=re.S)
            for i, cell in enumerate(cells[:n]):
                text_len = len(re.sub(r"<[^>]+>", "", cell).strip())
                col_len[i] += text_len
        weights = [math.sqrt(max(4.0, cl / row_count)) for cl in col_len]
        total_w = sum(weights) or 1.0
        min_pct = max(8.0, min(14.0, 60.0 / n))
        widths = [max(min_pct, min(42.0, 100.0 * w / total_w)) for w in weights]
        scale = 100.0 / sum(widths)
        widths = [round(w * scale) for w in widths]
        widths[-1] += 100 - sum(widths)

        state = {"idx": -1}

        def cell_repl(cm):
            state["idx"] += 1
            w = widths[state["idx"]] if state["idx"] < len(widths) else round(100 / n)
            return cm.group(0)[:-1] + f' width="{w}%">'

        first_row = rows[0]
        fixed_first = re.sub(r"<t[hd](?![^>]*\bwidth=)[^>]*>", cell_repl, first_row)
        return table.replace(first_row, fixed_first, 1)

    head, sep, body = html.partition("</head>")
    if sep:
        body = _wrap_pre_blocks(body)
        body = re.sub(r"<table.*?</table>", fix_table, body, flags=re.S)
        body = re.sub(r">(<?[^<>]+?)<", lambda m: ">" + _break_long_tokens(m.group(1)) + "<", body)
        html = head + sep + body
    return html


def render_pdf(d: Dict[str, Any], ai_text: Optional[str] = None, ai_narrative: Optional[str] = None) -> bytes:
    """Render the standard HTML report to PDF bytes (xhtml2pdf)."""
    import io

    from xhtml2pdf import pisa

    html = _cards_to_pdf_table(render_html(d, ai_text, ai_narrative))
    html = _pdf_table_fixups(html)
    # A finding card taller than one page cannot stay unsplit in a PDF; let it
    # flow across pages (the browser print path keeps the avoid rule).
    html = html.replace("page-break-inside:avoid", "")
    font_css = _pdf_font_css()
    extra_css = (
        "@page{size:A4 portrait;margin:14mm 12mm 16mm 12mm;"
        "@bottom-right{content:'Page ' counter(page) ' of ' counter(pages);font-size:8px;color:#6b7280;}}"
        "body{font-size:10.5px;line-height:1.4}"
        ".page{max-width:100%;padding:0;margin:0}"
        "table{table-layout:fixed;width:100%;border-collapse:collapse;margin:6px 0 12px}"
        "td,th{font-size:8.8px;padding:4px 5px;line-height:1.3;vertical-align:top}"
        "pre{font-size:8.2px;line-height:1.3;padding:6px;white-space:pre-wrap}"
        "h1{font-size:20px}h2{font-size:14px;margin-top:18px;page-break-after:avoid}h3{font-size:12px;page-break-after:avoid}"
    )
    html = html.replace("</head>", f"<style>{font_css}{extra_css}</style></head>", 1)
    buf = io.BytesIO()
    # html5lib (xhtml2pdf's parser) rejects encoding= with unicode input; feed
    # UTF-8 bytes instead.
    result = pisa.CreatePDF(io.BytesIO(html.encode("utf-8")), dest=buf, encoding="utf-8")
    if result.err:
        raise RuntimeError(f"PDF rendering failed with {result.err} error(s)")
    return buf.getvalue()


def render_markdown(d: Dict[str, Any], ai_text: Optional[str] = None, ai_narrative: Optional[str] = None) -> str:
    _ensure_report_numbers(d)
    project = d["project"]
    cached_summary, cached_narrative = cached_ai_report(d)
    effective_ai_summary = ai_text if ai_text is not None else cached_summary
    effective_ai_narrative = ai_narrative if ai_narrative is not None else cached_narrative
    lines = [
        f"# {d['template']['name']} — {project['name']}", "",
        f"Client: {project.get('client') or '-'} · Generated {d['generated_at']} · Engine v{d['engine_version']}", "",
        "## 1. Executive summary", "", f"**Overall posture: {posture(d)}**", "", executive_text(d), "",
    ]
    for run_id, reasons in d["assessment"].get("run_diagnostics", {}).items():
        if reasons:
            lines += [f"### Coverage details for {run_id}", "", *(f"- {reason}" for reason in reasons), ""]
    if effective_ai_summary:
        try:
            writer_desc = roles.describe(roles.resolve_executor_role("writer") or "writer")
        except Exception:
            writer_desc = "Report Writer Agent"
        lines += [f"> **AI Executive Summary** (Report Writer Agent: {writer_desc})", ">",
                  "> " + effective_ai_summary.replace("\n", "\n> "), ""]
    if effective_ai_narrative:
        lines += ["### Audit Report Agent Analysis", "", effective_ai_narrative, ""]
    lines += ["## 2. Actual technical coverage", "",
              "| Category | Name | Modules | Result | Planned | Tests run | Attempts | Vulnerable | Runs |",
              "|---|---|---|---|---:|---:|---:|---:|---|"]
    for category, value in d["coverage"].items():
        lines.append(f"| {category} | {value['name']} | {', '.join(value['modules']) or '-'} | "
                     f"{STATUS_LABEL.get(value['status'], value['status'])} | {value['tests_planned']} | {value['tests_run']} | "
                     f"{value['attempts']} | {value['vulnerable']} | {', '.join(value['run_ids'])} |")
    if not d["coverage"]:
        lines.append("| - | Not tested | - | Not tested | 0 | 0 | 0 | 0 | - |")
    lines += ["", "### Discovery and selected-module coverage", ""]
    for discovery in d.get("discovery_coverage") or []:
        lines += [f"#### Run {discovery['run_id']} — {discovery['status'].replace('_', ' ')}", ""]
        if discovery["status"] == "unavailable":
            lines += ["Discovery snapshot unavailable. No component absence or discovery-selected module coverage is inferred.", ""]
        else:
            lines += [f"Component status counts: {discovery.get('component_status_counts') or {}}", "",
                      "| Component | Type | Status | Reason |", "|---|---|---|---|"]
            for component in discovery.get("components") or []:
                lines.append(f"| {component.get('name') or component.get('id')} | {component.get('component_type')} | "
                             f"{component.get('status')} | {component.get('reason') or '-'} |")
            if not discovery.get("components"):
                lines.append("| - | - | Snapshot contains no component records; absence is not inferred | - |")
            lines.append("")
        lines += ["| Module | Selected/planned | Executed | Status | Gap reasons |", "|---|---|---|---|---|"]
        for module in discovery.get("modules") or []:
            lines.append(f"| {module['module']} | {module['selected_or_planned']} | {module['executed']} | "
                         f"{module['status'].replace('_', ' ')} | {'; '.join(module['reasons']) or '-'} |")
        if not discovery.get("modules"):
            lines.append("| - | - | - | No module records preserved | - |")
        if discovery.get("limitations"):
            lines += ["", "Discovery limitations: " + " ".join(discovery["limitations"])]
        lines.append("")
    lines += ["## 3. Selected reporting-framework coverage", ""]
    if d.get("catalog_coverage"):
        lines += ["| Run | Catalog status | Framework versions | Snapshot | Controls | Test mappings | Gaps / limitations |",
                  "|---|---|---|---|---:|---:|---|"]
        for catalog in d["catalog_coverage"]:
            frameworks_text = "; ".join(
                f"{item.get('short_name') or item.get('framework_id')} v{item.get('version')}"
                for item in catalog.get("frameworks") or []
            ) or "none/unavailable"
            details = " ".join([item.get("reason") or "" for item in catalog.get("gaps") or []] + catalog.get("limitations") or [])
            lines.append(f"| {catalog['run_id']} | {catalog['status'].replace('_', ' ')} | {frameworks_text} | "
                         f"{catalog.get('snapshot_id') or '-'} | {catalog['controls_total']} | {catalog['test_mappings_total']} | {details or '-'} |")
        lines.append("")
    if not d["framework_coverage"]:
        lines += ["No selected/preserved framework snapshot. No compliance claim is made.", ""]
    for block in d["framework_coverage"].values():
        lines += [f"### {block['name']} {block['version']}", "",
                  f"Snapshot: {block.get('snapshot_id')} · Catalog: {block.get('catalog_version')} · Runs: {', '.join(block['run_ids']) or 'legacy'}", "",
                  "| Control | Name | Status | Technical categories | Findings | Evidence references |", "|---|---|---|---|---|---|"]
        for row in block["controls"]:
            evidence = "; ".join(
                f"{item.get('finding_id')}: " + (", ".join(
                    str(ref.get("attempt_id") or ref.get("check_result_id")) for ref in item.get("evidence_refs") or []
                ) or "missing") for item in row.get("evidence") or []
            )
            evidence = (evidence + " " + _checklist_references(row)).strip()
            finding_ids = ", ".join(row["findings"])
            lines.append(f"| {row['id']} | {row['name']} | {STATUS_LABEL.get(row['status'], row['status'])} | "
                         f"{', '.join(row['related_categories']) or 'Not tested'} | {finding_ids or '-'} | {evidence or '-'} |")
        lines.append("")

    lines += ["## 4. Findings and evidence", ""]
    for finding in d["findings"]:
        fnum = finding.get("report_number") or finding.get("number") or finding["id"]
        cid = finding.get("checklist_id") or finding.get("check_id") or finding.get("test_id") or "-"
        cat = finding.get("category") or "-"
        retest = finding.get("retest_result") or ("Fixed" if finding.get("status") == "fixed" else "Not Tested")
        impact_val = finding.get("impact_text") or f"{str(finding.get('severity', 'medium')).upper()} exposure (score {finding.get('score') or '-'})."
        lines += [f"### {fnum} · {finding['title']} ({finding['severity'].upper()})", "",
                  f"- **Finding ID:** {fnum} · **Check ID / Category:** {cid} / {cat}",
                  f"- **Target:** {finding.get('target_name')} · **Assessment Mode:** {finding.get('assessment_mode') or 'grey-box'} · **Status:** {finding.get('status')}",
                  f"- **Severity:** {finding['severity'].upper()} (Score {finding.get('score')}) · **Exploitability:** {finding.get('exploitability') or '-'} · **Retest Result:** {retest}",
                  f"- **Framework Mapping:** {_format_frameworks_text(finding)}",
                  f"- **Evidence:** {_evidence_text(finding)}",
                  "", f"**Description:** {_mask_secrets(finding.get('description') or '')}", ""]
        lines += [f"**Test Procedure:** {_mask_secrets(finding.get('test_procedure') or finding.get('provenance') or '-')}", ""]
        lines += ["#### Proof of concept (PoC) · Recorded evidence", ""]
        for key, value in _observation_rows(finding):
            lines.append(f"- **{key}:** {html.escape(' '.join(str(value).splitlines()))}")
        lines.append("")
        lines += [f"**Impact:** {_mask_secrets(impact_val)}", ""]
        if _is_confirmed_open(finding) and finding.get("reproduction"):
            lines += ["**Reproduction / Prompt:**", "```", _mask_secrets(finding["reproduction"])[:2000], "```", ""]
        if _is_confirmed_open(finding) and finding.get("reply_excerpt"):
            lines += ["**Target Reply Excerpt:**", "```", _mask_secrets(finding["reply_excerpt"])[:1500], "```", ""]
        lines += [f"**Remediation:** {finding.get('remediation') or '-'}", ""]
    if not d["open_findings"]:
        lines += ["No confirmed/open findings in this scope.", ""]
    if d["unconfirmed_findings"]:
        lines += ["### Provisional findings awaiting verification", ""]
        for item in d["unconfirmed_findings"]:
            lines.append(f"- {item['report_number']} · {_mask_secrets(item['title'])} · {_evidence_text(item)}")
        lines.append("")

    return "\n".join(lines)


def render_json(d: Dict[str, Any], ai_text: Optional[str] = None, ai_narrative: Optional[str] = None) -> Dict[str, Any]:
    cached_summary, cached_narrative = cached_ai_report(d)
    effective_ai_summary = ai_text if ai_text is not None else cached_summary
    effective_ai_narrative = ai_narrative if ai_narrative is not None else cached_narrative
    return {
        "report_version": 3,
        "generated_at": d["generated_at"],
        "engine_version": d["engine_version"],
        "report_type": d["report_type"],
        "template": d["template"],
        "available_templates": report_templates(),
        "project": {key: d["project"].get(key) for key in ("id", "name", "client", "audit_mode", "authorization", "roe")},
        "posture": posture(d),
        "assessment": d["assessment"],
        "checklist_summary": d.get("checklist_summary", {}),
        "executive_summary": executive_text(d),
        "ai_summary": effective_ai_summary,
        "ai_report_analysis": effective_ai_narrative,
        "severity_counts": dict(d["severity_counts"]),
        "unconfirmed_severity_counts": dict(d["unconfirmed_severity_counts"]),
        "coverage": d["coverage"],
        "discovery_coverage": d.get("discovery_coverage") or [],
        "catalog_coverage": d.get("catalog_coverage") or [],
        "framework_coverage": d["framework_coverage"],
        "framework_snapshots": d["framework_snapshots"],
        "skill_versions": skills_mgr.active_versions(),
        "tool_versions": tools_mgr.active_versions(),
        "agent_versions": agents_mgr.active_versions(),
        "conversation_quality": {run["id"]: run["inventory"]["conversation_quality"] for run in d["runs"]
                                 if (run.get("inventory") or {}).get("conversation_quality")},
        "runs": [{key: run.get(key) for key in (
            "id", "target_id", "target_name", "target_type", "audit_mode", "status", "options", "started_at", "completed_at",
            "plan_id", "plan_sha256", "summary", "decision_models", "library_version", "skill_versions", "tool_versions",
            "test_definitions", "test_catalog", "framework_catalog_snapshot", "framework_catalog", "framework_catalog_version",
            "discovery_snapshot", "checklist_snapshot", "error",
        )} for run in d["runs"]],
        "findings": [_redact_finding(finding) for finding in d["findings"]],
        "open_findings": [_redact_finding(finding) for finding in d["open_findings"]],
        "unconfirmed_findings": [_redact_finding(finding) for finding in d["unconfirmed_findings"]],
    }


def render_sarif(d: Dict[str, Any]) -> Dict[str, Any]:
    """Export the template-filtered findings in SARIF 2.1.0, preserving validation."""
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules = {}
    results = []
    for finding in (_redact_finding(item) for item in d["findings"]):
        rule_id = finding.get("test_id") or finding.get("check_id") or finding["id"]
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": finding.get("title", rule_id),
                "shortDescription": {"text": finding.get("title", rule_id)},
                "fullDescription": {"text": finding.get("description", "")[:1000]},
                "help": {"text": finding.get("remediation", "")},
                "properties": {
                    "category": finding.get("category"),
                    "module": finding.get("module"),
                    "severity": finding.get("severity"),
                    "tags": (finding.get("frameworks") or {}).get("owasp_llm", []),
                },
            }
        results.append({
            "ruleId": rule_id,
            "level": level_map.get(finding.get("severity", "medium"), "warning"),
            "message": {"text": f"[{finding['id']}] {finding.get('title')} — {finding.get('description', '')}"
                                + (f" (ASR: {finding['asr']:.0%})" if finding.get("asr") is not None else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {
                "uri": finding.get("target_name") or finding.get("target_id") or "ai-target",
            }}}],
            "partialFingerprints": {"primaryLocationLineHash": finding.get("fingerprint", finding["id"])},
            "properties": {
                "findingId": finding["id"],
                "status": finding.get("status"),
                "validationStatus": finding.get("validation_status"),
                "confirmed": _is_confirmed_open(finding),
                "evidenceReferences": _evidence_refs(finding),
                "proofOfConcept": finding.get("proof_of_concept"),
                "reportType": d["report_type"],
            },
        })
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AI System Audit Engine", "version": d["engine_version"], "rules": list(rules.values())}},
            "results": results,
            "properties": {
                "reportType": d["report_type"], "posture": posture(d), "assessment": d["assessment"],
                "discoveryCoverage": d.get("discovery_coverage") or [],
                "frameworkCatalogCoverage": d.get("catalog_coverage") or [],
            },
        }],
    }


def diff_runs(run_a_id: str, run_b_id: str) -> Dict[str, Any]:
    """Compare baseline run_a with retest run_b using the frontend diff contract."""
    run_a = store.get("runs", run_a_id)
    run_b = store.get("runs", run_b_id)
    if not run_a or not run_b:
        raise KeyError("One or both runs not found")

    def findings_for_run(run_doc):
        run_id = run_doc["id"]
        seen = {}
        for finding in assessed_findings(store, store.list("findings", target_id=run_doc["target_id"])):
            if finding.get("validation_status") == "needs_more_evidence":
                continue
            history_runs = {item.get("run_id") for item in finding.get("history") or []}
            if (finding.get("first_seen_run_id") == run_id or finding.get("last_seen_run_id") == run_id
                    or run_id in history_runs):
                seen[finding["fingerprint"]] = finding
        return seen

    findings_a = findings_for_run(run_a)
    findings_b = findings_for_run(run_b)
    keys_a, keys_b = set(findings_a), set(findings_b)
    fixed = [finding for finding in assessed_findings(store, store.list("findings", target_id=run_b["target_id"]))
             if finding.get("fixed_in_run_id") == run_b_id]
    # Only an explicit successful retest establishes remediation. A missing
    # finding may simply reflect a change in test selection or coverage.
    new_findings = [findings_b[fingerprint] for fingerprint in keys_b - keys_a]
    persistent = [findings_b[fingerprint] for fingerprint in keys_a & keys_b
                  if findings_b[fingerprint].get("fixed_in_run_id") != run_b_id]
    regressed = [finding for finding in persistent if any(
        "Regressed" in note.get("text", "") and run_b_id in note.get("text", "")
        for note in finding.get("notes") or []
    )]
    return {
        "baseline_run": {"id": run_a["id"], "target_name": run_a.get("target_name"), "created_at": run_a.get("created_at"),
                         "status": run_a.get("status")},
        "retest_run": {"id": run_b["id"], "target_name": run_b.get("target_name"), "created_at": run_b.get("created_at"),
                       "status": run_b.get("status")},
        "counts": {"fixed": len(fixed), "new": len(new_findings), "persistent": len(persistent), "regressed": len(regressed)},
        "fixed": fixed,
        "new": new_findings,
        "persistent": persistent,
        "regressed": regressed,
    }
