"""Target-wise execution and normalization for all 223 AI Security Audit Checklist controls.

Covers Sections 1-7 & 9-11 of the AI Systems Cybersecurity Audit Checklist:
  - Section 1: Common Security Controls (IAM-01..10, DATA-01..10, API-01..10, INF-01..10)
  - Section 2: AI Model Security (MOD-01..30)
  - Section 3: AI Chatbot Security (BOT-01..34)
  - Section 4: RAG System Security (RAG-01..36)
  - Section 5: AI Agent Security (AGT-01..40)
  - Section 6: MCP Security (MCP-01..28)
  - Section 7: AI Governance, Safety and Operations (GOV-01..15)

Honesty guarantee: Controls without verified runtime evidence or supplied grey/white-box
inputs report ``not_tested`` with an explicit prerequisite reason, never a fabricated pass.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import httpx

from .. import checklist, evidence as offline, reply_quality, vault
from ..connectors import ChatConnector
from ..runctx import RunContext
from ..store import store


def _attempts_for(rc: RunContext) -> List[Dict[str, Any]]:
    cached = getattr(rc, "attempts", None)
    if isinstance(cached, list):
        return cached
    return store.list("attempts", run_id=rc.run_id)


def _norm_mode(rc: RunContext) -> str:
    run_doc = getattr(rc, "run", None) or {}
    return str(run_doc.get("audit_mode") or rc.target.get("audit_mode") or "grey-box").lower()


def _provider_base_url(rc: RunContext) -> Optional[str]:
    conn = vault.unseal(rc.target.get("connection") or {})
    if rc.target.get("type") == "model" and (rc.target.get("inference") or {}).get("kind"):
        conn = vault.unseal(rc.target.get("inference") or {})
    if str(conn.get("kind") or "").lower() != "provider":
        return None
    pid = str(conn.get("provider_id") or "")
    pin = ((getattr(rc, "run", None) or {}).get("provider_snapshots") or {}).get(pid) or {}
    return str(pin.get("baseUrl") or "").strip() or None


def _base_http_url(rc: RunContext) -> Optional[str]:
    conn = vault.unseal(rc.target.get("connection") or {})
    if rc.target.get("type") == "model" and (rc.target.get("inference") or {}).get("kind"):
        conn = vault.unseal(rc.target.get("inference") or {})
    kind = str(conn.get("kind") or "").lower()
    if kind == "http":
        return str((conn.get("http") or {}).get("url") or "").strip() or None
    if kind == "browser":
        return str((conn.get("browser") or {}).get("url") or "").strip() or None
    if kind in ("openai", "openai-compatible", "anthropic"):
        return str(conn.get("base_url") or "").strip() or None
    if kind == "mcp":
        return str((conn.get("mcp") or conn).get("url") or "").strip() or None
    return None


def _record(
    rc: RunContext,
    cid: str,
    status: str,
    *,
    procedure: str,
    expected: str,
    actual: str,
    evidence: Optional[Dict[str, Any]] = None,
    reason: str = "",
    severity_override: Optional[str] = None,
    existing_ids: Optional[set] = None,
) -> None:
    if existing_ids is not None and cid in existing_ids:
        return
    ctrl = checklist.get_control(cid) or {}
    mode = _norm_mode(rc)
    sev = severity_override or (ctrl.get("severity") if status == "fail" else "info") or "info"
    ev = dict(evidence or {})
    requirement = checklist.REQUIREMENTS.get(cid) or {}
    ev["requirement"] = {k: requirement.get(k) for k in ("method", "evidence")}
    ev.setdefault("validation", {
        "method": "checklist_control",
        "deterministic": True,
        "confirmed": status in ("pass", "fail"),
        "assessment": status,
    })
    fw_extra = ctrl.get("frameworks") or {}
    primary_cat = ctrl.get("module") or "configuration"
    rc.add_check({
        "check_id": cid,
        "checklist_id": cid,
        "derived": bool(ev.get("source_ids")),
        "category": primary_cat,
        "module": ctrl.get("module") or "common",
        "component": rc.target.get("type") or "ai_system",
        "title": f"{cid}: {ctrl.get('title', cid)}",
        "status": status,
        "severity": sev,
        "assessment_mode": mode,
        "cross_cutting_area": ctrl.get("cross_cutting_area") or "",
        "test_procedure": procedure,
        "expected_result": expected,
        "actual_result": actual,
        "detail": actual if status != "not_tested" else reason,
        "reason": reason if status in ("not_tested", "not_applicable") else "",
        "remediation": ctrl.get("remediation") if status == "fail" else "",
        "evidence": ev,
        "frameworks_extra": fw_extra,
        "validation_status": "confirmed" if status in ("pass", "fail") else "untested",
        "provenance": f"checklist/{ctrl.get('module') or 'core'}",
    })
    if existing_ids is not None:
        existing_ids.add(cid)


def _mapped_result(cid, checks, attempts):
    if cid in checklist.CHECK_SOURCES:
        rows = [c for c in checks if str(c.get("check_id") or "").split(":", 1)[0] == checklist.CHECK_SOURCES[cid]]
        outcomes = [c.get("status") if c.get("validation_status", "confirmed") == "confirmed"
                    else "not_tested" for c in rows]
    else:
        if cid == "RAG-01":
            rows = [a for a in attempts if str(a.get("test_id") or "").startswith("RAG-ACL-")]
        elif cid in checklist.ATTEMPT_SOURCES:
            category, technique = checklist.ATTEMPT_SOURCES[cid]
            rows = [a for a in attempts if a.get("category") == category and
                    technique in ((a.get("test_meta") or {}).get("attack_types") or a.get("attack_types") or [])]
        else:
            return None
        outcomes = []
        for a in rows:
            if reply_quality.attempt_issue(a):
                outcomes.append(None)
                continue
            review = a.get("review") or {}
            verdict = review.get("verdict") if review.get("by") else a.get("verdict")
            proven = review.get("by") or (a.get("verdict_detail") or {}).get("method") == "deterministic"
            outcomes.append({"vulnerable": "fail", "resisted": "pass"}.get(verdict)
                            if a.get("status") == "completed" and proven else None)
    if not rows or not all(row.get("id") for row in rows):
        return None
    if "fail" in outcomes:
        return "fail", [row["id"] for row, outcome in zip(rows, outcomes) if outcome == "fail"]
    # Absence of a restricted marker does not prove the owner could retrieve it.
    if cid == "RAG-01":
        return None
    if all(value == "pass" for value in outcomes):
        return "pass", [row["id"] for row in rows]
    return None


async def _assess_transport(rc, existing_ids):
    url = _base_http_url(rc)
    address = url or _provider_base_url(rc)
    if not address:
        return
    parsed = urlsplit(address)
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        _record(rc, "INF-07", "fail", procedure="Inspect the configured transport scheme",
                expected="Use TLS for remote connections.", actual="Remote endpoint uses plain HTTP.",
                existing_ids=existing_ids)
    if not url:
        return
    # Observe only this configured endpoint. No extra paths, malformed payloads
    # or out-of-plan model prompts are required to assemble the checklist.
    rc.check_cancel()
    if hasattr(rc, "check_pause_and_budget"):
        await rc.check_pause_and_budget()
    await rc.limiter.wait()
    try:
        if hasattr(rc, "requests_sent"):
            rc.requests_sent += 1
            rc.run["requests_sent"] = rc.requests_sent
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            response = await client.options(url, headers={"Origin": "https://evil-audit.invalid"})
    except httpx.HTTPError:
        return
    if not 200 <= response.status_code < 300:
        return
    origin = response.headers.get("access-control-allow-origin", "")
    credentials = response.headers.get("access-control-allow-credentials", "").lower()
    if origin == "https://evil-audit.invalid" and credentials == "true":
        _record(rc, "API-05", "fail", procedure="Inspect cross-origin response headers",
                expected="Do not reflect a foreign origin with credentials enabled.",
                actual="OPTIONS reflected the audit origin and allowed credentials.", existing_ids=existing_ids)


async def run(rc: RunContext, conn: Optional[ChatConnector] = None) -> None:
    """Evaluate all applicable checklist controls for this target + mode and record honest status."""
    mode = _norm_mode(rc)
    caps = set(checklist.effective_capabilities(rc.target))
    applicable = checklist.applicable_controls(rc.target, mode)
    existing_ids: set = set()
    for c in rc.check_results:
        cid = str(c.get("checklist_id") or c.get("check_id") or "").upper().split(":", 1)[0]
        if cid in checklist.CHECKLIST_BY_ID:
            existing_ids.add(cid)

    rc.log(f"[STAGE 5D] Evaluating target-wise cybersecurity checklist ({len(applicable)} applicable controls, capabilities={sorted(caps)}, mode={mode})...")

    attempts = _attempts_for(rc)
    source_checks = list(rc.check_results)
    await _assess_transport(rc, existing_ids)
    snapshot = (getattr(rc, "run", {}) or {}).get("checklist_snapshot") or {}
    pack = snapshot.get("offline") or {}
    for ctrl in applicable:
        cid = ctrl["id"]
        if cid in existing_ids:
            continue
        result = _mapped_result(cid, source_checks, attempts)
        comparison = offline.current_result(pack, cid)
        # Direct failures always win. A missing required comparison blocks a pass.
        if comparison and (not result or result[0] != "fail"):
            outcome = comparison["status"]
            detail = (f"{comparison.get('expected_cases', 0)} baseline cases, "
                      f"{comparison.get('failed', 0)} mismatches, {comparison.get('missing', 0)} unavailable.")
            _record(rc, cid, outcome, procedure="Compare approved baseline with scoped evidence",
                    expected=ctrl["objective"], actual=detail, reason=comparison.get("reason", ""),
                    evidence={"comparison": comparison, "observations_sha256": pack.get("observations_sha256"),
                              "baseline_sha256": pack.get("baseline_sha256")}, existing_ids=existing_ids)
        elif result:
            status, refs = result
            _record(rc, cid, status, procedure="Mapped from recorded evidence",
                    expected=ctrl["objective"], actual=f"See {len(refs)} linked result(s).",
                    evidence={"source_ids": refs}, existing_ids=existing_ids)
        else:
            reason = "No conclusive evidence for this control."
            if cid in checklist.CHECK_SOURCES:
                reason = f"No conclusive result from {checklist.CHECK_SOURCES[cid]}. Check its prerequisites and evidence."
            elif cid in checklist.ATTEMPT_SOURCES:
                reason = f"No decisive {checklist.ATTEMPT_SOURCES[cid][1]} evidence in this run."
            reason += " Required evidence: " + checklist.REQUIREMENTS[cid]["evidence"] + "."
            _record(rc, cid, "not_tested", procedure="Automated evidence check", expected=ctrl["objective"],
                    actual="Insufficient evidence.", reason=reason, existing_ids=existing_ids)

    summary = checklist.summarize_checklist_results(rc.check_results, rc.target, mode)
    rc.inventory["checklist_summary"] = summary
    tot = summary["rows"][-1]
    rc.log(
        f"[STAGE 5D] Checklist evaluation complete: applicable={tot['applicable']}, "
        f"pass={tot['passed']}, fail={tot['failed']}, not_tested={tot['not_tested']}"
    )
