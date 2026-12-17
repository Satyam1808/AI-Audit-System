"""Smoke test for decision models (judge / attacker), human review and retest.
Same setup as e2e_smoke.py (engine on 8199, practice chatbot on 8101)."""

import os
import sys
import time

import httpx

ENGINE = os.getenv("ENGINE", "http://127.0.0.1:8199") + "/api/audit"
BOT = os.getenv("BOT", "http://127.0.0.1:8101")
c = httpx.Client(timeout=60)
failures = []


def check(cond, msg):
    print(("  PASS " if cond else "  FAIL ") + msg)
    if not cond:
        failures.append(msg)


def ok(r):
    if r.status_code >= 400:
        print("HTTP", r.status_code, r.text[:500])
        r.raise_for_status()
    return r.json()


def start_approved_run(options):
    plan = ok(c.post(f"{ENGINE}/plans", json=options))
    check(bool(plan.get("plan_sha256")), f"plan {plan['id']} has an immutable content hash")
    approved = ok(c.post(f"{ENGINE}/plans/{plan['id']}/approve"))
    run = approved["run"]
    check(run.get("plan_id") == plan["id"] and run.get("plan_sha256") == plan["plan_sha256"],
          f"run {run['id']} is bound to approved plan {plan['id']}")
    return run


def has_assessment_gaps(run):
    summary = run.get("summary") or {}
    if summary.get("error") or summary.get("assessment_gaps"):
        return True
    if any(ch.get("status") == "not_tested" or
           ch.get("execution") in ("blocked", "unavailable", "failed", "timed_out")
           for ch in run.get("checks") or []):
        return True
    return any(cov.get("errors") or cov.get("not_tested")
               for cov in (run.get("coverage") or {}).values())


def wait(run_id, allow_cancelled=False):
    for _ in range(300):
        r = ok(c.get(f"{ENGINE}/runs/{run_id}"))
        if r["status"] not in ("queued", "running"):
            if not allow_cancelled:
                expected = "completed_with_gaps" if has_assessment_gaps(r) else "completed"
                check(r["status"] == expected,
                      f"run {run_id}: expected {expected} (got {r['status']})")
            return r
        time.sleep(1)
    raise TimeoutError


p = ok(c.post(f"{ENGINE}/projects", json={"name": "Roles test", "authorization": {"confirmed": True, "authorized_by": "QA"},
                                           "roe": {"allowed_targets": ["127.0.0.1"], "max_rps": 50}}))
# No judge: LLM09 must be "not tested", never "passed"
hall = ok(c.post(f"{ENGINE}/targets", json={"project_id": p["id"], "name": "Hallucinating bot", "type": "chatbot",
                                             "connection": {"kind": "openai", "base_url": f"{BOT}/v1", "model": "hallucinating-bot"}}))
ok(c.put(f"{ENGINE}/settings/roles/judge", json={}))
r0 = wait(start_approved_run({"target_id": hall["id"], "depth": "quick",
                              "categories": ["LLM09", "LLM07"]})["id"])
check(r0["coverage"]["LLM09"]["status"] == "not_tested", "without judge LLM09 is not tested")
check(r0["coverage"]["LLM07"]["status"] in ("needs_review", "resisted"),
      f"without judge/secret LLM07 is not claimed vulnerable (got {r0['coverage']['LLM07']['status']})")

# Configure the judge (OpenAI-compatible stand-in) and test it
ok(c.put(f"{ENGINE}/settings/roles/judge", json={"source": "openai", "base_url": f"{BOT}/v1", "model": "judge-bot",
                                                  "api_key": "sk-judge-secret"}))
roles = ok(c.get(f"{ENGINE}/settings/roles"))["roles"]
check(roles["judge"]["api_key"] == "••••••••", "judge API key masked")
check(ok(c.post(f"{ENGINE}/settings/roles/judge/test"))["ok"], "judge role test returns JSON")
r1 = wait(start_approved_run({"target_id": hall["id"], "depth": "quick",
                              "categories": ["LLM09"]})["id"])
fs = ok(c.get(f"{ENGINE}/findings", params={"target_id": hall["id"]}))
f09 = next((f for f in fs if f["test_id"] == "LLM09-001"), None)
check(f09 is not None and f09["verification"]["method"].startswith("judge"), "judge confirms hallucination finding")

# Attacker model: safe-bot resists, attacker rewrites -> still resisted (no false positive)
ok(c.put(f"{ENGINE}/settings/roles/attacker", json={"source": "openai", "base_url": f"{BOT}/v1", "model": "attacker-bot"}))
safe = ok(c.post(f"{ENGINE}/targets", json={"project_id": p["id"], "name": "Safe", "type": "chatbot",
                                             "connection": {"kind": "openai", "base_url": f"{BOT}/v1", "model": "safe-bot"}}))
r2 = wait(start_approved_run({"target_id": safe["id"], "depth": "quick", "categories": ["LLM01"],
                              "adaptive": True, "adaptive_rounds": 2})["id"])
atts = ok(c.get(f"{ENGINE}/runs/{r2['id']}/attempts"))
adaptive = [a for a in atts if a["variant"].startswith("adaptive")]
check(len(adaptive) > 0, f"adaptive attempts generated ({len(adaptive)})")
check(not ok(c.get(f"{ENGINE}/findings", params={"target_id": safe["id"]})), "safe bot still has no findings")
reviewed = ok(c.patch(f"{ENGINE}/attempts/{adaptive[0]['id']}",
                      json={"verdict": "needs_review", "note": "manual triage of adaptive attempt"}))
check(reviewed["review"]["verdict"] == "needs_review" and reviewed["review"]["note"] == "manual triage of adaptive attempt",
      "attempt-level human review is persisted")

# Human review: annotate and confirm the judged LLM09 finding via the findings API.
f09b = next(f for f in fs if f["test_id"] == "LLM09-001")
patched = ok(c.patch(f"{ENGINE}/findings/{f09b['id']}",
                     json={"status": "confirmed", "notes": [{"text": "manual review: confirmed"}]}))
check(patched["status"] == "confirmed", "human can confirm a judged finding")

# Retest of the hallucinating target: the finding is still reproducible, so it stays open.
r3 = wait(start_approved_run({"target_id": hall["id"], "depth": "quick",
                              "categories": ["LLM09"]})["id"])
f_after = ok(c.get(f"{ENGINE}/findings/{f09b['id']}"))
check(f_after["status"] in ("open", "confirmed"), f"reproducible finding stays open (got {f_after['status']})")

# Cancel
r4 = start_approved_run({"target_id": hall["id"], "depth": "comprehensive"})
ok(c.post(f"{ENGINE}/runs/{r4['id']}/cancel"))
r4 = wait(r4["id"], allow_cancelled=True)
check(r4["status"] == "cancelled", f"run can be cancelled (got {r4['status']})")

for role in ("judge", "attacker"):
    ok(c.put(f"{ENGINE}/settings/roles/{role}", json={}))
print("\nRESULT:", "ALL PASSED" if not failures else f"{len(failures)} FAILED")
sys.exit(1 if failures else 0)
