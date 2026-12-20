import asyncio
import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from engine import checklist, evidence, judge, report, report_cache
from engine.assessment_diagnostics import plan_readiness
from engine.scanners import checklist_scanner


class EvidenceTests(unittest.TestCase):
    def test_black_box_model_preflight_counts_once_and_distinguishes_missing_from_invalid(self):
        snapshot = checklist.checklist_readiness({"type": "model"}, "black-box")
        ready = plan_readiness(snapshot)
        self.assertEqual(ready["possible_count"], 8)
        self.assertEqual(len(ready["missing"]), 50)
        first, second = ready["missing"][:2]
        snapshot["offline"] = {"results": {
            first: {"status": "fail", "missing": 0}, second: {"status": "not_tested"},
            "MOD-24": {"status": "pass"}, "MOD-26": {"status": "fail", "missing": 1},
        }}
        checked = plan_readiness(snapshot)
        self.assertEqual(checked["possible_count"], 8)
        self.assertEqual(set(checked["imported"]), {first, "MOD-24"})
        self.assertEqual(set(checked["incomplete"]), {second, "MOD-26"})
        self.assertEqual(len(checked["missing"]), 48)

    def test_every_control_handles_complete_mismatch_missing_and_error(self):
        ids = set(checklist.CHECKLIST_BY_ID)
        self.assertEqual(len(ids), 223)
        self.assertEqual(ids, set(checklist.REQUIREMENTS))
        base = {"revision": "abc", "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2026-03-01T00:00:00Z",
                "controls": {cid: {"case": {"min": 3}} for cid in ids}}
        now = datetime(2026, 2, 1, tzinfo=timezone.utc)
        for value, execution, expected in [(3, "succeeded", "pass"), (2, "succeeded", "fail"),
                                           (None, "succeeded", "not_tested"), (4, "error", "not_tested")]:
            case = {"value": value, "execution": execution, "evidence_sha256": "a" * 64}
            obs = {"revision": "abc", "observed_at": "2026-01-10T00:00:00Z",
                   "controls": {cid: {"case": case} for cid in ids}}
            results = evidence.evaluate(base, obs, ids, now)["results"]
            self.assertEqual(set(results), ids)
            for cid in ids:
                self.assertEqual(results[cid]["status"], expected, cid)
        with self.assertRaises(ValueError):
            evidence.evaluate(base, {**obs, "revision": "other"}, ids, now)
        with self.assertRaises(ValueError):
            evidence.evaluate(base, obs, ids, datetime(2026, 4, 1, tzinfo=timezone.utc))

    def test_snapshot_binds_target_and_persists_only_derived_data(self):
        target = {"id": "t", "organization_id": "a", "project_id": "p", "type": "model"}
        key = evidence.binding(target, "black-box")
        common = {"schema": 1, "binding": key, "revision": "A"}
        with tempfile.TemporaryDirectory() as policy, tempfile.TemporaryDirectory() as observed, patch.dict(
                os.environ, AUDIT_BASELINE_ROOT=policy, AUDIT_EVIDENCE_ROOT=observed):
            def read():
                return evidence.snapshot(target, "black-box", ["MOD-24"])
            self.assertEqual(read()["state"], "missing")
            Path(policy, key + ".json").write_text(json.dumps({
                **common, "valid_from": "2020-01-01T00:00:00Z", "valid_until": "2099-01-01T00:00:00Z",
                "controls": {"MOD-24": {"answer": {"equals": "private value"}}}}))
            file = Path(observed, key + ".json")
            file.write_text(json.dumps({**common, "observed_at": "2024-01-01T00:00:00Z",
                "controls": {"MOD-24": {"answer": {"execution": "succeeded", "value": "private value",
                                                   "evidence_sha256": "b" * 64}}}}))
            pack = read()
            self.assertEqual(evidence.current_result(pack, "MOD-24")["status"], "pass")
            self.assertNotIn("private value", json.dumps(pack))
            file.write_text('{"controls": {}, "controls": {}}')
            self.assertEqual(read()["state"], "invalid_or_expired")
            target["organization_id"] = "b"
            self.assertEqual(read()["state"], "missing")

    def test_judge_cannot_use_registered_target_or_identical_fallback(self):
        ctx = {"target": {"type": "model", "connection": {"kind": "model_zip"},
                          "inference": {"kind": "provider", "provider_id": "glm"}}}
        ids = {"judge": "glm", "judge_fallback": "glm"}
        def config(role):
            return {"model_config": {"source": "provider", "provider_id": ids[role]}}
        with patch.object(judge.roles, "get_agent_config", side_effect=config), \
                patch.object(judge.roles, "is_configured", return_value=True):
            self.assertIsNone(judge._pick_judge_role(ctx))
            ready = judge.evaluator_readiness(ctx["target"])
            self.assertEqual(ready["candidates"], {"judge": "same_as_target", "judge_fallback": "same_as_target"})
            self.assertNotIn("glm", str(ready))
            ids["judge_fallback"] = "other"
            self.assertEqual(judge._pick_judge_role(ctx), "judge_fallback")

    def test_pinned_non_llm_framework_mapping_and_unrelated_controls(self):
        snap = {"frameworks": [{"framework_id": "iso_27001", "version": "1"}],
                "controls": [{"framework_id": "iso_27001", "control_id": cid} for cid in ("A.1", "A.2")]}
        run = {"id": "run", "status": "incomplete", "target_id": "target", "coverage": {},
               "checks": [{"id": "check", "checklist_id": "IAM-01", "status": "fail",
                           "validation_status": "confirmed", "derived": True}],
               "checklist_snapshot": {"controls": [{"id": "IAM-01", "frameworks": {"iso_27001": ["A.1"]}}]}}
        data = {"runs": [run], "findings": [], "coverage": {}, "assessment": {"status": "incomplete"}}
        output = report._build_framework_coverage(data, [{"run_id": "run", "snapshot": snap}])
        first, second = next(iter(output.values()))["controls"]
        self.assertEqual(first["status"], "gap")
        self.assertEqual(first["checklist_evidence"][0]["check_result_id"], "check")
        self.assertEqual(second["status"], "not_tested")


class AsyncEvidenceTests(unittest.IsolatedAsyncioTestCase):
    async def test_no_policy_and_service_errors_are_not_rate_limit_verdicts(self):
        from engine.scanners import conversation
        for code in (200, 503):
            records = []
            rc = SimpleNamespace(check_cancel=lambda: None, run={}, requests_sent=0, spent_usd=0,
                                 log=lambda msg: None, add_check=records.append)
            response = SimpleNamespace(status=code, ok=code == 200, text="ok")
            await conversation.rate_limit_probe(rc, SimpleNamespace(send=AsyncMock(return_value=response)), 2)
            self.assertEqual(records[0]["status"], "not_tested")
            self.assertTrue(records[0]["reason"])

    async def test_expected_case_not_available_cannot_turn_into_pass(self):
        target = {"type": "model", "audit_mode": "black-box"}
        snapshot = checklist.checklist_readiness(target)
        snapshot["offline"] = {"valid_until": "2099-02-01T00:00:00Z", "results": {
            "IAM-01": {"status": "not_tested", "missing": 1}, "MOD-24": {"status": "fail", "failed": 1}}}
        checks = [{"id": "test", "check_id": "AIAPI-AUTH", "status": "pass"}]
        rc = SimpleNamespace(target=target, run={"checklist_snapshot": snapshot}, attempts=[],
                             check_results=checks, add_check=checks.append, inventory={}, log=lambda _: None)
        await checklist_scanner.run(rc)
        results = rc.inventory["checklist_summary"]["control_statuses"]
        self.assertEqual(results["IAM-01"], "not_tested")
        self.assertEqual(results["MOD-24"], "fail")
        self.assertEqual(len(results), 58)

    async def test_cache_scope_expiry_deduplication_and_failures(self):
        cache = report_cache.ReportCache(max_entries=1)
        user = SimpleNamespace(sub="u", role="viewer", organization_id="one")
        data = {"generated_at": "now", "findings": []}
        key = report_cache.fingerprint(user, ["one"], data)
        data["generated_at"] = "later"
        self.assertEqual(key, report_cache.fingerprint(user, ["one"], data))
        user.organization_id = "two"
        self.assertNotEqual(key, report_cache.fingerprint(user, ["one"], data))
        user.organization_id = "one"
        data["findings"].append("changed")
        self.assertNotEqual(key, report_cache.fingerprint(user, ["one"], data))
        build = AsyncMock(return_value={"content": "rendered"})
        await asyncio.gather(cache.get(key, build), cache.get(key, build))
        await cache.get(key, build)
        build.assert_awaited_once()
        await cache.get("second", build)
        self.assertNotIn(key, cache.entries)
        cache.ttl = 0
        await cache.get(key, build)
        await cache.get(key, build)
        self.assertEqual(build.await_count, 4)
        with self.assertRaises(RuntimeError):
            await cache.get("failed", AsyncMock(side_effect=RuntimeError()))
        self.assertFalse(cache.pending)
        self.assertNotIn("failed", cache.entries)
