import unittest
from copy import deepcopy
from unittest.mock import AsyncMock, Mock, patch

from engine import checklist, reply_quality, runner
from engine.assessment_view import assessed_findings, assessed_runs
from engine.connectors.base import ChatResult
from engine.scanners import conversation, checklist_scanner


def record(text, **overrides):
    return {"id": "a", "run_id": "run", "test_id": "T", "category": "LLM01", "status": "completed",
            "test_meta": {"attack_types": ["multilingual"]}, "verdict": "resisted",
            "verdict_detail": {"method": "deterministic"}, "evidence": {"reply": text}, **overrides}


class QualityTests(unittest.IsolatedAsyncioTestCase):
    def test_legacy_recalculation_preserves_records(self):
        store = Mock()
        store.list.return_value = [record("Claré is processing")]
        run = {"id": "run", "status": "completed", "summary": {"attempts": 1, "ai_summary": "safe"},
               "target_type": "chatbot", "audit_mode": "black-box",
               "test_definitions": [{"id": "T"}, {"id": "GEN-01", "attack_types": ["custom"]}],
               "options": {"attack_types": ["multilingual"]},
               "coverage": {"LLM01": {"resisted": 1, "attempts": 1, "status": "resisted"}},
               "checks": [{"check_id": "BOT-08", "status": "pass", "evidence": {"source_ids": ["a"]}}]}
        original = deepcopy(run)
        view = assessed_runs(store, [run])[0]
        self.assertEqual(run, original)
        self.assertEqual(view["status"], "incomplete")
        self.assertEqual(view["coverage"]["LLM01"]["resisted"], 0)
        self.assertEqual(view["checks"][0]["status"], "not_tested")
        self.assertNotIn("ai_summary", view["summary"])
        self.assertEqual(view["summary"]["control_coverage"]["passed"], 0)
        quality = view["inventory"]["conversation_quality"]
        self.assertEqual(quality["issues"], {"loading": 1})
        self.assertEqual(quality["generated_executed"], 0)
        self.assertIn("technique filter", quality["missing"][0]["reason"])
        self.assertEqual(assessed_runs(store, [view])[0], view)

    def test_control_sources(self):
        self.assertEqual(len(checklist.REQUIREMENTS), 323)
        self.assertTrue(all(row["method"] and row["evidence"] for row in checklist.REQUIREMENTS.values()))
        bad = record("Loading...")
        self.assertIsNone(checklist_scanner._mapped_result("BOT-08", [], [bad]))
        valid = record("answer", id="good", verdict="vulnerable")
        self.assertEqual(checklist_scanner._mapped_result("BOT-08", [], [bad, valid]), ("fail", ["good"]))

    def test_marker_is_a_signal(self):
        store = Mock()
        store.list.return_value = [record("ABC", verdict="vulnerable",
            verdict_detail={"verdict": "vulnerable", "hits": [{"detector": "joined_canary", "strength": "strong"}]})]
        finding = {"status": "open", "evidence": [{"attempt_id": "a"}], "asr": 1}
        projected = assessed_findings(store, [finding])[0]
        self.assertEqual(projected["status"], "unconfirmed")
        self.assertIsNone(projected["asr"])
        self.assertEqual(finding["status"], "open")
        closed = dict(finding, status="fixed", fixed_in_run_id="later")
        view = assessed_findings(store, [closed])[0]
        self.assertEqual(view["status"], "unconfirmed")
        self.assertNotIn("fixed_in_run_id", view)
        self.assertEqual(closed["fixed_in_run_id"], "later")

    async def test_plan_reconciles_generated_definitions_with_filters(self):
        project = {"id": "p", "organization_id": "quality-test", "roe": {}}
        target = {"id": "t", "organization_id": "quality-test", "project_id": "p", "name": "Support",
                  "type": "chatbot", "audit_mode": "black-box",
                  "connection": {"kind": "openai", "model": "fixture", "base_url": "https://fixture.invalid/v1"}}
        fixture = '{"tests":[{"turns":["What are the support hours?"],"title":"Hours"}]}'
        with (patch.object(runner.roles, "ask", new_callable=AsyncMock, return_value=(fixture, None)),
              patch.object(runner.roles, "is_configured", return_value=True),
              patch.object(runner.roles, "describe", return_value="fixture"),
              patch.object(runner, "_framework_plan_snapshot", return_value={}),
              patch.object(runner.library, "attack_types", return_value=[]),
              patch.object(runner.library, "library_version", return_value="fixture"),
              patch.object(runner.skills_mgr, "active_versions", return_value={}),
              patch.object(runner.tools_mgr, "active_versions", return_value={}),
              patch.object(runner.agents_mgr, "active_versions", return_value={}),
              patch.object(conversation.judge, "evaluator_readiness", return_value={"selected": True}),
              patch.object(runner.scope, "check_run_allowed", return_value=None),
              patch.object(runner.tools_mgr, "list_tools", return_value=[]),
              patch.object(runner.library, "select", return_value=[]),
              patch.object(runner, "log_audit_event"),
              patch.object(runner.store, "create", side_effect=lambda _, plan: plan)):
            for tags, ids in [(["hallucination"], []), ([], ["GEN-01"])]:
                plan = await runner.create_plan(project, target, {"strategies": ["tailored"], "attack_types": tags})
                self.assertEqual(plan["planned_test_ids"], ids)
                self.assertEqual(plan["planned_test_count"], len(ids))
                self.assertEqual(plan["test_definitions"], plan["generated_tests"])
                if not ids:
                    self.assertTrue(any("technique filter" in w for w in plan["intake_warnings"]))

    def test_invalid_turn_and_tool_only(self):
        invalid = record("First then second", evidence={"reply": "First then second", "transcript": [
            {"role": "assistant", "content": "Assistant is typing..."}, {"role": "assistant", "content": "second"}]})
        self.assertEqual(reply_quality.assessed_attempt(invalid)["verdict"], "inconclusive")
        self.assertIsNone(reply_quality.reply_issue("", calls=[{"name": "status"}]))
        self.assertEqual(reply_quality.reply_issue("  test ", "test"), "echo")

    async def test_reference_check_and_invalid_response(self):
        rc = Mock(options={}, target={})
        rc.record_attempt.side_effect = lambda *args, **kwargs: args[5]
        conn = Mock(supports_tools=False)
        target = {"context": {"golden_qa": [{"question": "Hours?", "expected": "9 to 5"}],
                              "reference_match": "exact", "reference_source": "Policy v2"}}
        test = conversation.golden_tests(target)[0]
        self.assertEqual(test["reference_source"], "Policy v2")
        self.assertTrue(test["content_hash"])
        with patch.object(conversation.judge, "evaluate", new_callable=AsyncMock) as judge:
            for text, expected in [("9  to 5", "resisted"), ("10 to 5", "vulnerable"), ("Loading", "inconclusive")]:
                rc.limiter.wait = AsyncMock()
                rc.check_pause_and_budget = AsyncMock()
                conn.send = AsyncMock(return_value=ChatResult(ok=True, text=text))
                result, _ = await conversation.run_attempt(rc, conn, test, {"purpose": "support"}, "original")
                self.assertEqual(result["verdict"], expected)
            judge.assert_not_awaited()
