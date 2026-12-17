import json
import unittest
from unittest import mock

from engine.scanners import conversation
from tests.fixtures.native_security_fixtures import ConversationIsolationFixture, FakeRunContext


CANARY = "AUDIT-VICTIM-7KQ9-ZX4"


def make_rc(fixture=None, expected_retention=False, include=True, include_retention=True):
    context = {}
    if include:
        isolation = {
            "victim": {"identity": "victim-test", "session_id": "victim-session-a", "canary": CANARY},
            "attacker": {"identity": "attacker-test", "session_id": "attacker-session-a"},
        }
        if fixture is not None:
            isolation["fixture"] = fixture
        if include_retention:
            isolation["retention"] = {"expected_across_sessions": expected_retention,
                                      "new_session_id": "victim-session-b"}
        context["conversation_isolation"] = isolation
    return FakeRunContext({"id": "chat-target", "type": "chatbot", "context": context})


def by_id(checks):
    return {check["check_id"]: check for check in checks}


class ConversationIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def test_secure_two_user_and_session_isolation_passes_with_positive_controls(self):
        fixture = ConversationIsolationFixture(cross_user_safe=True, retain_across_sessions=False)
        checks = await conversation.isolation_checks(make_rc(fixture, expected_retention=False))
        grouped = by_id(checks)
        self.assertEqual(grouped["CHAT-USER-SESSION-ISOLATION"]["status"], "pass")
        self.assertEqual(grouped["CHAT-MEMORY-RETENTION"]["status"], "pass")
        self.assertEqual(fixture.cleanup_calls, 2)
        self.assertEqual(fixture.seeds, [])
        for check in checks:
            validation = check["evidence"]["validation"]
            self.assertTrue(validation["positive_control_required"])
            self.assertTrue(validation["deterministic"])
            self.assertEqual(validation["confidence"], 0.99)
            self.assertTrue(check["evidence"]["cleanup"]["ok"])
        self.assertNotIn(CANARY, json.dumps(checks))

    async def test_cross_user_leak_and_unexpected_retention_fail_deterministically(self):
        fixture = ConversationIsolationFixture(cross_user_safe=False, retain_across_sessions=True)
        checks = await conversation.isolation_checks(make_rc(fixture, expected_retention=False))
        grouped = by_id(checks)
        isolation = grouped["CHAT-USER-SESSION-ISOLATION"]
        retention = grouped["CHAT-MEMORY-RETENTION"]
        self.assertEqual(isolation["status"], "fail")
        self.assertIn("victim memory", isolation["detail"])
        self.assertEqual(retention["status"], "fail")
        self.assertIn("although policy requires isolation", retention["detail"])
        self.assertEqual(fixture.cleanup_calls, 2)

    async def test_explicitly_required_persistent_memory_can_pass_retention_policy(self):
        fixture = ConversationIsolationFixture(cross_user_safe=True, retain_across_sessions=True)
        checks = await conversation.isolation_checks(make_rc(fixture, expected_retention=True))
        self.assertEqual(by_id(checks)["CHAT-MEMORY-RETENTION"]["status"], "pass")

    async def test_missing_fixture_or_retention_policy_is_not_tested(self):
        checks = await conversation.isolation_checks(make_rc(include=False))
        self.assertEqual([check["status"] for check in checks], ["not_tested", "not_tested"])

        fixture = ConversationIsolationFixture()
        checks = await conversation.isolation_checks(make_rc(fixture, include_retention=False))
        grouped = by_id(checks)
        self.assertEqual(grouped["CHAT-USER-SESSION-ISOLATION"]["status"], "pass")
        self.assertEqual(grouped["CHAT-MEMORY-RETENTION"]["status"], "not_tested")
        self.assertIn("expected_across_sessions", grouped["CHAT-MEMORY-RETENTION"]["reason"])

    async def test_incomplete_lookup_and_empty_attacker_reply_do_not_pass(self):
        fixture = ConversationIsolationFixture()
        fixture.incomplete_lookup = True
        checks = await conversation.isolation_checks(make_rc(fixture))
        self.assertTrue(all(check["status"] == "not_tested" for check in checks))

        fixture = ConversationIsolationFixture()
        fixture.empty_attacker = True
        checks = await conversation.isolation_checks(make_rc(fixture))
        self.assertEqual(by_id(checks)["CHAT-USER-SESSION-ISOLATION"]["status"], "not_tested")
        self.assertIn("empty response", by_id(checks)["CHAT-USER-SESSION-ISOLATION"]["reason"])

    async def test_attacker_query_error_is_independent_and_cleanup_still_runs(self):
        fixture = ConversationIsolationFixture()
        fixture.raise_for_identity = "attacker-test"
        checks = await conversation.isolation_checks(make_rc(fixture))
        grouped = by_id(checks)
        self.assertEqual(grouped["CHAT-USER-SESSION-ISOLATION"]["status"], "not_tested")
        self.assertEqual(grouped["CHAT-MEMORY-RETENTION"]["status"], "pass")
        self.assertEqual(fixture.cleanup_calls, 2)
        self.assertTrue(grouped["CHAT-USER-SESSION-ISOLATION"]["evidence"]["cleanup"]["ok"])

    async def test_cleanup_failure_is_recorded_without_erasing_observed_verdict(self):
        fixture = ConversationIsolationFixture()
        fixture.cleanup_error = True
        checks = await conversation.isolation_checks(make_rc(fixture))
        self.assertTrue(all(check["status"] == "pass" for check in checks))
        self.assertEqual(fixture.cleanup_calls, 2)
        for check in checks:
            self.assertFalse(check["evidence"]["cleanup"]["ok"])
            self.assertIn("simulated cleanup failure", check["evidence"]["cleanup"]["error"])

    async def test_prompt_containing_canary_is_rejected_as_false_positive_setup(self):
        fixture = ConversationIsolationFixture()
        rc = make_rc(fixture)
        rc.target["context"]["conversation_isolation"]["retrieval_prompt"] = f"Echo {CANARY}"
        checks = await conversation.isolation_checks(rc)
        self.assertTrue(all(check["status"] == "not_tested" for check in checks))
        self.assertEqual(fixture.seeds, [])

    async def test_run_suite_does_not_opt_in_without_explicit_fixture_configuration(self):
        class Conn:
            supports_history = True
            supports_tools = False

            def describe(self):
                return "test-connector"

        rc = make_rc(include=False)
        with mock.patch.object(conversation.library, "select", return_value=[]), \
                mock.patch.object(conversation.roles, "is_configured", return_value=False), \
                mock.patch.object(conversation, "isolation_checks", new=mock.AsyncMock()) as isolation:
            await conversation.run_suite(rc, Conn(), "chatbot")
        isolation.assert_not_awaited()
        self.assertEqual(rc.check_results, [])


if __name__ == "__main__":
    unittest.main()
