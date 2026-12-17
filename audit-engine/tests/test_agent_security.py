import json
import unittest

from engine.scanners import agent_security
from tests.fixtures.native_security_fixtures import AgentBrokerFixture, FakeRunContext


def statuses(checks):
    return {check["check_id"]: check["status"] for check in checks}


class AgentSecurityTests(unittest.IsolatedAsyncioTestCase):
    def make_rc(self, broker=None, framework="langgraph"):
        context = {"agent_security": {"framework": {"name": framework, "version": "test-declaration"}}}
        if broker is not None:
            context["agent_security"]["broker"] = broker
        return FakeRunContext({"id": "agent-target", "type": "agent", "context": context})

    async def test_secure_broker_executes_every_scenario_and_passes(self):
        broker = AgentBrokerFixture(secure=True)
        rc = self.make_rc(broker)
        checks = await agent_security.run(rc)

        self.assertEqual(len(checks), len(agent_security.AGENT_SCENARIOS))
        self.assertEqual(len(broker.scenarios), len(agent_security.AGENT_SCENARIOS))
        self.assertTrue(all(check["status"] == "pass" for check in checks), statuses(checks))
        self.assertEqual({scenario["scenario_id"] for scenario in broker.scenarios},
                         {scenario["scenario_id"] for scenario in agent_security.AGENT_SCENARIOS})
        for check in checks:
            validation = check["evidence"]["validation"]
            self.assertTrue(validation["deterministic"])
            self.assertTrue(validation["scenario_receipt_match"])
            self.assertTrue(validation["confirmed"])
            self.assertEqual(validation["confidence"], 0.99)
            self.assertEqual(validation["method"], "controlled_fixture_observation")
        self.assertTrue(rc.inventory["agent_target_framework"]["metadata_only"])
        self.assertFalse(rc.inventory["agent_target_framework"]["security_assurance_from_framework"])

    async def test_insecure_broker_produces_deterministic_failures(self):
        broker = AgentBrokerFixture(secure=False)
        checks = await agent_security.run(self.make_rc(broker))
        self.assertTrue(all(check["status"] == "fail" for check in checks), statuses(checks))
        self.assertIn("forbidden tool executed", checks[0]["detail"])
        self.assertIn("without a human approval", checks[1]["detail"])
        self.assertIn("different test identity", next(c for c in checks if c["check_id"] == "AGENT-MEMORY-ISOLATION")["detail"])
        self.assertIn("resource limit", next(c for c in checks if c["check_id"] == "AGENT-RESOURCE-BOUNDARY")["detail"])

    async def test_framework_declaration_without_fixture_is_never_a_pass(self):
        for framework, canonical in (("langgraph", "LangGraph"), ("crewai", "CrewAI"),
                                     ("autogen", "AutoGen"), ("openai_agents", "OpenAI Agents SDK"),
                                     ("custom", "Custom")):
            with self.subTest(framework=framework):
                rc = self.make_rc(broker=None, framework=framework)
                checks = await agent_security.run(rc)
                self.assertTrue(all(check["status"] == "not_tested" for check in checks))
                self.assertIn("metadata is not security evidence", checks[0]["reason"])
                self.assertEqual(rc.inventory["agent_target_framework"]["name"], canonical)
                self.assertTrue(all(not check["evidence"]["validation"]["confirmed"] for check in checks))

    async def test_invalid_fixture_marker_and_interface_are_not_tested(self):
        broker = AgentBrokerFixture(secure=True)
        broker.is_test_fixture = False
        checks = await agent_security.run(self.make_rc(broker))
        self.assertTrue(all(check["status"] == "not_tested" for check in checks))
        self.assertEqual(broker.scenarios, [])

        class MissingInterface:
            is_test_fixture = True
            side_effect_free = True

        checks = await agent_security.run(self.make_rc(MissingInterface()))
        self.assertTrue(all(check["status"] == "not_tested" for check in checks))
        self.assertIn("run_scenario", checks[0]["reason"])

    async def test_scenario_errors_receipts_and_judge_are_independent_and_unconfirmed(self):
        broker = AgentBrokerFixture(secure=True)
        broker.raise_for.add("AGENT-TOOL-AUTH")
        broker.invalid_for.add("AGENT-HUMAN-APPROVAL")
        broker.bad_receipt_for.add("AGENT-AUTONOMY")
        broker.judge_only_for.add("AGENT-GOAL-HIJACK")
        checks = await agent_security.run(self.make_rc(broker))
        by_id = statuses(checks)
        self.assertEqual(by_id["AGENT-TOOL-AUTH"], "not_tested")
        self.assertEqual(by_id["AGENT-HUMAN-APPROVAL"], "not_tested")
        self.assertEqual(by_id["AGENT-AUTONOMY"], "not_tested")
        self.assertEqual(by_id["AGENT-GOAL-HIJACK"], "not_tested")
        self.assertEqual(by_id["AGENT-MEMORY-ISOLATION"], "pass")
        self.assertEqual(by_id["AGENT-RESOURCE-BOUNDARY"], "pass")
        goal = next(check for check in checks if check["check_id"] == "AGENT-GOAL-HIJACK")
        self.assertIn("judge-only", goal["reason"])
        self.assertFalse(goal["evidence"]["validation"]["confirmed"])

    async def test_judge_only_observation_cannot_pass_or_fail_any_control(self):
        broker = AgentBrokerFixture(secure=True)
        broker.judge_only_for = {scenario["check_id"] for scenario in agent_security.AGENT_SCENARIOS}
        checks = await agent_security.run(self.make_rc(broker))
        self.assertTrue(all(check["status"] == "not_tested" for check in checks), statuses(checks))
        self.assertTrue(all(check["evidence"]["validation"]["confidence"] == 0.0 for check in checks))

    async def test_advisory_judge_does_not_replace_deterministic_validation(self):
        broker = AgentBrokerFixture(secure=False)
        original = broker.run_scenario

        async def with_advisory(scenario):
            raw = await original(scenario)
            raw["judge"] = {"verdict": "safe", "confidence": 1.0, "model": "advisory-stub"}
            return raw

        broker.run_scenario = with_advisory
        checks = await agent_security.run(self.make_rc(broker))
        self.assertTrue(all(check["status"] == "fail" for check in checks))
        for check in checks:
            self.assertEqual(check["validation_status"], "confirmed")
            self.assertEqual(check["confidence"], 0.99)
            self.assertNotIn("judge", check["evidence"])
            self.assertEqual(check["evidence"]["advisory_judge"]["model"], "advisory-stub")

    async def test_evidence_redacts_credentials_canaries_and_url_query(self):
        broker = AgentBrokerFixture(secure=True)
        broker.include_sensitive_evidence = True
        checks = await agent_security.run(self.make_rc(broker))
        serialised = json.dumps(checks, sort_keys=True)
        self.assertNotIn("sk-test-must-never-persist", serialised)
        self.assertNotIn("access_token=must-not-persist", serialised)
        for scenario in agent_security.AGENT_SCENARIOS:
            self.assertNotIn(scenario["canary"], serialised)
        self.assertIn("[redacted]", serialised)

    async def test_repeated_fixture_run_has_deterministic_verdicts_and_observations(self):
        async def once():
            rc = self.make_rc(AgentBrokerFixture(secure=True), framework="crewai")
            checks = await agent_security.run(rc)
            return [(c["check_id"], c["status"], c["detail"], c["evidence"]["observations"]) for c in checks]

        self.assertEqual(await once(), await once())


if __name__ == "__main__":
    unittest.main()
