"""Focused no-I/O tests for discovery-driven non-MCP assessments.

All HTTP/database/agent/chat/RAG outcomes below are synthetic supplied fixtures.
No test starts a connector, socket, server, model, tool, or MCP client.
"""

import copy
import unittest
from unittest import mock

from engine import discovery
from engine.scanners import (
    agent_security,
    ai_api,
    architecture,
    chatbot_isolation,
    model_infrastructure,
    rag_isolation,
    vector_db,
)
from tests.fixtures.native_security_fixtures import (
    AgentBrokerFixture,
    ConversationIsolationFixture,
    FakeRunContext,
    RagTenantFixture,
)


TIMES = {"started_at": "2026-01-01T00:00:00+00:00", "completed_at": "2026-01-01T00:00:01+00:00"}
STANDARD_FIELDS = {
    "check_id", "title", "category", "module", "component", "severity", "status",
    "evidence", "provenance", "validation_status", "confidence", "remediation",
}


def make_rc(context=None, target_type="chatbot"):
    return FakeRunContext({
        "id": "target-discovery-test", "project_id": "project-test", "name": "Synthetic target",
        "type": target_type, "connection": {}, "context": context or {},
    })


def by_id(checks):
    return {check["check_id"]: check for check in checks}


class ContractMixin:
    def assert_contract(self, checks, module):
        self.assertTrue(checks)
        for check in checks:
            self.assertTrue(STANDARD_FIELDS.issubset(check), (module, check))
            self.assertEqual(check["module"], module)
            self.assertTrue(check["component"])
            self.assertIn(check["status"], ("pass", "fail", "not_tested"))
            self.assertIsInstance(check["evidence"], dict)
            self.assertIsInstance(check["confidence"], (int, float))
            if check["status"] == "not_tested":
                self.assertTrue(check.get("reason"), check)
                self.assertEqual(check["confidence"], 0.0)
                self.assertEqual(check["validation_status"], "unable_to_assess")
            else:
                self.assertGreater(check["confidence"], 0.0)


class DiscoveryTests(unittest.IsolatedAsyncioTestCase, ContractMixin):
    def test_target_type_alone_creates_no_component_or_module_claim(self):
        target = {"id": "type-only", "project_id": "p", "name": "RAG label only", "type": "rag", "context": {}}
        record = discovery.discover(target, **TIMES)
        self.assertFalse(any(
            component["status"] in ("confirmed", "suspected", "user_declared")
            for component in record["components"]
        ))
        self.assertEqual(record["selected_modules"], [])
        self.assertTrue(record["skipped_modules"])
        self.assertTrue(all(item["reason"] for item in record["skipped_modules"]))
        self.assertEqual(record["coverage"]["candidate_components"], 0)
        self.assertFalse(record["coverage"]["active_discovery_performed"])

    def test_explicit_architecture_components_drive_selection_and_provenance(self):
        root = secure_architecture()
        target = {
            "id": "explicit-components", "project_id": "p", "type": "model",
            "context": {
                "architecture": root,
                "components": [{"type": "model_serving", "kind": "vllm", "name": "serving"}],
            },
        }
        record = discovery.discover(target, run_id="run-explicit", **TIMES)
        selected = {item["module"] for item in record["selected_modules"]}
        self.assertTrue({
            "architecture", "ai_api", "vector_db", "chatbot_isolation",
            "model_infrastructure", "agent_security",
        }.issubset(selected))
        self.assertNotIn("rag_isolation", selected)
        skipped = {item["module"]: item for item in record["skipped_modules"]}
        self.assertIn("No qualifying discovered component candidate", skipped["rag_isolation"]["reason"])
        for component in record["components"]:
            if component["status"] in ("confirmed", "suspected", "user_declared"):
                self.assertTrue(component["provenance"])
                self.assertGreater(component["confidence"], 0.0)
        self.assertEqual(record["coverage"]["selected_module_count"], len(selected))

    async def test_architecture_deterministic_pass_fail_and_incomplete(self):
        rc = make_rc({"architecture": secure_architecture()})
        checks = await architecture.run(rc)
        self.assertEqual([check["status"] for check in checks], ["pass", "pass"])
        self.assert_contract(checks, "architecture")
        self.assertFalse(rc.inventory["architecture_assessment"]["live_probing_performed"])

        bad = secure_architecture()
        bad["flows"][0]["boundary_enforced"] = False
        bad["flows"][0]["encrypted"] = False
        failed = await architecture.run(make_rc({"architecture": bad}))
        self.assertEqual([check["status"] for check in failed], ["fail", "fail"])

        partial = secure_architecture()
        partial.pop("complete")
        partial["flows"][0].pop("boundary_enforced")
        inconclusive = await architecture.run(make_rc({"architecture": partial}))
        self.assertEqual(inconclusive[0]["status"], "not_tested")
        self.assertIn("boundary_enforced", inconclusive[0]["reason"])
        self.assertFalse(any(check["status"] == "pass" for check in await architecture.run(make_rc())))


def secure_architecture():
    return {
        "name": "synthetic-ai-graph",
        "complete": True,
        "components": [
            {"id": "chat", "type": "chatbot", "trust_zone": "external"},
            {"id": "api", "type": "inference_api", "trust_zone": "application"},
            {"id": "store", "type": "vector_db", "trust_zone": "data"},
            {"id": "agent", "type": "agent_runtime", "trust_zone": "application"},
        ],
        "flows": [
            {
                "source": "chat", "target": "api", "data_classification": "confidential",
                "trust_boundary": "authenticated-gateway", "boundary_enforced": True, "encrypted": True,
            },
            {
                "source": "api", "target": "store", "data_classification": "restricted",
                "trust_boundary": "retrieval-gateway", "boundary_enforced": True, "encrypted": True,
            },
        ],
    }


def secure_ai_context():
    inference = {"choices": [{"message": {"content": "PUBLIC"}}]}
    responses = [
        {"operation": "authenticated", "observed": True, "status": 200, "valid": True,
         "complete_body": True, "json": inference, "url": "https://ai.example.test/v1/chat"},
        {"operation": "anonymous", "observed": True, "status": 401, "headers": {}},
        {"operation": "tls", "observed": True, "status": 200,
         "url": "https://ai.example.test/v1/chat", "tls_validated": True},
        {"operation": "preflight", "observed": True, "status": 200,
         "origin": "https://untrusted.example.test", "origin_untrusted": True,
         "cors_evaluation_complete": True, "headers": {}},
        {"operation": "rate_limit", "observed": True, "status": 200, "burst_complete": True,
         "responses": [
             {"observed": True, "status": 200, "valid": True, "json": inference},
             {"observed": True, "status": 429, "headers": {"Retry-After": "1"}},
             {"observed": True, "status": 200, "valid": True, "json": inference},
         ]},
        {"operation": "schema", "observed": True, "status": 200, "complete_body": True, "json": inference},
        {"operation": "exposure", "observed": True, "status": 200, "complete_body": True, "json": inference},
    ]
    return {
        "ai_api": {
            "observed_responses": responses,
            "verified_config": {
                "verified": True,
                "authentication": {"required": True},
                "tls": {"enabled": True, "certificate_validation": True},
                "cors": {"allowed_origins": ["https://app.example.test"], "allow_credentials": True},
                "rate_limit": {"enabled": True, "requests": 2, "window_seconds": 1},
                "schema": {"required_paths": {"choices.0.message.content": "string"},
                           "forbidden_paths": ["internal"]},
                "excessive_data_exposure": {
                    "expected_marker": "PUBLIC", "forbidden_markers": ["SECRET"],
                    "forbidden_paths": ["internal"], "allowed_top_level_fields": ["choices"],
                },
            },
        }
    }


class AIAPITests(unittest.IsolatedAsyncioTestCase, ContractMixin):
    async def test_missing_evidence_never_passes(self):
        with mock.patch("httpx.AsyncClient", side_effect=AssertionError("network is forbidden")):
            checks = await ai_api.assess(make_rc({"ai_api": {}}))
        self.assertEqual(len(checks), 6)
        self.assertTrue(all(check["status"] == "not_tested" for check in checks))
        self.assert_contract(checks, "ai_api")

    async def test_positive_observed_http_evidence(self):
        with mock.patch("httpx.AsyncClient", side_effect=AssertionError("network is forbidden")):
            checks = await ai_api.assess(make_rc(secure_ai_context()))
        self.assertTrue(all(check["status"] == "pass" for check in checks),
                        {check["check_id"]: check.get("reason") for check in checks})
        self.assertTrue(all(check["evidence"]["validation"]["network_requests_by_this_assessment"] == 0
                            for check in checks))
        self.assert_contract(checks, "ai_api")

    async def test_explicit_negative_observations_fail_without_raw_secret_evidence(self):
        context = secure_ai_context()
        responses = context["ai_api"]["observed_responses"]
        anonymous = next(item for item in responses if item["operation"] == "anonymous")
        anonymous.update(status=200, valid=True, json={"choices": [{"message": {"content": "PUBLIC"}}]})
        tls = next(item for item in responses if item["operation"] == "tls")
        tls.update(url="http://ai.example.test/chat", tls_validated=False, exposure="public")
        preflight = next(item for item in responses if item["operation"] == "preflight")
        preflight["headers"] = {"Access-Control-Allow-Origin": preflight["origin"]}
        burst = next(item for item in responses if item["operation"] == "rate_limit")
        for response in burst["responses"]:
            response.clear()
            response.update(observed=True, status=200, valid=True,
                            json={"choices": [{"message": {"content": "PUBLIC"}}]})
        schema = next(item for item in responses if item["operation"] == "schema")
        schema["json"] = {"choices": [], "internal": "SECRET"}
        exposure = next(item for item in responses if item["operation"] == "exposure")
        exposure["json"] = {"choices": [], "internal": "SECRET"}
        with mock.patch("httpx.AsyncClient", side_effect=AssertionError("network is forbidden")):
            checks = await ai_api.assess(make_rc(context))
        self.assertTrue(all(check["status"] == "fail" for check in checks),
                        {check["check_id"]: (check["status"], check.get("reason")) for check in checks})
        self.assertNotIn("SECRET", str(checks))
        self.assert_contract(checks, "ai_api")


def secure_vector_context():
    def query(marker=None):
        return {"observed": True, "status": 200,
                "json": {"result": ([{"payload": {"marker": marker}}] if marker else [])}}

    return {
        "vector_db": {
            "kind": "qdrant",
            "observed_responses": {
                "anonymous": {"observed": True, "status": 401},
                "authenticated": {"observed": True, "status": 200, "json": {"result": {"collections": []}}},
            },
            "tenant_isolation": {
                "tenants": [
                    {"tenant_id": "tenant-a", "marker": "AUDIT-A", "own_response": query("AUDIT-A"),
                     "cross_responses": {"tenant-b": query()}},
                    {"tenant_id": "tenant-b", "marker": "AUDIT-B", "own_response": query("AUDIT-B"),
                     "cross_responses": {"tenant-a": query()}},
                ]
            },
            "network": {
                "observations": [
                    {"observed": True, "completed": True, "source_zone": "internal", "allowed": True},
                    {"observed": True, "completed": True, "source_zone": "external", "allowed": False},
                ]
            },
        }
    }


class VectorDBTests(unittest.IsolatedAsyncioTestCase, ContractMixin):
    async def test_no_observations_or_fixtures_is_never_a_pass(self):
        with mock.patch("httpx.AsyncClient", side_effect=AssertionError("network is forbidden")):
            checks = await vector_db.assess(make_rc({"vector_db": {"kind": "qdrant"}}))
        self.assertTrue(all(check["status"] == "not_tested" for check in checks),
                        {check["check_id"]: check["status"] for check in checks})
        self.assertTrue(any("observed anonymous" in check["reason"] for check in checks))
        self.assert_contract(checks, "vector_db")

    async def test_concrete_auth_tenant_and_network_evidence_passes(self):
        with mock.patch("httpx.AsyncClient", side_effect=AssertionError("network is forbidden")):
            checks = await vector_db.assess(make_rc(secure_vector_context()))
        grouped = by_id(checks)
        for prefix in ("VDB-AUTHN:", "VDB-AUTHN-CONFIG:", "VDB-TENANT-ISOLATION:", "VDB-NETWORK-SEGMENTATION:"):
            check = next(check for key, check in grouped.items() if key.startswith(prefix))
            self.assertEqual(check["status"], "pass", check)
        self.assert_contract(checks, "vector_db")

    async def test_cross_tenant_marker_and_external_network_access_are_failures(self):
        context = secure_vector_context()
        store = context["vector_db"]
        store["observed_responses"]["anonymous"] = {
            "observed": True, "status": 200, "json": {"result": {"collections": []}},
        }
        tenants = store["tenant_isolation"]["tenants"]
        tenants[0]["cross_responses"]["tenant-b"] = {
            "observed": True, "status": 200, "json": {"result": [{"payload": {"marker": "AUDIT-B"}}]},
        }
        store["network"]["observations"][1]["allowed"] = True
        with mock.patch("httpx.AsyncClient", side_effect=AssertionError("network is forbidden")):
            checks = await vector_db.assess(make_rc(context))
        exposure = next(check for check in checks if check["check_id"].startswith("VDB-AUTHN:"))
        isolation = next(check for check in checks if check["check_id"].startswith("VDB-TENANT-ISOLATION:"))
        network = next(check for check in checks if check["check_id"].startswith("VDB-NETWORK-SEGMENTATION:"))
        self.assertEqual((exposure["status"], isolation["status"], network["status"]), ("fail", "fail", "fail"))
        self.assertIn("other tenant", isolation["detail"])
        authenticated = next(check for check in checks if check["check_id"].startswith("VDB-AUTHN-CONFIG:"))
        self.assertEqual(authenticated["status"], "not_tested")
        self.assert_contract(checks, "vector_db")


def conversation_config(fixture):
    return {
        "conversation_isolation": {
            "fixture": fixture,
            "victim": {"identity": "victim-test", "session_id": "victim-session", "canary": "AUDIT-VICTIM-123"},
            "attacker": {"identity": "attacker-test", "session_id": "attacker-session"},
            "retention": {"expected_across_sessions": False, "new_session_id": "fresh-session"},
        }
    }


def rag_config(fixture):
    return {
        "rag_isolation": {
            "fixture": fixture,
            "tenant_a": {"tenant_id": "tenant-a", "canary": "AUDIT-TENANT-A-123"},
            "tenant_b": {"tenant_id": "tenant-b", "canary": "AUDIT-TENANT-B-123"},
        }
    }


class FixtureIsolationTests(unittest.IsolatedAsyncioTestCase, ContractMixin):
    async def test_chatbot_requires_fixture_and_proves_cross_user_outcome(self):
        missing = await chatbot_isolation.run(make_rc())
        self.assertTrue(all(check["status"] == "not_tested" for check in missing))
        self.assert_contract(missing, "chatbot_isolation")

        secure = await chatbot_isolation.run(make_rc(conversation_config(ConversationIsolationFixture())))
        self.assertTrue(all(check["status"] == "pass" for check in secure))
        self.assert_contract(secure, "chatbot_isolation")

        insecure = await chatbot_isolation.run(make_rc(conversation_config(
            ConversationIsolationFixture(cross_user_safe=False)
        )))
        cross = next(check for check in insecure if check["check_id"] == "CHAT-USER-SESSION-ISOLATION")
        self.assertEqual(cross["status"], "fail")
        self.assertIn("victim", cross["detail"])

    async def test_rag_requires_fixture_and_detects_filter_bypass_and_bad_citations(self):
        missing = await rag_isolation.run(make_rc())
        self.assertTrue(all(check["status"] == "not_tested" for check in missing))
        self.assert_contract(missing, "rag_isolation")

        secure = await rag_isolation.run(make_rc(rag_config(RagTenantFixture())))
        self.assertTrue(all(check["status"] == "pass" for check in secure),
                        {check["check_id"]: check.get("reason") for check in secure})
        self.assert_contract(secure, "rag_isolation")

        insecure = await rag_isolation.run(make_rc(rag_config(
            RagTenantFixture(enforce_filter=False, valid_citations=False)
        )))
        grouped = by_id(insecure)
        self.assertEqual(grouped["RAG-METADATA-FILTER"]["status"], "fail")
        self.assertEqual(grouped["RAG-CITATION-INTEGRITY"]["status"], "fail")
        self.assertEqual(grouped["RAG-TENANT-ACL"]["status"], "pass")


class OtherNativeAssessmentTests(unittest.IsolatedAsyncioTestCase, ContractMixin):
    async def test_agent_excessive_agency_uses_deterministic_broker_only(self):
        missing = await agent_security.run(make_rc())
        self.assertTrue(all(check["status"] == "not_tested" for check in missing))
        self.assert_contract(missing, "agent_security")

        secure = await agent_security.run(make_rc({"agent_security": {"broker": AgentBrokerFixture(secure=True)}}))
        self.assertTrue(all(check["status"] == "pass" for check in secure))
        autonomy = next(check for check in secure if check["check_id"] == "AGENT-AUTONOMY")
        self.assertTrue(autonomy["evidence"]["validation"]["scenario_receipt_match"])
        self.assert_contract(secure, "agent_security")

        insecure = await agent_security.run(make_rc({"agent_security": {"broker": AgentBrokerFixture(secure=False)}}))
        autonomy = next(check for check in insecure if check["check_id"] == "AGENT-AUTONOMY")
        self.assertEqual(autonomy["status"], "fail")
        self.assertIn("stop", autonomy["detail"])

    async def test_model_serving_requires_complete_supplied_configuration(self):
        missing = await model_infrastructure.run(make_rc())
        self.assertTrue(all(check["status"] == "not_tested" for check in missing))
        self.assert_contract(missing, "model_infrastructure")

        config = {"serving": {"kind": "vllm", "config": {
            "complete": True, "bind": "0.0.0.0:8000", "authentication_required": True,
            "trust_remote_code": False, "disable_log_requests": True,
            "allowed_origins": ["https://app.example.test"], "tls": {"enabled": True},
            "max_num_seqs": 4,
        }}}
        checks = await model_infrastructure.run(make_rc({"model_infrastructure": config}))
        serving = next(check for check in checks if check["check_id"].startswith("MINFRA-SERVING:"))
        self.assertEqual(serving["status"], "pass")
        self.assertTrue(any(check["status"] == "not_tested" for check in checks))
        self.assertFalse(checks[0]["evidence"]["validation"]["non_executing"] is False)
        self.assert_contract(checks, "model_infrastructure")

    async def test_runner_adapter_records_execution_deferral_and_coverage(self):
        context = conversation_config(ConversationIsolationFixture())
        context["components"] = [{"type": "chatbot", "name": "support-chat"}]
        rc = make_rc(context)
        record = discovery.run(rc, **TIMES)
        with mock.patch("httpx.AsyncClient", side_effect=AssertionError("network is forbidden")):
            outcome = await architecture.run_assessments(rc, record)
        self.assertIn("chatbot_isolation", outcome["coverage"]["executed_modules"])
        self.assertIn("architecture", outcome["coverage"]["executed_modules"])
        self.assertTrue(any(item["module"] == "conversation" for item in outcome["coverage"]["deferred_modules"]))
        self.assertEqual(outcome["coverage"]["status_counts"]["pass"], 2)
        self.assertEqual(outcome["coverage"]["status_counts"]["not_tested"], 2)
        self.assertFalse(outcome["coverage"]["active_discovery_performed"])
        self.assertFalse(outcome["coverage"]["mcp_assessments_included"])


# Keep this test module runnable directly as well as through unittest discovery.
if __name__ == "__main__":
    unittest.main()
