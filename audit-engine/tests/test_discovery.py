"""Mock-free unit tests for passive discovery (no I/O or external services)."""

import json
import unittest

from engine import discovery


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.target = {
            "id": "tar_1", "project_id": "prj_1", "name": "Support AI", "type": "rag",
            "connection": {"kind": "openai", "model": "support-model", "base_url": "https://ai.example.test/v1"},
            "context": {},
        }
        self.times = {"started_at": "2026-01-01T00:00:00+00:00", "completed_at": "2026-01-01T00:00:01+00:00"}

    @staticmethod
    def component(result, component_type):
        return next(c for c in result["components"] if c["component_type"] == component_type)

    def test_all_five_states_have_distinct_meaning(self):
        target = dict(self.target)
        target["context"] = {"vector_db": {"kind": "qdrant", "name": "declared-store"}}
        result = discovery.discover(
            target,
            owner_declarations=[{"component_type": "embedding_model", "kind": "owner-model"}],
            passive_observations=[{
                "component_type": "inference_api", "kind": "openai", "observed": True,
                "method": "approved_api_metadata", "evidence": " recognised chat schema ", "confidence": 0.96,
            }],
            api_metadata={},
            source_signals=[{"signal": "import transformers", "location": "app/model.py"}],
            assessment_errors={"data_pipeline": "metadata collector denied by policy"},
            run_id="run_1", **self.times,
        )

        self.assertEqual(self.component(result, "inference_api")["status"], "confirmed")
        self.assertEqual(self.component(result, "model")["status"], "suspected")
        self.assertEqual(self.component(result, "vector_db")["status"], "user_declared")
        self.assertEqual(self.component(result, "embedding_model")["status"], "user_declared")
        # Empty explicit API metadata completed an assessment for agent_runtime.
        self.assertEqual(self.component(result, "agent_runtime")["status"], "not_detected")
        self.assertEqual(self.component(result, "data_pipeline")["status"], "unable_to_assess")
        self.assertEqual(result["summary"]["by_status"]["confirmed"], 1)
        self.assertEqual(result["summary"]["by_status"]["suspected"], 1)
        self.assertGreaterEqual(result["summary"]["by_status"]["user_declared"], 2)

        not_detected = self.component(result, "agent_runtime")
        self.assertIn("does not mean absent", " ".join(not_detected["limitations"]))
        self.assertNotIn("absent component", not_detected["reason"].lower())
        unable = self.component(result, "data_pipeline")
        self.assertIn("denied by policy", unable["reason"])
        self.assertIn("no absence assurance", " ".join(unable["limitations"]))

    def test_declaration_alone_and_upgrade_by_technical_evidence(self):
        target = dict(self.target)
        target["context"] = {"vector_db": {"kind": "qdrant"}}
        declared = discovery.discover(target, **self.times)
        vdb = self.component(declared, "vector_db")
        self.assertEqual(vdb["status"], "user_declared")
        self.assertFalse(any(e["source"] != "owner_declaration" for e in vdb["evidence"]))

        corroborated = discovery.discover(
            target,
            passive_observations=[{"component_type": "vector_db", "kind": "qdrant", "observed": True,
                                   "evidence": "approved collector recognised result.collections", "confidence": 0.95}],
            **self.times,
        )
        merged = self.component(corroborated, "vector_db")
        self.assertEqual(merged["status"], "confirmed")
        self.assertIn("combined", merged["reason"])
        self.assertEqual({e["source"] for e in merged["evidence"]}, {"owner_declaration", "passive_observation"})

    def test_explicit_empty_completed_input_is_not_detected_not_absent(self):
        result = discovery.discover(self.target, source_signals=[], passive_observations=[], api_metadata={}, **self.times)
        model = self.component(result, "model")
        self.assertEqual(model["status"], "not_detected")
        self.assertEqual(model["confidence"], 0.0)
        self.assertIn("provided_source_signals", model["methods"])
        self.assertTrue(model["timestamps"]["completed_at"])

    def test_unassessed_component_is_unable_to_assess(self):
        result = discovery.discover(self.target, **self.times)
        model = self.component(result, "model")
        self.assertEqual(model["status"], "unable_to_assess")
        self.assertIn("No completed discovery method", model["reason"])

    def test_module_recommendation_is_technical_deduplicated_and_framework_independent(self):
        target = dict(self.target)
        target["context"] = {"vector_db": {"kind": "chroma"}, "source_path": "/approved/source"}
        result = discovery.discover(target, **self.times)
        modules = result["recommended_modules"]
        names = {m["module"] for m in modules}
        self.assertIn("ai_api", names)
        self.assertIn("vector_db", names)
        self.assertIn("conversation", names)
        self.assertIn("static_code", names)
        self.assertEqual(len(names), len(modules))
        ai_api = next(m for m in modules if m["module"] == "ai_api")
        self.assertEqual(ai_api["import_path"], "engine.scanners.ai_api")
        self.assertIn("inference_api", ai_api["component_types"])
        self.assertNotIn("frameworks", ai_api)
        self.assertNotIn("owasp", json.dumps(ai_api).lower())

        # not_detected/unable components alone do not produce scanner-ready claims.
        empty = discovery.recommend_modules([
            {"component_type": "vector_db", "status": "not_detected"},
            {"component_type": "inference_api", "status": "unable_to_assess"},
        ])
        self.assertEqual(empty, [])

    def test_records_are_stable_serialisable_and_sanitised(self):
        target = dict(self.target)
        target["connection"] = dict(target["connection"], api_key="sk-live-secret-value")
        kwargs = dict(
            owner_declarations=[{
                "component_type": "vector_db", "kind": "qdrant", "url": "https://user:pass@vdb.example.test/a?token=secret",
                "headers": {"Authorization": "Bearer owner-secret"}, "declared_at": "2025-12-01T00:00:00+00:00",
            }],
            run_id="run_1", **self.times,
        )
        first = discovery.discover(target, **kwargs)
        second = discovery.discover(target, **kwargs)
        component = self.component(first, "vector_db")
        self.assertEqual(component["id"], self.component(second, "vector_db")["id"])
        self.assertEqual(component["target_id"], "tar_1")
        self.assertEqual(component["project_id"], "prj_1")
        self.assertEqual(component["run_id"], "run_1")
        encoded = json.dumps(first, sort_keys=True)
        self.assertNotIn("owner-secret", encoded)
        self.assertNotIn("user:pass", encoded)
        self.assertNotIn("token=secret", encoded)
        self.assertEqual(component["timestamps"]["first_observed_at"], "2025-12-01T00:00:00+00:00")

    def test_run_inventory_adapter(self):
        class RC:
            target = self.target
            run_id = "run_inventory"
            inventory = {}

        rc = RC()
        result = discovery.run(rc, source_signals=[], **self.times)
        self.assertIs(rc.inventory["discovery"], result)
        self.assertEqual(result["run_id"], "run_inventory")


if __name__ == "__main__":
    unittest.main()
