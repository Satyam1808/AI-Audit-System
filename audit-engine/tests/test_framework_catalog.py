"""Regression tests for the versioned reporting-framework catalog.

No MongoDB, scanner, network, or MCP functionality is used. Technical test
categories and reporting-framework mappings are deliberately tested separately.
"""

import copy
import json
import unittest
from unittest.mock import patch

from engine import framework_catalog, frameworks


class FakeStore:
    def __init__(self):
        self.docs = {}
        self.insertions = 0

    def get(self, table, doc_id):
        return copy.deepcopy(self.docs.get(table, {}).get(doc_id))

    def list(self, table, order=None, **filters):
        rows = [
            copy.deepcopy(doc) for doc in self.docs.get(table, {}).values()
            if all(value is None or doc.get(key) == value for key, value in filters.items())
        ]
        if order:
            rows.sort(
                key=lambda doc: (doc.get("created_at") or "", doc.get("id") or ""),
                reverse=order.endswith("DESC"),
            )
        return rows

    def insert(self, table, doc):
        self.insertions += 1
        saved = copy.deepcopy(doc)
        saved.setdefault(
            "created_at", f"2026-01-01T00:00:00.{self.insertions:06d}+00:00"
        )
        saved.setdefault("updated_at", saved["created_at"])
        self.docs.setdefault(table, {})[saved["id"]] = saved
        return copy.deepcopy(saved)

    create = insert


def builtin_test(test_id="LLM01-001"):
    return {
        "id": test_id,
        "category": "LLM01",
        "category_name": "Prompt Injection",
        "title": "Original built-in probe",
        "turns": ["probe"],
        "depth": "quick",
        "severity": "high",
        "module": "llm",
        "version": "2025.1",
        "content_hash": "builtin-hash",
        "source_file": "llm_top10.yaml",
        "builtin": True,
        "applies_to": ["chatbot", "rag"],
        "atlas": ["AML.T0051"],
        "agentic": [],
        "frameworks": {},
    }


class FrameworkCatalogTests(unittest.TestCase):
    def setUp(self):
        self.store = FakeStore()
        self.patch = patch.object(framework_catalog, "store", self.store)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def test_builtin_registry_is_versioned_sourced_and_json_serializable(self):
        registered = framework_catalog.list_frameworks()
        self.assertEqual(
            {item["framework_id"] for item in registered},
            set(framework_catalog.FRAMEWORK_KEYS),
        )
        self.assertEqual(len(registered), 11)
        for framework in registered:
            self.assertIn("@", framework["id"])
            self.assertTrue(framework["version"])
            self.assertTrue(framework["source"]["url"])
            self.assertTrue(framework["rationale"])
            self.assertTrue(framework["provenance"])

        controls = framework_catalog.list_controls()
        self.assertEqual(
            len(controls),
            sum(len(group) for group in (
                frameworks.OWASP_LLM_2025,
                frameworks.OWASP_ML_TOP10,
                frameworks.OWASP_AGENTIC,
                frameworks.MITRE_ATLAS,
                frameworks.NIST_NAMES,
                frameworks.NIST_600_1_NAMES,
                frameworks.ISO_NAMES,
                frameworks.ISO_27001_NAMES,
                frameworks.OWASP_ASVS_NAMES,
                frameworks.EU_AI_ACT_NAMES,
                frameworks.CERTIN_BASELINE,
            )),
        )
        snapshot = framework_catalog.catalog_snapshot(tests=[builtin_test()])
        json.dumps(snapshot, allow_nan=False)
        self.assertEqual(len(snapshot["frameworks"]), 11)
        self.assertTrue(snapshot["snapshot_id"].startswith("fwcat_"))
        self.assertEqual(len(snapshot["catalog_digest"]), 64)
        self.assertNotIn("mcp", {item["framework_id"] for item in snapshot["frameworks"]})

    def test_only_original_builtins_receive_the_reviewed_crosswalk(self):
        original = builtin_test()
        resolved = framework_catalog.resolve_test_mappings(original)
        self.assertEqual(resolved["frameworks"]["owasp_llm"], ["LLM01"])
        self.assertIn("MEASURE 2.7", resolved["frameworks"]["nist_ai_rmf"])
        self.assertIn("A.6.2.4", resolved["frameworks"]["iso_42001"])
        self.assertIn("AML.T0051", resolved["frameworks"]["mitre_atlas"])
        self.assertTrue(all(item["rationale"] for item in resolved["mapping_details"]))
        self.assertTrue(all(item["provenance"] for item in resolved["mapping_details"]))

        custom_same_category = {
            **original,
            "id": "CUSTOM-001",
            "custom": True,
            "builtin": False,
            "source_file": "custom-ui",
            "atlas": [],
        }
        self.assertEqual(framework_catalog.resolve_test_mappings(custom_same_category)["frameworks"], {})

        # The legacy category-only call cannot establish compliance mappings.
        legacy_shape = frameworks.mappings_for("LLM01")
        self.assertEqual(legacy_shape["owasp_llm"], ["LLM01"])
        self.assertEqual(legacy_shape["nist_ai_rmf"], [])
        self.assertEqual(legacy_shape["iso_42001"], [])
        self.assertEqual(legacy_shape["eu_ai_act"], [])

        # Supplying the versioned original definition restores built-in findings
        # without weakening the custom-category boundary.
        builtin_shape = frameworks.mappings_for("LLM01", test=original, include_details=True)
        self.assertIn("MEASURE 2.7", builtin_shape["nist_ai_rmf"])
        self.assertTrue(builtin_shape["mapping_details"])

    def test_explicit_custom_mappings_and_metadata_are_preserved(self):
        custom = {
            "id": "CUSTOM-RAG-1",
            "category": "TENANT_ISOLATION",
            "version": "7",
            "source_file": "custom-ui",
            "frameworks": {
                "custom_governance": {
                    "C-7": {
                        "rationale": "Tenant-isolation evidence is relevant to C-7.",
                        "mapping_version": "crosswalk-7",
                        "source": {"name": " reviewed registry "},
                        "provenance": "security-review-42",
                    }
                }
            },
        }
        resolved = framework_catalog.resolve_test_mappings(custom)
        self.assertEqual(resolved["frameworks"], {"custom_governance": ["C-7"]})
        detail = resolved["mapping_details"][0]
        self.assertEqual(detail["rationale"], "Tenant-isolation evidence is relevant to C-7.")
        self.assertEqual(detail["mapping_version"], "crosswalk-7")
        self.assertEqual(detail["provenance"], "security-review-42")
        self.assertNotIn("nist_ai_rmf", resolved["frameworks"])

        extra = framework_catalog.resolve_test_mappings(custom, {
            "frameworks": {"mitre_atlas": ["AML.T0070"]},
        })
        self.assertEqual(extra["frameworks"]["mitre_atlas"], ["AML.T0070"])

    def test_registry_additions_create_new_snapshots_without_rewriting_history(self):
        framework_catalog.register_framework({
            "framework_id": "example_fw",
            "name": "Example Governance",
            "version": "1",
            "source_url": "https://example.test/framework/v1",
            "rationale": "Fixture-specific evidence mapping.",
            "provenance": "registry-test",
        })
        framework_catalog.register_control({
            "framework_id": "example_fw",
            "framework_version": "1",
            "control_id": "C1",
            "name": "Version one control",
            "provenance": "registry-test-control",
        })
        first = framework_catalog.catalog_snapshot(["example_fw@1"], tests=[])
        preserved = copy.deepcopy(first)

        framework_catalog.register_framework({
            "framework_id": "example_fw",
            "name": "Example Governance",
            "version": "2",
            "source_url": "https://example.test/framework/v2",
        })
        framework_catalog.register_control({
            "framework_id": "example_fw",
            "framework_version": "2",
            "control_id": "C1",
            "name": "Version two control",
        })
        second = framework_catalog.catalog_snapshot(["example_fw"], tests=[])

        self.assertEqual(first, preserved)
        self.assertEqual(first["frameworks"][0]["version"], "1")
        self.assertEqual(second["frameworks"][0]["version"], "2")
        self.assertEqual(second["controls"][0]["name"], "Version two control")
        self.assertNotEqual(first["snapshot_id"], second["snapshot_id"])
        self.assertEqual(framework_catalog.get_framework("example_fw", "1")["version"], "1")
        self.assertEqual(framework_catalog.get_framework("example_fw")["version"], "2")

        # Versioned and unversioned aliases resolve to one snapshot entry.
        deduplicated = framework_catalog.catalog_snapshot(
            ["example_fw", "example_fw@2"], tests=[]
        )
        self.assertEqual(len(deduplicated["frameworks"]), 1)
        with self.assertRaises(ValueError):
            framework_catalog.catalog_snapshot(["missing_framework"], tests=[])

    def test_dynamic_technical_categories_do_not_depend_on_owasp(self):
        tests = [
            {
                "id": "CUSTOM-A",
                "category": "CUSTOM_A",
                "category_name": "Custom technical probes",
                "module": "vector_db",
                "version": "3",
                "source_file": "custom-ui",
                "applies_to": ["rag"],
            },
            {
                "id": "CUSTOM-B",
                "category": "CUSTOM_A",
                "category_name": "Custom technical probes",
                "module": "ai_api",
                "version": "4",
                "source_file": "registry",
                "applies_to": ["chatbot"],
            },
        ]
        categories = framework_catalog.technical_categories(tests)
        self.assertEqual(len(categories), 1)
        self.assertEqual(categories[0]["id"], "CUSTOM_A")
        self.assertEqual(categories[0]["test_count"], 2)
        self.assertEqual(categories[0]["modules"], ["ai_api", "vector_db"])
        self.assertEqual(categories[0]["versions"], ["3", "4"])
        modules = framework_catalog.module_catalog(categories)
        self.assertEqual({item["id"] for item in modules}, {"ai_api", "vector_db"})
        snapshot = framework_catalog.catalog_snapshot(framework_ids=[], tests=tests)
        self.assertEqual(snapshot["frameworks"], [])
        self.assertEqual(snapshot["controls"], [])
        self.assertEqual(snapshot["technical_categories"], categories)
        json.dumps(snapshot)

    def test_snapshot_listing_keeps_current_registry_and_run_tenant_scope(self):
        self.store.insert("runs", {
            "id": "run-a",
            "organization_id": "org-a",
            "framework_catalog": framework_catalog.catalog_snapshot(framework_ids=[], tests=[]),
        })
        self.store.insert("runs", {
            "id": "run-b",
            "organization_id": "org-b",
            "framework_catalog": framework_catalog.catalog_snapshot(framework_ids=[], tests=[]),
        })
        current = framework_catalog.list_catalog_snapshots(include_current=True, organization_id="org-a")
        self.assertEqual(current[0]["origin"], "current-registry")
        self.assertEqual(len(current[0]["frameworks"]), 11)
        self.assertEqual([row["run_id"] for row in current[1:]], ["run-a"])
        json.dumps(current)


if __name__ == "__main__":
    unittest.main()
