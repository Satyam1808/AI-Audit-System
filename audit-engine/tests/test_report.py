"""Focused, I/O-free report coverage and assurance regressions."""

import asyncio
import copy
import json
import unittest
from unittest.mock import AsyncMock, patch

from engine import report


class MemoryStore:
    def __init__(self, documents):
        self.documents = copy.deepcopy(documents)

    def get(self, table, document_id):
        return copy.deepcopy(self.documents.get(table, {}).get(document_id))

    def list(self, table, order="created_at DESC", limit=0, **filters):
        rows = [
            copy.deepcopy(document)
            for document in self.documents.get(table, {}).values()
            if all(value is None or document.get(key) == value for key, value in filters.items())
        ]
        rows.sort(
            key=lambda document: (document.get("created_at") or "", document.get("id") or ""),
            reverse=order.endswith("DESC"),
        )
        return rows[:limit] if limit else rows


def discovery_snapshot():
    return {
        "schema_version": 1,
        "snapshot_id": "disc-approved",
        "started_at": "2026-12-14T00:00:00+00:00",
        "completed_at": "2026-12-14T00:00:01+00:00",
        "components": [{
            "id": "component-architecture",
            "name": "Approved application",
            "component_type": "application",
            "kind": "chatbot",
            "status": "confirmed",
            "reason": "Explicit approved configuration.",
            "limitations": [],
        }],
        "selected_modules": [{"module": "architecture"}],
        "skipped_modules": [{
            "module": "vector_db",
            "status": "skipped",
            "reason": "No qualifying vector database candidate.",
        }],
        "coverage": {
            "component_status_counts": {"confirmed": 1},
            "limitations": ["Selected does not mean executed or passed."],
        },
        "limitations": ["not_detected is not proof of component absence."],
    }


def framework_snapshot():
    return {
        "schema_version": 1,
        "snapshot_id": "fwcat-approved",
        "catalog_version": "catalog-test-1",
        "catalog_digest": "a" * 64,
        "frameworks": [{
            "id": "example@1",
            "framework_id": "example",
            "name": "Example Framework",
            "short_name": "EX",
            "version": "1",
        }],
        "controls": [{
            "id": "example:C1@1",
            "control_id": "C1",
            "framework_id": "example",
            "framework_version": "1",
            "name": "Recorded control",
        }],
        "test_mappings": [{
            "test_id": "TEST-1",
            "test_version": "1",
            "category": "CUSTOM",
            "category_name": "Custom category",
            "module": "architecture",
            "frameworks": {"example": ["C1"]},
            "mapping_details": [{
                "framework_id": "example",
                "control_id": "C1",
                "rationale": "Explicit fixture mapping.",
                "mapping_version": "mapping-test-1",
            }],
        }],
        "technical_categories": [{"id": "CUSTOM", "name": "Custom category"}],
    }


def completed_run():
    discovery = discovery_snapshot()
    return {
        "id": "run-clean",
        "project_id": "project-1",
        "target_id": "target-1",
        "target_name": "Fixture target",
        "target_type": "chatbot",
        "audit_mode": "grey-box",
        "status": "completed",
        "created_at": "2026-12-14T00:02:00+00:00",
        "started_at": "2026-12-14T00:01:00+00:00",
        "completed_at": "2026-12-14T00:02:00+00:00",
        "plan_id": "plan-1",
        "plan_sha256": "b" * 64,
        "options": {"depth": "standard", "categories": ["CUSTOM"], "frameworks": ["example"]},
        "selected_modules": ["architecture"],
        "test_definitions": [{
            "id": "TEST-1",
            "category": "CUSTOM",
            "category_name": "Custom category",
            "module": "architecture",
        }],
        "checks": [{
            "check_id": "CHECK-1",
            "category": "CUSTOM",
            "module": "architecture",
            "status": "pass",
        }],
        "coverage": {
            "CUSTOM": {
                "category": "CUSTOM",
                "tests_planned": 1,
                "tests_run": 1,
                "attempts": 1,
                "resisted": 1,
                "vulnerable": 0,
                "needs_review": 0,
                "errors": 0,
                "not_tested": [],
                "modules": ["architecture"],
            },
        },
        "discovery_snapshot": discovery,
        "inventory": {
            "discovery_assessments": {
                "coverage_complete": True,
                "modules": {
                    "architecture": {
                        # Matches the runner: the mapping key carries the name.
                        "execution": "completed",
                        "coverage_complete": True,
                        "checks": 1,
                    },
                },
                "deferred_modules": [],
                "limitations": [],
            },
        },
        "framework_catalog": framework_snapshot(),
        "summary": {"findings": 0, "attempts": 1},
    }


class ReportCoverageTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryStore({
            "projects": {"project-1": {
                "id": "project-1",
                "name": "Report fixture",
                "authorization": {},
                "roe": {},
            }},
            "targets": {"target-1": {
                "id": "target-1",
                "project_id": "project-1",
                "name": "Fixture target",
                "type": "chatbot",
            }},
            "runs": {},
            "findings": {},
        })
        self.patches = [
            patch.object(report, "store", self.store),
            patch.object(report.skills_mgr, "active_versions", return_value={}),
            patch.object(report.tools_mgr, "active_versions", return_value={}),
            patch.object(report.agents_mgr, "active_versions", return_value={}),
        ]
        for item in self.patches:
            item.start()
        self.addCleanup(self._stop_patches)

    def _stop_patches(self):
        for item in reversed(self.patches):
            item.stop()

    def add_run(self, run):
        self.store.documents["runs"][run["id"]] = copy.deepcopy(run)

    def collect(self, run, run_id=None):
        self.add_run(run)
        return report.collect("project-1", run_id or run["id"])

    def test_complete_snapshot_preserves_limited_no_gap_observed(self):
        data = self.collect(completed_run())

        self.assertEqual(data["assessment"]["status"], "complete")
        self.assertEqual(data["discovery_coverage"][0]["status"], "recorded")
        self.assertEqual(data["discovery_coverage"][0]["modules"][0]["status"], "recorded")
        self.assertEqual(data["catalog_coverage"][0]["status"], "recorded")
        control = next(iter(data["framework_coverage"].values()))["controls"][0]
        self.assertEqual(control["status"], "no_gap_observed")
        self.assertEqual(control["assurance"], "limited_no_gap_observed")
        self.assertNotEqual(control["assurance"], "certified")

    def test_gapped_run_exposes_module_and_component_gaps_in_every_export(self):
        run = completed_run()
        run["id"] = "run-gapped"
        run["status"] = "completed_with_gaps"
        run["discovery_snapshot"]["selected_modules"].append({"module": "vector_db"})
        run["discovery_snapshot"]["components"].append({
            "id": "component-unknown",
            "component_type": "data_pipeline",
            "status": "unable_to_assess",
            "reason": "Metadata collector was unavailable.",
            "limitations": ["No absence assurance."],
        })
        run["discovery_snapshot"]["coverage"]["component_status_counts"] = {
            "confirmed": 1,
            "unable_to_assess": 1,
        }
        run["inventory"]["discovery_assessments"]["coverage_complete"] = False
        run["inventory"]["discovery_assessments"]["modules"]["vector_db"] = {
            "execution": "not_tested",
            "coverage_complete": False,
            "reason": "Approved vector fixture unavailable.",
        }

        data = self.collect(run)
        modules = {row["module"]: row for row in data["discovery_coverage"][0]["modules"]}
        self.assertEqual(data["assessment"]["status"], "completed_with_gaps")
        self.assertEqual(data["coverage"]["CUSTOM"]["status"], "resisted")
        self.assertFalse(data["coverage"]["CUSTOM"]["partial"])
        self.assertEqual(modules["architecture"]["status"], "recorded")
        self.assertEqual(modules["vector_db"]["status"], "not_tested")
        self.assertEqual(data["assessment"]["components_unable_to_assess"], 1)
        self.assertEqual(report.posture(data), "Incomplete coverage")
        control = next(iter(data["framework_coverage"].values()))["controls"][0]
        self.assertEqual(control["status"], "no_gap_observed")

        html = report.render_html(data)
        markdown = report.render_markdown(data)
        structured = report.render_json(data)
        for content in (html, markdown):
            self.assertIn("Approved vector fixture unavailable.", content)
            self.assertIn("fwcat-approved", content)
            self.assertIn("unable_to_assess", content)
            self.assertIn("completed with gaps", content.lower())
            self.assertNotIn("uncertain", content.lower())
            self.assertNotIn("human review", content.lower())
        self.assertIn("Completed", html)
        self.assertEqual(structured["assessment"]["status"], "completed_with_gaps")
        self.assertEqual(structured["runs"][0]["framework_catalog"], run["framework_catalog"])
        self.assertEqual(structured["runs"][0]["discovery_snapshot"], run["discovery_snapshot"])
        self.assertEqual(structured["runs"][0]["plan_id"], "plan-1")
        sarif = report.render_sarif(data)
        self.assertEqual(sarif["runs"][0]["properties"]["assessment"]["status"], "completed_with_gaps")
        self.assertTrue(any(
            module["module"] == "vector_db" and module["status"] == "not_tested"
            for module in sarif["runs"][0]["properties"]["discoveryCoverage"][0]["modules"]
        ))
        json.dumps(structured)
        json.dumps(sarif)

    def test_missing_snapshots_are_unavailable_not_empty_assurance(self):
        run = completed_run()
        run["id"] = "run-legacy"
        legacy_discovery = run.pop("discovery_snapshot")
        run.pop("framework_catalog")
        # A legacy inventory record is useful evidence, but is not the approved
        # immutable snapshot and must not make snapshot coverage look present.
        run["inventory"] = {"discovery": legacy_discovery}
        run["options"]["discovery_snapshot"] = legacy_discovery
        run["options"]["framework_catalog"] = framework_snapshot()

        legacy_snapshot = framework_snapshot()
        with patch.object(report.framework_catalog, "catalog_snapshot", return_value=legacy_snapshot) as resolve:
            data = self.collect(run)
        resolve.assert_called_once_with(framework_ids=["example"])

        self.assertEqual(data["assessment"]["status"], "completed_with_gaps")
        self.assertEqual(data["discovery_coverage"][0]["status"], "unavailable")
        self.assertEqual(data["catalog_coverage"][0]["status"], "unavailable")
        self.assertEqual(data["discovery_coverage"][0]["components"], [])
        self.assertTrue(any(
            gap["type"] == "framework_catalog_unavailable"
            for gap in data["catalog_coverage"][0]["gaps"]
        ))
        self.assertEqual(
            next(iter(data["framework_coverage"].values()))["controls"][0]["status"],
            "no_gap_observed",
        )
        html = report.render_html(data)
        self.assertIn("Discovery snapshot unavailable", html)
        self.assertIn("no immutable framework catalog snapshot was preserved", html)
        self.assertIn("completed with gaps", html.lower())

    def test_unmapped_selected_control_is_a_gap_not_clean_assurance(self):
        run = completed_run()
        run["id"] = "run-partial-framework"
        run["framework_catalog"]["controls"].append({
            "id": "example:C2@1",
            "control_id": "C2",
            "framework_id": "example",
            "framework_version": "1",
            "name": "Unmapped control",
        })
        run["framework_catalog"]["test_mappings"].append({
            "test_id": "TEST-OTHER",
            "category": "OTHER",
            "frameworks": {"other": ["C2"]},
            "mapping_details": [],
        })

        data = self.collect(run)
        catalog = data["catalog_coverage"][0]
        self.assertEqual(catalog["controls_total"], 2)
        self.assertEqual(catalog["test_mappings_total"], 1)
        self.assertEqual(catalog["status"], "recorded")
        self.assertTrue(any(
            gap["type"] == "framework_test_mappings_unavailable" and gap.get("controls") == ["C2"]
            for gap in catalog["gaps"]
        ))
        self.assertEqual(data["assessment"]["status"], "completed_with_gaps")
        controls = {row["id"]: row for row in next(iter(data["framework_coverage"].values()))["controls"]}
        self.assertEqual(controls["C1"]["status"], "no_gap_observed")
        self.assertEqual(controls["C2"]["status"], "not_tested")

    def test_snapshot_deselection_survives_incomplete_assessment_projection(self):
        run = completed_run()
        run["id"] = "run-deselected"
        run["discovery_snapshot"]["skipped_modules"].append({
            "module": "vector_db",
            "status": "deselected",
            "reason": "The operator explicitly deselected this discovered module.",
        })
        # Deliberately omit assessment.deselected_modules: the approved snapshot
        # must still prevent this legacy/incomplete projection looking clean.

        data = self.collect(run)
        modules = {row["module"]: row for row in data["discovery_coverage"][0]["modules"]}
        self.assertEqual(modules["vector_db"]["status"], "not_tested")
        self.assertFalse(modules["vector_db"]["selected_or_planned"])
        self.assertEqual(data["assessment"]["status"], "completed_with_gaps")
        self.assertIn("explicitly deselected", report.render_html(data))
        self.assertIn("explicitly deselected", report.render_markdown(data))

    def test_ai_summary_receives_gap_and_snapshot_facts_without_live_writer(self):
        run = completed_run()
        run["id"] = "run-ai-gapped"
        run["status"] = "completed_with_gaps"
        data = self.collect(run)
        ask = AsyncMock(return_value=("Draft summary", None))
        with patch.object(report.roles, "is_configured", return_value=True), \
                patch.object(report.roles, "ask", new=ask):
            self.assertEqual(asyncio.run(report.ai_summary(data)), "Draft summary")

        facts = json.loads(ask.await_args.args[2])
        self.assertEqual(facts["assessment"]["status"], "completed_with_gaps")
        self.assertEqual(facts["posture"], "Incomplete coverage")
        self.assertEqual(facts["discovery_coverage"][0]["status"], "recorded")
        self.assertEqual(facts["catalog_coverage"][0]["snapshot_id"], "fwcat-approved")
        self.assertIn("Never describe incomplete", ask.await_args.args[1])

    def test_latest_project_run_does_not_hide_newer_gapped_run(self):
        older = completed_run()
        older["id"] = "run-older"
        older["created_at"] = "2026-12-13T00:00:00+00:00"
        newer = completed_run()
        newer["id"] = "run-newer-gapped"
        newer["status"] = "completed_with_gaps"
        newer["created_at"] = "2026-12-14T00:00:00+00:00"
        self.add_run(older)
        self.add_run(newer)

        data = report.collect("project-1")
        self.assertEqual([run["id"] for run in data["runs"]], ["run-newer-gapped"])
        self.assertEqual(data["assessment"]["status"], "completed_with_gaps")


if __name__ == "__main__":
    unittest.main()
