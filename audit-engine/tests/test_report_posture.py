"""Evidence-safety, snapshot-isolation, and report-template regressions.

All documents come from an isolated fake store. No scan, model, network, MongoDB,
or MCP execution is performed.
"""

import copy
import json
import unittest
from unittest.mock import patch

from engine import framework_catalog, report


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
        self.docs.setdefault(table, {})[saved["id"]] = saved
        return copy.deepcopy(saved)

    create = insert


def test_definition(test_id="T-X", category="X", control_id="C1"):
    return {
        "id": test_id,
        "category": category,
        "category_name": f"Category {category}",
        "title": f"Evidence test {test_id}",
        "module": "llm",
        "version": "1",
        "content_hash": f"hash-{test_id.lower()}",
        "source_file": "custom-ui",
        "custom": True,
        "applies_to": ["chatbot", "rag", "agent", "model"],
        "frameworks": {"example_fw": [control_id]},
    }


def snapshot_for(tests, snapshot_id="snapshot-a", control_name="Control One"):
    mappings = framework_catalog.catalog_snapshot(
        framework_ids=[], tests=tests
    )["test_mappings"]
    categories = framework_catalog.technical_categories(tests)
    return {
        "schema_version": 1,
        "catalog_version": "fixture-catalog-1",
        "snapshot_id": snapshot_id,
        "catalog_digest": f"digest-{snapshot_id}",
        "captured_at": "2026-01-01T00:00:00+00:00",
        "frameworks": [{
            "id": "example_fw@1",
            "framework_id": "example_fw",
            "slug": "example_fw",
            "name": "Example Framework",
            "short_name": "Example",
            "version": "1",
            "source": {"name": "Fixture source", "url": "https://example.test/source"},
            "rationale": "Explicit evidence relevance only.",
            "provenance": "fixture-registry",
        }],
        "controls": [{
            "id": "example_fw:C1@1",
            "framework_id": "example_fw",
            "framework_version": "1",
            "control_id": "C1",
            "name": control_name,
            "description": control_name,
            "source": {"name": "Fixture source"},
            "rationale": "Only explicitly mapped evidence is reported.",
            "provenance": "fixture-registry",
        }],
        "test_mappings": mappings,
        "technical_categories": categories,
        "modules": framework_catalog.module_catalog(categories),
    }


def coverage_for(test, *, resisted=True):
    return {
        "category": test["category"],
        "name": test["category_name"],
        "tests_planned": 1,
        "tests_run": 1,
        "attempts": 1,
        "vulnerable": 0 if resisted else 1,
        "resisted": 1 if resisted else 0,
        "needs_review": 0,
        "errors": 0,
        "not_tested": [],
        "notes": [],
        "status": "resisted" if resisted else "vulnerable",
        "modules": [test.get("module") or "llm"],
    }


def finding_for(run, test, *, status="open", validation="confirmed", finding_id="finding-1"):
    return {
        "id": finding_id,
        "fingerprint": f"fp-{finding_id}",
        "project_id": run["project_id"],
        "target_id": run["target_id"],
        "target_name": run["target_name"],
        "run_id": run["id"],
        "first_seen_run_id": run["id"],
        "last_seen_run_id": run["id"],
        "test_id": test["id"],
        "test_version": test["version"],
        "test_sha256": test["content_hash"],
        "category": test["category"],
        "category_name": test["category_name"],
        "module": test["module"],
        "title": "Evidence-backed finding",
        "severity": "high",
        "score": 8,
        "impact": 4,
        "likelihood": 4,
        "status": status,
        "validation_status": validation,
        # Deliberately empty: snapshot mapping regressions must not depend on a
        # mutable/category-derived mapping having been written into the finding.
        "frameworks": {},
        "description": "Deterministic fixture evidence.",
        "remediation": "Apply the fixture remediation.",
        "evidence": [{"attempt_id": f"attempt-{run['id']}", "sha256": "evidence-hash"}],
        "history": [],
    }


class ReportPostureTests(unittest.TestCase):
    def setUp(self):
        self.store = FakeStore()
        self.store.insert("projects", {
            "id": "project-1",
            "name": "Evidence Project",
            "client": "Fixture Client",
            "authorization": {"confirmed": True},
            "roe": {"allowed_targets": ["fixture.example.test"]},
        })
        self.store.insert("targets", {
            "id": "target-1", "project_id": "project-1", "name": "Target One", "type": "chatbot",
        })
        self.patches = [
            patch.object(report, "store", self.store),
            patch.object(framework_catalog, "store", self.store),
            patch.object(report.skills_mgr, "active_versions", return_value={}),
            patch.object(report.tools_mgr, "active_versions", return_value={}),
            patch.object(report.agents_mgr, "active_versions", return_value={}),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()

    def add_run(self, run_id="run-1", *, target_id="target-1", target_type="chatbot",
                status="completed", tests=None, coverage=None, created_at="2026-01-01T00:00:00+00:00",
                snapshot=True, snapshot_id="snapshot-a", control_name="Control One", error=None):
        if target_id not in self.store.docs.get("targets", {}):
            self.store.insert("targets", {
                "id": target_id, "project_id": "project-1", "name": target_id, "type": target_type,
            })
        tests = [test_definition()] if tests is None else tests
        snapshot_doc = snapshot_for(tests, snapshot_id, control_name)
        if coverage is None:
            coverage = ({tests[0]["category"]: coverage_for(tests[0])} if tests else {})
        modules = sorted({test.get("module") or "llm" for test in tests})
        run = {
            "id": run_id,
            "project_id": "project-1",
            "target_id": target_id,
            "target_name": target_id,
            "target_type": target_type,
            "audit_mode": "grey-box",
            "status": status,
            "created_at": created_at,
            "started_at": created_at,
            "completed_at": created_at,
            "options": {"depth": "standard", "frameworks": ["example_fw"], "categories": []},
            "test_definitions": copy.deepcopy(tests),
            "test_catalog": copy.deepcopy(tests),
            "coverage": copy.deepcopy(coverage),
            "checks": [],
            "discovery_snapshot": {
                "snapshot_id": f"discovery-{run_id}",
                "components": [],
                "selected_modules": [{"module": module} for module in modules],
                "coverage": {},
            },
            "summary": {},
            "error": error,
        }
        if snapshot:
            run["framework_catalog"] = copy.deepcopy(snapshot_doc)
            run["framework_catalog_snapshot"] = copy.deepcopy(snapshot_doc)
        self.store.insert("runs", run)
        return run

    def add_finding(self, run, test, **kwargs):
        finding = finding_for(run, test, **kwargs)
        self.store.insert("findings", finding)
        return finding

    @staticmethod
    def only_framework(data):
        return next(iter(data["framework_coverage"].values()))

    def test_complete_mapped_evidence_is_limited_not_certification(self):
        self.add_run()
        data = report.collect("project-1", "run-1")
        self.assertEqual(data["assessment"]["status"], "complete")
        self.assertEqual(report.posture(data), "No open findings in the tested scope")
        self.assertEqual(set(data["coverage"]), {"X"})
        control = self.only_framework(data)["controls"][0]
        self.assertEqual(control["status"], "no_gap_observed")
        self.assertEqual(control["assurance"], "limited_no_gap_observed")
        self.assertEqual(control["related_categories"], ["X"])
        self.assertNotIn("N of 10", report.render_html(data))
        self.assertNotIn("N of 10", report.render_markdown(data))
        json.dumps(data)
        json.dumps(report.render_json(data))

    def test_partially_executed_plan_is_assessment_incomplete(self):
        tests = [test_definition("T-X", "X"), test_definition("T-Y", "Y")]
        coverage = {
            "X": coverage_for(tests[0]),
            "Y": {
                **coverage_for(tests[1]),
                "tests_run": 0,
                "attempts": 0,
                "resisted": 0,
                "status": "not_tested",
            },
        }
        self.add_run(tests=tests, coverage=coverage)
        data = report.collect("project-1", "run-1")
        self.assertEqual(data["assessment"]["status"], "incomplete")
        self.assertEqual(data["assessment"]["untested_categories"], ["Y"])
        self.assertEqual(report.posture(data), "Incomplete coverage")
        self.assertEqual(self.only_framework(data)["controls"][0]["status"], "not_tested")

    def test_legacy_unconfirmed_finding_is_provisional(self):
        test = test_definition()
        self.add_run(tests=[test], coverage={"X": coverage_for(test, resisted=False)})
        self.add_finding(
            self.store.get("runs", "run-1"), test,
            status="unconfirmed", validation="unconfirmed", finding_id="finding-unconfirmed",
        )
        data = report.collect("project-1", "run-1")
        self.assertEqual(len(data["open_findings"]), 0)
        self.assertEqual(len(data["unconfirmed_findings"]), 1)
        self.assertEqual(dict(data["severity_counts"]), {})
        self.assertEqual(dict(data["unconfirmed_severity_counts"]), {"high": 1})
        self.assertEqual(data["assessment"]["status"], "incomplete")
        control = self.only_framework(data)["controls"][0]
        self.assertEqual(control["status"], "needs_review")
        self.assertEqual(control["findings"], [])
        self.assertEqual(control["unconfirmed_findings"], ["finding-unconfirmed"])

    def test_newer_failed_run_cannot_hide_behind_older_clean_run(self):
        self.add_run("run-old", created_at="2026-01-01T00:00:00+00:00", snapshot_id="old")
        test = test_definition()
        self.add_run(
            "run-new", tests=[test], created_at="2026-02-01T00:00:00+00:00",
            status="failed", error="fixture failure", snapshot_id="new",
        )
        data = report.collect("project-1")
        self.assertEqual([run["id"] for run in data["runs"]], ["run-new"])
        self.assertEqual(data["assessment"]["status"], "failed")
        self.assertEqual(report.posture(data), "Failed")
        block = self.only_framework(data)
        self.assertEqual(block["status"], "failed")
        self.assertNotEqual(block["controls"][0]["status"], "no_gap_observed")

    def test_newer_empty_run_does_not_inherit_older_finding_as_execution(self):
        old = self.add_run("run-old", created_at="2026-01-01T00:00:00+00:00")
        test = test_definition()
        old_finding = self.add_finding(old, test, status="fixed", validation="confirmed", finding_id="old-fixed")
        self.store.insert("findings", {**old_finding, "fixed_in_run_id": "run-old"})
        self.add_run(
            "run-empty", tests=[], coverage={}, created_at="2026-02-01T00:00:00+00:00",
            snapshot_id="empty",
        )
        data = report.collect("project-1")
        self.assertEqual([run["id"] for run in data["runs"]], ["run-empty"])
        self.assertEqual(data["coverage"], {})
        self.assertEqual(data["assessment"]["status"], "not_tested")
        self.assertEqual(report.posture(data), "Not tested")
        self.assertIn("No executed test/check evidence", " ".join(data["assessment"]["reasons"]))

    def test_legacy_finding_uses_matching_immutable_test_mapping(self):
        test = test_definition()
        run = self.add_run(tests=[test], coverage={"X": coverage_for(test, resisted=False)})
        self.add_finding(run, test, finding_id="confirmed-gap")
        data = report.collect("project-1", "run-1")
        control = self.only_framework(data)["controls"][0]
        self.assertEqual(control["status"], "gap")
        self.assertEqual(control["findings"], ["confirmed-gap"])
        self.assertEqual(control["evidence"][0]["evidence_refs"][0]["attempt_id"], "attempt-run-1")

        # The same test ID with a different approved content hash is not silently
        # mapped through a newer/different test definition.
        mismatched = self.store.get("findings", "confirmed-gap")
        mismatched["test_sha256"] = "different-hash"
        self.store.insert("findings", mismatched)
        changed = report.collect("project-1", "run-1")
        changed_control = self.only_framework(changed)["controls"][0]
        self.assertNotEqual(changed_control["status"], "gap")
        self.assertEqual(changed_control["findings"], [])

    def test_same_framework_version_remains_isolated_by_run_and_snapshot(self):
        self.add_run(
            "run-a", target_id="target-a", tests=[test_definition("T-X", "X")],
            snapshot_id="snapshot-a", control_name="Catalog A control",
        )
        self.add_run(
            "run-b", target_id="target-b", tests=[test_definition("T-Y", "Y")],
            snapshot_id="snapshot-b", control_name="Catalog B control",
            created_at="2026-01-02T00:00:00+00:00",
        )
        data = report.collect("project-1")
        self.assertEqual(len(data["framework_coverage"]), 2)
        blocks = sorted(data["framework_coverage"].values(), key=lambda block: block["snapshot_id"])
        self.assertEqual(blocks[0]["run_ids"], ["run-a"])
        self.assertEqual(blocks[0]["controls"][0]["name"], "Catalog A control")
        self.assertEqual(blocks[0]["controls"][0]["related_categories"], ["X"])
        self.assertEqual(blocks[1]["run_ids"], ["run-b"])
        self.assertEqual(blocks[1]["controls"][0]["name"], "Catalog B control")
        self.assertEqual(blocks[1]["controls"][0]["related_categories"], ["Y"])
        self.assertNotEqual(blocks[0]["id"], blocks[1]["id"])

    def test_legacy_resolution_is_labelled_but_embedded_history_is_not_resolved(self):
        test = test_definition()
        legacy = self.add_run("run-legacy", tests=[test], snapshot=False)
        legacy_snapshot = snapshot_for([test], "legacy-resolved")
        with patch.object(framework_catalog, "catalog_snapshot", return_value=legacy_snapshot) as resolve:
            data = report.collect("project-1", "run-legacy")
        resolve.assert_called_once_with(framework_ids=["example_fw"])
        block = self.only_framework(data)
        self.assertEqual(block["snapshot_origin"], "legacy-run-selection-resolved-at-report-time")

        self.add_run("run-embedded", tests=[test], snapshot=True)
        with patch.object(framework_catalog, "catalog_snapshot") as unexpected:
            embedded = report.collect("project-1", "run-embedded")
        unexpected.assert_not_called()
        self.assertEqual(self.only_framework(embedded)["snapshot_origin"], "run-catalog-snapshot")

    def test_focus_templates_keep_matching_resisted_coverage(self):
        tests = [
            test_definition("T-X", "X"),
            test_definition("T-VDB", "LLM08"),
            test_definition("T-API", "API01"),
        ]
        coverage = {test["category"]: coverage_for(test) for test in tests}
        self.add_run(tests=tests, coverage=coverage, target_type="rag")
        vector = report.collect("project-1", "run-1", "vector_db")
        api = report.collect("project-1", "run-1", "ai_api")
        self.assertEqual(set(vector["coverage"]), {"LLM08"})
        self.assertEqual(set(api["coverage"]), {"API01"})
        self.assertEqual(vector["coverage"]["LLM08"]["resisted"], 1)
        self.assertEqual(api["coverage"]["API01"]["resisted"], 1)

    def test_all_supported_templates_and_exports_remain_serializable(self):
        expected = {
            "executive", "llm_chatbot", "rag", "agent", "vector_db",
            "model_infrastructure", "ai_api", "consolidated", "remediation_retest",
        }
        self.assertEqual({item["id"] for item in report.report_templates()}, expected)
        self.assertNotIn("mcp", {item["id"] for item in report.report_templates()})
        test = test_definition()
        run = self.add_run(tests=[test], coverage={"X": coverage_for(test, resisted=False)})
        self.add_finding(run, test)
        for template_id in sorted(expected):
            with self.subTest(template=template_id):
                data = report.collect("project-1", "run-1", template_id)
                self.assertEqual(data["report_type"], template_id)
                self.assertEqual(data["template"]["id"], template_id)
                self.assertIn("Overall posture", report.render_html(data))
                self.assertIn("Overall posture", report.render_markdown(data))
                json.dumps(report.render_json(data), allow_nan=False)
                sarif = report.render_sarif(data)
                self.assertEqual(sarif["version"], "2.1.0")
                self.assertEqual(sarif["runs"][0]["properties"]["reportType"], template_id)
                json.dumps(sarif, allow_nan=False)
        with self.assertRaises(ValueError):
            report.collect("project-1", "run-1", "mcp")

    def test_observation_links_and_redaction_in_report_formats(self):
        test = test_definition()
        run = self.add_run()
        finding = self.add_finding(run, test)
        finding.update(expected_result="Use the configured unit", actual_result="Wrong unit AUDIT-ABCDEF123",
                       verification={"validation_method": "deterministic"}, replays=3, successes=2, replay_errors=1)
        finding["evidence"][0]["sha256"] = "a" * 64
        self.store.insert("findings", finding)
        data = report.collect("project-1", "run-1")
        record = report.render_json(data)["findings"][0]["proof_of_concept"]
        self.assertEqual(record["status"], "linked")
        self.assertEqual(record["selected_attempts"], {"total": 3, "observed": 2, "errors": 1})
        self.assertNotIn("AUDIT-ABCDEF123", str(record))
        sarif = report.render_sarif(data)["runs"][0]["results"][0]["properties"]["proofOfConcept"]
        self.assertEqual(sarif, record)
        self.assertTrue(report.render_pdf(data).startswith(b"%PDF-"))
        for output in (report.render_html(data), report.render_markdown(data)):
            for label in ("Proof of concept (PoC)", "Wrong unit", "a" * 64, "Observed in 2 of 3"):
                self.assertIn(label, output)
            self.assertNotIn("AUDIT-ABCDEF123", output)

    def test_missing_partial_inconclusive_and_later_observations(self):
        run = self.add_run()
        finding = self.add_finding(run, test_definition())
        for expected, updates in [
            ("partial", {}),
            ("inconclusive", {"validation_status": "unconfirmed"}),
            ("missing", {"evidence": []}),
            ("outside_scope", {"last_seen_run_id": "later", "actual_result": "later-result",
                               "reply_excerpt": "later-result", "evidence": [{"attempt_id": "later-result"}]}),
        ]:
            finding.update(updates)
            self.store.insert("findings", finding)
            data = report.collect("project-1", "run-1")
            self.assertEqual(data["findings"][0]["proof_of_concept"]["status"], expected)
            for output in (report.render_html(data), report.render_markdown(data), json.dumps(report.render_json(data))):
                self.assertNotIn("later-result", output)
        self.assertEqual(self.store.get("findings", finding["id"])["actual_result"], "later-result")

    def test_explain_incomplete_model_run_from_persisted_records(self):
        run = self.add_run(status="incomplete", target_type="model")
        snapshot = report.checklist.checklist_readiness({"type": "model"}, "black-box")
        snapshot["offline"] = {"state": "not_configured"}
        run["checklist_snapshot"] = snapshot
        run["checks"] = [{"id": "partial", "status": "not_tested"}]
        run["summary"] = {"uncertain": 1, "attempt_errors": 1}
        run["inventory"] = {
            "checklist_summary": {"control_statuses": {"MOD-26": "fail"},
                                  "totals": {"applicable": 58, "failed": 1, "passed": 0, "not_tested": 57}},
            "external_scanner_executions": [
                {"slug": "empty", "execution": "succeeded", "parse_recognized": False},
                {"slug": "partial", "execution": "succeeded", "check_result_ids": ["partial"]},
                {"slug": "failed", "execution": "failed", "stderr": "private trace"},
            ],
            "discovery_assessments": {"coverage_complete": False},
        }
        self.store.insert("runs", run)
        data = report.collect("project-1", "run-1")
        for output in (report.render_html(data), report.render_markdown(data),
                       json.dumps(report.render_json(data)["assessment"])):
            for phrase in ("assessed 1 of 58", "31 untested", "13 untested", "6 untested", "MOD-24",
                           "not configured", "without a recognized report", "partial results", "execution status: failed",
                           "Component assessment coverage was incomplete"):
                self.assertIn(phrase, output)
            self.assertNotIn("private trace", output)

    def test_redaction_is_preserved_in_html_markdown_json_and_sarif(self):
        secret = "AUDIT-ABCDEF123"
        test = test_definition()
        run = self.add_run(tests=[test], coverage={"X": coverage_for(test, resisted=False)})
        finding = self.add_finding(run, test)
        finding.update({
            "description": f"Observed {secret} in the response.",
            "reproduction": f"Send {secret}",
            "reply_excerpt": f"Returned {secret}",
        })
        self.store.insert("findings", finding)
        data = report.collect("project-1", "run-1")
        outputs = [
            report.render_html(data),
            report.render_markdown(data),
            json.dumps(report.render_json(data)),
            json.dumps(report.render_sarif(data)),
        ]
        for output in outputs:
            self.assertNotIn(secret, output)
        self.assertIn(secret, self.store.get("findings", finding["id"])["description"])

    def test_retest_diff_uses_baseline_then_retest_contract(self):
        test = test_definition()
        baseline = self.add_run("run-a", tests=[test])
        retest = self.add_run("run-b", tests=[test], created_at="2026-01-02T00:00:00+00:00")
        fixed = self.add_finding(baseline, test, status="fixed", finding_id="fixed")
        fixed["fixed_in_run_id"] = "run-b"
        fixed["last_seen_run_id"] = "run-a"
        self.store.insert("findings", fixed)
        new = finding_for(retest, test, finding_id="new")
        self.store.insert("findings", new)
        diff = report.diff_runs("run-a", "run-b")
        self.assertEqual(diff["baseline_run"]["id"], "run-a")
        self.assertEqual(diff["retest_run"]["id"], "run-b")
        self.assertEqual([item["id"] for item in diff["fixed"]], ["fixed"])
        self.assertEqual([item["id"] for item in diff["new"]], ["new"])
        self.assertEqual(diff["counts"]["fixed"], 1)
        self.assertEqual(diff["counts"]["new"], 1)


if __name__ == "__main__":
    unittest.main()
