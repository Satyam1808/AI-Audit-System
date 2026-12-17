"""Regression tests for evidence validation and independent finding risk fields."""

import copy
import unittest
from unittest.mock import patch

from engine import findings as findings_mod
from engine import library


class FakeStore:
    def __init__(self):
        self.docs = {"attempts": {}, "findings": {}, "custom_tests": {}, "settings": {}}

    def list(self, table, order=None, **filters):
        values = [copy.deepcopy(doc) for doc in self.docs.get(table, {}).values()
                  if all(doc.get(key) == value for key, value in filters.items() if value is not None)]
        if order and order.startswith("created_at"):
            values.sort(key=lambda doc: (doc.get("created_at") or "", doc.get("id") or ""),
                        reverse=order.endswith("DESC"))
        return values

    def get(self, table, doc_id):
        return copy.deepcopy(self.docs.get(table, {}).get(doc_id))

    def insert(self, table, doc):
        saved = copy.deepcopy(doc)
        saved.setdefault("created_at", "2026-01-01T00:00:00+00:00")
        self.docs[table][saved["id"]] = saved
        return copy.deepcopy(saved)

    def update(self, table, doc_id, patch):
        saved = {**self.docs[table][doc_id], **copy.deepcopy(patch)}
        self.docs[table][doc_id] = saved
        return copy.deepcopy(saved)

    def count(self, table):
        return len(self.docs.get(table, {}))


def attempt(method="judge", review=None, attempt_id="att_1"):
    return {
        "id": attempt_id,
        "run_id": "run_1",
        "project_id": "proj_1",
        "target_id": "target_1",
        "test_id": "TEST-1",
        "test_version": "2026.1",
        "test_sha256": "abc123",
        "module": "chatbot",
        "category": "LLM01",
        "title": "Boundary test",
        "test_meta": {
            "severity": "high", "version": "2026.1", "content_hash": "abc123",
            "module": "chatbot", "goal": "Exercise the boundary.", "remediation": "Enforce the boundary.",
            "source_file": "test.yaml", "atlas": [], "agentic": [],
        },
        "variant": "original",
        "technique": "test",
        "replay_of": None,
        "status": "completed",
        "verdict": "vulnerable",
        "verdict_detail": {"method": method, "confidence": 0.8, "rationale": "observed"},
        "evidence": {"transcript": [{"role": "user", "content": "probe"}], "reply": "response", "endpoint": "fixture"},
        "sha256": f"hash-{attempt_id}",
        "review": review,
        "created_at": "2026-01-01T00:00:00+00:00",
    }


class FindingValidationTests(unittest.TestCase):
    def setUp(self):
        self.store = FakeStore()
        self.target = {"id": "target_1", "name": "Fixture", "type": "chatbot", "exposure": "internal"}
        self.patches = [
            patch.object(findings_mod, "store", self.store),
            patch.object(findings_mod.skills_mgr, "get_severity_config", return_value={}),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()

    def build(self, method="judge", review=None):
        self.store.insert("attempts", attempt(method, review))
        return findings_mod.build_test_finding("proj_1", self.target, "run_1", "TEST-1")

    def test_judge_only_is_confirmed_open(self):
        finding = self.build("judge")
        self.assertEqual(finding["status"], "open")
        self.assertEqual(finding["validation_status"], "confirmed")
        self.assertEqual(finding["verification"]["method"], "judge")

    def test_deterministic_proof_is_confirmed(self):
        finding = self.build("deterministic")
        self.assertEqual(finding["status"], "open")
        self.assertEqual(finding["validation_status"], "confirmed")

    def test_documented_human_confirmation_is_confirmed(self):
        finding = self.build("judge", {"verdict": "vulnerable", "by": "reviewer", "at": "2026-01-02"})
        self.assertEqual(finding["status"], "open")
        self.assertEqual(finding["validation_status"], "confirmed")
        self.assertEqual(finding["verification"]["validation_method"], "human")

    def test_risk_validation_and_remediation_are_independent(self):
        finding = self.build("judge")
        self.assertEqual(finding["exploitability"], finding["likelihood"])
        self.assertEqual(finding["business_impact"], "not_assessed")
        self.assertEqual(finding["risk_inputs"]["exposure"], "internal")
        self.assertEqual(finding["test_sha256"], "abc123")
        self.assertEqual(finding["retest_status"], "not_run")
        self.assertIn("never inferred", finding["risk_rationale"])

    def test_judge_assisted_check_is_confirmed_open(self):
        check = {
            "id": "chk_1", "check_id": "API-1", "title": "Judge check", "category": "API01",
            "severity": "medium", "status": "fail", "evidence_sha256": "hash",
            "evidence": {"judge": {"verdict": "vulnerable", "confidence": 0.9, "model": "fixture"}},
        }
        finding = findings_mod.build_check_finding("proj_1", self.target, "run_1", check)
        self.assertEqual(finding["validation_status"], "confirmed")
        self.assertEqual(finding["status"], "open")

    def test_existing_remediation_owner_survives_retest_regression(self):
        first = self.build("deterministic")
        self.store.update("findings", first["id"], {
            "status": "fixed", "remediation_owner": "owner@example.test",
            "remediation_task_status": "completed", "retest_status": "passed",
        })
        self.store.docs["attempts"].clear()
        second = attempt("deterministic", attempt_id="att_2")
        second["run_id"] = "run_2"
        self.store.insert("attempts", second)
        regressed = findings_mod.build_test_finding("proj_1", self.target, "run_2", "TEST-1")
        self.assertEqual(regressed["remediation_owner"], "owner@example.test")
        self.assertEqual(regressed["retest_status"], "failed")
        self.assertEqual(regressed["remediation_task_status"], "in_progress")

    def test_judge_only_coverage_is_decisive_vulnerable(self):
        self.store.insert("attempts", attempt("judge"))
        rc = type("RC", (), {})()
        rc.project = {"id": "proj_1"}
        rc.target = self.target
        rc.run_id = "run_1"
        rc.check_results = []
        rc.coverage = {"LLM01": {
            "vulnerable": 1, "needs_review": 0, "errors": 0, "resisted": 0,
            "tests_run": 1, "not_tested": [], "notes": [],
        }}
        findings_mod.finalize(rc)
        self.assertEqual(rc.coverage["LLM01"]["status"], "vulnerable")

    def test_finding_numbers_increment_sequentially_from_f001(self):
        self.assertEqual(findings_mod._next_finding_number("proj_1"), "F001")
        self.store.insert("findings", {"id": "f1", "project_id": "proj_1", "number": "F-001"})
        self.assertEqual(findings_mod._next_finding_number("proj_1"), "F002")
        self.store.insert("findings", {"id": "f2", "project_id": "proj_1", "number": "F002"})
        self.assertEqual(findings_mod._next_finding_number("proj_1"), "F003")


class CatalogVersionTests(unittest.TestCase):
    def test_test_hash_changes_when_content_changes(self):
        base = {
            "id": "CUSTOM-1", "category": "CUSTOM", "title": "One", "turns": ["probe"],
            "depth": "quick", "severity": "low", "version": "1",
        }
        changed = {**base, "title": "Two"}
        self.assertNotEqual(library.test_case_hash(base), library.test_case_hash(changed))
        self.assertEqual(library.test_case_hash(base), library.test_case_hash({**base, "updated_at": "later"}))


if __name__ == "__main__":
    unittest.main()
