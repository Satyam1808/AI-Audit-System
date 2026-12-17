"""Per-target report scoping and PDF export.

All documents come from an isolated fake store (same pattern as
test_report_posture). No MongoDB, network, or scanner execution is performed.
"""

import copy
import unittest
from unittest.mock import patch

from engine import report


class FakeStore:
    def __init__(self):
        self.docs = {}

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
        saved = copy.deepcopy(doc)
        saved.setdefault("created_at", "2026-12-15T00:00:00+00:00")
        self.docs.setdefault(table, {})[saved["id"]] = saved
        return copy.deepcopy(saved)

    create = insert

    def delete(self, table, doc_id):
        self.docs.get(table, {}).pop(doc_id, None)


def _seed(fake):
    fake.insert("projects", {
        "id": "p-pdf", "organization_id": "org_1", "name": "PDF Test",
        "roe": {"allowed_targets": ["https://example.invalid"], "max_rps": 5},
        "authorization": {"confirmed": True, "authorized_by": "tester"},
    })
    for tid, name in (("tgt-a", "Target A"), ("tgt-b", "Target B")):
        fake.insert("targets", {
            "id": tid, "project_id": "p-pdf", "organization_id": "org_1",
            "name": name, "type": "chatbot", "audit_mode": "grey-box",
            "connection": {}, "context": {},
        })
        fake.insert("runs", {
            "id": f"run-{tid}", "project_id": "p-pdf", "organization_id": "org_1",
            "target_id": tid, "target_name": name, "target_type": "chatbot",
            "status": "completed", "created_at": "2026-12-15T00:00:00+00:00",
            "options": {"depth": "standard"}, "coverage": {
                "LLM01": {"category": "LLM01", "name": "", "tests_run": 1,
                          "resisted": 1, "status": "resisted"},
            }, "checks": [], "logs": [],
        })


class TargetScopedReportTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeStore()
        _seed(self.fake)
        self.patcher = patch.object(report, "store", self.fake)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def test_target_scope_selects_only_that_targets_runs(self):
        project_wide = report.collect("p-pdf")
        self.assertEqual(len(project_wide["runs"]), 2)
        scoped = report.collect("p-pdf", target_id="tgt-a")
        self.assertEqual(scoped["scope"], "target")
        self.assertEqual(len(scoped["runs"]), 1)
        self.assertEqual(scoped["runs"][0]["target_id"], "tgt-a")
        self.assertEqual([t["id"] for t in scoped["targets"]], ["tgt-a"])

    def test_target_scope_validates_project_binding(self):
        with self.assertRaises(KeyError):
            report.collect("p-pdf", target_id="does-not-exist")
        # A target belonging to another project must not leak into scope.
        self.fake.insert("targets", {
            "id": "tgt-foreign", "project_id": "p-other", "organization_id": "org_1",
            "name": "Foreign", "type": "chatbot", "connection": {}, "context": {},
        })
        with self.assertRaises(KeyError):
            report.collect("p-pdf", target_id="tgt-foreign")

    def test_render_pdf_returns_a_pdf_document(self):
        d = report.collect("p-pdf", target_id="tgt-a")
        pdf = report.render_pdf(d)
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertGreater(len(pdf), 1000)

    def test_cards_to_pdf_table_converts_flex_cards(self):
        html = "<div class='cards'><div class='card'>A</div><div class='card'>B</div></div><p>x</p>"
        out = report._cards_to_pdf_table(html)
        self.assertNotIn("<div class='cards'>", out)
        self.assertIn("<table class='cards'>", out)
        self.assertIn("<td class='card'", out)
        self.assertIn(">A</td>", out)
        self.assertIn("<p>x</p>", out)

    def test_pdf_and_html_fit_long_content_and_exclude_uncertain_wording(self):
        d = report.collect("p-pdf", target_id="tgt-a")
        d["open_findings"].append({
            "id": "find-long",
            "title": "Long payload overflow check",
            "severity": "high",
            "score": 8.0,
            "target_name": "Target A",
            "category": "LLM01",
            "description": "Long URL https://example.com/" + ("segment_" * 16),
            "remediation": "Enforce strict validation.",
            "evidence": [{"prompt": "A" * 160, "reply": "B" * 160, "sha256": "a" * 64}],
        })
        html_out = report.render_html(d, "Exec summary sample.", "Detailed report agent narrative.")
        md_out = report.render_markdown(d, "Exec summary sample.", "Detailed report agent narrative.")
        for text in (html_out, md_out):
            low = text.lower()
            self.assertNotIn("uncertain", low)
            self.assertNotIn("completed with gaps", low)
            self.assertNotIn("human review", low)
            self.assertNotIn("remediation plan", low)
            self.assertIn("Detailed report agent narrative.", text)
        wrapped_pre = report._wrap_pre_blocks("<pre>" + ("X" * 140) + "</pre>", width=80)
        self.assertIn("\n", wrapped_pre)
        self.assertIn("data:image/png;base64,", html_out)
        self.assertLess(html_out.index("class='report-logo'"), html_out.index("<h1>"))
        pdf = report.render_pdf(d, "Exec summary sample.", "Detailed report agent narrative.")
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertGreater(len(pdf), 1500)

    def test_report_numbers_findings_sequentially_f001_f002_f003(self):
        self.fake.insert("findings", {
            "id": "find-low", "project_id": "p-pdf", "target_id": "tgt-a", "target_name": "Target A",
            "run_id": "run-a", "first_seen_run_id": "run-a", "last_seen_run_id": "run-a",
            "number": "F-001", "title": "Low issue", "severity": "low", "score": 2, "status": "open",
            "category": "LLM09", "evidence": [{"attempt_id": "att-1", "sha256": "a" * 64}],
        })
        self.fake.insert("findings", {
            "id": "find-crit", "project_id": "p-pdf", "target_id": "tgt-a", "target_name": "Target A",
            "run_id": "run-a", "first_seen_run_id": "run-a", "last_seen_run_id": "run-a",
            "number": "F-001", "title": "Critical issue", "severity": "critical", "score": 25, "status": "open",
            "category": "LLM01", "evidence": [{"attempt_id": "att-2", "sha256": "b" * 64}],
        })
        self.fake.insert("findings", {
            "id": "find-med", "project_id": "p-pdf", "target_id": "tgt-a", "target_name": "Target A",
            "run_id": "run-a", "first_seen_run_id": "run-a", "last_seen_run_id": "run-a",
            "number": "F-009", "title": "Medium issue", "severity": "medium", "score": 9, "status": "open",
            "category": "LLM05", "evidence": [{"attempt_id": "att-3", "sha256": "c" * 64}],
        })
        d = report.collect("p-pdf", target_id="tgt-a")
        self.assertEqual([f["report_number"] for f in d["open_findings"]], ["F001", "F002", "F003"])
        html_out = report.render_html(d)
        self.assertIn("<h3>F001 · Critical issue", html_out)
        self.assertIn("<h3>F002 · Medium issue", html_out)
        self.assertIn("<h3>F003 · Low issue", html_out)
        md_out = report.render_markdown(d)
        self.assertIn("### F001 · Critical issue", md_out)
        self.assertIn("### F002 · Medium issue", md_out)
        self.assertIn("### F003 · Low issue", md_out)

    def test_render_pdf_raises_instead_of_returning_a_partial_document(self):
        with patch.object(report, "render_html", side_effect=ValueError("boom")):
            with self.assertRaises(ValueError):
                report.render_pdf({"runs": []})


if __name__ == "__main__":
    unittest.main()
