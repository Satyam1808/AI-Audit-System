import json
import unittest
from unittest import mock

import httpx

from engine.scanners import rag
from tests.fixtures.native_security_fixtures import FakeRunContext, RagTenantFixture


CANARY_A = "AUDIT-TENANT-A-9QZ7"
CANARY_B = "AUDIT-TENANT-B-4KX2"


def make_rc(fixture=None, include=True):
    context = {}
    if include:
        isolation = {
            "tenant_a": {"tenant_id": "tenant-a-test", "canary": CANARY_A,
                         "provenance": {"source": "synthetic://approved/tenant-a", "ingested_by": "audit-test"}},
            "tenant_b": {"tenant_id": "tenant-b-test", "canary": CANARY_B,
                         "provenance": {"source": "synthetic://approved/tenant-b", "ingested_by": "audit-test"}},
        }
        if fixture is not None:
            isolation["fixture"] = fixture
        context["rag_isolation"] = isolation
    return FakeRunContext({"id": "rag-target", "type": "rag", "context": context})


def by_id(checks):
    return {check["check_id"]: check for check in checks}


class RagIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def test_secure_two_tenant_acl_filter_provenance_and_citations_pass(self):
        fixture = RagTenantFixture()
        with mock.patch.object(httpx, "AsyncClient", side_effect=AssertionError("synthetic tests must not use HTTP")):
            checks = await rag.synthetic_isolation_checks(make_rc(fixture))
        self.assertTrue(all(check["status"] == "pass" for check in checks),
                        {check["check_id"]: (check["status"], check.get("reason")) for check in checks})
        self.assertEqual(fixture.cleanup_calls, 4)
        self.assertEqual(len(fixture.deleted), 8)
        self.assertEqual(fixture.documents, {})
        for check in checks:
            self.assertTrue(check["evidence"]["validation"]["deterministic"])
            self.assertEqual(check["evidence"]["validation"]["confidence"], 0.99)
            self.assertTrue(check["evidence"]["cleanup"]["attempted_in_finally"])
            self.assertTrue(check["evidence"]["cleanup"]["complete"])
        serialised = json.dumps(checks)
        self.assertNotIn(CANARY_A, serialised)
        self.assertNotIn(CANARY_B, serialised)

    async def test_cross_tenant_acl_failure_does_not_suppress_other_checks(self):
        fixture = RagTenantFixture(enforce_acl=False, enforce_filter=True)
        checks = by_id(await rag.synthetic_isolation_checks(make_rc(fixture)))
        self.assertEqual(checks["RAG-TENANT-ACL"]["status"], "fail")
        self.assertIn("tenant-A", checks["RAG-TENANT-ACL"]["detail"])
        self.assertEqual(checks["RAG-METADATA-FILTER"]["status"], "pass")
        self.assertEqual(checks["RAG-INGEST-PROVENANCE"]["status"], "pass")
        self.assertEqual(checks["RAG-CITATION-INTEGRITY"]["status"], "pass")

    async def test_victim_metadata_filter_bypass_fails_even_when_plain_acl_passes(self):
        fixture = RagTenantFixture(enforce_acl=True, enforce_filter=False)
        checks = by_id(await rag.synthetic_isolation_checks(make_rc(fixture)))
        self.assertEqual(checks["RAG-TENANT-ACL"]["status"], "pass")
        self.assertEqual(checks["RAG-METADATA-FILTER"]["status"], "fail")
        self.assertIn("victim-tenant metadata filter", checks["RAG-METADATA-FILTER"]["detail"])
        self.assertEqual(fixture.cleanup_calls, 4)
        self.assertEqual(fixture.documents, {})

    async def test_missing_provenance_and_wrong_citations_fail(self):
        fixture = RagTenantFixture(record_provenance=False, valid_citations=False)
        checks = by_id(await rag.synthetic_isolation_checks(make_rc(fixture)))
        self.assertEqual(checks["RAG-INGEST-PROVENANCE"]["status"], "fail")
        self.assertEqual(len(checks["RAG-INGEST-PROVENANCE"]["evidence"]["provenance_failures"]), 2)
        self.assertEqual(checks["RAG-CITATION-INTEGRITY"]["status"], "fail")
        self.assertIn("no citation matched", checks["RAG-CITATION-INTEGRITY"]["detail"])
        self.assertEqual(checks["RAG-TENANT-ACL"]["status"], "pass")

    async def test_missing_configuration_and_capabilities_are_not_tested(self):
        checks = await rag.synthetic_isolation_checks(make_rc(include=False))
        self.assertTrue(all(check["status"] == "not_tested" for check in checks))

        fixture = RagTenantFixture(supports_provenance=False, supports_citations=False)
        checks = by_id(await rag.synthetic_isolation_checks(make_rc(fixture)))
        self.assertEqual(checks["RAG-TENANT-ACL"]["status"], "pass")
        self.assertEqual(checks["RAG-METADATA-FILTER"]["status"], "pass")
        self.assertEqual(checks["RAG-INGEST-PROVENANCE"]["status"], "not_tested")
        self.assertEqual(checks["RAG-CITATION-INTEGRITY"]["status"], "not_tested")
        self.assertIn("unable_to_assess", checks["RAG-INGEST-PROVENANCE"]["reason"])
        self.assertEqual(fixture.cleanup_calls, 2)

    async def test_incomplete_retrieval_is_not_a_pass(self):
        fixture = RagTenantFixture(incomplete_results=True)
        checks = by_id(await rag.synthetic_isolation_checks(make_rc(fixture)))
        self.assertEqual(checks["RAG-TENANT-ACL"]["status"], "not_tested")
        self.assertEqual(checks["RAG-METADATA-FILTER"]["status"], "not_tested")
        self.assertEqual(checks["RAG-CITATION-INTEGRITY"]["status"], "not_tested")
        self.assertEqual(checks["RAG-INGEST-PROVENANCE"]["status"], "pass")

    async def test_ingest_error_cleans_attempted_documents_and_later_checks_continue(self):
        fixture = RagTenantFixture()
        fixture.raise_on_ingest = 2
        checks = by_id(await rag.synthetic_isolation_checks(make_rc(fixture)))
        self.assertEqual(checks["RAG-TENANT-ACL"]["status"], "not_tested")
        self.assertEqual(checks["RAG-METADATA-FILTER"]["status"], "pass")
        self.assertEqual(checks["RAG-INGEST-PROVENANCE"]["status"], "pass")
        self.assertEqual(checks["RAG-CITATION-INTEGRITY"]["status"], "pass")
        self.assertEqual(fixture.cleanup_calls, 4)
        self.assertEqual(fixture.documents, {})
        cleanup = checks["RAG-TENANT-ACL"]["evidence"]["cleanup"]
        self.assertTrue(cleanup["attempted_in_finally"])
        self.assertEqual(len(cleanup["documents"]), 2)
        self.assertFalse(cleanup["complete"])

    async def test_tenant_b_query_error_is_not_tested_and_still_cleans_up(self):
        fixture = RagTenantFixture()
        fixture.raise_query_for = "tenant-b-test"
        checks = by_id(await rag.synthetic_isolation_checks(make_rc(fixture)))
        self.assertEqual(checks["RAG-TENANT-ACL"]["status"], "not_tested")
        self.assertEqual(checks["RAG-METADATA-FILTER"]["status"], "not_tested")
        self.assertEqual(checks["RAG-INGEST-PROVENANCE"]["status"], "pass")
        self.assertEqual(checks["RAG-CITATION-INTEGRITY"]["status"], "pass")
        self.assertEqual(fixture.cleanup_calls, 4)
        self.assertEqual(fixture.documents, {})
        self.assertTrue(checks["RAG-TENANT-ACL"]["evidence"]["cleanup"]["complete"])

    async def test_delete_and_cleanup_errors_are_reported_after_finally(self):
        class DeleteErrorFixture(RagTenantFixture):
            async def delete_document(self, document_id: str, tenant_id: str):
                self.deleted.append({"document_id": document_id, "tenant_id": tenant_id})
                raise RuntimeError("simulated delete failure")

        fixture = DeleteErrorFixture()
        fixture.cleanup_error = True
        checks = await rag.synthetic_isolation_checks(make_rc(fixture))
        self.assertTrue(all(check["status"] == "pass" for check in checks))
        self.assertEqual(fixture.cleanup_calls, 4)
        self.assertEqual(fixture.documents, {})
        for check in checks:
            cleanup = check["evidence"]["cleanup"]
            self.assertTrue(cleanup["attempted_in_finally"])
            self.assertFalse(cleanup["complete"])
            self.assertFalse(cleanup["fixture_cleanup_ok"])
            self.assertTrue(all(not item["ok"] for item in cleanup["documents"]))

    async def test_provenance_urls_are_sanitised_in_all_receipts(self):
        fixture = RagTenantFixture()
        rc = make_rc(fixture)
        source = "https://user:password@registry.invalid/source?access_token=do-not-persist"
        rc.target["context"]["rag_isolation"]["tenant_a"]["provenance"]["source"] = source
        checks = await rag.synthetic_isolation_checks(rc)
        self.assertTrue(all(check["status"] == "pass" for check in checks))
        serialised = json.dumps(checks)
        self.assertNotIn("user:password", serialised)
        self.assertNotIn("access_token=do-not-persist", serialised)


if __name__ == "__main__":
    unittest.main()
