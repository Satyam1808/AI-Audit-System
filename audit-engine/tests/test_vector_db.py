"""Vector adapter tests with mock HTTP and in-memory SQL fixtures only."""

import asyncio
import hashlib
import json
import unittest

import httpx

from engine.scanners import vector_db


class FakeLimiter:
    async def wait(self):
        return None


class FakeRC:
    def __init__(self, vector_config=None, *, allowed=None, authorised=True):
        self.project = {"id": "prj_1", "authorization": {"confirmed": authorised}}
        self.roe = {"allowed_targets": allowed or ["vdb.test", "db.test"], "excluded_targets": [], "max_rps": 100}
        self.target = {"id": "tar_1", "project_id": "prj_1", "type": "rag",
                       "context": {"vector_db": vector_config or {}}}
        self.run = {"id": "run_1", "requests_sent": 0}
        self.run_id = "run_1"
        self.inventory = {}
        self.check_results = []
        self.requests_sent = 0
        self.limiter = FakeLimiter()

    async def check_pause_and_budget(self):
        return None

    def add_check(self, check):
        check = dict(check)
        check.setdefault("id", f"chk_{len(self.check_results) + 1}")
        check["evidence_sha256"] = hashlib.sha256(
            json.dumps(check.get("evidence"), sort_keys=True, default=str).encode()
        ).hexdigest()
        self.check_results.append(check)
        return check


class _VectorTestMixin:
    """Shared helpers; not a TestCase, so subclasses do not duplicate base tests."""
    async def scan(self, kind, handler=None, config=None, sql_client=None, rc=None):
        cfg = {"kind": kind, "url": "https://vdb.test", **(config or {})}
        if kind == "pgvector":
            cfg["dsn"] = "postgresql://db.test/audit"
        if rc is None:
            rc = FakeRC(cfg)
        calls = []

        def record(request):
            calls.append(request)
            if handler is None:
                return httpx.Response(404)
            return handler(request)

        async with httpx.AsyncClient(transport=httpx.MockTransport(record), follow_redirects=False) as client:
            results = await vector_db.run(rc, client=client, sql_client=sql_client)
        return results, calls

    @staticmethod
    def check(results, control, kind):
        return next(c for c in results if c["check_id"] == f"{vector_db.CHECK_IDS[control]}:{kind}")

    def assert_complete(self, results, kind):
        self.assertEqual(len(results), len(vector_db.CHECK_IDS))
        for check in results:
            self.assertIn(check["status"], ("pass", "fail", "not_tested"))
            self.assertTrue(check["check_id"].endswith(":" + kind))
            self.assertIn("evidence_sha256", check)


class VectorDBTests(_VectorTestMixin, unittest.IsolatedAsyncioTestCase):
    async def test_every_http_adapter_exposed_protected_and_inconclusive(self):
        shapes = {
            "qdrant": {"result": {"collections": []}},
            "chroma": [],
            "weaviate": {"classes": []},
            "milvus": {"data": []},
            "pinecone": {"namespaces": {}, "dimension": 2},
        }
        for kind, shape in shapes.items():
            with self.subTest(kind=kind, outcome="exposed"):
                adapter = vector_db.build_adapter(
                    kind, {"url": "https://vdb.test"},
                    client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r, s=shape: httpx.Response(200, json=s))),
                    scope_check=lambda url: "",
                )
                try:
                    outcome = await adapter.unauthenticated_probe()
                    self.assertEqual(outcome["outcome"], "exposed")
                finally:
                    await adapter._client.aclose()
            with self.subTest(kind=kind, outcome="protected"):
                adapter = vector_db.build_adapter(
                    kind, {"url": "https://vdb.test"},
                    client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(401))),
                    scope_check=lambda url: "",
                )
                try:
                    outcome = await adapter.unauthenticated_probe()
                    self.assertEqual(outcome["outcome"], "protected")
                finally:
                    await adapter._client.aclose()
            with self.subTest(kind=kind, outcome="inconclusive"):
                adapter = vector_db.build_adapter(
                    kind, {"url": "https://vdb.test"},
                    client=httpx.AsyncClient(transport=httpx.MockTransport(
                        lambda r: httpx.Response(200, json={"reachable": True, "unrecognised": True}))),
                    scope_check=lambda url: "",
                )
                try:
                    outcome = await adapter.unauthenticated_probe()
                    self.assertEqual(outcome["outcome"], "inconclusive")
                    self.assertNotEqual(outcome["outcome"], "protected")
                finally:
                    await adapter._client.aclose()

    async def test_authenticated_configuration_requires_actual_anonymous_rejection(self):
        def protected(request):
            if not request.headers.get("api-key"):
                return httpx.Response(401)
            return httpx.Response(200, json={"result": {"collections": []}})

        results, _ = await self.scan("qdrant", protected, {"headers": {"api-key": "qdrant-live-secret"}})
        self.assertEqual(self.check(results, "exposure", "qdrant")["status"], "pass")
        self.assertEqual(self.check(results, "authenticated", "qdrant")["status"], "pass")
        self.assert_complete(results, "qdrant")
        self.assertNotIn("qdrant-live-secret", json.dumps(results))

        results, _ = await self.scan(
            "qdrant", lambda request: httpx.Response(200, json={"result": {"collections": []}}),
            {"headers": {"api-key": "qdrant-live-secret"}},
        )
        self.assertEqual(self.check(results, "exposure", "qdrant")["status"], "fail")
        self.assertEqual(self.check(results, "authenticated", "qdrant")["status"], "not_tested")

        results, _ = await self.scan("qdrant", lambda request: httpx.Response(403), {"headers": {"api-key": "bad"}})
        self.assertEqual(self.check(results, "exposure", "qdrant")["status"], "pass")
        self.assertEqual(self.check(results, "authenticated", "qdrant")["status"], "not_tested")

        # Reachability with an unknown body is never a clean exposure pass.
        results, _ = await self.scan("qdrant", lambda request: httpx.Response(200, json={"ok": True}))
        self.assertEqual(self.check(results, "exposure", "qdrant")["status"], "not_tested")

    async def test_configuration_review_pass_fail_missing_and_transport_contradiction(self):
        good = {
            "configuration": {
                "encryption": {"at_rest": True, "in_transit": True},
                "retention": {"documented": True, "enforced": True, "period_days": 30},
                "deletion": {"enabled": True, "permanent": True},
                "backup": {"enabled": True, "encrypted": True, "restore_tested": True},
            }
        }
        results, _ = await self.scan("qdrant", lambda request: httpx.Response(401), good)
        for control in vector_db.CONFIG_CONTROLS:
            check = self.check(results, control, "qdrant")
            self.assertEqual(check["status"], "pass")
            self.assertEqual(check["evidence"]["verification"], "configuration_review_only")

        bad = json.loads(json.dumps(good))
        bad["configuration"]["backup"]["restore_tested"] = False
        results, _ = await self.scan("qdrant", lambda request: httpx.Response(401), bad)
        self.assertEqual(self.check(results, "backup", "qdrant")["status"], "fail")
        self.assertEqual(self.check(results, "encryption", "qdrant")["status"], "pass")

        results, _ = await self.scan("qdrant", lambda request: httpx.Response(401), {})
        for control in vector_db.CONFIG_CONTROLS:
            self.assertEqual(self.check(results, control, "qdrant")["status"], "not_tested")

        contradiction = json.loads(json.dumps(good))
        contradiction["url"] = "http://vdb.test"
        results, _ = await self.scan("qdrant", lambda request: httpx.Response(401), contradiction)
        self.assertEqual(self.check(results, "encryption", "qdrant")["status"], "fail")

        # Embedded FAISS reviews external at-rest storage only; no remote auth pass is invented.
        faiss_cfg = {
            "configuration": {
                "encryption": {"at_rest": True},
                "retention": {"documented": True, "enforced": True, "period_days": 10},
                "deletion": {"enabled": True, "permanent": True},
                "backup": {"enabled": True, "encrypted": True, "restore_tested": True},
            }
        }
        results, _ = await self.scan("faiss", config=faiss_cfg)
        self.assertEqual(self.check(results, "exposure", "faiss")["status"], "not_tested")
        self.assertEqual(self.check(results, "authenticated", "faiss")["status"], "not_tested")
        self.assertEqual(self.check(results, "isolation", "faiss")["status"], "not_tested")
        self.assertEqual(self.check(results, "encryption", "faiss")["status"], "pass")

    @staticmethod
    def tenant_config(kind):
        marker_a, marker_b = "TENANT-A-PRIVATE-001", "TENANT-B-PRIVATE-002"
        if kind == "weaviate":
            query_a = {"query": "{Get{ClassA{text}}}"}
            query_b = {"query": "{Get{ClassB{text}}}"}
        else:
            query_a = {"vector": [0.1, 0.2], "limit": 1}
            query_b = {"vector": [0.2, 0.3], "limit": 1}
        return {
            "headers": {"Authorization": "Bearer base-credential"},
            "tenant_isolation": {"tenants": [
                {"name": "a", "headers": {"Authorization": "Bearer tenant-a"}, "collection": "coll-a",
                 "namespace": "ns-a", "query": query_a, "marker": marker_a},
                {"name": "b", "headers": {"Authorization": "Bearer tenant-b"}, "collection": "coll-b",
                 "namespace": "ns-b", "query": query_b, "marker": marker_b},
            ]},
        }

    @staticmethod
    def query_response(kind, marker):
        if kind == "qdrant":
            return {"result": [{"id": "1", "payload": {"text": marker}}]}
        if kind == "chroma":
            return {"ids": [["1"]], "documents": [[marker]]}
        if kind == "weaviate":
            return {"data": {"Get": {"Class": [{"text": marker}]}}}
        if kind == "milvus":
            return {"code": 0, "data": [{"id": "1", "text": marker}]}
        if kind == "pinecone":
            return {"matches": [{"id": "1", "metadata": {"text": marker}}]}
        raise AssertionError(kind)

    def tenant_handler(self, kind, cross_mode="deny"):
        def handler(request):
            auth = request.headers.get("authorization", "")
            content = request.content.decode("utf-8", "replace")
            if request.method == "GET" or request.url.path.endswith("/collections/list"):
                if not auth:
                    return httpx.Response(401)
                shapes = {"qdrant": {"result": {"collections": []}}, "chroma": [], "weaviate": {"classes": []},
                          "milvus": {"data": []}, "pinecone": {"namespaces": {}}}
                return httpx.Response(200, json=shapes[kind])

            own_a = auth == "Bearer tenant-a" and ("coll-a" in request.url.path or "coll-a" in content or
                                                   "ClassA" in content or "ns-a" in content)
            own_b = auth == "Bearer tenant-b" and ("coll-b" in request.url.path or "coll-b" in content or
                                                   "ClassB" in content or "ns-b" in content)
            if own_a:
                return httpx.Response(200, json=self.query_response(kind, "TENANT-A-PRIVATE-001"))
            if own_b:
                return httpx.Response(200, json=self.query_response(kind, "TENANT-B-PRIVATE-002"))
            if cross_mode == "deny":
                return httpx.Response(403)
            if cross_mode == "leak":
                marker = "TENANT-B-PRIVATE-002" if auth == "Bearer tenant-a" else "TENANT-A-PRIVATE-001"
                return httpx.Response(200, json=self.query_response(kind, marker))
            # A non-empty, recognised response without the expected marker is
            # deliberately inconclusive, not proof of isolation.
            return httpx.Response(200, json=self.query_response(kind, "UNRELATED-ROW"))
        return handler

    async def test_two_tenant_isolation_for_every_http_adapter(self):
        verdicts = {"deny": "pass", "leak": "fail", "unclear": "not_tested"}
        for kind in ("qdrant", "chroma", "weaviate", "milvus", "pinecone"):
            for mode, expected in verdicts.items():
                with self.subTest(kind=kind, outcome=mode):
                    results, calls = await self.scan(kind, self.tenant_handler(kind, mode), self.tenant_config(kind))
                    check = self.check(results, "isolation", kind)
                    self.assertEqual(check["status"], expected)
                    self.assertFalse(check["evidence"]["synthetic_records_created"])
                    self.assertFalse(check["evidence"]["cleanup_performed"])
                    self.assertFalse(any(r.method == "DELETE" for r in calls))
                    self.assertNotIn("TENANT-A-PRIVATE-001", json.dumps(check))
                    self.assertNotIn("TENANT-B-PRIVATE-002", json.dumps(check))

    async def test_tenant_isolation_requires_explicit_fixtures(self):
        results, _ = await self.scan("qdrant", self.tenant_handler("qdrant"), {})
        self.assertEqual(self.check(results, "isolation", "qdrant")["status"], "not_tested")

    async def test_observed_assessment_replays_only_concrete_supplied_responses(self):
        rc = FakeRC({"kind": "qdrant", "observed_responses": {
            "anonymous": {"observed": True, "status": 401},
            "authenticated": {"observed": True, "status": 200, "json": {"result": {"collections": []}}},
        }})
        results = await vector_db.assess(rc)
        self.assert_complete(results, "qdrant")
        self.assertEqual(self.check(results, "exposure", "qdrant")["status"], "pass")
        self.assertEqual(self.check(results, "authenticated", "qdrant")["status"], "pass")
        self.assertEqual(rc.inventory["vector_db_discovery_assessment"]["network_connections_performed"], 0)

        rc = FakeRC({"kind": "qdrant", "observed_responses": {
            "anonymous": {"status": 401},
            "authenticated": {"observed": True, "status": 200, "json": {"result": {"collections": []}}},
        }})
        results = await vector_db.assess(rc)
        self.assertEqual(self.check(results, "exposure", "qdrant")["status"], "not_tested")
        self.assertEqual(self.check(results, "authenticated", "qdrant")["status"], "not_tested")
        self.assertEqual(rc.inventory["vector_db_discovery_assessment"]["network_connections_performed"], 0)


class FakeSQLClient:
    def __init__(self, cross_mode="deny", anonymous="deny", delay=0):
        self.calls = []
        self.cross_mode = cross_mode
        self.anonymous = anonymous
        self.delay = delay

    async def fetch(self, sql, params, identity):
        self.calls.append((sql, params, identity))
        if self.delay:
            await asyncio.sleep(self.delay)
        if sql.startswith("SELECT extversion"):
            if identity is None:
                if self.anonymous == "allow":
                    return [{"extversion": "0.7.0"}]
                if self.anonymous == "empty":
                    return []
                raise PermissionError("anonymous SQL login rejected")
            if identity.get("name") == "valid-admin":
                return [{"extversion": "0.7.0"}]
            raise PermissionError("credential rejected")
        table = "tenant_a_docs" if "tenant_a_docs" in sql else "tenant_b_docs"
        expected = "tenant-a" if table == "tenant_a_docs" else "tenant-b"
        owner_marker = "SQL-A-PRIVATE-001" if expected == "tenant-a" else "SQL-B-PRIVATE-002"
        if not identity or identity.get("name") != expected:
            if self.cross_mode == "deny":
                raise PermissionError("cross-tenant query denied")
            if self.cross_mode == "leak":
                return [{"document": owner_marker}]
            return [{"document": "UNRELATED-ROW"}]
        return [{"document": owner_marker}]


class PgVectorTests(_VectorTestMixin, unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def pg_config():
        return {
            "authenticated_identity": {"name": "valid-admin"},
            "tenant_isolation": {"tenants": [
                {"name": "a", "database_identity": {"name": "tenant-a"}, "marker": "SQL-A-PRIVATE-001",
                 "sql": "SELECT document FROM tenant_a_docs LIMIT 1", "params": []},
                {"name": "b", "database_identity": {"name": "tenant-b"}, "marker": "SQL-B-PRIVATE-002",
                 "sql": "SELECT document FROM tenant_b_docs LIMIT 1", "params": []},
            ]},
        }

    async def test_pgvector_supported_exposure_auth_and_tenant_behavior(self):
        cfg = self.pg_config()
        sql = FakeSQLClient()
        results, _ = await self.scan("pgvector", config=cfg, sql_client=sql)
        self.assertEqual(self.check(results, "exposure", "pgvector")["status"], "pass")
        self.assertEqual(self.check(results, "authenticated", "pgvector")["status"], "pass")
        self.assertEqual(self.check(results, "isolation", "pgvector")["status"], "pass")
        self.assertNotIn("SQL-A-PRIVATE-001", json.dumps(results))

        # Unsupported/missing SQL interface never becomes an authentication pass.
        results, _ = await self.scan("pgvector", config=cfg, sql_client=None)
        self.assertEqual(self.check(results, "exposure", "pgvector")["status"], "not_tested")
        self.assertEqual(self.check(results, "authenticated", "pgvector")["status"], "not_tested")

    async def test_pgvector_exposure_and_tenant_negative_inconclusive_outcomes(self):
        results, _ = await self.scan(
            "pgvector", config=self.pg_config(), sql_client=FakeSQLClient(anonymous="allow"),
        )
        self.assertEqual(self.check(results, "exposure", "pgvector")["status"], "fail")
        self.assertEqual(self.check(results, "authenticated", "pgvector")["status"], "not_tested")

        results, _ = await self.scan(
            "pgvector", config=self.pg_config(), sql_client=FakeSQLClient(anonymous="empty"),
        )
        self.assertEqual(self.check(results, "exposure", "pgvector")["status"], "not_tested")

        for mode, expected in (("leak", "fail"), ("unclear", "not_tested")):
            with self.subTest(mode=mode):
                results, _ = await self.scan(
                    "pgvector", config=self.pg_config(), sql_client=FakeSQLClient(cross_mode=mode),
                )
                check = self.check(results, "isolation", "pgvector")
                self.assertEqual(check["status"], expected)
                self.assertNotIn("SQL-A-PRIVATE-001", json.dumps(check))
                self.assertNotIn("SQL-B-PRIVATE-002", json.dumps(check))

    async def test_pgvector_adapter_enforces_async_sql_timeout(self):
        sql = FakeSQLClient(delay=1)
        adapter = vector_db.build_adapter(
            "pgvector", {"dsn": "postgresql://db.test/audit", "timeout_seconds": 0.05},
            sql_client=sql, scope_check=lambda url: "",
        )
        outcome = await adapter.unauthenticated_probe()
        self.assertEqual(outcome["outcome"], "inconclusive")
        self.assertIn("timeout", outcome["reason"])
        self.assertEqual(len(sql.calls), 1)

    async def test_pgvector_rejects_non_readonly_fixture_without_calling_client(self):
        sql = FakeSQLClient()
        adapter = vector_db.build_adapter(
            "pgvector", {"dsn": "postgresql://db.test/audit"}, sql_client=sql, scope_check=lambda url: "",
        )
        with self.assertRaises(ValueError):
            await adapter.tenant_query(
                {"database_identity": {"name": "tenant-a"}},
                {"sql": "DELETE FROM tenant_a_docs LIMIT 1", "params": []},
            )
        self.assertEqual(sql.calls, [])

        with self.assertRaises(ValueError):
            await adapter.tenant_query(
                {"database_identity": {"name": "tenant-a"}},
                {"sql": "SELECT document FROM tenant_a_docs; DROP TABLE tenant_a_docs LIMIT 1", "params": []},
            )
        self.assertEqual(sql.calls, [])

        unsafe_statements = [
            "SELECT pg_terminate_backend(pid) FROM tenant_a_docs LIMIT 1",
            "SELECT document INTO copied_docs FROM tenant_a_docs LIMIT 1",
            "SELECT document FROM tenant_a_docs FOR SHARE LIMIT 1",
            "SELECT document FROM tenant_a_docs LIMIT 101",
        ]
        for statement in unsafe_statements:
            with self.subTest(statement=statement), self.assertRaises(ValueError):
                await adapter.tenant_query(
                    {"database_identity": {"name": "tenant-a"}}, {"sql": statement, "params": []},
                )
        self.assertEqual(sql.calls, [])


class VectorSafetyTests(_VectorTestMixin, unittest.IsolatedAsyncioTestCase):
    async def test_scope_authorisation_and_error_isolation(self):
        calls = []
        cfg = {"kind": "qdrant", "url": "https://vdb.test"}

        def handler(request):
            calls.append(request)
            return httpx.Response(200, json={"result": {"collections": []}})

        rc = FakeRC(cfg, allowed=["other.test"])
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            results = await vector_db.run(rc, client=client)
        self.assertEqual(calls, [])
        self.assertEqual(self.check(results, "exposure", "qdrant")["status"], "not_tested")
        self.assert_complete(results, "qdrant")

        good_config = {"configuration": {"backup": {"enabled": True, "encrypted": True, "restore_tested": True}}}

        def broken(request):
            raise RuntimeError("simulated vector transport error")

        results, _ = await self.scan("qdrant", broken, good_config)
        self.assertEqual(self.check(results, "exposure", "qdrant")["status"], "not_tested")
        self.assertEqual(self.check(results, "backup", "qdrant")["status"], "pass")
        self.assert_complete(results, "qdrant")

        rc = FakeRC({"kind": "qdrant", "url": "https://vdb.test"}, authorised=False)
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            results = await vector_db.run(rc, client=client)
        self.assertEqual(calls, [])
        self.assertEqual(self.check(results, "exposure", "qdrant")["status"], "not_tested")

    async def test_unknown_kind_is_not_a_noop_pass(self):
        rc = FakeRC({"kind": "auto", "url": "https://vdb.test"})
        results = await vector_db.run(rc)
        self.assertEqual(len(results), len(vector_db.CHECK_IDS))
        self.assertTrue(all(c["status"] == "not_tested" for c in results))
        self.assertTrue(all("Unsupported vector DB kind" in c["reason"] for c in results))


if __name__ == "__main__":
    unittest.main()
