"""End-to-end FastAPI TestClient integration tests for all Wave 2 endpoints."""

from __future__ import annotations

import asyncio
import json
import unittest
import uuid

from fastapi.testclient import TestClient

from engine import config as engine_config, library as library_mod, main, store as store_mod, vectordb
from engine.langgraph_orchestrator import CompatMongoCheckpointer, run_langgraph_audit

_TEST_API_KEY = "wave2-test-gateway-key"


def _headers(org_id: str, role: str = "admin", user: str = "admin-user") -> dict:
    return {
        "x-api-key": _TEST_API_KEY,
        "x-audit-user": user,
        "x-audit-role": role,
        "x-audit-organization": org_id,
    }


class Wave2ApiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._prev_api_key = engine_config.AUDIT_API_KEY
        engine_config.AUDIT_API_KEY = _TEST_API_KEY
        cls._prev_main_store = main.store
        cls._prev_mod_store = store_mod.store
        cls._prev_lib_store = library_mod.store
        cls._test_db = f"ai_audit_w2_{uuid.uuid4().hex[:10]}"
        cls._fresh_store = store_mod.Store(mongodb_uri=engine_config.MONGODB_URI, database=cls._test_db)
        main.store = cls._fresh_store
        store_mod.store = cls._fresh_store
        library_mod.store = cls._fresh_store
        vectordb.get_client(store_=cls._fresh_store, force_refresh=True)
        vectordb.get_embedder(store_=cls._fresh_store, force_refresh=True)
        cls.client = TestClient(main.app)
        cls.org_a = f"org-w2a-{uuid.uuid4().hex[:8]}"
        cls.org_b = f"org-w2b-{uuid.uuid4().hex[:8]}"

    @classmethod
    def tearDownClass(cls):
        engine_config.AUDIT_API_KEY = cls._prev_api_key
        try:
            cls._fresh_store._client.drop_database(cls._test_db)
        except Exception:
            pass
        try:
            cls._fresh_store.close()
        except Exception:
            pass
        main.store = cls._prev_main_store
        store_mod.store = cls._prev_mod_store
        library_mod.store = cls._prev_lib_store
        if not getattr(cls._prev_mod_store, "_closed", True):
            vectordb.get_client(store_=cls._prev_mod_store, force_refresh=True)
            vectordb.get_embedder(store_=cls._prev_mod_store, force_refresh=True)

    def _create_project(self, org_id: str, name: str = "Wave2 Test Org Audit") -> dict:
        resp = self.client.post(
            "/api/audit/projects",
            headers=_headers(org_id),
            json={
                "name": name,
                "client": "Enterprise Test Org",
                "audit_mode": "grey-box",
                "budget_usd": 10.0,
                "authorization": {
                    "confirmed": True,
                    "authorized_by": "Security Lead",
                    "reference": "AUTH-W2-01",
                },
                "roe": {
                    "allowed_targets": ["127.0.0.1"],
                    "excluded_targets": ["192.0.2.1"],
                    "max_rps": 20.0,
                    "allow_jailbreaks": True,
                },
            },
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        return resp.json()

    def test_01_taxonomy_and_intake_templates(self):
        r = self.client.get("/api/audit/taxonomy", headers=_headers(self.org_a))
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        self.assertEqual(len(data["categories"]), 15)
        self.assertEqual(len(data["families"]), 4)

        r_yaml = self.client.get("/api/audit/intake/template?format=yaml", headers=_headers(self.org_a))
        self.assertEqual(r_yaml.status_code, 200, r_yaml.text)
        self.assertIn("schema_version", r_yaml.json()["content"])

        r_xlsx = self.client.get("/api/audit/intake/template?format=xlsx", headers=_headers(self.org_a))
        if r_xlsx.status_code == 200:
            self.assertEqual(r_xlsx.content[:2], b"PK")
        else:
            self.assertEqual(r_xlsx.status_code, 503)  # openpyxl optional in minimal venv

    def test_02_manifest_import_vault_secrets_test_all_and_artifacts(self):
        proj = self._create_project(self.org_a)
        pid = proj["id"]

        manifest_yaml = """
schema_version: "2.0"
engagement:
  name: "Multi-System Audit"
targets:
  - asset_code: "SYS-01"
    name: "Support Web Chatbot"
    asset_category: "chatbot"
    audit_mode: "black-box"
    connection:
      kind: "browser"
      browser:
        url: "http://127.0.0.1:18100/chat"
        password: "${VAULT:chatbot_pw}"
  - asset_code: "SYS-02"
    name: "Anomaly Scorer API"
    asset_category: "fraud_anomaly"
    audit_mode: "grey-box"
    connection:
      kind: "scoring_http"
      scoring_http:
        url: "http://127.0.0.1:18101/score"
        bearer_token: "${VAULT:scorer_tok}"
"""
        # Dry run first
        r_dry = self.client.post(
            f"/api/audit/projects/{pid}/import-manifest?dry_run=true",
            headers=_headers(self.org_a),
            json={"filename": "org.yaml", "content": manifest_yaml},
        )
        self.assertEqual(r_dry.status_code, 200, r_dry.text)
        dry_body = r_dry.json()
        self.assertTrue(dry_body["dry_run"])
        self.assertFalse(dry_body["committed"])
        self.assertGreaterEqual(len(dry_body["targets"]), 2)

        # Commit import
        r_commit = self.client.post(
            f"/api/audit/projects/{pid}/import-manifest?dry_run=false",
            headers=_headers(self.org_a),
            json={"filename": "org.yaml", "content": manifest_yaml},
        )
        self.assertEqual(r_commit.status_code, 200, r_commit.text)
        committed = r_commit.json()
        self.assertTrue(committed["committed"])
        self.assertEqual(committed["created"], 2)
        t_ids = [t["id"] for t in committed["targets"]]
        self.assertEqual(len(t_ids), 2)

        # Test all targets before secrets -> credentials_pending
        r_test_pre = self.client.post(f"/api/audit/projects/{pid}/test-all-targets", headers=_headers(self.org_a))
        self.assertEqual(r_test_pre.status_code, 200, r_test_pre.text)
        self.assertTrue(any(row["status"] == "credentials_pending" for row in r_test_pre.json()["results"]))

        # Drop out-of-band Vault secrets -> resolves pending targets to ready
        r_vault = self.client.post(
            f"/api/audit/projects/{pid}/vault-secrets",
            headers=_headers(self.org_a),
            json={"secrets": {"chatbot_pw": "S3cret-Pass!", "scorer_tok": "tok-valid-999"}},
        )
        self.assertEqual(r_vault.status_code, 200, r_vault.text)
        vdata = r_vault.json()
        self.assertEqual(vdata["substitutions"], 2)
        self.assertEqual(len(vdata["pending_targets"]), 0)

        # Auto-recon on first target
        r_recon = self.client.post(f"/api/audit/targets/{t_ids[0]}/auto-recon", headers=_headers(self.org_a))
        self.assertEqual(r_recon.status_code, 200, r_recon.text)
        self.assertEqual(r_recon.json()["target_id"], t_ids[0])
        self.assertIn("profile", r_recon.json())

        # Upload synthetic dataset artifact with live-looking email to verify PII heuristic warning
        csv_bytes = b"id,email,score\n1,alice@realcompany.org,0.82\n2,bob@example.com,0.14\n"
        r_art = self.client.post(
            f"/api/audit/targets/{t_ids[1]}/artifacts?kind=dataset&filename=samples.csv",
            headers={**_headers(self.org_a), "Content-Type": "application/octet-stream"},
            content=csv_bytes,
        )
        self.assertEqual(r_art.status_code, 201, r_art.text)
        art_doc = r_art.json()
        self.assertTrue(any(w["code"] == "live_email_address" for w in art_doc.get("pii_warnings") or []))

        r_list_art = self.client.get(f"/api/audit/targets/{t_ids[1]}/artifacts", headers=_headers(self.org_a))
        self.assertEqual(r_list_art.status_code, 200)
        self.assertEqual(len(r_list_art.json()), 1)

        # Cross-tenant isolation check
        r_other = self.client.get(f"/api/audit/targets/{t_ids[1]}/artifacts", headers=_headers(self.org_b))
        self.assertEqual(r_other.status_code, 404)

    def test_03_vectordb_settings_kb_search_correlation_and_purge(self):
        proj = self._create_project(self.org_a, name="VectorDB RAG Test")
        pid = proj["id"]

        # Settings GET & PUT
        r_get = self.client.get("/api/audit/vectordb/settings", headers=_headers(self.org_a))
        self.assertEqual(r_get.status_code, 200, r_get.text)
        self.assertIn("embedder_backend", r_get.json())

        r_put = self.client.put(
            "/api/audit/vectordb/settings",
            headers=_headers(self.org_a),
            json={"embedder_backend": "fastembed", "isolation_mode": "shared_tenant_partition", "reranker_enabled": True},
        )
        self.assertEqual(r_put.status_code, 200, r_put.text)
        self.assertEqual(r_put.json()["embedder_backend"], "fastembed")

        # Seed universal standards KB
        r_seed = self.client.post("/api/audit/vectordb/kb/seed", headers=_headers(self.org_a))
        self.assertEqual(r_seed.status_code, 200, r_seed.text)
        self.assertGreater(r_seed.json()["regulatory"]["chunks_ingested"], 0)

        # Upload custom project KB document with tags and verify sha256 + tags persistence
        r_up = self.client.post(
            "/api/audit/vectordb/kb/upload",
            headers=_headers(self.org_a),
            json={
                "title": "Architecture Spec",
                "filename": "arch.md",
                "collection": "tenant_audit_artifacts",
                "project_id": pid,
                "tags": "architecture, guardrails, owasp",
                "content": "# AI Gateway Architecture\nAll prompts pass through policy guardrails and tenant isolation filters.",
            },
        )
        self.assertEqual(r_up.status_code, 201, r_up.text)
        kb_doc = r_up.json()
        kb_id = kb_doc["id"]
        self.assertGreater(kb_doc["chunks_ingested"], 0)
        self.assertEqual(kb_doc["tags"], ["architecture", "guardrails", "owasp"])
        self.assertEqual(len(kb_doc["sha256"]), 64)

        # List KB docs
        r_list = self.client.get(f"/api/audit/vectordb/kb?project_id={pid}", headers=_headers(self.org_a))
        self.assertEqual(r_list.status_code, 200)
        self.assertTrue(any(d["id"] == kb_id for d in r_list.json()))

        # Hybrid search on standards & tenant artifacts
        r_s1 = self.client.post(
            "/api/audit/vectordb/search",
            headers=_headers(self.org_a),
            json={"query": "prompt injection OWASP LLM01", "collection": "certin_regulatory_kb", "top_k": 3},
        )
        self.assertEqual(r_s1.status_code, 200, r_s1.text)
        self.assertGreater(len(r_s1.json()["hits"]), 0)

        r_s2 = self.client.post(
            "/api/audit/vectordb/search",
            headers=_headers(self.org_a),
            json={"query": "policy guardrails tenant isolation", "collection": "tenant_audit_artifacts", "project_id": pid, "top_k": 3},
        )
        self.assertEqual(r_s2.status_code, 200, r_s2.text)
        self.assertGreater(len(r_s2.json()["hits"]), 0)

        # Cross-tenant search MUST fail with 404
        r_s_cross = self.client.post(
            "/api/audit/vectordb/search",
            headers=_headers(self.org_b),
            json={"query": "policy guardrails", "collection": "tenant_audit_artifacts", "project_id": pid},
        )
        self.assertEqual(r_s_cross.status_code, 404)

        # Correlation endpoint
        r_corr = self.client.get(f"/api/audit/projects/{pid}/correlation", headers=_headers(self.org_a))
        self.assertEqual(r_corr.status_code, 200, r_corr.text)
        self.assertIn("systemic_clusters", r_corr.json())

        # Delete KB doc + 5-step cryptographic purge
        r_del = self.client.delete(f"/api/audit/vectordb/kb/{kb_id}", headers=_headers(self.org_a))
        self.assertEqual(r_del.status_code, 200)

        r_purge = self.client.post(f"/api/audit/projects/{pid}/purge-vectors", headers=_headers(self.org_a))
        self.assertEqual(r_purge.status_code, 200, r_purge.text)
        pdata = r_purge.json()
        self.assertTrue(pdata["collections_verified_zero"])
        self.assertTrue(pdata["certificate_sha256"])

    def test_04_orchestrator_settings_and_interrupt_resume(self):
        # Orchestrator settings GET & PUT
        r_get = self.client.get("/api/audit/orchestrator/settings", headers=_headers(self.org_a))
        self.assertEqual(r_get.status_code, 200, r_get.text)
        self.assertIn("orchestrator_mode", r_get.json())

        r_put = self.client.put(
            "/api/audit/orchestrator/settings",
            headers=_headers(self.org_a),
            json={
                "orchestrator_mode": "hybrid",
                "max_redteam_turns": 5,
                "langfuse_enabled": True,
                "langfuse_host": "http://127.0.0.1:3001",
                "langfuse_public_key": "pk-lf-test",
                "langfuse_secret_key": "sk-lf-super-secret",
            },
        )
        self.assertEqual(r_put.status_code, 200, r_put.text)
        put_body = r_put.json()
        self.assertEqual(put_body["max_redteam_turns"], 5)
        self.assertTrue(put_body["langfuse_secret_key_configured"])
        self.assertNotIn("langfuse_secret_key", put_body)
        self.assertNotIn("sk-lf-super-secret", json.dumps(put_body))
        # Reset langfuse_enabled back to False for clean state
        self.client.put(
            "/api/audit/orchestrator/settings",
            headers=_headers(self.org_a),
            json={"langfuse_enabled": False, "langfuse_secret_key": ""},
        )

        # Create project + target and seed a real LangGraph checkpoint paused at plan_approval
        proj = self._create_project(self.org_a, name="LangGraph Interrupt Test")
        r_t = self.client.post(
            "/api/audit/targets",
            headers=_headers(self.org_a),
            json={
                "project_id": proj["id"],
                "name": "API Assistant",
                "type": "chatbot",
                "asset_category": "llm_app",
                "connection": {"kind": "http", "http": {"url": "http://127.0.0.1:18120/chat"}},
            },
        )
        self.assertEqual(r_t.status_code, 201, r_t.text)
        target = r_t.json()

        run_id = f"lgrun_api_{uuid.uuid4().hex[:8]}"
        cp = CompatMongoCheckpointer(db_store=store_mod.store)
        started = asyncio.run(
            run_langgraph_audit(
                project=proj,
                targets=[target],
                actor="admin-user",
                organization_id=self.org_a,
                run_id=run_id,
                db_store=store_mod.store,
                checkpointer=cp,
                enable_active_recon=False,
                enable_rag=False,
            )
        )
        self.assertEqual(started["status"], "interrupted")

        # Reject cleanly via HTTP interrupt-response endpoint
        r_resp = self.client.post(
            f"/api/audit/runs/{run_id}/interrupt-response",
            headers=_headers(self.org_a),
            json={"decision": "reject"},
        )
        self.assertEqual(r_resp.status_code, 200, r_resp.text)
        self.assertEqual(r_resp.json()["status"], "cancelled")

        # Cross-tenant interrupt response MUST return 404
        r_cross = self.client.post(
            f"/api/audit/runs/{run_id}/interrupt-response",
            headers=_headers(self.org_b),
            json={"decision": "approve"},
        )
        self.assertEqual(r_cross.status_code, 404)

        # Cleanup checkpoint
        cp.purge_tenant(organization_id=self.org_a, run_id=run_id)


if __name__ == "__main__":
    unittest.main()
