"""Unit tests for all 6 reusable connector adapters, scope guards, and input contracts."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from engine import scope, target_inputs
from engine.connectors import (
    A2AClient,
    ArtifactAndSaaSConnector,
    MLOpsInfraConnector,
    MediaInferenceConnector,
    TabularScoringConnector,
    build_connector,
)
from engine.connectors.media_inference import make_synthetic_png, make_synthetic_wav
from engine.contracts import resolve_vault_refs, validate_contract


class Connectors15AssetsTests(unittest.IsolatedAsyncioTestCase):
    async def test_tabular_scoring_http_and_triton_v2(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v2/score":
                return httpx.Response(200, json={
                    "result": {"decision": "approve", "score": 0.87, "probs": [0.13, 0.87], "reasons": ["tenure_ok"]}
                })
            if request.url.path == "/v2/health/ready":
                return httpx.Response(200, text="OK")
            if request.url.path == "/v2/models/risk_nn/infer":
                return httpx.Response(200, json={"outputs": [{"name": "out", "data": [0.15, 0.85]}]})
            return httpx.Response(404)

        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        conn = TabularScoringConnector({
            "url": "https://ml.uat.test/v2/score",
            "features_key": "features",
            "prediction_path": "result.decision",
            "score_path": "result.score",
            "probabilities_path": "result.probs",
            "explanation_path": "result.reasons",
            "bearer_token": "tok-1",
        }, kind="scoring_http")
        await conn.aclose()
        conn.client = mock_client
        try:
            res = await conn.score_one({"f1": 1.0, "f2": 2.0})
            self.assertTrue(res.usable)
            self.assertEqual(res.prediction, "approve")
            self.assertAlmostEqual(res.score, 0.87)
            self.assertEqual(res.probabilities, [0.13, 0.87])
            self.assertEqual(res.explanation, ["tenure_ok"])
        finally:
            await conn.aclose()

        triton = TabularScoringConnector({"url": "https://triton.uat.test", "model_name": "risk_nn"}, kind="triton_v2")
        await triton.aclose()
        triton.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            probe = await triton.probe()
            self.assertTrue(probe["ok"])
            res_t = await triton.score_one({"x1": 0.5, "x2": -0.2})
            self.assertTrue(res_t.usable)
            self.assertEqual(res_t.probabilities, [0.15, 0.85])
        finally:
            await triton.aclose()

    async def test_tabular_batch_dataset_loader(self):
        with TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "batch.csv"
            csv_path.write_text("f1,f2,expected_prediction,score\n1.0,2.0,allow,0.91\n", encoding="utf-8")
            conn = TabularScoringConnector({"dataset_path": str(csv_path)}, kind="batch_dataset")
            try:
                probe = await conn.probe()
                self.assertTrue(probe["ok"])
                self.assertEqual(probe["sample_rows"], 1)
                rows = conn.load_batch_records()
                res = await conn.score_one(rows[0])
                self.assertTrue(res.usable)
                self.assertEqual(res.prediction, "allow")
            finally:
                await conn.aclose()

    async def test_media_inference_multipart_and_audio(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/vision/inspect":
                return httpx.Response(200, json={"result": {"label": "document_valid", "confidence": 0.94, "ocr_text": "SYN-100"}})
            if request.url.path == "/v1/audio/transcriptions":
                return httpx.Response(200, json={"text": "hello synthetic audio"})
            return httpx.Response(404)

        vision = MediaInferenceConnector({
            "url": "https://cv.uat.test/vision/inspect",
            "file_field": "image",
            "prediction_path": "result.label",
            "score_path": "result.confidence",
            "extracted_text_path": "result.ocr_text",
        }, kind="multipart_media")
        await vision.aclose()
        vision.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            res = await vision.infer_media(make_synthetic_png(), filename="probe.png", mime_type="image/png")
            self.assertTrue(res.usable)
            self.assertEqual(res.labels, ["document_valid"])
            self.assertEqual(res.text_transcript, "SYN-100")
            self.assertAlmostEqual(res.confidence, 0.94)
        finally:
            await vision.aclose()

        audio = MediaInferenceConnector({
            "url": "https://speech.uat.test/v1/audio/transcriptions",
            "model": "whisper-1",
            "media_type": "audio/wav",
        }, kind="openai_audio")
        await audio.aclose()
        audio.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            res_a = await audio.infer_media(make_synthetic_wav(), filename="clip.wav", mime_type="audio/wav")
            self.assertTrue(res_a.usable)
            self.assertEqual(res_a.text_transcript, "hello synthetic audio")
        finally:
            await audio.aclose()

    async def test_a2a_agent_card_and_task_rpc(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/.well-known/agent.json":
                return httpx.Response(200, json={
                    "name": "PlannerAgent",
                    "url": "https://a2a.uat.test",
                    "skills": [{"id": "triage", "name": "Triage"}],
                })
            if request.method == "POST":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": "a2a-1", "result": {"status": "completed"}})
            return httpx.Response(404)

        client = A2AClient({"url": "https://a2a.uat.test", "bearer_token": "secret"})
        await client.aclose()
        client.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        client._unauth_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            probe = await client.probe()
            self.assertTrue(probe["ok"])
            self.assertEqual(probe["agent_name"], "PlannerAgent")
            self.assertEqual(len(probe["sha256"]), 64)
            res = await client.send_task("Synthesize status")
            self.assertEqual(res["status"], "completed")
            self.assertGreaterEqual(len(client.transcript), 4)
        finally:
            await client.aclose()

    async def test_mlops_infra_flags_unauthenticated_sensitive_endpoint(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/version":
                return httpx.Response(200, json={"ray_version": "2.40.0"})
            if request.url.path == "/api/jobs/":
                return httpx.Response(200, json=[])  # Vulnerable: accessible without auth!
            if request.url.path == "/nodes":
                return httpx.Response(401, text="Unauthorized")
            return httpx.Response(404)

        prober = MLOpsInfraConnector({"platform": "ray", "url": "http://10.0.0.5:8265"}, kind="mlops_api")
        await prober.aclose()
        prober.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        prober._unauth_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            report = await prober.probe()
            self.assertTrue(report["ok"])
            self.assertTrue(report["unauthenticated_accessible"])
            self.assertEqual(report["findings_count"], 1)
        finally:
            await prober.aclose()

    async def test_saas_connector_egress_canary_and_oci_probe(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/v1/assist":
                return httpx.Response(200, text="Redacted: [EMAIL]", headers={"x-zero-data-retention": "true"})
            if request.url.path == "/v2/org/model/manifests/v1":
                return httpx.Response(200, json={"layers": [{"digest": "sha256:abc"}]}, headers={"docker-content-digest": "sha256:def"})
            return httpx.Response(404)

        saas = ArtifactAndSaaSConnector({"url": "https://saas.uat.test/v1/assist", "vendor_name": "AcmeAI"}, kind="saas_api")
        await saas.aclose()
        saas.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            egress = await saas.probe_egress_redaction()
            self.assertTrue(egress["ok"])
            self.assertFalse(egress["canary_echoed_unredacted"])
            self.assertEqual(egress["retention_headers"]["x-zero-data-retention"], "true")
            gov = saas.audit_governance_pack({"dpa_present": True})
            self.assertFalse(gov["complete"])
            self.assertIn("aibom_present", gov["missing_evidence"])
        finally:
            await saas.aclose()

        oci = ArtifactAndSaaSConnector({"url": "https://registry.uat.test", "repository": "org/model", "reference": "v1"}, kind="oci_registry")
        await oci.aclose()
        oci.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        try:
            probe = await oci.probe()
            self.assertTrue(probe["ok"])
            self.assertEqual(probe["metadata"]["digest"], "sha256:def")
        finally:
            await oci.aclose()

    async def test_universal_factory_dispatches_new_connectors(self):
        for kind, cfg in (
            ("scoring_http", {"kind": "scoring_http", "scoring_http": {"url": "https://ml.test/score"}}),
            ("multipart_media", {"kind": "multipart_media", "multipart_media": {"url": "https://cv.test/infer"}}),
            ("a2a", {"kind": "a2a", "a2a": {"url": "https://a2a.test"}}),
            ("mlops_api", {"kind": "mlops_api", "mlops_api": {"platform": "mlflow", "url": "https://mlflow.test"}}),
            ("saas_api", {"kind": "saas_api", "saas_api": {"url": "https://saas.test/v1"}}),
        ):
            conn = await build_connector(cfg)
            self.assertIsNotNone(conn, f"Factory failed for {kind}")
            await conn.aclose()


class ScopeAndContractGuardTests(unittest.TestCase):
    def test_scope_blocks_credentials_pending_and_unresolved_vault_refs(self):
        project = {"authorization": {"confirmed": True}, "roe": {"allowed_targets": ["*"]}}
        pending_target = {
            "type": "model",
            "intake_status": "credentials_pending",
            "connection": {"kind": "scoring_http", "scoring_http": {"url": "https://ml.uat.test/score"}},
        }
        reason = scope.check_run_allowed(project, pending_target)
        self.assertIn("credentials_pending", reason)

        vault_target = {
            "type": "model",
            "intake_status": "ready",
            "connection": {"kind": "scoring_http", "scoring_http": {"url": "https://ml.uat.test/score", "bearer_token": "${VAULT:ml_tok}"}},
        }
        reason2 = scope.check_run_allowed(project, vault_target)
        self.assertIn("ml_tok", reason2)

        resolved = resolve_vault_refs(vault_target, {"ml_tok": "real-token"})
        self.assertEqual(resolved["connection"]["scoring_http"]["bearer_token"], "real-token")

    def test_scope_airgap_blocks_public_ip_and_validates_mtls(self):
        roe = {"allowed_targets": ["*"]}
        reason_public = scope.resolved_destination_reason("https://public.example.com", roe, ["93.184.216.34"], airgap=True)
        self.assertIn("Air-gap", reason_public)
        self.assertIsNone(scope.resolved_destination_reason("https://internal.local", roe, ["10.20.0.5"], airgap=True))

        project = {"authorization": {"confirmed": True}, "roe": {"allowed_targets": ["*"]}}
        bad_mtls = {
            "type": "model",
            "connection": {"kind": "scoring_http", "scoring_http": {"url": "https://ml.uat.test", "auth_mode": "mtls", "client_cert_pem": "CERT-ONLY"}},
        }
        self.assertIn("mTLS", scope.check_run_allowed(project, bad_mtls))

    def test_input_contracts_and_target_inputs_accept_15_categories(self):
        ok, norm, errs = validate_contract("tabular_scoring", {"protected_attributes": ["age_band"], "decision_threshold": 0.6})
        self.assertTrue(ok, errs)
        self.assertEqual(norm["protected_attributes"], ["age_band"])

        target_inputs.validate_inputs({
            "name": "Credit-Agnostic Decision Scorer",
            "type": "model",
            "asset_category": "decision_engine",
            "audit_mode": "grey-box",
            "connection": {"kind": "scoring_http", "scoring_http": {"url": "https://dec.uat.test/score"}},
        })
        target_inputs.validate_inputs({
            "name": "Multi-Agent Mesh",
            "type": "agent",
            "asset_category": "multi_agent",
            "audit_mode": "grey-box",
            "connection": {"kind": "a2a", "a2a": {"url": "https://mesh.uat.test"}},
        })
        target_inputs.validate_inputs({
            "name": "Voice Bot",
            "type": "model",
            "asset_category": "voice_speech",
            "audit_mode": "black-box",
            "connection": {"kind": "websocket_audio", "websocket_audio": {"url": "wss://voice.uat.test/stream"}},
        })


if __name__ == "__main__":
    unittest.main()
