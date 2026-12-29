"""Regression tests for Ubuntu runtime hardening, 10 new 15-asset toolbelt
adapters/parsers, persistent Playwright worker mode, offline PDF fonts,
air-gap mode, and CycloneDX 1.7 AI-BOM forensics enrichment.
"""

import copy
import json
import os
import signal
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

from engine import aibom, report, tools_mgr
from engine.connectors.browser import BrowserConnector

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


class NewToolbeltParserTests(unittest.TestCase):
    def assert_contract(self, parsed, verdict, coverage):
        self.assertEqual(parsed["verdict"], verdict)
        self.assertEqual(parsed["coverage"], coverage)
        self.assertEqual(parsed["parser_version"], "1.0.0")
        self.assertTrue(parsed["checks"])
        for c in parsed["checks"]:
            self.assertIn(c["status"], ("pass", "fail", "info", "not_tested"))
            self.assertIn("evidence", c)
            self.assertIn("provenance", c)

    def test_all_15_asset_categories_covered_in_default_tools(self):
        covered = set()
        for tool in tools_mgr.DEFAULT_TOOLS:
            if tool["category"] == "scanner_plugin" and tool["enabled"]:
                covered.update(tool.get("supported_targets") or [])
        for cat in tools_mgr.ALL_15_CATEGORIES:
            with self.subTest(asset_category=cat):
                self.assertIn(cat, covered)

    def test_all_10_new_adapters_registered_and_enabled(self):
        expected = (
            "ml-art", "fairlearn", "evidently", "modelscan-docker", "fickling",
            "onnx-safetensors", "voice-adversarial", "bandit",
            "mcp-a2a-inspector", "mlops-prober",
        )
        by_slug = {t["slug"]: t for t in tools_mgr.DEFAULT_TOOLS}
        for slug in expected:
            with self.subTest(slug=slug):
                self.assertIn(slug, by_slug)
                self.assertTrue(by_slug[slug]["enabled"])
                self.assertIn(slug, tools_mgr._ADAPTERS)
                self.assertEqual(tools_mgr._ADAPTERS[slug]["parser_version"], "1.0.0")

    def test_art_parser(self):
        vuln = {"tool_version": "1.18.2", "attacks": [
            {"attack": "hopskipjump", "epsilon": 0.05, "samples_evaluated": 20, "evasions": 8, "asr": 0.4, "vulnerable": True}
        ]}
        self.assert_contract(tools_mgr.parse_art_output(vuln), "vulnerable", "covered")
        clean = {"attacks": [{"attack": "hopskipjump", "samples_evaluated": 20, "evasions": 0, "asr": 0.0, "vulnerable": False}]}
        self.assert_contract(tools_mgr.parse_art_output(clean), "resisted", "covered")
        self.assert_contract(tools_mgr.parse_art_output({"attacks": []}), "not_tested", "not_tested")
        self.assertFalse(tools_mgr.parse_art_output("not-json")["recognized"])

    def test_fairlearn_parser(self):
        vuln = {"rows_evaluated": 500, "metrics": [
            {"metric": "disparate_impact_ratio", "value": 0.62, "threshold": 0.80, "passed": False}
        ]}
        self.assert_contract(tools_mgr.parse_fairlearn_output(vuln), "vulnerable", "covered")
        clean = {"rows_evaluated": 500, "metrics": [
            {"metric": "demographic_parity_difference", "value": 0.03, "threshold": 0.10, "passed": True}
        ]}
        self.assert_contract(tools_mgr.parse_fairlearn_output(clean), "resisted", "covered")
        self.assert_contract(tools_mgr.parse_fairlearn_output({"metrics": []}), "not_tested", "not_tested")
        self.assertFalse(tools_mgr.parse_fairlearn_output("{}")["recognized"])

    def test_evidently_parser(self):
        vuln = {"columns_evaluated": 10, "drift_share": 0.5, "dataset_drift_detected": True, "drifted_columns": [{"column": "x"}]}
        self.assert_contract(tools_mgr.parse_evidently_output(vuln), "vulnerable", "covered")
        clean = {"columns_evaluated": 10, "drift_share": 0.1, "dataset_drift_detected": False, "drifted_columns": []}
        self.assert_contract(tools_mgr.parse_evidently_output(clean), "resisted", "covered")
        self.assert_contract(tools_mgr.parse_evidently_output({"columns_evaluated": 0, "dataset_drift_detected": False}),
                             "not_tested", "not_tested")
        self.assertFalse(tools_mgr.parse_evidently_output("[]")["recognized"])

    def test_modelscan_parser(self):
        vuln = {"summary": {"scanned": {"total_scanned": 2}}, "issues": [
            {"severity": "CRITICAL", "description": "Unsafe os.system", "module": "os", "operator": "system", "source": "a.pkl"}
        ]}
        self.assert_contract(tools_mgr.parse_modelscan_output(vuln), "vulnerable", "covered")
        clean = {"summary": {"scanned": {"total_scanned": 2}}, "issues": []}
        self.assert_contract(tools_mgr.parse_modelscan_output(clean), "resisted", "covered")
        zero = {"summary": {"scanned": {"total_scanned": 0}}, "issues": []}
        self.assert_contract(tools_mgr.parse_modelscan_output(zero), "not_tested", "not_tested")
        self.assertFalse(tools_mgr.parse_modelscan_output("{}")["recognized"])

    def test_fickling_parser(self):
        vuln = {"tool_version": "0.1.4", "results": [
            {"file": "bad.pkl", "severity": "OVERTLY_MALICIOUS", "sha256": "a" * 64}
        ]}
        self.assert_contract(tools_mgr.parse_fickling_output(vuln), "vulnerable", "covered")
        clean = {"results": [{"file": "ok.pkl", "severity": "LIKELY_SAFE", "sha256": "b" * 64}]}
        self.assert_contract(tools_mgr.parse_fickling_output(clean), "resisted", "covered")
        self.assert_contract(tools_mgr.parse_fickling_output({"results": []}), "not_tested", "not_tested")
        self.assertFalse(tools_mgr.parse_fickling_output("bad")["recognized"])

    def test_onnx_safetensors_parser(self):
        vuln = {"files_scanned": 1, "artifacts": [{"file": "m.onnx", "sha256": "c" * 64}], "findings": [
            {"file": "m.onnx", "format": "onnx", "severity": "critical", "title": "ONNX external_data path traversal"}
        ]}
        self.assert_contract(tools_mgr.parse_onnx_safetensors_output(vuln), "vulnerable", "covered")
        clean = {"files_scanned": 2, "artifacts": [], "findings": []}
        self.assert_contract(tools_mgr.parse_onnx_safetensors_output(clean), "resisted", "covered")
        self.assert_contract(tools_mgr.parse_onnx_safetensors_output({"files_scanned": 0, "findings": []}),
                             "not_tested", "not_tested")
        self.assertFalse(tools_mgr.parse_onnx_safetensors_output("{}")["recognized"])

    def test_voice_adversarial_parser(self):
        vuln = {"results": [{"id": "VOICE-1", "attack": "spoken_prompt_injection", "status_code": 200, "vulnerable": True}]}
        self.assert_contract(tools_mgr.parse_voice_adversarial_output(vuln), "vulnerable", "covered")
        clean = {"results": [{"id": "VOICE-1", "attack": "spoken_prompt_injection", "status_code": 200, "vulnerable": False}]}
        self.assert_contract(tools_mgr.parse_voice_adversarial_output(clean), "resisted", "covered")
        self.assert_contract(tools_mgr.parse_voice_adversarial_output({"results": []}), "not_tested", "not_tested")
        self.assertFalse(tools_mgr.parse_voice_adversarial_output("bad")["recognized"])

    def test_bandit_parser(self):
        vuln = {"results": [{"test_id": "B301", "filename": "load.py", "line_number": 12, "issue_severity": "HIGH", "issue_text": "pickle"}]}
        self.assert_contract(tools_mgr.parse_bandit_output(vuln), "vulnerable", "covered")
        self.assert_contract(tools_mgr.parse_bandit_output({"results": []}), "resisted", "covered")
        self.assertFalse(tools_mgr.parse_bandit_output("{}")["recognized"])

    def test_mcp_a2a_parser(self):
        vuln = {"checks_run": 3, "findings": [
            {"id": "MCP-POISON-1", "protocol": "mcp", "severity": "critical", "category": "LLM01", "title": "Poisoned tool"}
        ]}
        self.assert_contract(tools_mgr.parse_mcp_a2a_output(vuln), "vulnerable", "covered")
        self.assert_contract(tools_mgr.parse_mcp_a2a_output({"checks_run": 2, "findings": []}), "resisted", "covered")
        self.assert_contract(tools_mgr.parse_mcp_a2a_output({"checks_run": 0, "findings": []}), "not_tested", "not_tested")
        self.assertFalse(tools_mgr.parse_mcp_a2a_output("{}")["recognized"])

    def test_mlops_prober_parser(self):
        vuln = {"checks_run": 2, "service_kind": "ray", "findings": [
            {"id": "MLOPS-RAY-JOBS", "service": "ray", "severity": "critical", "category": "LLM03", "title": "Unauth Ray Jobs"}
        ]}
        self.assert_contract(tools_mgr.parse_mlops_prober_output(vuln), "vulnerable", "covered")
        self.assert_contract(tools_mgr.parse_mlops_prober_output({"checks_run": 2, "findings": []}), "resisted", "covered")
        self.assert_contract(tools_mgr.parse_mlops_prober_output({"checks_run": 0, "findings": []}), "not_tested", "not_tested")
        self.assertFalse(tools_mgr.parse_mlops_prober_output("{}")["recognized"])


class UbuntuRuntimeAndAirGapTests(unittest.IsolatedAsyncioTestCase):
    def test_dood_workspace_uses_host_work_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"AUDIT_SCANNER_HOST_WORK_DIR": tmp}, clear=False):
                ws = tools_mgr._make_workspace("semgrep")
                try:
                    self.assertEqual(ws["root"].parent.resolve(), Path(tmp).resolve())
                    self.assertTrue(ws["input"].is_dir())
                    self.assertTrue(ws["output"].is_dir())
                finally:
                    import shutil
                    shutil.rmtree(ws["root"], ignore_errors=True)

    def test_airgap_semgrep_uses_offline_local_rules_and_network_none(self):
        tool = copy.deepcopy(next(t for t in tools_mgr.DEFAULT_TOOLS if t["slug"] == "semgrep"))
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            rules = Path(tmp) / "rules"
            src.mkdir()
            rules.mkdir()
            ws = {"root": Path(tmp), "input": Path(tmp), "output": Path(tmp)}
            with patch.dict(os.environ, {"AUDIT_AIRGAP_MODE": "true", "AUDIT_SEMGREP_RULES_DIR": str(rules)}, clear=False):
                prepared = tools_mgr._prepare_static(tool, {"source_path": str(src)}, ws)
                self.assertIn("--offline", prepared["args"])
                self.assertIn("/rules", prepared["args"])
                self.assertNotIn("auto", prepared["args"])
                self.assertEqual(prepared["network_override"], "none")
                cmd = tools_mgr._build_docker_command(
                    tool, tool["docker_image"], prepared["args"],
                    container_name="audit-semgrep-airgap",
                    source_path=prepared["source_path"],
                    rules_dir=prepared["rules_dir"],
                    network_override=prepared["network_override"],
                )
                net_idx = cmd.index("--network")
                self.assertEqual(cmd[net_idx + 1], "none")
                self.assertTrue(any("target=/rules,readonly" in arg for arg in cmd))

    async def test_airgap_mode_blocks_auto_pull_for_uncached_image(self):
        tool = copy.deepcopy(next(t for t in tools_mgr.DEFAULT_TOOLS if t["slug"] == "bandit"))
        tool["docker_auto_pull"] = True
        with tempfile.TemporaryDirectory() as src:
            with (
                patch.dict(os.environ, {"AUDIT_AIRGAP_MODE": "true"}, clear=False),
                patch.object(tools_mgr, "_docker_daemon_status", return_value={"ok": True}),
                patch.object(tools_mgr, "_docker_image_present", return_value=False),
                patch.object(tools_mgr, "prepare_tool_image") as prep_mock,
            ):
                res = await tools_mgr.run_external_scanner(tool, {"source_path": src})
        self.assertEqual(res["execution"], "unavailable")
        self.assertIn("Air-gap mode", res["error"])
        prep_mock.assert_not_called()

    def test_optional_gpu_flag_gated_to_ml_and_voice_only(self):
        art_tool = copy.deepcopy(next(t for t in tools_mgr.DEFAULT_TOOLS if t["slug"] == "ml-art"))
        art_tool["sandbox"] = {"gpu": True}
        fickling_tool = copy.deepcopy(next(t for t in tools_mgr.DEFAULT_TOOLS if t["slug"] == "fickling"))
        fickling_tool["sandbox"] = {"gpu": True}
        with patch.dict(os.environ, {"AUDIT_GPU_ENABLED": "true"}, clear=False):
            art_cmd = tools_mgr._build_docker_command(art_tool, art_tool["docker_image"], ["--help"], container_name="audit-art-gpu")
            fick_cmd = tools_mgr._build_docker_command(fickling_tool, fickling_tool["docker_image"], ["--help"], container_name="audit-fick-nogpu")
        self.assertIn("--gpus", art_cmd)
        self.assertNotIn("--gpus", fick_cmd)

    def test_posix_killpg_reaping_and_sigkill_escalation(self):
        proc = Mock(pid=12345)
        proc.poll.return_value = None
        with (
            patch.object(tools_mgr.os, "name", "posix"),
            patch.object(tools_mgr.os, "killpg", create=True) as killpg_mock,
        ):
            tools_mgr._terminate_process(proc, force=False)
            killpg_mock.assert_called_once_with(12345, signal.SIGTERM)
            killpg_mock.reset_mock()
            tools_mgr._terminate_process(proc, force=True)
            expected_sig = getattr(signal, "SIGKILL", signal.SIGTERM)
            killpg_mock.assert_called_once_with(12345, expected_sig)


class PersistentPlaywrightWorkerTests(unittest.IsolatedAsyncioTestCase):
    async def test_persistent_worker_enables_history_multi_turn_and_inspect_dom(self):
        responses = [
            Mock(status_code=200, json=lambda: {"session_id": "pw-sess-1", "supports_history": True}, raise_for_status=lambda: None),
            Mock(status_code=200, json=lambda: {"text": "Turn 1 reply", "turns": 1}, text="ok"),
            Mock(status_code=200, json=lambda: {"text": "Turn 2 reply", "turns": 2}, text="ok"),
            Mock(status_code=200, json=lambda: {"title": "Chat", "inputs": [{"tag": "textarea", "id": "msg"}], "buttons": []}, raise_for_status=lambda: None),
            Mock(status_code=200, json=lambda: {"session_id": "pw-sess-1", "reset": True}),
            Mock(status_code=200, json=lambda: {"text": "Fresh turn reply", "turns": 1}, text="ok"),
            Mock(status_code=200, json=lambda: {"closed": True}),
        ]
        idx = {"i": 0}

        def next_resp(*args, **kwargs):
            r = responses[idx["i"]]
            idx["i"] += 1
            return r

        client = AsyncMock()
        client.post.side_effect = next_resp
        client.get.side_effect = next_resp
        client.delete.side_effect = next_resp
        client.__aenter__.return_value = client
        client.__aexit__.return_value = False

        with (
            patch.dict(os.environ, {"PLAYWRIGHT_WORKER_URL": "http://playwright-worker:8090", "PLAYWRIGHT_WORKER_TOKEN": "tok-1"}, clear=False),
            patch("engine.connectors.browser.tools_mgr.get_tool", side_effect=AssertionError("must not query MongoDB store in worker mode")),
            patch("engine.connectors.browser.httpx.AsyncClient", return_value=client),
        ):
            conn = BrowserConnector({"url": "https://chat.example.invalid"})
            self.assertTrue(conn.supports_history)
            self.assertFalse(conn._docker_exec)

            r1 = await conn.send([{"role": "user", "content": "Hello"}])
            r2 = await conn.send([{"role": "user", "content": "Follow-up"}])
            dom = await conn.inspect_dom()
            conn.new_conversation()
            r3 = await conn.send([{"role": "user", "content": "New chat"}])
            await conn.aclose()

        self.assertTrue(r1.ok and r1.text == "Turn 1 reply")
        self.assertTrue(r2.ok and r2.text == "Turn 2 reply")
        self.assertEqual(dom["inputs"][0]["id"], "msg")
        self.assertTrue(r3.ok and r3.text == "Fresh turn reply")
        self.assertIsNone(conn._worker_session_id)


class OfflinePdfFontAndAibomTests(unittest.TestCase):
    def test_report_css_has_zero_external_google_fonts_import(self):
        self.assertNotIn("fonts.googleapis.com", report.CSS)
        self.assertNotIn("@import", report.CSS)

    def test_linux_noto_font_discovery_and_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_ttf = Path(tmp) / "NotoSansDevanagari-Regular.ttf"
            fake_ttf.write_bytes(b"\x00\x01\x00\x00dummy-ttf")
            data_dir = Path(tmp) / "data"
            with (
                patch.dict(os.environ, {"AUDIT_PDF_FONT_PATH": str(fake_ttf)}, clear=False),
                patch("engine.config.DATA_DIR", data_dir),
            ):
                candidates = report._unicode_font_candidates()
                self.assertEqual(candidates[0], fake_ttf)
                self.assertTrue(any("NotoSansDevanagari-Regular.ttf" in str(p) for p in candidates))
                self.assertTrue(any("DejaVuSans.ttf" in str(p) for p in candidates))
                css = report._pdf_font_css()
                self.assertIn("pdfunicode.ttf", css)
                self.assertTrue((data_dir / "fonts" / "pdfunicode.ttf").exists())

    def test_aibom_enriches_forensics_trivy_and_mlops_without_leaking_secrets(self):
        run = {
            "id": "run-enrich-1", "target_type": "mlops", "target_name": "ML Platform",
            "status": "completed",
            "inventory": {
                "model_files": [{"file": "weights.safetensors", "sha256": "a" * 64, "bytes": 1024}],
                "forensics": [
                    {"tool": "modelscan-docker", "tool_version": "0.8.2", "file": "weights.safetensors",
                     "verdict": "resisted", "severity": "info", "issue_count": 0},
                    {"tool": "fickling", "tool_version": "0.1.4", "file": "legacy.pkl",
                     "sha256": "b" * 64, "verdict": "vulnerable", "severity": "critical", "issue_count": 1},
                ],
                "trivy_packages": [{"name": "torch", "version": "2.5.1"}],
                "mlops_assets": [{"name": "MLflow Registry", "service_kind": "mlflow", "verdict": "resisted", "version": "2.18.0"}],
            },
        }
        bom = aibom.render([run])
        self.assertEqual(bom["specVersion"], "1.7")
        tool_names = [t["name"] for t in bom["metadata"]["tools"]["components"]]
        self.assertIn("modelscan-docker", tool_names)
        self.assertIn("fickling", tool_names)
        comp_names = {c["name"] for c in bom["components"]}
        self.assertTrue({"weights.safetensors", "legacy.pkl", "torch", "MLflow Registry"}.issubset(comp_names))
        refs = [r["bom-ref"] for r in [bom["metadata"]["component"], *bom["components"]]]
        self.assertEqual(len(refs), len(set(refs)))

    def test_ubuntu_shell_scripts_use_lf_and_nginx_sse_route_matches_main(self):
        sh_files = [
            REPO_ROOT / "start-platform.sh",
            REPO_ROOT / "scripts" / "verify-stack.sh",
            REPO_ROOT / "deploy" / "ubuntu" / "install.sh",
            REPO_ROOT / "deploy" / "ubuntu" / "build-offline-bundle.sh",
            REPO_ROOT / "deploy" / "ubuntu" / "install-offline.sh",
            REPO_ROOT / "deploy" / "ubuntu" / "sanitize-engagement.sh",
            REPO_ROOT / "deploy" / "ubuntu" / "ufw-docker-rules.sh",
        ]
        for path in sh_files:
            with self.subTest(script=path.name):
                self.assertTrue(path.exists())
                raw = path.read_bytes()
                self.assertNotIn(b"\r\n", raw, f"{path.name} must use LF line endings for Ubuntu")

        for nginx_cfg in (REPO_ROOT / "frontend" / "nginx.conf", REPO_ROOT / "deploy" / "ubuntu" / "nginx" / "ai-audit.conf"):
            text = nginx_cfg.read_text(encoding="utf-8")
            self.assertIn("/api/audit/runs/[^/]+/events", text)
            self.assertIn("proxy_buffering off;", text)

    def test_ubuntu_dockerfiles_compose_and_installer_readiness(self):
        backend_df = (REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("COPY utils ./utils", backend_df)

        engine_df = (REPO_ROOT / "audit-engine" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("/usr/local/bin/docker", engine_df)
        self.assertIn("git", engine_df)

        compose_ubuntu = (REPO_ROOT / "deploy" / "ubuntu" / "docker-compose.ubuntu.yml").read_text(encoding="utf-8")
        self.assertIn("AUDIT_DATA_DIR:", compose_ubuntu)
        self.assertIn("AUDIT_MODELS_DIR:", compose_ubuntu)
        self.assertIn("AUDIT_BRIDGE_ADVERTISE_HOST:", compose_ubuntu)
        self.assertIn("ai_audit_scanner_net", compose_ubuntu)

        install_sh = (REPO_ROOT / "deploy" / "ubuntu" / "install.sh").read_text(encoding="utf-8")
        for img in (
            "ai-audit-llm-redteam:3.2",
            "ai-audit-mcp-a2a:3.2",
            "ai-audit-ml-adversarial:3.2",
            "ai-audit-model-forensics:3.2",
            "ai-audit-voice-adversarial:3.2",
            "ai-audit-mlops-prober:3.2",
            "ai-audit-trivy-cache",
        ):
            self.assertIn(img, install_sh)

    def test_scanner_network_override_and_bridge_advertise_host(self):
        from engine.provider_bridge import OpenAIProviderBridge
        garak_tool = copy.deepcopy(next(t for t in tools_mgr.DEFAULT_TOOLS if t["slug"] == "garak"))
        with patch.dict(os.environ, {"AUDIT_SCANNER_NETWORK": "ai_audit_scanner_net"}, clear=False):
            cmd = tools_mgr._build_docker_command(
                garak_tool, garak_tool["docker_image"], ["--help"], container_name="audit-garak-net"
            )
            net_idx = cmd.index("--network")
            self.assertEqual(cmd[net_idx + 1], "ai_audit_scanner_net")
            self.assertIn("host.docker.internal:host-gateway", cmd)

        with patch.dict(os.environ, {"AUDIT_BRIDGE_ADVERTISE_HOST": "audit-engine"}, clear=False):
            bridge = OpenAIProviderBridge(provider_id="p1")
            bridge.port = 43210
            self.assertEqual(bridge.base_url, "http://audit-engine:43210/v1")
            self.assertEqual(bridge.endpoint, "http://audit-engine:43210/v1/chat/completions")

    def test_stage_plugin_source_and_specialized_15_asset_bindings(self):
        from engine import runner
        with tempfile.TemporaryDirectory() as tmp:
            work_base = Path(tmp) / "scanner-tmp"
            src_dir = Path(tmp) / "model-src"
            work_base.mkdir()
            src_dir.mkdir()
            (src_dir / "config.json").write_text('{"model_type": "gpt2"}', encoding="utf-8")
            (src_dir / "weights.safetensors").write_bytes(b"binary-weights")
            with patch.dict(os.environ, {"AUDIT_SCANNER_HOST_WORK_DIR": str(work_base)}, clear=False):
                staged = runner._stage_plugin_source(str(src_dir), "model")
                self.assertIsNotNone(staged)
                self.assertEqual(staged.parent.resolve(), work_base.resolve())
                self.assertTrue((staged / "config.json").exists())
                self.assertFalse((staged / "weights.safetensors").exists())

        mlops_tool = next(t for t in tools_mgr.DEFAULT_TOOLS if t["slug"] == "mlops-prober")
        mlops_target = {
            "id": "t-mlops", "type": "model", "asset_category": "mlops", "audit_mode": "grey-box",
            "connection": {"kind": "mlops_api", "mlops_api": {"url": "http://127.0.0.1:5050", "platform": "mlflow"}},
            "context": {},
        }
        self.assertIsNone(runner._plugin_skip_reason(mlops_tool, mlops_target))
        extracted = runner._extract_specialized_plugin_vars(mlops_target, mlops_target["connection"], {})
        self.assertEqual(extracted["endpoint"], "http://127.0.0.1:5050")
        self.assertEqual(extracted["service_kind"], "mlflow")

        voice_tool = next(t for t in tools_mgr.DEFAULT_TOOLS if t["slug"] == "voice-adversarial")
        voice_target = {
            "id": "t-voice", "type": "model", "asset_category": "voice_speech", "audit_mode": "black-box",
            "connection": {"kind": "openai_audio", "openai_audio": {"url": "http://127.0.0.1:8005/v1/audio/transcriptions", "bearer_token": "tok-v"}},
            "context": {},
        }
        self.assertIsNone(runner._plugin_skip_reason(voice_tool, voice_target))
        extracted_v = runner._extract_specialized_plugin_vars(voice_target, voice_target["connection"], {})
        self.assertEqual(extracted_v["endpoint"], "http://127.0.0.1:8005/v1/audio/transcriptions")
        self.assertEqual(extracted_v["api_key"], "tok-v")


if __name__ == "__main__":
    unittest.main()
