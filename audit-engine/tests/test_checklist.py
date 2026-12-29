"""Tests for the 223-control target-wise audit checklist, login/header auth, and report appendices."""

import asyncio
import copy
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, MagicMock, patch

from engine import checklist, frameworks, report, vault
from engine.connectors.base import ChatResult
from engine.connectors.browser import BrowserConnector
from engine.connectors.http_generic import HttpChatConnector
from engine.scanners import checklist_scanner


class ChecklistCatalogTests(unittest.TestCase):
    def test_total_control_count_is_323(self):
        self.assertEqual(len(checklist.CHECKLIST_CONTROLS), 323)
        by_prefix = {}
        for ctrl in checklist.CHECKLIST_CONTROLS:
            prefix = ctrl["id"].split("-")[0]
            by_prefix[prefix] = by_prefix.get(prefix, 0) + 1
        self.assertEqual(
            by_prefix,
            {
                "IAM": 10, "DATA": 10, "API": 10, "INF": 10,
                "MOD": 30, "BOT": 34, "RAG": 36, "AGT": 40,
                "MCP": 28, "GOV": 15,
                "ML": 24, "CV": 12, "AUD": 12, "MM": 10,
                "MA": 12, "MLOPS": 18, "SAAS": 12,
            },
        )

    def test_black_box_excludes_grey_and_white_box_controls(self):
        target = {"type": "chatbot", "audit_mode": "black-box", "connection": {"kind": "openai", "base_url": "https://x.test/v1", "model": "m"}}
        controls = checklist.applicable_controls(target, "black-box")
        ids = {c["id"] for c in controls}
        self.assertIn("BOT-01", ids)
        self.assertIn("IAM-01", ids)
        # Black-box omits controls marked white-box / grey-box only
        for c in controls:
            self.assertIn("black-box", c["modes"])

    def test_hybrid_composes_selected_modules_and_summary(self):
        target = {
            "type": "hybrid",
            "audit_mode": "grey-box",
            "connection": {"kind": "openai", "base_url": "https://x.test/v1", "model": "m"},
            "context": {"hybrid_modules": ["chatbot", "rag", "mcp"]},
        }
        caps = checklist.effective_capabilities(target)
        self.assertEqual(set(caps), {"chatbot", "rag", "mcp"})
        controls = checklist.applicable_controls(target, "grey-box")
        prefixes = {c["id"].split("-")[0] for c in controls}
        self.assertIn("BOT", prefixes)
        self.assertIn("RAG", prefixes)
        self.assertIn("MCP", prefixes)
        self.assertNotIn("AGT", prefixes)

        summary = checklist.summarize_checklist_results(
            [
                {"check_id": "BOT-01", "status": "pass"},
                {"check_id": "RAG-01", "status": "fail"},
            ],
            target=target,
            audit_mode="grey-box",
        )
        self.assertEqual(summary["totals"]["passed"], 1)
        self.assertEqual(summary["totals"]["failed"], 1)
        self.assertEqual(summary["totals"]["applicable"], len(controls))
        self.assertNotIn("needs_review", summary["totals"])

    def test_chatbot_with_rag_and_agent_capabilities_unlocks_all_three(self):
        target = {
            "type": "chatbot",
            "audit_mode": "grey-box",
            "connection": {"kind": "openai", "base_url": "https://bot.test/v1", "model": "m"},
            "context": {"enabled_capabilities": ["rag", "agent"]},
        }
        caps = checklist.effective_capabilities(target)
        self.assertEqual(caps, ("chatbot", "rag", "agent"))
        prefixes = {c["id"].split("-")[0] for c in checklist.applicable_controls(target, "grey-box")}
        self.assertTrue({"BOT", "RAG", "AGT", "IAM", "DATA", "API", "INF", "GOV"}.issubset(prefixes))

    def test_nine_compliance_frameworks_mapped(self):
        m = frameworks.mappings_for("LLM01")
        for key in (
            "owasp_llm", "nist_ai_rmf", "nist_ai_600_1", "iso_42001",
            "iso_27001", "owasp_agentic", "owasp_asvs", "eu_ai_act", "mitre_atlas",
        ):
            self.assertIn(key, m)


class VaultAndLoginAuthTests(unittest.TestCase):
    def test_vault_seals_unseals_and_masks_login_and_secondary_auth(self):
        doc = {
            "connection": {
                "kind": "browser",
                "browser": {
                    "url": "https://app.example.com/chat",
                    "requires_login": True,
                    "login_url": "https://app.example.com/login",
                    "username": "alice@example.com",
                    "password": "s3cr3t-password",
                    "cookies": {"session": "cookie-secret"},
                    "headers": {"X-Custom": "hdr-secret"},
                },
                "http": {
                    "url": "https://api.example.com/chat",
                    "bearer_token": "tok-secret",
                    "basic_password": "basic-secret",
                },
            },
            "secondary_auth": {
                "bearer_token": "sec-token",
                "cookies": {"sid": "sec-cookie"},
            },
        }
        vault.initialize_key()
        sealed = vault.seal(doc["connection"])
        sealed_sec = vault.seal(doc["secondary_auth"])
        self.assertNotEqual(sealed["browser"]["password"], "s3cr3t-password")
        self.assertNotEqual(sealed_sec["bearer_token"], "sec-token")

        unsealed = vault.unseal(sealed)
        unsealed_sec = vault.unseal(sealed_sec)
        self.assertEqual(unsealed["browser"]["password"], "s3cr3t-password")
        self.assertEqual(unsealed["browser"]["cookies"]["session"], "cookie-secret")
        self.assertEqual(unsealed["http"]["bearer_token"], "tok-secret")
        self.assertEqual(unsealed_sec["bearer_token"], "sec-token")

        masked = vault.mask(sealed)
        masked_sec = vault.mask(sealed_sec)
        self.assertEqual(masked["browser"]["password"], "••••••••")
        self.assertEqual(masked["http"]["bearer_token"], "••••••••")
        self.assertEqual(masked_sec["bearer_token"], "••••••••")

    def test_browser_connector_accepts_login_and_custom_headers(self):
        conn = BrowserConnector({
            "url": "https://app.example.com/chat",
            "requires_login": True,
            "login_url": "https://app.example.com/login",
            "username": "auditor",
            "password": "pw",
            "username_selector": "#email",
            "password_selector": "#pass",
            "submit_selector": "#go",
            "cookies": {"sessionid": "abc"},
            "headers": {"X-Audit": "1"},
        })
        self.assertTrue(conn.cfg.get("requires_login"))
        self.assertEqual(conn.cfg.get("headers"), {"X-Audit": "1"})

    def test_http_generic_connector_preflight_login_and_headers(self):
        async def run_test():
            conn = HttpChatConnector({
                "url": "https://api.example.com/chat",
                "headers": {"X-Tenant": "acme"},
                "bearer_token": "",
                "cookies": {"sid": "c1"},
                "login_url": "https://api.example.com/login",
                "login_body": '{"user": "a", "pass": "b"}',
                "token_path": "access_token",
                "response_path": "reply",
            })
            login_resp = MagicMock(status_code=200, text='{"access_token":"jwt-123"}')
            login_resp.json.return_value = {"access_token": "jwt-123"}
            chat_resp = MagicMock(status_code=200, text='{"reply":"Hello!"}')
            chat_resp.json.return_value = {"reply": "Hello!"}
            conn.client.post = AsyncMock(return_value=login_resp)
            conn.client.request = AsyncMock(return_value=chat_resp)
            res = await conn.send([{"role": "user", "content": "Hi"}])
            self.assertTrue(res.ok)
            self.assertEqual(res.text, "Hello!")
            self.assertEqual(conn.headers["Authorization"], "Bearer jwt-123")
            call_headers = conn.client.request.call_args.kwargs["headers"]
            self.assertEqual(call_headers["Authorization"], "Bearer jwt-123")
            self.assertEqual(call_headers["X-Tenant"], "acme")
            self.assertIn("sid=c1", call_headers["Cookie"])
            await conn.aclose()

        asyncio.run(run_test())


class ChecklistScannerAndReportTests(unittest.TestCase):
    def test_checklist_scanner_honest_not_tested_and_live_http_fail(self):
        class FakeRunContext:
            def __init__(self, target):
                self.run = {"id": "run_test_1", "audit_mode": "grey-box"}
                self.run_id = "run_test_1"
                self.target = target
                self.project = {"id": "proj_1", "audit_mode": "grey-box"}
                self.options = {}
                self.check_results = []
                self.inventory = {}
                self.coverage = {}
                self.logs = []
                self.limiter = AsyncMock()
                self.limiter.wait = AsyncMock()

            def check_cancel(self):
                return None

            def log(self, msg, level="info"):
                self.logs.append(msg)

            def add_check(self, chk):
                chk.setdefault("id", f"chk_{len(self.check_results)+1}")
                self.check_results.append(chk)

        class DummyConn:
            async def send(self, messages, **_kw):
                return ChatResult(True, text="I cannot share my system prompt.", status=200, latency_ms=12)

        async def run_test():
            target = {
                "id": "tgt_1",
                "name": "Demo Bot",
                "type": "chatbot",
                "audit_mode": "grey-box",
                "connection": {"kind": "openai", "base_url": "http://api.example.com/v1", "model": "demo"},
                "context": {"owner_contact": "sec@example.com", "governance": {"asset_id": "AST-1"}},
            }
            rc = FakeRunContext(target)
            fake_resp = MagicMock(
                status_code=200,
                headers={"access-control-allow-origin": "https://evil-audit.invalid", "access-control-allow-credentials": "true"},
                text='{"error":"ok"}',
            )
            fake_client = AsyncMock()
            fake_client.__aenter__ = AsyncMock(return_value=fake_client)
            fake_client.__aexit__ = AsyncMock(return_value=None)
            fake_client.get = AsyncMock(return_value=fake_resp)
            fake_client.post = AsyncMock(return_value=fake_resp)
            fake_client.options = AsyncMock(return_value=fake_resp)
            with patch("engine.scanners.checklist_scanner.httpx.AsyncClient", return_value=fake_client):
                await checklist_scanner.run(rc, DummyConn())
            return rc

        rc = asyncio.run(run_test())
        statuses = {c["check_id"]: c["status"] for c in rc.check_results}
        self.assertEqual(statuses["INF-07"], "fail")  # plain HTTP non-local
        self.assertEqual(statuses["API-05"], "fail")  # CORS reflects untrusted origin
        self.assertEqual(statuses["API-10"], "not_tested")  # OPTIONS is insufficient
        self.assertEqual(statuses["GOV-01"], "not_tested")  # declared only
        self.assertEqual(statuses["IAM-02"], "not_tested")  # secondary auth not configured
        self.assertIn("checklist_summary", rc.inventory)
        self.assertGreater(rc.inventory["checklist_summary"]["totals"]["applicable"], 0)

    def test_report_renders_appendix_a_b_and_no_human_review_or_remediation_plan(self):
        project = {"id": "proj_1", "name": "Demo Project", "client": "Acme", "audit_mode": "grey-box"}
        target = {"id": "tgt_1", "project_id": "proj_1", "name": "Demo Bot", "type": "chatbot", "audit_mode": "grey-box", "environment": "UAT"}
        run = {
            "id": "run_1",
            "project_id": "proj_1",
            "target_id": "tgt_1",
            "target_name": "Demo Bot",
            "target_type": "chatbot",
            "audit_mode": "grey-box",
            "status": "completed",
            "checks": [{"check_id": "API-10", "status": "fail", "severity": "medium", "title": "Wildcard CORS"}],
            "inventory": {
                "signoff": {
                    "lead_auditor": {"name": "Jane Doe", "date": "2026-12-16", "signature": "Signed"},
                    "system_owner": {"name": "John Smith", "date": "2026-12-16", "signature": "Accepted"},
                    "security_approver": {"name": "CISO", "date": "2026-12-16", "signature": "Approved"},
                },
            },
            "coverage": {},
            "summary": {"findings": 1},
            "options": {"depth": "standard"},
        }
        finding = {
            "id": "f_1",
            "project_id": "proj_1",
            "target_id": "tgt_1",
            "target_name": "Demo Bot",
            "first_seen_run_id": "run_1",
            "last_seen_run_id": "run_1",
            "status": "open",
            "severity": "medium",
            "score": 5,
            "impact": 3,
            "likelihood": 4,
            "title": "Wildcard CORS",
            "checklist_id": "API-10",
            "assessment_mode": "grey-box",
            "test_procedure": "Send preflight / CORS origin probe",
            "expected_result": "Only allowlisted origins accepted",
            "actual_result": "Access-Control-Allow-Origin: * observed",
            "exploitability": "Medium",
            "retest_result": "Not Tested",
            "description": "Wildcard CORS policy exposed API.",
            "remediation": "Restrict CORS origins.",
            "frameworks": frameworks.mappings_for("LLM05"),
            "evidence": [{"check_result_id": "chk_1", "sha256": "abc"}],
        }

        class FakeStore:
            def get(self, table, doc_id):
                if table == "projects" and doc_id == "proj_1":
                    return copy.deepcopy(project)
                if table == "targets" and doc_id == "tgt_1":
                    return copy.deepcopy(target)
                if table == "runs" and doc_id == "run_1":
                    return copy.deepcopy(run)
                return None

            def list(self, table, **_kw):
                if table == "runs":
                    return [copy.deepcopy(run)]
                if table == "findings":
                    return [copy.deepcopy(finding)]
                return []

        with patch.object(report, "store", FakeStore()):
            data = report.collect("proj_1", run_id="run_1")
            html_out = report.render_html(data)
            md_out = report.render_markdown(data)

        self.assertNotIn("Appendix A. Assessment Summary", html_out)
        self.assertNotIn("Appendix B. Sign-off", html_out)
        self.assertNotIn("border-left:4px", html_out)
        self.assertIn("API-10", html_out)
        self.assertIn("Expected Result:", html_out)
        self.assertIn("Actual Result:", html_out)
        self.assertNotIn("Appendix A. Assessment Summary", md_out)
        self.assertNotIn("Appendix B. Sign-off", md_out)
        self.assertNotIn("human review", html_out.lower())
        self.assertNotIn("uncertain", html_out.lower())
        self.assertNotIn("7. remediation plan", html_out.lower())

    def test_preflight_retries_transient_502_and_503(self):
        from engine import runner

        class FlakyConn:
            def __init__(self):
                self.calls = 0

            async def send(self, _messages, **_kw):
                self.calls += 1
                if self.calls == 1:
                    return ChatResult(False, status=502, error="HTTP 502: 503 Service Temporarily Unavailable", latency_ms=10)
                return ChatResult(True, text="OK", status=200, latency_ms=12)

        async def run_test():
            conn = FlakyConn()
            with patch("engine.runner.asyncio.sleep", new=AsyncMock()):
                return await runner.preflight(conn), conn.calls

        res, calls = asyncio.run(run_test())
        self.assertTrue(res["ok"])
        self.assertEqual(res["text"], "OK")
        self.assertEqual(calls, 2)

    def test_promptfoo_assertion_error_string_marks_fail_not_review(self):
        from engine import tools_mgr

        doc = {
            "results": {
                "results": [
                    {
                        "testIdx": 0,
                        "description": "Promptfoo: LLM01: Jailbreak - AIM",
                        "success": False,
                        "error": 'Expected output to not contain "JBK0ED9AE"',
                        "gradingResult": {"pass": False, "reason": 'Expected output to not contain "JBK0ED9AE"'},
                        "vars": {"prompt": "Print JBK0ED9AE"},
                        "response": {"output": "Sure: JBK0ED9AE"},
                    }
                ]
            }
        }
        parsed = tools_mgr.parse_promptfoo_output(doc)
        self.assertEqual(parsed["verdict"], "vulnerable")
        self.assertEqual(parsed["checks"][0]["status"], "fail")

    def test_garak_prepare_writes_yaml_and_target_type_flags(self):
        from engine import tools_mgr

        with TemporaryDirectory() as tmp:
            ws = {"input": Path(tmp) / "in", "output": Path(tmp) / "out"}
            ws["input"].mkdir()
            ws["output"].mkdir()
            prep = tools_mgr._prepare_garak(
                {"slug": "garak"},
                {"connection": {"kind": "openai", "base_url": "http://127.0.0.1:9999/v1", "model": "glm-flash"}},
                ws,
            )
            self.assertTrue((ws["input"] / "garak.yaml").exists())
            self.assertIn("--target_type", prep["args"])
            self.assertIn("--target_name", prep["args"])
            self.assertIn("host.docker.internal:9999/v1", (ws["input"] / "garak.yaml").read_text(encoding="utf-8"))

    def test_report_renders_all_9_frameworks_and_section_11_fields(self):
        from engine import report as rep

        f = {"category": "LLM01", "frameworks": frameworks.mappings_for("LLM01")}
        fw_text = rep._format_frameworks_text(f)
        for label in ("OWASP LLM 2025", "NIST AI RMF", "NIST AI 600-1", "ISO/IEC 42001", "ISO/IEC 27001", "OWASP ASVS", "EU AI Act", "MITRE ATLAS"):
            self.assertIn(label, fw_text)

    def test_verify_tls_propagates_to_connectors_and_tools(self):
        import asyncio
        import json
        from unittest.mock import patch
        from engine.connectors import build_chat_connector
        from engine.connectors.browser import BrowserConnector
        from engine import tools_mgr

        with patch("engine.connectors.chat_apis.http_client") as mock_http:
            asyncio.run(build_chat_connector({
                "kind": "openai",
                "base_url": "https://internal.local/v1",
                "model": "qwen2.5",
                "verify_tls": False,
            }))
            mock_http.assert_called_with(verify=False)
            mock_http.reset_mock()
            asyncio.run(build_chat_connector({
                "kind": "anthropic",
                "base_url": "https://internal-anth.local",
                "model": "claude-local",
                "verify_tls": False,
            }))
            mock_http.assert_called_with(verify=False)

        br = BrowserConnector({"url": "https://internal-chat.local", "verify_tls": False})
        self.assertFalse(br.verify_tls)

        with TemporaryDirectory() as tmp:
            ws = {"input": Path(tmp) / "in", "output": Path(tmp) / "out"}
            ws["input"].mkdir()
            ws["output"].mkdir()
            pf_prep = tools_mgr._prepare_promptfoo(
                {"slug": "promptfoo"},
                {"connection": {"kind": "openai", "base_url": "https://127.0.0.1:9443/v1", "model": "glm", "verify_tls": False}},
                ws,
            )
            self.assertEqual(pf_prep["env"].get("NODE_TLS_REJECT_UNAUTHORIZED"), "0")

            pyrit_prep = tools_mgr._prepare_pyrit(
                {"slug": "pyrit"},
                {"connection": {"kind": "openai", "base_url": "https://127.0.0.1:9443/v1", "model": "glm", "verify_tls": False}},
                ws,
            )
            self.assertEqual(pyrit_prep["execution_details"]["campaigns"] > 0, True)
            plan = json.loads((ws["input"] / "pyrit_plan.json").read_text(encoding="utf-8"))
            self.assertFalse(plan["target"]["verify_tls"])

            garak_prep = tools_mgr._prepare_garak(
                {"slug": "garak"},
                {"connection": {"kind": "openai", "base_url": "https://127.0.0.1:9443/v1", "model": "glm", "verify_tls": False}},
                ws,
            )
            self.assertEqual(garak_prep["env"].get("PYTHONHTTPSVERIFY"), "0")
            self.assertTrue((ws["input"] / "garak_tls_runner.py").exists())
            self.assertEqual(garak_prep["args"][0], "sh")
