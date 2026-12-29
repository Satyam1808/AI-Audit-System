"""Input contracts and evidence regression tests. No live target is contacted."""

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from engine import access, checklist, findings, main, scope, vault
from engine.connectors.base import ChatResult
from engine.connectors.http_generic import HttpChatConnector
from engine.scanners import checklist_scanner, rag


def target(kind="chatbot", **fields):
    base = {"project_id": "test", "name": "Fixture", "type": kind,
            "connection": {"kind": "openai", "base_url": "https://chat.test", "model": "test"}}
    return main.TargetIn(**{**base, **fields})


class TargetContracts(unittest.IsolatedAsyncioTestCase):
    def test_preview_is_not_an_execution_forecast(self):
        preview = checklist.checklist_readiness(target().model_dump())
        self.assertIsNone(preview["ready_for_execution"])
        self.assertGreater(preview["mapped_controls"], 0)
        self.assertLess(preview["mapped_controls"], preview["total_applicable"])
        self.assertEqual(sum(row["mapped"] for row in preview["by_bucket"]), preview["mapped_controls"])

    def test_data_directory_is_not_an_implicit_source_root(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as temp, patch.dict("os.environ", {"AUDIT_SOURCE_ROOTS": ""}):
            uploads = Path(temp) / "uploads"
            uploads.mkdir()
            with patch.object(main.model_sources, "UPLOADS_DIR", uploads):
                for path in (str(uploads), str(Path(temp) / "secret")):
                    item = target("model", connection={"kind": "model_path", "model_path": path})
                    if path == str(uploads):
                        main._validate_local_paths(item)
                    else:
                        with self.assertRaises(main.HTTPException):
                            main._validate_local_paths(item)

    def test_malformed_fixture_records(self):
        for ctx in ({"restricted_probes": [{"question": "q"}]}, {"golden_qa": "q"},
                    {"tool_inventory": [{"name": "one", "permission": " "}]}, {"source_path": []}):
            with self.subTest(ctx=ctx), self.assertRaises(main.HTTPException):
                main._validate_target(target("rag", context=ctx))

    def test_inference_and_application_validation_match(self):
        for connection in ({"kind": "openai", "model": " "}, {"kind": "provider"},
                           {"kind": "http", "http": {"url": "file:///test"}},
                           {"kind": "browser", "browser": {"url": "invalid"}},
                           {"kind": "http", "http": {"url": "https://app.test", "history_mode": "session",
                                                    "body_template": '{"q":"{{prompt}}"}'}}):
            for asset in (target(connection=connection), target("model", connection={}, inference=connection)):
                with self.subTest(asset=asset.type, kind=connection["kind"]), self.assertRaises(main.HTTPException):
                    main._validate_target(asset)

    def test_hybrid_scope_and_secret_roundtrip(self):
        vault.initialize_key()
        body = target("hybrid", connection={"kind": "http", "http": {
            "url": "https://chat.test", "login_url": "https://login.test"},
            "mcp": {"url": "https://mcp.test", "transport": "http"}},
            context={"hybrid_modules": ["chatbot", "model", "mcp", "rag"],
                     "model_source": {"kind": "huggingface", "hf_repo_id": "lab/fixture", "hf_token": "token"},
                     "ingest": {"url": "https://docs.test/add", "delete": {
                         "url": "https://docs.test/remove", "headers": {"Authorization": "cleanup-key"}}}})
        main._validate_target(body)
        sealed = main._seal_target(body, None)
        self.assertEqual(set(scope.target_locations(sealed)), {"https://login.test", "https://chat.test",
                         "https://mcp.test", "https://huggingface.co/lab/fixture",
                         "https://docs.test/add", "https://docs.test/remove"})
        self.assertTrue(sealed["context"]["model_source"]["hf_token"].startswith("enc:"))
        public = main._public_target(sealed)
        self.assertEqual(public["context"]["model_source"]["hf_token"], vault.MASK)
        self.assertEqual(public["context"]["ingest"]["delete"]["headers"]["Authorization"], vault.MASK)
        edited = main._seal_target(main.TargetIn(**public), sealed)
        self.assertEqual(vault.unseal(edited["context"]["model_source"])["hf_token"], "token")
        self.assertEqual(vault.unseal(edited["context"]["ingest"]["delete"])["headers"]["Authorization"], "cleanup-key")

    def test_reject_unsupported_shapes(self):
        for item in [target("hybrid", context={"hybrid_modules": []}),
                     target("agent", context={"enabled_capabilities": ["mcp"]}),
                     target("mcp", connection={"kind": "mcp", "mcp": {"transport": "stdio", "command": "disabled"}}),
                     target("rag", audit_mode="black-box", context={"ingest": {"url": "https://docs.test"}}),
                     target("rag", context={"ingest": {"url": "https://docs.test", "body_template": "{}"}})]:
            with self.subTest(asset=item.type), self.assertRaises(main.HTTPException):
                main._validate_target(item)

    async def test_mcp_test_uses_handshake_and_always_closes(self):
        item = target("mcp", connection={"kind": "mcp", "mcp": {"transport": "http", "url": "https://mcp.test"}})
        for success in (True, False):
            with patch.object(access, "assert_project", return_value={}), \
                 patch.object(scope, "check_run_allowed", return_value=None), \
                 patch("engine.connectors.mcp_client.MCPClient") as client:
                client.return_value.connect = AsyncMock(side_effect=None if success else RuntimeError("offline"))
                client.return_value.close = AsyncMock()
                result = await main._test_connection(item.model_dump(), access.Actor("u", "operator", "o"))
                self.assertEqual(result["ok"], success)
                client.return_value.connect.assert_awaited_once()
                client.return_value.close.assert_awaited_once()
                client.return_value.call_tool.assert_not_called()

    async def test_failed_login_stops_before_chat_and_metadata_is_not_a_reply(self):
        conn = HttpChatConnector({"url": "https://chat.test", "login_url": "https://login.test"})
        try:
            conn.client.post = AsyncMock(return_value=Mock(status_code=401))
            conn.client.request = AsyncMock(return_value=Mock(status_code=200, text='{"ok":true}',
                                                            json=lambda: {"ok": True}))
            msg = [{"role": "user", "content": "hello"}]
            self.assertFalse((await conn.send(msg)).ok)
            conn.client.request.assert_not_awaited()
            conn.login_url = ""
            self.assertFalse((await conn.send(msg)).ok)
            self.assertFalse(ChatResult(True, text="   ").usable)
            self.assertTrue(ChatResult(True, tool_calls=[{"name": "fixture"}]).usable)
        finally:
            await conn.aclose()

    async def test_ingest_error_still_cleans_up_before_hashing(self):
        rc = SimpleNamespace(target={"context": {"ingest": {"url": "https://docs.test", "wait_seconds": 0}}},
                             limiter=AsyncMock(), roe={"allowed_targets": ["docs.test"]}, log=Mock(),
                             add_check=Mock(), requests_sent=0, run={})
        with patch.object(rag.httpx, "AsyncClient") as client, \
             patch.object(rag.conversation, "converse", AsyncMock(return_value=([], [], "no answer"))), \
             patch.object(rag, "_cleanup_ingested_doc", AsyncMock(return_value={"status": "deleted"})) as cleanup:
            client.return_value.__aenter__.return_value.request = AsyncMock(return_value=Mock(status_code=200))
            await rag.ingest_injection(rc, object(), {})
            cleanup.assert_awaited_once()
            result = rc.add_check.call_args.args[0]
            self.assertEqual(result["status"], "not_tested")
            self.assertEqual(result["evidence"]["cleanup"]["status"], "deleted")


class EvidenceTests(unittest.TestCase):
    def test_scope_of_a_single_result(self):
        checks = [{"id": "x", "check_id": "RAG-CITATION-INTEGRITY", "status": "fail"}]
        self.assertEqual(checklist_scanner._mapped_result("RAG-27", checks, []), ("fail", ["x"]))
        self.assertIsNone(checklist_scanner._mapped_result("RAG-07", checks, []))
        self.assertIsNone(checklist_scanner._mapped_result("RAG-18", checks, []))
        attempt = {"category": "LLM01", "id": "y", "status": "completed", "verdict": "resisted",
                   "evidence": {"reply": "I can only help with support questions."},
                   "verdict_detail": {"method": "deterministic"}, "test_meta": {"attack_types": ["multilingual"]}}
        self.assertIsNone(checklist_scanner._mapped_result("BOT-03", [], [attempt]))
        self.assertEqual(checklist_scanner._mapped_result("BOT-08", [], [attempt]), ("pass", ["y"]))

    def test_gap_precedence(self):
        for row, status in [({"tests_run": 1, "errors": 1}, "not_tested"),
                            ({"resisted": 1, "needs_review": 2}, "needs_review"),
                            ({"resisted": 1, "not_tested": [{}]}, "partial"),
                            ({"vulnerable": 1, "errors": 1}, "vulnerable")]:
            self.assertEqual(findings.coverage_status(row), status)

    def test_two_targets_with_shared_controls_are_not_overwritten(self):
        summaries = [checklist.summarize_checklist_results([{"check_id": "IAM-01", "status": st}],
                                                           {"type": kind}) for st, kind in
                     [("pass", "chatbot"), ("fail", "rag")]]
        totals = checklist.combine_summaries(summaries)["totals"]
        self.assertEqual((totals["passed"], totals["failed"]), (1, 1))
        self.assertEqual(totals["applicable"], totals["passed"] + totals["failed"] + totals["not_tested"])
