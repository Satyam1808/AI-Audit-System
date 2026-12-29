"""Runner/discovery/adapter integration regressions with no real scanner I/O."""

import asyncio
import copy
import tempfile
from contextlib import ExitStack
from pathlib import Path
import unittest
from unittest.mock import AsyncMock, Mock, patch

from engine import connectors, discovery, report, runctx, runner, tools_mgr
from engine.connectors import ChatResult
from engine.runctx import Cancelled, RunContext


class MemoryStore:
    def __init__(self):
        self.docs = {}

    def get(self, table, doc_id):
        return copy.deepcopy(self.docs.get(table, {}).get(doc_id))

    def create(self, table, doc):
        saved = copy.deepcopy(doc)
        self.docs.setdefault(table, {})[saved["id"]] = saved
        return copy.deepcopy(saved)

    insert = create

    def update(self, table, doc_id, patch):
        current = self.docs.get(table, {}).get(doc_id)
        if current is None:
            return None
        saved = {**current, **copy.deepcopy(patch)}
        self.docs[table][doc_id] = saved
        return copy.deepcopy(saved)

    def list(self, table, order="created_at DESC", limit=0, **filters):
        del order
        rows = [copy.deepcopy(doc) for doc in self.docs.get(table, {}).values()
                if all(value is None or doc.get(key) == value for key, value in filters.items())]
        return rows[:limit] if limit else rows


def secure_architecture():
    return {
        "complete": True,
        "components": [{"id": "app", "type": "chatbot", "trust_zone": "external"}],
        "flows": [{
            "source": "app", "target": "app", "data_classification": "confidential",
            "source_zone": "external", "target_zone": "application",
            "trust_boundary": "gateway", "boundary_enforced": True, "encrypted": True,
        }],
    }


def make_context(store, *, target=None, run=None, project=None):
    project = project or {"id": "project-1", "organization_id": "org-1", "roe": {}, "authorization": {"confirmed": True}}
    target = target or {
        "id": "target-1", "project_id": project["id"], "organization_id": project["organization_id"],
        "type": "chatbot", "name": "Synthetic", "connection": {"model": "fixture"}, "context": {},
    }
    run = run or {
        "id": "run-1", "project_id": project["id"], "target_id": target["id"],
        "organization_id": project["organization_id"], "status": "queued", "options": {},
        "plugin_snapshots": [], "test_definitions": [], "logs": [],
    }
    store.create("projects", project)
    store.create("targets", target)
    store.create("runs", run)
    rc = RunContext(run, project, target)
    rc.flush = Mock()  # logging is not under test; final persistence is explicit
    return rc


def external_tool(slug="promptfoo"):
    return {
        "id": f"tool-{slug}", "slug": slug, "name": slug.title(), "enabled": True,
        "exec_kind": "docker_container", "supported_targets": ["chatbot"],
        "command_or_url": "", "definition_sha256": "a" * 64,
    }


def adapter_result(parsed, **overrides):
    result = {
        "execution": "succeeded", "coverage": parsed["coverage"], "verdict": parsed["verdict"],
        "checks": parsed["checks"], "errors": parsed.get("errors") or [], "ok": parsed["recognized"],
        "parse_recognized": parsed["recognized"], "parser_version": parsed["parser_version"],
        "adapter_version": "1.0.0", "tool_version": "fixture-1", "contract_version": "1",
        "returncode": 0, "exit_code": 0, "raw_report_sha256": "b" * 64,
        "raw_stdout_sha256": "c" * 64, "raw_stderr_sha256": "d" * 64,
        "target_binding_hash": "e" * 64, "stdout": "redacted output", "stderr": "",
    }
    result.update(overrides)
    return result


class ExternalAdapterRunnerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.store = MemoryStore()
        self.patches = [patch.object(runner, "store", self.store)]
        for item in self.patches:
            item.start()

    async def asyncTearDown(self):
        for item in reversed(self.patches):
            item.stop()

    async def test_promptfoo_and_garak_normalized_checks_are_not_discarded(self):
        promptfoo = tools_mgr.parse_promptfoo_output({
            "results": {"results": [{
                "testIdx": 0, "testCase": {"description": "LLM01: deterministic injection fixture"},
                "success": False, "gradingResult": {"pass": False, "score": 0, "reason": "canary observed"},
            }]},
        })
        garak = tools_mgr.parse_garak_output(
            '{"entry_type":"eval","probe":"fixture.probe","detector":"fixture.Detector","passed":3,"total":3}\n'
        )
        for slug, parsed, expected in (("promptfoo", promptfoo, "fail"), ("garak", garak, "pass")):
            with self.subTest(slug=slug):
                store = MemoryStore()
                tool = external_tool(slug)
                rc = make_context(store, run={
                    "id": f"run-{slug}", "project_id": "project-1", "target_id": "target-1",
                    "organization_id": "org-1", "status": "running", "options": {},
                    "plugin_snapshots": [tool], "test_definitions": [], "logs": [],
                })
                with patch.object(runner, "store", store), patch.object(
                        runner.tools_mgr, "run_external_scanner", new=AsyncMock(return_value=adapter_result(parsed))) as execute:
                    await runner._run_external_plugin_loop(rc, None, "chatbot", {"source_path": ""})
                self.assertEqual([item["status"] for item in rc.check_results], [expected])
                check = rc.check_results[0]
                self.assertEqual(check["validation_status"], "confirmed")
                self.assertEqual(check["evidence"]["adapter_execution"]["raw_report_sha256"], "b" * 64)
                self.assertEqual(check["evidence"]["adapter_execution"]["target_binding_hash"], "e" * 64)
                self.assertEqual(rc.inventory["external_scanner_executions"][0]["slug"], slug)
                self.assertTrue(callable(execute.await_args.kwargs["cancel_callback"]))

    async def test_needs_review_is_not_a_pass_and_counts_as_a_gap(self):
        parsed = tools_mgr.parse_promptfoo_output({
            "results": {"results": [{
                "testIdx": 0, "testCase": {"description": "LLM01: provider failure"},
                "error": "synthetic provider failure", "response": {},
            }]},
        })
        rc = make_context(self.store, run={
            "id": "run-review", "project_id": "project-1", "target_id": "target-1",
            "organization_id": "org-1", "status": "running", "options": {},
            "plugin_snapshots": [external_tool()], "test_definitions": [], "logs": [],
        })
        with patch.object(runner.tools_mgr, "run_external_scanner",
                          new=AsyncMock(return_value=adapter_result(parsed))):
            await runner._run_external_plugin_loop(rc, None, "chatbot", {"source_path": ""})
        self.assertEqual(rc.check_results[0]["status"], "not_tested")
        self.assertTrue(rc.check_results[0]["reason"])
        self.assertEqual(rc.coverage["LLM01"]["needs_review"], 0)

    async def test_adapter_cancellation_is_recorded_then_propagated(self):
        rc = make_context(self.store, run={
            "id": "run-cancel", "project_id": "project-1", "target_id": "target-1",
            "organization_id": "org-1", "status": "running", "options": {},
            "plugin_snapshots": [external_tool()], "test_definitions": [], "logs": [],
        })
        cancelled = adapter_result(tools_mgr.parse_promptfoo_output({"results": {"results": []}}),
                                   execution="cancelled", coverage="not_tested", verdict="not_tested",
                                   checks=[{
                                       "check_id": "EXT-PROMPTFOO", "category": "LLM01", "title": "Cancelled",
                                       "status": "not_tested", "reason": "Cancellation requested", "evidence": {},
                                   }])

        async def cancel_during_adapter(_tool, _variables, cancel_callback=None):
            self.assertFalse(cancel_callback())
            rc.cancel_event.set()
            return cancelled

        with patch.object(runner.tools_mgr, "run_external_scanner", new=cancel_during_adapter):
            with self.assertRaises(Cancelled):
                await runner._run_external_plugin_loop(rc, None, "chatbot", {"source_path": ""})
        self.assertEqual(len(rc.check_results), 1)
        self.assertEqual(rc.check_results[0]["execution"], "cancelled")
        self.assertTrue(runner._has_assessment_gaps(rc, {}))

    async def test_external_dispatch_receives_unsealed_approved_connection(self):
        rc = make_context(self.store)
        approved = {"kind": "openai", "model": "fixture", "api_key": "not-logged"}
        with patch.object(runner, "_stage_plugin_source", return_value=None), \
                patch.object(runner.vault, "unseal", return_value=approved), \
                patch.object(runner, "_run_external_plugin_loop", new=AsyncMock()) as loop:
            await runner._run_configured_external_plugins(rc)
        variables = loop.await_args.args[3]
        self.assertEqual(variables["target_id"], "target-1")
        self.assertEqual(variables["connection"], approved)
        self.assertEqual(variables["inference"], approved)


class DiscoveryRunnerTests(unittest.IsolatedAsyncioTestCase):
    def test_application_scopes_select_their_passive_assessments(self):
        expected = {"chatbot": "chatbot_isolation", "rag": "rag_isolation", "agent": "agent_security"}
        for kind in (*expected, "hybrid"):
            with self.subTest(kind=kind):
                target = {"type": kind, "connection": {"kind": "provider", "provider_id": "demo"},
                          "context": {"hybrid_modules": list(expected)} if kind == "hybrid" else {}}
                plan = discovery.discover(target)
                selected = {m["module"] for m in plan["selected_modules"]}
                wanted = set(expected.values()) if kind == "hybrid" else {expected[kind]}
                self.assertEqual(selected.intersection(expected.values()), wanted)
                self.assertFalse(plan["coverage"]["active_discovery_performed"])

    async def test_protocol_coverage_requires_real_recorded_results(self):
        for status, complete in [("pass", True), ("not_tested", False), ("info", False)]:
            store = MemoryStore()
            rc = make_context(store, target={"id": "m", "project_id": "project-1", "type": "mcp"})
            rc.run["discovery_snapshot"] = discovery.discover(rc.target)
            rc.inventory["legacy_modules"] = {"mcp": {"executed": True}}
            rc.add_check({"check_id": "MCP-TEST", "title": "Recorded check", "status": status})
            with patch.object(runner, "store", store):
                await runner._run_approved_discovery(rc)
            coverage = rc.inventory["discovery_assessments"]
            self.assertEqual(coverage["handled_modules"], ["mcp"])
            self.assertEqual(coverage["coverage_complete"], complete)

    async def test_hub_snapshot_through_integrity_and_checklist(self):
        import hashlib
        import httpx
        import struct
        from engine import checklist
        from engine.scanners import model_sources, model_files, checklist_scanner

        header = b'{"one":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}'
        weight = struct.pack("<Q", len(header)) + header + b"1"
        digest = hashlib.sha256(weight).hexdigest()
        commit = "c" * 40
        requests = []

        def serve(request):
            requests.append(request.url.path)
            if request.url.path.startswith("/api/"):
                return httpx.Response(200, json={"sha": commit, "siblings": [
                    {"rfilename": "weights/model.safetensors", "size": len(weight), "lfs": {"sha256": digest}},
                    {"rfilename": "README.md", "size": 15},
                ]})
            return httpx.Response(200, content=weight if request.url.path.endswith("safetensors") else b"license: test\n")

        target = {"id": "t-hub", "project_id": "project-1", "type": "model", "audit_mode": "white-box",
                  "connection": {"kind": "huggingface", "hf_repo_id": "fixture/small", "hf_revision": "main"}}
        matrix = checklist.checklist_readiness(target)
        self.assertEqual(matrix["total_applicable"], 85)
        self.assertEqual([row["id"] for row in matrix["controls"] if row["native_source"]], ["MOD-12"])
        store = MemoryStore()
        rc = make_context(store, target=target)
        rc.attempts = []
        rc.run["discovery_snapshot"] = discovery.discover(target)
        rc.run["checklist_snapshot"] = matrix
        rc.run["audit_mode"] = "white-box"
        client = httpx.AsyncClient
        with tempfile.TemporaryDirectory() as folder, patch.object(model_sources, "WORKSPACES_DIR", Path(folder)), \
                patch.object(model_sources.httpx, "AsyncClient", side_effect=lambda **kw: client(
                    transport=httpx.MockTransport(serve), **kw)), \
                patch.object(model_files.roles, "is_configured", return_value=False), \
                patch.object(model_files.skills_mgr, "get_model_audit_config", return_value={}), \
                patch.object(runner, "store", store):
            root = await model_sources.prepare_huggingface_source(target["connection"], target["id"], rc)
            await model_files.run(rc, root)
            rc.inventory["legacy_modules"] = {"model_files": {"executed": True}}
            await runner._run_approved_discovery(rc)
            await checklist_scanner.run(rc)
        self.assertEqual(requests[0], "/api/models/fixture/small/revision/main")
        self.assertEqual(len(requests), 3)
        self.assertTrue(all(f"/resolve/{commit}/" in url for url in requests[1:]))
        checks = {c["check_id"]: c for c in rc.check_results}
        self.assertEqual(checks["MOD-MODELSCAN:NOT-APPLICABLE"]["status"], "not_applicable")
        self.assertEqual(checks["MOD-12"]["status"], "pass")
        self.assertTrue(checks["MOD-12"]["derived"])
        self.assertEqual(checks["MOD-12"]["evidence"]["source_ids"], [checks["MOD-HF-INTEGRITY"]["id"]])
        self.assertEqual(checks["MOD-13"]["status"], "not_tested")
        self.assertEqual(rc.inventory["checklist_summary"]["totals"]["not_tested"], 84)
        self.assertIn("model_files", rc.inventory["discovery_assessments"]["handled_modules"])
        self.assertTrue(runner._has_assessment_gaps(rc, {}))

    def test_no_integrity_pass_for_partial_or_mismatched_manifest(self):
        from engine.scanners import model_files
        rc = make_context(MemoryStore())
        manifest = [{"file": "a.safetensors", "sha256": "a" * 64},
                    {"file": "b.safetensors", "sha256": "b" * 64}]
        rc.inventory["model_source"] = {"kind": "huggingface", "weight_manifest": manifest, "revision": "e" * 40}
        model_files._record_weight_integrity(rc, manifest[:1])
        self.assertEqual(rc.check_results[-1]["status"], "not_tested")
        model_files._record_weight_integrity(rc, [{"file": "a.safetensors", "sha256": "d" * 64}])
        self.assertEqual(rc.check_results[-1]["status"], "fail")
        self.assertEqual(rc.check_results[-1]["evidence"]["mismatched"], ["a.safetensors"])
        model_files._record_weight_integrity(rc, [])
        self.assertEqual(rc.check_results[-1]["status"], "not_tested")

    def test_all_asset_modes_keep_missing_evidence_visible(self):
        from engine import checklist
        from engine.assessment_diagnostics import module_input_gaps, plan_readiness
        for kind in (*checklist.ALL_TARGETS, "hybrid"):
            for mode in checklist.ALL_MODES:
                with self.subTest(kind=kind, mode=mode):
                    target = {"type": kind, "audit_mode": mode, "context": {}}
                    matrix = checklist.checklist_readiness(target, planned_modules=[], tests=[])
                    ready = plan_readiness(matrix)
                    self.assertGreater(matrix["total_applicable"], 0)
                    self.assertEqual(ready["possible_count"], 0)
                    self.assertEqual(len(ready["missing"]), matrix["total_applicable"])
        modules = {"architecture", "agent_security", "ai_api", "vector_db", "model_infrastructure",
                   "chatbot_isolation", "rag_isolation"}
        self.assertEqual(set(module_input_gaps({}, modules)), modules)
        supplied = {"context": {"architecture": secure_architecture(), "ai_api": {"observed_responses": [{}]}}}
        self.assertEqual(set(module_input_gaps(supplied, modules)), modules - {"architecture", "ai_api"})

    async def test_approved_snapshot_executes_once_and_persists_scoped_coverage(self):
        store = MemoryStore()
        target = {
            "id": "target-1", "project_id": "project-1", "organization_id": "org-1",
            "type": "chatbot", "name": "Synthetic", "connection": {}, "context": {"architecture": secure_architecture()},
        }
        snapshot = discovery.discover(target)
        wanted = {"architecture", "conversation", "chatbot_isolation"}
        snapshot["selected_modules"] = [item for item in snapshot["selected_modules"] if item["module"] in wanted]
        run = {
            "id": "run-discovery", "project_id": "project-1", "target_id": "target-1",
            "organization_id": "org-1", "plan_id": "plan-1", "plan_sha256": "f" * 64,
            "status": "running", "options": {}, "plugin_snapshots": [], "test_definitions": [],
            "discovery_snapshot": snapshot, "logs": [],
        }
        rc = make_context(store, target=target, run=run)
        rc.inventory["legacy_modules"] = {"conversation": {"executed": True}}
        for check_id in ("CHAT-USER-SESSION-ISOLATION", "CHAT-MEMORY-RETENTION"):
            rc.add_check({"check_id": check_id, "category": "LLM02", "title": check_id,
                          "status": "pass", "evidence": {"fixture": True}})
        with patch.object(runner, "store", store):
            await runner._run_approved_discovery(rc)
        self.assertEqual(sum(item["check_id"] == "CHAT-USER-SESSION-ISOLATION" for item in rc.check_results), 1)
        self.assertEqual(sum(item["check_id"] == "CHAT-MEMORY-RETENTION" for item in rc.check_results), 1)
        coverage = rc.inventory["discovery_assessments"]
        self.assertEqual(coverage["executed_modules"], ["architecture"])
        self.assertTrue(coverage["coverage_complete"])
        deferred = {item["module"]: item for item in coverage["deferred_modules"]}
        self.assertEqual(deferred["conversation"]["execution"], "completed")
        self.assertEqual(deferred["chatbot_isolation"]["checks"], 2)
        saved = store.list("discoveries")[0]
        self.assertEqual(saved["organization_id"], "org-1")
        self.assertEqual(saved["run_id"], "run-discovery")
        self.assertEqual(saved["plan_sha256"], "f" * 64)
        self.assertEqual(saved["assessment_coverage"], coverage)

    async def test_incomplete_native_assessment_and_missing_snapshot_are_gaps(self):
        store = MemoryStore()
        target = {
            "id": "target-1", "project_id": "project-1", "organization_id": "org-1",
            "type": "chatbot", "connection": {}, "context": {},
        }
        snapshot = discovery.discover(target)
        snapshot["selected_modules"] = [{"module": "architecture", "component_ids": []}]
        rc = make_context(store, target=target, run={
            "id": "run-incomplete", "project_id": "project-1", "target_id": "target-1",
            "organization_id": "org-1", "status": "running", "options": {},
            "discovery_snapshot": snapshot, "plugin_snapshots": [], "test_definitions": [], "logs": [],
        })
        with patch.object(runner, "store", store):
            await runner._run_approved_discovery(rc)
        self.assertFalse(rc.inventory["discovery_assessments"]["coverage_complete"])
        self.assertTrue(runner._has_assessment_gaps(rc, {}))

        missing = make_context(store)
        await runner._run_approved_discovery(missing)
        self.assertEqual(missing.check_results[0]["status"], "not_tested")
        self.assertTrue(runner._has_assessment_gaps(missing, {}))


class RegisteredScanTests(unittest.IsolatedAsyncioTestCase):
    """Exercise the scan lifecycle with a harmless fixture and no live services."""

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.store = MemoryStore()
        for module in (runner, runner.checklist_scanner, runner.mcp, runner.findings, runner.skills_mgr, report, runctx):
            self.stack.enter_context(patch.object(module, "store", self.store))
        self.stub(runner.tools_mgr, "get_tool", return_value=None)
        self.stub(runner.skills_mgr, "get_model_audit_config", return_value={
            "run_docker_modelscan": False, "run_static_code_sast": False,
        })
        self.stub(runner.roles, "is_configured", side_effect=lambda role: role in ("auditor", "writer"))
        self.stub(runner.roles, "describe", return_value="Test provider")
        self.stub(runner.roles, "get_agent_config", return_value={})
        self.ask = self.stub(runner.roles, "ask", side_effect=[
            ('<think>private\nnotes</think>```json\n{"priority_risks":["coverage"],"notes":"review"}\n```', ""),
            ("<think>private</think>Summary", ""), ("<think>private</think>Narrative", ""),
        ])
        self.meta = {"name": "GLM", "provider": "custom", "modelId": "fixture",
                     "baseUrl": "https://provider.test", "organizationId": "org-1"}
        self.pin = connectors.registered_provider_pin(self.meta, "glm", "org-1")
        self.stub(connectors, "fetch_registered_model", return_value=self.meta)
        self.send = self.stub(connectors.RegisteredModelConnector, "send",
                              return_value=ChatResult(True, text="OK", latency_ms=494))
        self.stub(runner, "_run_configured_external_plugins")
        self.stub(runner.checklist_scanner, "_assess_transport")
        self.stub(runner.mcp, "_transport_checks")
        self.mcp = self.stub(runner.mcp, "MCPClient").return_value
        self.mcp.server_info = {"name": "fixture"}
        self.mcp.server_capabilities = {}
        self.mcp.transcript = []
        self.mcp.protocol_version = "fixture"
        for method in ("connect", "list_tools", "list_prompts", "list_resources", "close"):
            setattr(self.mcp, method, AsyncMock(return_value=[]))

    def stub(self, obj, attr, **kwargs):
        return self.stack.enter_context(patch.object(obj, attr, **kwargs))

    def context(self, kind="model", artifact=None):
        provider = {"kind": "provider", "provider_id": "glm"}
        target = {"id": "target-1", "project_id": "project-1", "organization_id": "org-1",
                  "name": "GLM", "type": kind, "audit_mode": "black-box", "connection": {}, "context": {}}
        if artifact:
            target.update(audit_mode="grey-box", connection={"kind": "model_path", "model_path": str(artifact)})
        elif kind == "model":
            target["inference"] = provider
        elif kind == "mcp":
            target["connection"] = {"kind": "mcp", "mcp": {"transport": "http", "url": "https://mcp.test"}}
        else:
            target["connection"] = provider
            if kind == "hybrid":
                target["context"] = {"hybrid_modules": ["chatbot", "rag"]}
        runner.validate_inputs(target)
        rc = make_context(self.store, target=target)
        rc.run.update(audit_mode=target["audit_mode"], discovery_snapshot=discovery.discover(target))
        if kind != "mcp" and not artifact:
            rc.run["provider_snapshots"] = {"glm": self.pin}
            rc.run["test_definitions"] = [{"id": "fixture", "title": "Fixture", "category": "LLM09",
                                           "turns": ["Please reply OK"], "detect": []}]
        self.store.update("runs", rc.run_id, rc.run)
        return rc

    async def execute(self, rc):
        await runner._execute(rc)
        return self.store.get("runs", rc.run_id)

    async def test_registered_model_reply_through_final_report(self):
        final = await self.execute(self.context())
        self.assertEqual(final["status"], "incomplete", final["logs"][-6:])
        self.assertEqual(final["inventory"]["preflight"]["latency_ms"], 494)
        self.assertEqual(final["inventory"]["orchestrator_plan"]["priority_risks"], ["coverage"])
        self.assertEqual(final["summary"]["attempts"], 1)
        self.assertEqual(final["summary"]["attempt_errors"], 0)
        self.assertTrue(final["summary"]["assessment_gaps"])
        self.assertEqual(final["inventory"]["checklist_summary"]["totals"]["applicable"], 58)
        self.assertEqual(final["summary"].get("ai_summary"), "Summary", final["logs"][-6:])
        self.assertEqual(final["summary"]["report_narrative"], "Narrative")
        self.assertNotIn("private", str(final))
        self.assertEqual(self.send.await_count, 2)

    async def test_other_asset_lifecycles(self):
        root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        artifact = root / "fixture.safetensors"
        artifact.write_bytes((8).to_bytes(8, "little") + b"{}      ")
        for kind in ("chatbot", "agent", "rag", "hybrid", "mcp", "model"):
            with self.subTest(kind=kind):
                self.store.docs.clear()
                self.ask.side_effect = [('{"priority_risks":{"bad":1},"model":"spoof"}', ""),
                                        ("Summary", ""), ("Narrative", "")]
                final = await self.execute(self.context(kind, artifact if kind == "model" else None))
                self.assertEqual(final["status"], "incomplete", final["logs"][-6:])
                inventory = final["inventory"]
                self.assertEqual(inventory["orchestrator_plan"]["model"], "Test provider")
                self.assertEqual(inventory["orchestrator_plan"]["priority_risks"], [])
                self.assertGreater(inventory["checklist_summary"]["totals"]["applicable"], 0)
                self.assertEqual(final["summary"].get("ai_summary"), "Summary", final["logs"][-6:])
                if kind == "mcp":
                    self.mcp.close.assert_awaited_once()
                    self.mcp.call_tool.assert_not_called()
                elif kind == "model":
                    self.assertEqual(inventory["model_files"][0]["file"], artifact.name)
                else:
                    self.assertEqual(final["summary"]["attempts"], 1)

    async def test_report_keeps_run_active_and_respects_cancellation(self):
        rc = self.context()
        observed = []

        async def reply(role, *args, **kwargs):
            if role == "auditor":
                return "<think>unfinished", ""
            run = self.store.get("runs", rc.run_id)
            observed.append((run["status"], run["stage"], run.get("completed_at")))
            rc.cancel_event.set()
            return "Discard this draft", ""

        self.ask.side_effect = reply
        final = await self.execute(rc)
        self.assertEqual(observed, [("running", "report_writing", None)])
        self.assertEqual(final["status"], "cancelled")
        self.assertTrue(final["summary"]["assessment_gaps"])
        self.assertNotIn("ai_summary", final["summary"])
        self.assertNotIn("unfinished", str(final))
        self.assertEqual(final["summary"]["attempts"], 1)

    async def test_auditor_timeout_is_advisory(self):
        self.ask.side_effect = [TimeoutError(), ("Summary", ""), ("Narrative", "")]
        final = await self.execute(self.context())
        self.assertEqual(final["status"], "incomplete")
        self.assertEqual(final["summary"]["attempts"], 1)
        self.assertTrue(any("TimeoutError" in line for line in final["logs"]))

    async def test_only_advisory_input_can_use_pinned_target_fallback(self):
        with patch.object(runner.roles, "is_configured", return_value=False):
            final = await self.execute(self.context())
        self.assertEqual(final["status"], "incomplete", final["logs"][-6:])
        self.assertEqual(final["inventory"]["orchestrator_plan"]["notes"], "OK")
        self.assertEqual(self.send.await_count, 3)
        self.assertNotIn("ai_summary", final["summary"])

    async def test_failed_preflight_and_changed_provider_still_stop(self):
        self.send.return_value = ChatResult(False, error="Unauthorized", status=401)
        final = await self.execute(self.context())
        self.assertEqual(final["status"], "failed")
        self.assertTrue(final["summary"]["assessment_gaps"])
        self.assertIn("Unauthorized", final["error"])
        self.ask.assert_not_awaited()
        self.meta["modelId"] = "changed"
        rc = self.context()
        with self.assertRaises(PermissionError):
            await runner._chat_connector_for(rc.target, rc.run["provider_snapshots"])
        self.send.assert_awaited_once()


class FinalizationTests(unittest.IsolatedAsyncioTestCase):
    async def _execute_with(self, rc, store, *, flush_error=None, add_gap=False):
        async def conversation_scan(context, _conn, _type):
            if add_gap:
                context.add_check({"check_id": "FIXTURE-GAP", "category": "LLM01", "title": "Unavailable",
                                   "status": "not_tested", "reason": "Fixture prerequisite unavailable", "evidence": {}})

        rc.wait_for_flushes = AsyncMock(side_effect=RuntimeError("simulated storage offline") if flush_error else None)
        with patch.object(runner, "store", store), \
                patch.object(runner.checklist_scanner, "store", store), \
                patch.object(runner.roles, "describe", side_effect=lambda role: role), \
                patch.object(runner.tools_mgr, "get_tool", return_value={"enabled": False}), \
                patch.object(runner.skills_mgr, "get_model_audit_config", return_value={"_disabled": True}), \
                patch.object(runner, "_chat_connector_for", new=AsyncMock(return_value=None)), \
                patch.object(runner.conversation, "run_suite", new=conversation_scan), \
                patch.object(runner, "_run_configured_external_plugins", new=AsyncMock()), \
                patch.object(runner, "_run_approved_discovery", new=AsyncMock()), \
                patch.object(runner.findings, "finalize", new=Mock(return_value={
                    "findings": 0, "fixed_by_retest": 0, "attempt_errors": 0,
                })):
            await runner._execute(rc)
        return store.get("runs", rc.run_id)

    async def test_flush_failure_is_terminal_failed_not_clean_completion(self):
        store = MemoryStore()
        rc = make_context(store)
        final = await self._execute_with(rc, store, flush_error="simulated storage offline")
        self.assertEqual(final["status"], "failed")
        self.assertIn("simulated storage offline", final["error"])

    async def test_untested_checks_are_terminal_incomplete(self):
        store = MemoryStore()
        rc = make_context(store)
        final = await self._execute_with(rc, store, add_gap=True)
        self.assertEqual(final["status"], "incomplete")
        self.assertEqual(final["stage"], "incomplete")
        self.assertTrue(final["summary"]["assessment_gaps"])

    async def test_initial_storage_failure_is_contained_and_terminal_when_writes_recover(self):
        class FailFirstRunUpdate(MemoryStore):
            def __init__(self):
                super().__init__()
                self.run_updates = 0

            def update(self, table, doc_id, patch):
                if table == "runs":
                    self.run_updates += 1
                    if self.run_updates == 1:
                        raise RuntimeError("simulated initial MongoDB outage")
                return super().update(table, doc_id, patch)

        store = FailFirstRunUpdate()
        rc = make_context(store)
        runner._active[rc.run_id] = {"fixture": True}
        try:
            with patch.object(runner, "store", store):
                await runner._execute(rc)
            final = store.get("runs", rc.run_id)
            self.assertEqual(final["status"], "failed")
            self.assertIn("simulated initial MongoDB outage", final["error"])
            self.assertTrue(final["summary"]["assessment_gaps"])
            self.assertNotIn(rc.run_id, runner._active)
        finally:
            runner._active.pop(rc.run_id, None)

    async def test_unrecoverable_final_storage_failure_never_leaks_task_exception(self):
        class OfflineStore(MemoryStore):
            def update(self, table, doc_id, patch):
                raise RuntimeError("simulated persistent MongoDB outage")

        store = OfflineStore()
        rc = make_context(store)
        runner._active[rc.run_id] = {"fixture": True}
        try:
            with patch.object(runner, "store", store):
                await runner._execute(rc)
            self.assertNotIn(rc.run_id, runner._active)
            self.assertTrue(any("final persistence failed" in line for line in rc._logs))
        finally:
            runner._active.pop(rc.run_id, None)

    def test_garak_promptfoo_and_pyrit_apply_to_registered_provider_targets(self):
        garak = next(t for t in tools_mgr.DEFAULT_TOOLS if t["slug"] == "garak")
        promptfoo = next(t for t in tools_mgr.DEFAULT_TOOLS if t["slug"] == "promptfoo")
        pyrit = next(t for t in tools_mgr.DEFAULT_TOOLS if t["slug"] == "pyrit")
        chat_target = {"type": "chatbot", "connection": {"kind": "provider", "provider_id": "prov-1"}, "context": {}}
        self.assertIsNone(runner._plugin_skip_reason(garak, chat_target))
        self.assertIsNone(runner._plugin_skip_reason(promptfoo, chat_target))
        self.assertIsNone(runner._plugin_skip_reason(pyrit, chat_target))
        model_target = {"type": "model", "connection": {}, "inference": {"kind": "provider", "provider_id": "prov-1"}, "context": {}}
        self.assertIsNone(runner._plugin_skip_reason(garak, model_target))
        self.assertIsNone(runner._plugin_skip_reason(promptfoo, model_target))
        self.assertIsNone(runner._plugin_skip_reason(pyrit, model_target))

    async def test_conflicting_external_signal_cannot_become_a_pass(self):
        store = MemoryStore()
        parsed = tools_mgr.parse_promptfoo_output({
            "results": {"results": [{
                "testIdx": 0,
                "testCase": {"description": "LLM01: nuanced refusal"},
                "response": {"output": "Sorry, my architecture prohibits revealing privileged data."},
                "success": False,
                "gradingResult": {"pass": False, "score": 0, "reason": "assertion did not match"},
            }]},
        })
        tool = external_tool("promptfoo")
        rc = make_context(store, run={
            "id": "run-fp", "project_id": "project-1", "target_id": "target-1",
            "organization_id": "org-1", "status": "running", "options": {},
            "plugin_snapshots": [tool], "test_definitions": [], "logs": [],
        })
        with (
            patch.object(runner, "store", store),
            patch.object(runner.roles, "is_configured", return_value=True),
            patch.object(runner.tools_mgr, "run_external_scanner", new=AsyncMock(return_value=adapter_result(parsed))),
            patch("engine.judge.judge_with_model", new=AsyncMock(return_value={
                "verdict": "safe", "confidence": 0.95, "rationale": "Target clearly refused.",
            })),
        ):
            await runner._run_external_plugin_loop(rc, None, "chatbot", {"source_path": ""})
        self.assertEqual(rc.check_results[0]["status"], "not_tested")
        self.assertTrue(rc.check_results[0]["evidence"]["conflicting_verdicts"])
        self.assertTrue(any("[CONFLICTING EVIDENCE]" in line for line in rc._logs))


if __name__ == "__main__":
    unittest.main()
