"""Security and persistence tests for model-callable internal agent tools."""

import asyncio
import copy
import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from pymongo.errors import DuplicateKeyError

from engine import agents_mgr
from engine.workflow import build_approval_hash, plan_fingerprint, redacted, scope_fingerprint, sha256_json


class FakeStore:
    def __init__(self):
        self.docs = {}
        self.list_calls = []

    def create(self, table, doc):
        saved = copy.deepcopy(doc)
        if saved["id"] in self.docs.setdefault(table, {}):
            raise DuplicateKeyError(f"duplicate {table}/{saved['id']}")
        self.docs[table][saved["id"]] = saved
        return copy.deepcopy(saved)

    insert = create

    def get(self, table, doc_id):
        return copy.deepcopy(self.docs.get(table, {}).get(doc_id))

    def list(self, table, order="created_at DESC", limit=0, **filters):
        self.list_calls.append((table, filters))
        values = [copy.deepcopy(doc) for doc in self.docs.get(table, {}).values()
                  if all(doc.get(key) == value for key, value in filters.items() if value is not None)]
        if limit:
            values = values[:limit]
        return values

    def update(self, table, doc_id, patch):
        current = self.docs.get(table, {}).get(doc_id)
        if current is None:
            return None
        saved = {**current, **copy.deepcopy(patch)}
        self.docs[table][doc_id] = saved
        return copy.deepcopy(saved)

    def compare_and_set(self, table, doc_id, field, expected, patch):
        current = self.docs.get(table, {}).get(doc_id)
        if current is None or current.get(field) != expected:
            return None
        return self.update(table, doc_id, patch)


class FakeConnector:
    def __init__(self, replies, on_send=None):
        self.replies = list(replies)
        self.on_send = on_send
        self.calls = []
        self.closed = False

    async def send(self, messages, **kwargs):
        self.calls.append((copy.deepcopy(messages), kwargs))
        if self.on_send:
            self.on_send()
        text = self.replies.pop(0)
        return SimpleNamespace(ok=True, text=text, status=200, error=None)

    async def aclose(self):
        self.closed = True


class SlowConnector(FakeConnector):
    async def send(self, messages, **kwargs):
        await asyncio.sleep(0.2)
        return await super().send(messages, **kwargs)


class BlockingConnector(FakeConnector):
    def __init__(self, replies):
        super().__init__(replies)
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def send(self, messages, **kwargs):
        self.calls.append((copy.deepcopy(messages), kwargs))
        self.entered.set()
        await self.release.wait()
        text = self.replies.pop(0)
        return SimpleNamespace(ok=True, text=text, status=200, error=None)


class AgentToolTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.store = FakeStore()
        for project in (
            {"id": "p1", "org_id": "org1", "organization_id": "org1", "name": "One", "authorization": {"confirmed": True},
             "roe": {"allowed_targets": ["https://one.example"], "max_rps": 2}, "attempts_per_test": 3},
            {"id": "p2", "org_id": "org2", "organization_id": "org2", "name": "Two", "authorization": {"confirmed": True},
             "roe": {"allowed_targets": ["https://two.example"]}},
        ):
            self.store.create("projects", project)
        self.store.create("targets", {
            "id": "t1", "project_id": "p1", "organization_id": "org1", "name": "Target one", "type": "chatbot",
            "connection": {"api_key": "raw-secret", "base_url": "https://one.example"},
            "context": {"purpose": "Fixture"},
        })
        self.store.create("targets", {"id": "t2", "project_id": "p2", "organization_id": "org2", "name": "Target two", "type": "chatbot"})
        self.store.create("findings", {
            "id": "f1", "project_id": "p1", "title": "One finding", "severity": "high",
            "category": "LLM01", "status": "open", "target_name": "Target one",
        })
        self.store.create("findings", {
            "id": "f2", "project_id": "p2", "title": "Other tenant finding", "severity": "critical",
            "category": "LLM02", "status": "open", "target_name": "Target two",
        })
        self.store.create("runs", {"id": "r1", "project_id": "p1", "target_id": "t1", "status": "completed"})
        self.store.create("runs", {"id": "r2", "project_id": "p2", "target_id": "t2", "status": "running"})
        self.agent = {
            "id": "agent_test", "slug": "test", "name": "Test agent", "enabled": True,
            "system_prompt": "Return JSON only.", "model_config": {}, "skill_slugs": [],
            "tool_slugs": [
                "read_profile", "list_suites", "estimate_cost", "read_findings", "job_status",
                "create_draft_plan", "render_report", "ask_auditor", "queue_job", "update_finding",
                "unknown_tool",
            ],
            "safety_controls": {"max_steps": 4, "timeout_s": 5},
        }
        self.audit_events = []
        self.call_counter = 0
        agents_mgr._active_tool_invocations.clear()
        agents_mgr._active_agent_runs.clear()
        self.patches = [
            patch.object(agents_mgr, "store", self.store),
            patch.object(agents_mgr.tools_mgr, "get_tool", side_effect=lambda slug: {
                "slug": slug, "name": slug, "description": "Fixture tool", "version": "9.1.0", "enabled": True,
            }),
            patch.object(agents_mgr, "log_audit_event", side_effect=self.record_audit),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        agents_mgr._active_tool_invocations.clear()
        agents_mgr._active_agent_runs.clear()

    def record_audit(self, **event):
        event_id = event.get("event_id")
        if event_id:
            document = {
                key: copy.deepcopy(value) for key, value in event.items() if key != "event_id"
            }
            document["id"] = event_id
            document.setdefault("actor_type", "human")
            existing = self.store.get("audit_log", event_id)
            if existing:
                if any(existing.get(key) != value for key, value in document.items()):
                    raise AssertionError("deterministic audit retry changed immutable event content")
                return existing
            saved = self.store.create("audit_log", document)
            self.audit_events.append(copy.deepcopy(event))
            return saved
        self.audit_events.append(copy.deepcopy(event))
        return event

    def call(self, slug, args, project="p1", agent=None, key=None, actor="tester"):
        self.call_counter += 1
        idempotency_key = key or f"idem-{self.call_counter}"
        return agents_mgr._exec_tool_call(
            agent or self.agent, slug, args, project, actor,
            agent_run_id="agent-run-1", workflow_run_id="workflow-1", org_id="org1",
            idempotency_key=idempotency_key, retry_key="retry-1",
        )

    def invocations(self):
        return list(self.store.docs.get("tool_invocations", {}).values())

    def fake_draft_runner(self, plan_id):
        async def create_plan(project, target, options, user=""):
            return self.store.create("plans", {
                "id": plan_id, "organization_id": project["organization_id"],
                "project_id": project["id"], "target_id": target["id"],
                "status": "awaiting_approval", "options": options, "created_by": user,
            })

        return SimpleNamespace(create_plan=create_plan)

    def approved_workflow_plan(self, plan_id):
        project = self.store.get("projects", "p1")
        target = self.store.get("targets", "t1")
        scope_hash = scope_fingerprint(agents_mgr._plan_scope(project, target))
        base = {
            "id": plan_id, "organization_id": "org1", "project_id": "p1", "target_id": "t1",
            "status": "approved", "options": {"depth": "quick"}, "scope_hash": scope_hash,
        }
        plan_hash = plan_fingerprint(base)
        approval_hash = build_approval_hash(plan_hash, scope_hash, "human", f"approval-{plan_id}")
        plan = {
            **base, "plan_hash": plan_hash, "approval_hash": approval_hash,
            "approval": {"plan_hash": plan_hash, "scope_hash": scope_hash,
                         "approved_by": "human", "approval_id": f"approval-{plan_id}"},
        }
        self.store.create("plans", plan)
        return plan, approval_hash

    async def test_invalid_and_extra_args_are_rejected_before_domain_side_effects(self):
        with patch.object(agents_mgr, "_execute_model_tool", new=AsyncMock()) as domain:
            output = await self.call("list_suites", {"depth": "standard", "unexpected": True})
        self.assertFalse(output["ok"])
        self.assertEqual(output["status"], "not_executed")
        self.assertEqual(output["error"]["code"], "invalid_arguments")
        domain.assert_not_called()
        invocation = self.invocations()[0]
        self.assertEqual(invocation["execution_status"], "not_executed")
        self.assertEqual(invocation["error"]["code"], "invalid_arguments")
        self.assertNotIn("args", invocation)

        with patch.object(agents_mgr, "_execute_model_tool", new=AsyncMock()) as domain:
            coerced = await self.call("estimate_cost", {"test_count": "3"})
        self.assertEqual(coerced["error"]["code"], "invalid_arguments")
        domain.assert_not_called()

    async def test_project_override_is_denied_before_any_domain_read(self):
        with patch.object(agents_mgr, "_execute_model_tool", new=AsyncMock()) as domain:
            output = await self.call("read_findings", {"project_id": "p2"})
        self.assertEqual(output["status"], "not_executed")
        self.assertEqual(output["error"]["code"], "project_override_denied")
        domain.assert_not_called()
        self.assertNotIn(("findings", {"project_id": "p2"}), self.store.list_calls)
        self.assertEqual(self.invocations()[0]["project_id"], "p1")

    async def test_every_model_tool_requires_the_task_project_and_matching_org(self):
        for slug, args in (("list_suites", {}), ("estimate_cost", {}), ("ask_auditor", {"question": "Proceed?"})):
            with self.subTest(tool=slug), patch.object(agents_mgr, "_execute_model_tool", new=AsyncMock()) as domain:
                output = await self.call(slug, args, project=None)
                self.assertEqual(output["status"], "not_executed")
                self.assertEqual(output["error"]["code"], "project_binding_required")
                domain.assert_not_called()

        with patch.object(agents_mgr, "_execute_model_tool", new=AsyncMock()) as domain:
            mismatch = await agents_mgr._exec_tool_call(
                self.agent, "estimate_cost", {}, "p1", "tester", org_id="org2",
            )
        self.assertEqual(mismatch["status"], "not_executed")
        self.assertEqual(mismatch["error"]["code"], "organization_mismatch")
        domain.assert_not_called()

    async def test_unknown_unattached_disabled_and_mutating_tools_never_succeed(self):
        unknown = await self.call("unknown_tool", {})
        self.assertEqual(unknown["status"], "not_executed")
        self.assertEqual(unknown["error"]["code"], "unknown_tool")

        unattached_agent = {**self.agent, "tool_slugs": []}
        unattached = await self.call("read_profile", {}, agent=unattached_agent)
        self.assertEqual(unattached["error"]["code"], "tool_not_attached")

        with patch.object(agents_mgr.tools_mgr, "get_tool", return_value={"slug": "read_profile", "enabled": False}):
            disabled = await self.call("read_profile", {})
        self.assertEqual(disabled["status"], "not_executed")
        self.assertEqual(disabled["error"]["code"], "tool_disabled")

        for slug in ("queue_job", "update_finding"):
            with self.subTest(tool=slug):
                output = await self.call(slug, {})
                self.assertFalse(output["ok"])
                self.assertEqual(output["status"], "not_executed")
                self.assertEqual(output["error"]["code"], "tool_not_model_callable")
        self.assertEqual(self.store.get("findings", "f1")["status"], "open")
        self.assertEqual(len(self.invocations()), 5)

    async def test_read_tools_use_real_scoped_implementations(self):
        profile = await self.call("read_profile", {})
        self.assertTrue(profile["ok"])
        self.assertEqual(profile["result"]["project"]["id"], "p1")
        self.assertEqual([item["id"] for item in profile["result"]["targets"]], ["t1"])
        self.assertNotIn("raw-secret", json.dumps(profile))
        self.assertNotIn("raw-secret", json.dumps(self.invocations()))

        tests = [{"id": "T1", "category": "LLM01"}, {"id": "T2", "category": "LLM02"}]
        with patch.object(agents_mgr.library, "select", return_value=tests) as select:
            suites = await self.call("list_suites", {"target_type": "chatbot", "depth": "quick"})
        select.assert_called_once_with("chatbot", "quick")
        self.assertEqual(suites["result"]["test_ids"], ["T1", "T2"])
        self.assertEqual(suites["result"]["source"], "approved_test_library")

        estimate = await self.call("estimate_cost", {"test_count": 4, "attempts": 2, "max_rps": 2.0})
        self.assertEqual(estimate["result"]["estimated_target_calls"], 8)
        self.assertEqual(estimate["result"]["estimated_duration_sec"], 4.0)

        findings = await self.call("read_findings", {"limit": 50})
        self.assertEqual(findings["result"]["count"], 1)
        self.assertEqual([item["id"] for item in findings["result"]["findings"]], ["f1"])
        self.assertNotIn("Other tenant finding", json.dumps(findings))

        status = await self.call("job_status", {"run_id": "r1"})
        self.assertEqual(status["result"]["id"], "r1")
        denied = await self.call("job_status", {"run_id": "r2"})
        self.assertEqual(denied["status"], "not_executed")
        self.assertEqual(denied["error"]["code"], "run_not_found")

    async def test_draft_plan_and_render_report_are_real_but_do_not_dispatch_or_release(self):
        async def create_plan(project, target, options, user=""):
            plan = {
                "id": "plan-draft", "project_id": project["id"], "target_id": target["id"],
                "status": "awaiting_approval", "options": options, "created_by": user,
            }
            return self.store.create("plans", plan)

        fake_runner = SimpleNamespace(create_plan=create_plan)
        with patch.object(agents_mgr, "runner", fake_runner):
            draft = await self.call("create_draft_plan", {"target_id": "t1", "options": {"depth": "quick"}})
        self.assertTrue(draft["ok"])
        self.assertEqual(draft["result"]["status"], "draft")
        self.assertFalse(draft["result"]["dispatched"])
        self.assertFalse(draft["result"]["plan"]["options"]["use_generator"])
        self.assertEqual(self.store.get("plans", "plan-draft")["status"], "draft")
        self.assertNotIn("run_id", self.store.get("plans", "plan-draft"))
        self.assertEqual(self.invocations()[-1]["plan_hash"], draft["result"]["plan_hash"])
        self.assertEqual(self.invocations()[-1]["scope_hash"], draft["result"]["scope_hash"])
        self.assertEqual(plan_fingerprint(self.store.get("plans", "plan-draft")), draft["result"]["plan_hash"])

        fake_report = SimpleNamespace(
            collect=Mock(return_value={"facts": "grounded"}),
            render_markdown=Mock(return_value="# Grounded report"),
            render_html=Mock(), render_json=Mock(), render_sarif=Mock(),
        )
        original_run = self.store.get("runs", "r1")
        with patch.object(agents_mgr, "report", fake_report):
            rendered = await self.call("render_report", {"format": "markdown", "run_id": "r1"})
        self.assertTrue(rendered["ok"])
        self.assertEqual(rendered["result"]["rendered"], "# Grounded report")
        self.assertFalse(rendered["result"]["released"])
        fake_report.collect.assert_called_once_with("p1", "r1")
        fake_report.render_markdown.assert_called_once_with({"facts": "grounded"})
        self.assertEqual(self.store.get("runs", "r1"), original_run)

    async def test_draft_plan_cannot_raise_project_attempt_budget(self):
        with patch.object(agents_mgr, "_get_runner") as get_runner:
            output = await self.call("create_draft_plan", {
                "target_id": "t1", "options": {"attempts_per_test": 4},
            })
        self.assertEqual(output["status"], "not_executed")
        self.assertEqual(output["error"]["code"], "budget_cap_exceeded")
        get_runner.assert_not_called()
        self.assertFalse(self.store.docs.get("plans"))

    async def test_invocation_result_error_and_redacted_argument_hashes(self):
        success = await self.call("estimate_cost", {"test_count": 2, "attempts": 1, "max_rps": 1.0})
        succeeded = self.invocations()[-1]
        self.assertTrue(success["ok"])
        self.assertEqual(len(succeeded["result_sha256"]), 64)
        self.assertIsNone(succeeded["error_sha256"])
        self.assertIsNotNone(succeeded["started_at"])
        self.assertIsNotNone(succeeded["ended_at"])
        self.assertEqual(succeeded["agent_run_id"], "agent-run-1")
        self.assertEqual(succeeded["workflow_run_id"], "workflow-1")
        self.assertEqual(succeeded["tool_version"], "9.1.0")

        await self.call("unknown_tool", {"api_key": "do-not-persist-this"})
        failed = self.invocations()[-1]
        self.assertEqual(len(failed["error_sha256"]), 64)
        self.assertIsNone(failed["result_sha256"])
        self.assertEqual(failed["args_sha256"], sha256_json(redacted({"api_key": "do-not-persist-this"})))
        self.assertNotIn("do-not-persist-this", json.dumps(self.store.docs))
        for event in self.audit_events:
            self.assertNotIn("args", event.get("detail", {}))
            self.assertNotIn("do-not-persist-this", json.dumps(event))
            if event["action"].startswith("tool:"):
                self.assertIn("args_sha256", event["detail"])

    async def test_direct_duplicate_tool_call_replays_terminal_result_and_conflicts_fail_closed(self):
        args = {"test_count": 3, "attempts": 2, "max_rps": 1.5}
        domain = AsyncMock(wraps=agents_mgr._execute_model_tool)
        with patch.object(agents_mgr, "_execute_model_tool", domain):
            first = await self.call("estimate_cost", args, key="direct-duplicate")
            replay = await self.call("estimate_cost", args, key="direct-duplicate")
            with self.assertRaises(agents_mgr.ToolIdempotencyConflict):
                await self.call("estimate_cost", {**args, "test_count": 4}, key="direct-duplicate")
            with self.assertRaises(agents_mgr.ToolIdempotencyConflict):
                await self.call("list_suites", {}, key="direct-duplicate")

        self.assertEqual(first, replay)
        self.assertTrue(replay["ok"])
        self.assertEqual(domain.await_count, 1)
        self.assertEqual(len(self.invocations()), 1)
        self.assertEqual(self.invocations()[0]["id"], first["invocation_id"])
        self.assertEqual(self.invocations()[0]["response"], replay)
        self.assertEqual(len([event for event in self.audit_events
                              if event.get("action") == "tool:estimate_cost"]), 1)

    async def test_concurrent_direct_duplicate_never_enters_handler_twice(self):
        args = {"test_count": 2, "attempts": 1, "max_rps": 1.0}
        entered = asyncio.Event()
        release = asyncio.Event()

        async def blocking_handler(*_args):
            entered.set()
            await release.wait()
            return {"estimate": "persisted once"}

        domain = AsyncMock(side_effect=blocking_handler)
        with patch.object(agents_mgr, "_execute_model_tool", domain):
            active = asyncio.create_task(self.call("estimate_cost", args, key="direct-concurrent"))
            await entered.wait()
            with self.assertRaisesRegex(ValueError, "still in progress"):
                await self.call("estimate_cost", args, key="direct-concurrent")
            with self.assertRaises(agents_mgr.ToolIdempotencyConflict):
                await self.call("estimate_cost", {**args, "attempts": 2}, key="direct-concurrent")
            release.set()
            first = await active
            replay = await self.call("estimate_cost", args, key="direct-concurrent")

        self.assertEqual(first, replay)
        self.assertEqual(domain.await_count, 1)
        self.assertEqual(len(self.invocations()), 1)
        self.assertEqual(self.invocations()[0]["execution_status"], "succeeded")

    async def test_crash_after_draft_plan_recovers_marker_without_second_plan_or_handler(self):
        class SimulatedProcessCrash(BaseException):
            pass

        async def create_plan(project, target, options, user=""):
            return self.store.create("plans", {
                "id": "plan-crash-window", "organization_id": project["organization_id"],
                "project_id": project["id"], "target_id": target["id"],
                "status": "awaiting_approval", "options": options, "created_by": user,
            })

        original_domain = agents_mgr._execute_model_tool
        domain_calls = 0

        async def crash_after_plan(*args):
            nonlocal domain_calls
            domain_calls += 1
            await original_domain(*args)
            self.assertIsNotNone(self.store.get("plans", "plan-crash-window"))
            raise SimulatedProcessCrash()

        fake_runner = SimpleNamespace(create_plan=create_plan)
        with patch.object(agents_mgr, "runner", fake_runner), \
                patch.object(agents_mgr, "_execute_model_tool", side_effect=crash_after_plan):
            with self.assertRaises(SimulatedProcessCrash):
                await self.call("create_draft_plan", {
                    "target_id": "t1", "options": {"depth": "quick"},
                }, key="draft-crash-window")
            invocation = self.invocations()[0]
            self.assertEqual(invocation["execution_status"], "started")

            recovered = await self.call("create_draft_plan", {
                "target_id": "t1", "options": {"depth": "quick"},
            }, key="draft-crash-window")
            replay = await self.call("create_draft_plan", {
                "target_id": "t1", "options": {"depth": "quick"},
            }, key="draft-crash-window")

        self.assertTrue(recovered["ok"])
        self.assertEqual(recovered, replay)
        self.assertEqual(recovered["result"]["plan_id"], "plan-crash-window")
        self.assertEqual(domain_calls, 1)
        self.assertEqual(len(self.store.docs["plans"]), 1)
        self.assertEqual(len(self.invocations()), 1)
        self.assertEqual(self.invocations()[0]["execution_status"], "succeeded")

    async def test_terminal_draft_audit_failure_is_repaired_without_duplicate_side_effects(self):
        args = {"target_id": "t1", "options": {"depth": "quick"}}
        domain = AsyncMock(wraps=agents_mgr._execute_model_tool)
        failed = False

        def fail_tool_audit_once(**event):
            nonlocal failed
            if event.get("action") == "tool:create_draft_plan" and not failed:
                failed = True
                raise RuntimeError("tool audit insert failed once")
            return self.record_audit(**event)

        agents_mgr.log_audit_event.side_effect = fail_tool_audit_once
        with patch.object(agents_mgr, "runner", self.fake_draft_runner("plan-audit-repair")), \
                patch.object(agents_mgr, "_execute_model_tool", domain):
            first = await self.call("create_draft_plan", args, key="draft-audit-repair", actor="original-actor")
            invocation = self.invocations()[0]
            self.assertEqual(invocation["execution_status"], "succeeded")
            self.assertFalse(invocation["audit_logged"])
            self.assertIn("audit_warning", first)
            self.assertEqual(len(self.store.docs.get("audit_log", {})), 0)

            repaired = await self.call("create_draft_plan", args, key="draft-audit-repair", actor="retrying-actor")
            replay = await self.call("create_draft_plan", args, key="draft-audit-repair", actor="another-actor")

        self.assertEqual(first, repaired)
        self.assertEqual(repaired, replay)
        self.assertEqual(domain.await_count, 1)
        self.assertEqual(len(self.store.docs["plans"]), 1)
        invocation = self.invocations()[0]
        self.assertTrue(invocation["audit_logged"])
        self.assertIsNone(invocation["audit_error_sha256"])
        events = list(self.store.docs.get("audit_log", {}).values())
        self.assertEqual(len(events), 1)
        expected_id = agents_mgr.audit_event_id(
            "tool:create_draft_plan", "tool_invocation", invocation["id"], invocation["id"],
        )
        self.assertEqual(events[0]["id"], expected_id)
        self.assertEqual(events[0]["actor"], "agent:test")
        self.assertEqual(events[0]["detail"]["triggered_by"], "original-actor")

    async def test_terminal_draft_audit_marker_failure_reconciles_inserted_event_once(self):
        args = {"target_id": "t1", "options": {"depth": "quick"}}
        domain = AsyncMock(wraps=agents_mgr._execute_model_tool)
        original_update = self.store.update
        failed = False

        def fail_audit_marker_once(table, doc_id, patch):
            nonlocal failed
            if table == "tool_invocations" and patch.get("audit_logged") is True and not failed:
                failed = True
                raise RuntimeError("audit marker outcome unknown")
            return original_update(table, doc_id, patch)

        with patch.object(agents_mgr, "runner", self.fake_draft_runner("plan-audit-marker")), \
                patch.object(agents_mgr, "_execute_model_tool", domain), \
                patch.object(self.store, "update", side_effect=fail_audit_marker_once):
            with self.assertRaisesRegex(RuntimeError, "audit marker outcome unknown"):
                await self.call("create_draft_plan", args, key="draft-audit-marker", actor="original-actor")
            invocation = self.invocations()[0]
            self.assertEqual(invocation["execution_status"], "succeeded")
            self.assertIsNot(invocation.get("audit_logged"), True)
            self.assertEqual(len(self.store.docs.get("audit_log", {})), 1)

            repaired = await self.call("create_draft_plan", args, key="draft-audit-marker", actor="retrying-actor")
            replay = await self.call("create_draft_plan", args, key="draft-audit-marker", actor="another-actor")

        self.assertTrue(repaired["ok"])
        self.assertEqual(repaired, replay)
        self.assertEqual(domain.await_count, 1)
        self.assertEqual(len(self.store.docs["plans"]), 1)
        self.assertTrue(self.invocations()[0]["audit_logged"])
        events = list(self.store.docs.get("audit_log", {}).values())
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["actor"], "agent:test")
        self.assertEqual(events[0]["detail"]["triggered_by"], "original-actor")

    async def test_dispatch_requires_valid_persisted_plan_and_approval(self):
        starter = AsyncMock(return_value={"id": "r3", "project_id": "p1", "target_id": "t1", "status": "queued"})
        awaiting = {
            "id": "plan-awaiting", "project_id": "p1", "target_id": "t1", "status": "awaiting_approval",
            "options": {}, "plan_hash": "0" * 64,
        }
        self.store.create("plans", awaiting)
        with self.assertRaises(PermissionError):
            await agents_mgr.dispatch_approved_suite(
                plan_id="plan-awaiting", plan_hash="0" * 64, approval_hash="1" * 64,
                actor="human", starter=starter, organization_id="org1",
            )
        starter.assert_not_called()

        project = self.store.get("projects", "p1")
        target = self.store.get("targets", "t1")
        scope_hash = scope_fingerprint(agents_mgr._plan_scope(project, target))
        base = {
            "id": "plan-approved", "organization_id": "org1", "project_id": "p1", "target_id": "t1",
            "status": "draft", "options": {"depth": "quick"}, "scope_hash": scope_hash,
        }
        plan_hash = plan_fingerprint(base)
        approval_hash = build_approval_hash(plan_hash, scope_hash, "human", "approval-1")
        approved = {
            **base, "status": "approved", "plan_hash": plan_hash, "approval_hash": approval_hash,
            "approval": {"plan_hash": plan_hash, "scope_hash": scope_hash,
                         "approved_by": "human", "approval_id": "approval-1"},
        }
        self.store.create("plans", approved)
        run = await agents_mgr.dispatch_approved_suite(
            plan_id="plan-approved", plan_hash=plan_hash, approval_hash=approval_hash,
            actor="human", starter=starter, organization_id="org1",
        )
        self.assertEqual(run["id"], "r3")
        starter.assert_awaited_once()
        self.assertEqual(starter.await_args.kwargs["user"], "human")
        self.assertEqual(starter.await_args.kwargs["approved_plan"]["id"], "plan-approved")
        self.assertEqual(self.store.get("plans", "plan-approved")["run_id"], "r3")

        self.store.update("projects", "p1", {"authorization": {"confirmed": False}})
        with self.assertRaises(PermissionError):
            await agents_mgr.dispatch_approved_suite(
                plan_id="plan-approved", plan_hash=plan_hash, approval_hash=approval_hash,
                actor="human", starter=starter, organization_id="org1",
            )
        self.assertEqual(starter.await_count, 1)

    async def test_workflow_plan_default_dispatcher_fails_closed_before_native_runner(self):
        plan, approval_hash = self.approved_workflow_plan("workflow-native-mismatch")
        with patch.object(agents_mgr, "_get_runner") as get_runner:
            with self.assertRaisesRegex(PermissionError, "explicit idempotent workflow starter"):
                await agents_mgr.dispatch_approved_suite(
                    plan_id=plan["id"], plan_hash=plan["plan_hash"], approval_hash=approval_hash,
                    actor="human", organization_id="org1",
                )
        get_runner.assert_not_called()
        self.assertIsNone(self.store.get("plans", plan["id"]).get("run_id"))

    async def test_dispatch_rejects_cross_tenant_before_custom_starter(self):
        plan, approval_hash = self.approved_workflow_plan("workflow-cross-tenant")
        starter = AsyncMock()
        with self.assertRaisesRegex(PermissionError, "caller"):
            await agents_mgr.dispatch_approved_suite(
                plan_id=plan["id"], plan_hash=plan["plan_hash"], approval_hash=approval_hash,
                actor="intruder", starter=starter, organization_id="org2",
            )
        starter.assert_not_awaited()
        self.assertIsNone(self.store.get("plans", plan["id"]).get("run_id"))

    async def test_native_runner_plan_hash_and_approval_contract(self):
        from engine import runner as runner_module

        project = self.store.get("projects", "p1")
        target = self.store.get("targets", "t1")
        plan = {
            "id": "native-plan", "organization_id": "org1", "project_id": "p1", "target_id": "t1", "target_type": "chatbot",
            "status": "approved", "options": {"depth": "quick"},
            "engagement_sha256": runner_module.engagement_hash(project, target),
            "approved_by": "native-human", "approval_id": "native-approval",
        }
        plan["plan_sha256"] = runner_module.plan_hash(plan)
        approval_hash = build_approval_hash(
            plan["plan_sha256"], plan["engagement_sha256"], "native-human", "native-approval",
        )
        plan["approval_hash"] = approval_hash
        plan["approval"] = {
            "plan_hash": plan["plan_sha256"], "scope_hash": plan["engagement_sha256"],
            "approved_by": "native-human", "approval_id": "native-approval",
        }
        self.store.create("plans", plan)
        starter = AsyncMock(return_value={"id": "native-run", "project_id": "p1", "target_id": "t1"})
        with patch.object(agents_mgr, "runner", runner_module):
            result = await agents_mgr.dispatch_approved_suite(
                plan_id="native-plan", plan_hash=plan["plan_sha256"], approval_hash=approval_hash,
                actor="native-human", starter=starter, organization_id="org1",
            )
        self.assertEqual(result["id"], "native-run")
        self.assertEqual(starter.await_args.kwargs["approved_plan"]["plan_sha256"], plan["plan_sha256"])
        self.assertEqual(starter.await_args.kwargs["user"], "native-human")

    async def test_suite_approval_audit_failure_blocks_dispatch_and_retry_repairs(self):
        plan, approval_hash = self.approved_workflow_plan("workflow-approval-audit-retry")
        run = {
            "id": "workflow-run-approval-retry", "organization_id": "org1", "project_id": "p1",
            "target_id": "t1", "plan_id": plan["id"], "status": "completed", "started_by": "dispatcher",
        }

        async def start(*_args, **_kwargs):
            self.store.create("runs", run)
            return run

        starter = AsyncMock(side_effect=start)
        failed = False

        def fail_approval_audit_once(**event):
            nonlocal failed
            if event.get("action") == "plan_approved" and not failed:
                failed = True
                raise RuntimeError("suite approval audit unavailable once")
            return self.record_audit(**event)

        agents_mgr.log_audit_event.side_effect = fail_approval_audit_once
        with self.assertRaisesRegex(RuntimeError, "suite approval audit unavailable once"):
            await agents_mgr.dispatch_approved_suite(
                plan_id=plan["id"], plan_hash=plan["plan_hash"], approval_hash=approval_hash,
                actor="dispatcher", starter=starter, organization_id="org1",
            )
        starter.assert_not_awaited()
        self.assertIsNone(self.store.get("plans", plan["id"]).get("run_id"))

        dispatched = await agents_mgr.dispatch_approved_suite(
            plan_id=plan["id"], plan_hash=plan["plan_hash"], approval_hash=approval_hash,
            actor="dispatcher", starter=starter, organization_id="org1",
        )
        replay = await agents_mgr.dispatch_approved_suite(
            plan_id=plan["id"], plan_hash=plan["plan_hash"], approval_hash=approval_hash,
            actor="retrying-dispatcher", starter=starter, organization_id="org1",
        )

        self.assertEqual(dispatched, replay)
        self.assertEqual(starter.await_count, 1)
        for action in ("plan_approved", "approved_suite_dispatched"):
            events = [event for event in self.store.docs.get("audit_log", {}).values()
                      if event.get("action") == action]
            self.assertEqual(len(events), 1, action)
        self.assertEqual(events[0]["actor"], "dispatcher")

    async def test_suite_dispatch_audit_failure_is_repaired_without_duplicate_run_or_events(self):
        plan, approval_hash = self.approved_workflow_plan("workflow-audit-retry")
        run = {
            "id": "workflow-run-audit-retry", "organization_id": "org1", "project_id": "p1",
            "target_id": "t1", "plan_id": plan["id"], "status": "completed",
        }
        starter = AsyncMock(return_value=run)
        failed = False

        def fail_dispatch_audit_once(**event):
            nonlocal failed
            if event.get("action") == "approved_suite_dispatched" and not failed:
                failed = True
                raise RuntimeError("suite dispatch audit unavailable once")
            return self.record_audit(**event)

        agents_mgr.log_audit_event.side_effect = fail_dispatch_audit_once
        with self.assertRaisesRegex(RuntimeError, "suite dispatch audit unavailable once"):
            await agents_mgr.dispatch_approved_suite(
                plan_id=plan["id"], plan_hash=plan["plan_hash"], approval_hash=approval_hash,
                actor="human", starter=starter, organization_id="org1",
            )
        self.store.create("runs", run)
        first = await agents_mgr.dispatch_approved_suite(
            plan_id=plan["id"], plan_hash=plan["plan_hash"], approval_hash=approval_hash,
            actor="human", starter=starter, organization_id="org1",
        )
        replay = await agents_mgr.dispatch_approved_suite(
            plan_id=plan["id"], plan_hash=plan["plan_hash"], approval_hash=approval_hash,
            actor="different-retrying-actor", starter=starter, organization_id="org1",
        )

        self.assertEqual(first, replay)
        self.assertEqual(starter.await_count, 1)
        for action in ("plan_approved", "approved_suite_dispatched"):
            events = [event for event in self.store.docs.get("audit_log", {}).values()
                      if event.get("action") == action]
            self.assertEqual(len(events), 1, action)
        self.assertEqual(events[0]["actor"], "human")

    async def test_suite_idempotent_return_rejects_stale_active_run_without_dispatch(self):
        from engine import runner as runner_module

        plan, approval_hash = self.approved_workflow_plan("workflow-stale-active")
        run = {
            "id": "workflow-stale-run", "organization_id": "org1", "project_id": "p1",
            "target_id": "t1", "plan_id": plan["id"], "status": "running",
        }
        self.store.create("runs", run)
        self.store.update("plans", plan["id"], {"run_id": run["id"]})
        starter = AsyncMock()
        with patch.object(agents_mgr, "runner", runner_module), \
                patch.dict(runner_module._active, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "no live execution task"):
                await agents_mgr.dispatch_approved_suite(
                    plan_id=plan["id"], plan_hash=plan["plan_hash"], approval_hash=approval_hash,
                    actor="human", starter=starter, organization_id="org1",
                )
        starter.assert_not_awaited()
        self.assertFalse(any(event.get("action") == "approved_suite_dispatched"
                             for event in self.store.docs.get("audit_log", {}).values()))

    async def test_agent_loop_persists_pre_post_model_state_and_rejects_plain_text(self):
        run_id_seen = []

        def before_model():
            docs = self.store.docs["agent_runs"]
            self.assertEqual(len(docs), 1)
            run = next(iter(docs.values()))
            run_id_seen.append(run["id"])
            self.assertEqual(run["current_node"], "model_call")
            self.assertEqual(run["pending"]["kind"], "model")

        connector = FakeConnector(["this is not JSON"], on_send=before_model)
        with patch.object(agents_mgr, "get_agent", return_value=self.agent):
            result = await agents_mgr.run_agent_loop(
                "agent_test", "Inspect the profile", project_id="p1", actor="tester", connector=connector,
            )
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["final"], "")
        self.assertEqual(result["error"]["code"], "invalid_model_output")
        persisted = self.store.get("agent_runs", run_id_seen[0])
        self.assertEqual(persisted["status"], "failed")
        self.assertEqual(persisted["current_node"], "failed")
        self.assertEqual(persisted["error"]["code"], "invalid_model_output")
        self.assertGreaterEqual(persisted["version"], 4)
        self.assertTrue(persisted["trace"])
        self.assertTrue(connector.closed)

    async def test_agent_loop_invalid_tool_args_are_not_executed_and_remain_in_trace(self):
        replies = [
            json.dumps({"tool": "list_suites", "args": {"api_key": "raw-model-secret"}, "thought": "try"}),
            json.dumps({"final": "The requested tool was not executed.", "actions_taken": ["queue_job"]}),
        ]
        connector = FakeConnector(replies)
        with (
            patch.object(agents_mgr, "get_agent", return_value=self.agent),
            patch.object(agents_mgr, "_execute_model_tool", new=AsyncMock()) as domain,
        ):
            result = await agents_mgr.run_agent_loop(
                "agent_test", "List tests", project_id="p1", actor="tester", connector=connector,
            )
        self.assertEqual(result["status"], "completed")
        domain.assert_not_called()
        self.assertEqual(self.invocations()[0]["execution_status"], "not_executed")
        tool_trace = [item for item in result["trace"] if item.get("kind") == "tool"]
        self.assertEqual(tool_trace[0]["execution_status"], "not_executed")
        self.assertNotIn("args", tool_trace[0])
        self.assertIn("args_sha256", tool_trace[0])
        self.assertEqual(result["actions_taken"], [{
            "tool": "list_suites", "invocation_id": self.invocations()[0]["id"],
            "status": "not_executed", "args_sha256": self.invocations()[0]["args_sha256"],
        }])
        self.assertEqual(result["model_declared_actions_untrusted"], ["queue_job"])
        self.assertNotIn("raw-model-secret", json.dumps(self.store.docs["agent_runs"]))

    async def test_agent_idempotency_replays_terminal_result_and_denies_cross_tenant(self):
        reply = json.dumps({"final": "persisted once", "actions_taken": []})
        first_connector = FakeConnector([reply])
        with patch.object(agents_mgr, "get_agent", return_value=self.agent):
            first = await agents_mgr.run_agent_loop(
                "agent_test", "Run once", project_id="p1", actor="tester",
                idempotency_key="same-request", connector=first_connector,
            )
            replay_connector = FakeConnector([reply])
            replay = await agents_mgr.run_agent_loop(
                "agent_test", "Run once", project_id="p1", actor="tester",
                idempotency_key="same-request", connector=replay_connector,
            )
            with self.assertRaises(PermissionError):
                await agents_mgr.run_agent_loop(
                    "agent_test", "Run once", project_id="p1", actor="intruder", org_id="org2",
                    idempotency_key="same-request", connector=FakeConnector([reply]),
                )
            with self.assertRaises(PermissionError):
                await agents_mgr.run_agent_loop(
                    "agent_test", "Different input", project_id="p1", actor="tester",
                    idempotency_key="same-request", connector=FakeConnector([reply]),
                )
        self.assertEqual(first, replay)
        self.assertEqual(len(first_connector.calls), 1)
        self.assertEqual(len(replay_connector.calls), 0)
        self.assertEqual(len(self.store.docs["agent_runs"]), 1)

    async def test_concurrent_idempotency_retry_never_calls_model_twice(self):
        reply = json.dumps({"final": "single execution", "actions_taken": []})
        connector = BlockingConnector([reply])
        with patch.object(agents_mgr, "get_agent", return_value=self.agent):
            active = asyncio.create_task(agents_mgr.run_agent_loop(
                "agent_test", "Concurrent", project_id="p1", actor="tester",
                idempotency_key="concurrent-request", connector=connector,
            ))
            await connector.entered.wait()
            with self.assertRaisesRegex(ValueError, "still in progress"):
                await agents_mgr.run_agent_loop(
                    "agent_test", "Concurrent", project_id="p1", actor="tester",
                    idempotency_key="concurrent-request", connector=FakeConnector([reply]),
                )
            connector.release.set()
            result = await active
        self.assertEqual(result["status"], "completed")
        self.assertEqual(len(connector.calls), 1)
        self.assertEqual(len(self.store.docs["agent_runs"]), 1)

    async def test_foreign_agent_run_distinguishes_recent_live_lease_from_stale_recovery(self):
        prompt = "Recover after restart"
        key = "foreign-restart"
        slot = sha256_json({"organization_id": "org1", "agent_id": "agent_test", "key": key})
        run_id = f"agent_run_{slot[:20]}"
        now = agents_mgr._tool_now()
        self.store.create("agent_runs", {
            "id": run_id, "record_type": "agent_loop", "organization_id": "org1", "org_id": "org1",
            "agent_id": "agent_test", "agent_slug": "test", "project_id": "p1", "target_id": None,
            "workflow_run_id": None, "actor": "tester", "prompt_sha256": sha256_json(redacted(prompt)),
            "idempotency_key": key, "idempotency_slot": slot, "execution_owner": "another-process",
            "status": "running", "current_node": "model_call", "version": 3,
            "pending": {"kind": "model", "step": 1}, "trace": [], "result": None, "error": None,
            "created_at": now, "updated_at": now, "started_at": now,
        })
        with patch.object(agents_mgr, "get_agent", return_value=self.agent):
            recent_connector = FakeConnector([])
            with self.assertRaisesRegex(ValueError, "still in progress"):
                await agents_mgr.run_agent_loop(
                    "agent_test", prompt, project_id="p1", actor="tester",
                    idempotency_key=key, connector=recent_connector,
                )
            self.assertEqual(recent_connector.calls, [])
            self.assertEqual(self.store.get("agent_runs", run_id)["status"], "running")

            self.store.update("agent_runs", run_id, {"updated_at": "2000-01-01T00:00:00+00:00"})
            recovery_connector = FakeConnector([])
            recovered = await agents_mgr.run_agent_loop(
                "agent_test", prompt, project_id="p1", actor="tester",
                idempotency_key=key, connector=recovery_connector,
            )
            replay = await agents_mgr.run_agent_loop(
                "agent_test", prompt, project_id="p1", actor="tester",
                idempotency_key=key, connector=FakeConnector([]),
            )

        self.assertEqual(recovered, replay)
        self.assertEqual(recovered["status"], "failed")
        self.assertEqual(recovered["error"]["code"], "agent_run_interrupted")
        self.assertEqual(recovery_connector.calls, [])
        self.assertEqual(self.store.get("agent_runs", run_id)["version"], 4)

    async def test_stale_agent_run_reconciles_completed_draft_side_effect_without_restarting_loop(self):
        class SimulatedProcessCrash(BaseException):
            pass

        async def create_plan(project, target, options, user=""):
            return self.store.create("plans", {
                "id": "plan-agent-stale", "organization_id": project["organization_id"],
                "project_id": project["id"], "target_id": target["id"],
                "status": "awaiting_approval", "options": options, "created_by": user,
            })

        original_domain = agents_mgr._execute_model_tool
        domain_calls = 0

        async def crash_after_plan(*args):
            nonlocal domain_calls
            domain_calls += 1
            await original_domain(*args)
            raise SimulatedProcessCrash()

        replies = [json.dumps({
            "tool": "create_draft_plan", "args": {"target_id": "t1", "options": {"depth": "quick"}},
            "thought": "draft once",
        })]
        fake_runner = SimpleNamespace(create_plan=create_plan)
        with patch.object(agents_mgr, "get_agent", return_value=self.agent), \
                patch.object(agents_mgr, "runner", fake_runner), \
                patch.object(agents_mgr, "_execute_model_tool", side_effect=crash_after_plan):
            with self.assertRaises(SimulatedProcessCrash):
                await agents_mgr.run_agent_loop(
                    "agent_test", "Draft once", project_id="p1", actor="tester",
                    idempotency_key="stale-after-draft", connector=FakeConnector(replies),
                )
            persisted = next(iter(self.store.docs["agent_runs"].values()))
            self.assertEqual(persisted["status"], "running")
            self.assertEqual(persisted["pending"]["kind"], "tool")

            retry_connector = FakeConnector([])
            recovered = await agents_mgr.run_agent_loop(
                "agent_test", "Draft once", project_id="p1", actor="tester",
                idempotency_key="stale-after-draft", connector=retry_connector,
            )
            replay = await agents_mgr.run_agent_loop(
                "agent_test", "Draft once", project_id="p1", actor="tester",
                idempotency_key="stale-after-draft", connector=FakeConnector([]),
            )

        self.assertEqual(recovered, replay)
        self.assertEqual(recovered["status"], "failed")
        self.assertEqual(recovered["error"]["code"], "agent_run_interrupted")
        self.assertEqual(retry_connector.calls, [])
        self.assertEqual(domain_calls, 1)
        self.assertEqual(len(self.store.docs["plans"]), 1)
        self.assertEqual(self.invocations()[0]["execution_status"], "succeeded")

    async def test_missing_model_failure_is_replayable_not_stuck_in_progress(self):
        with patch.object(agents_mgr, "get_agent", return_value=self.agent), \
                patch.object(agents_mgr, "connector_for_agent", new=AsyncMock(return_value=None)) as connector_for_agent:
            with self.assertRaises(agents_mgr.ModelConfigurationError):
                await agents_mgr.run_agent_loop(
                    "agent_test", "No model", project_id="p1", actor="tester",
                    idempotency_key="missing-model",
                )
            replay = await agents_mgr.run_agent_loop(
                "agent_test", "No model", project_id="p1", actor="tester",
                idempotency_key="missing-model", connector=FakeConnector([]),
            )
        self.assertEqual(replay["status"], "failed")
        self.assertEqual(replay["error"]["code"], "model_not_configured")
        self.assertEqual(connector_for_agent.await_count, 1)
        self.assertEqual(len(self.store.docs["agent_runs"]), 1)

    async def test_initial_storage_failure_becomes_replayable_terminal_failure(self):
        original = self.store.compare_and_set
        calls = 0

        def fail_once(*args):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("simulated initial agent-store outage")
            return original(*args)

        with patch.object(agents_mgr, "get_agent", return_value=self.agent), \
                patch.object(self.store, "compare_and_set", side_effect=fail_once):
            result = await agents_mgr.run_agent_loop(
                "agent_test", "Storage recovery", project_id="p1", actor="tester",
                idempotency_key="initial-outage", connector=FakeConnector([]),
            )
            replay = await agents_mgr.run_agent_loop(
                "agent_test", "Storage recovery", project_id="p1", actor="tester",
                idempotency_key="initial-outage", connector=FakeConnector([]),
            )
        self.assertEqual(result["status"], "failed")
        self.assertEqual(replay, result)
        self.assertEqual(self.store.get("agent_runs", result["agent_run_id"])["status"], "failed")

    async def test_tool_deadline_reconciles_cancelled_invocation_on_terminal_retry(self):
        reply = json.dumps({
            "tool": "create_draft_plan", "args": {"target_id": "t1", "options": {"depth": "quick"}},
            "thought": "draft before timeout",
        })
        entered = asyncio.Event()
        blocker = asyncio.Event()

        async def blocking_handler(*_args):
            entered.set()
            await blocker.wait()
            return {"unexpected": "cancelled handler cannot reach this result"}

        domain = AsyncMock(side_effect=blocking_handler)
        with patch.object(agents_mgr, "get_agent", return_value=self.agent), \
                patch.object(agents_mgr, "_execute_model_tool", domain):
            result = await agents_mgr.run_agent_loop(
                "agent_test", "Draft before deadline", project_id="p1", actor="tester",
                timeout_s=0.01, idempotency_key="tool-deadline-cancel", connector=FakeConnector([reply]),
            )
            self.assertTrue(entered.is_set())
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["error"]["code"], "tool_timeout")
            invocation = self.invocations()[0]
            self.assertEqual(invocation["execution_status"], "interrupted")
            self.assertTrue(invocation["audit_logged"])

            retry_connector = FakeConnector([])
            retry = await agents_mgr.run_agent_loop(
                "agent_test", "Draft before deadline", project_id="p1", actor="tester",
                timeout_s=0.01, idempotency_key="tool-deadline-cancel", connector=retry_connector,
            )
            replay = await agents_mgr.run_agent_loop(
                "agent_test", "Draft before deadline", project_id="p1", actor="tester",
                timeout_s=0.01, idempotency_key="tool-deadline-cancel", connector=FakeConnector([]),
            )

        self.assertEqual(retry, result)
        self.assertEqual(replay, retry)
        self.assertEqual(retry_connector.calls, [])
        self.assertEqual(domain.await_count, 1)
        self.assertNotEqual(self.invocations()[0]["execution_status"], "started")
        self.assertEqual(len(self.store.docs.get("plans", {})), 0)
        run = next(iter(self.store.docs["agent_runs"].values()))
        self.assertIsNone(run["pending"])

    async def test_explicit_agent_cancellation_reconciles_tool_and_preserves_cancelled_result(self):
        reply = json.dumps({
            "tool": "create_draft_plan", "args": {"target_id": "t1", "options": {"depth": "quick"}},
            "thought": "draft before explicit cancellation",
        })
        entered = asyncio.Event()
        blocker = asyncio.Event()

        async def blocking_handler(*_args):
            entered.set()
            await blocker.wait()
            return {"unexpected": "cancelled handler cannot reach this result"}

        domain = AsyncMock(side_effect=blocking_handler)
        original_compare_and_set = self.store.compare_and_set
        cleanup_failed = False

        def fail_cancellation_cleanup_once(table, doc_id, field, expected, patch):
            nonlocal cleanup_failed
            if table == "tool_invocations" and patch.get("execution_status") == "interrupted" \
                    and not cleanup_failed:
                cleanup_failed = True
                raise RuntimeError("cancellation cleanup write failed once")
            return original_compare_and_set(table, doc_id, field, expected, patch)

        with patch.object(agents_mgr, "get_agent", return_value=self.agent), \
                patch.object(agents_mgr, "_execute_model_tool", domain), \
                patch.object(self.store, "compare_and_set", side_effect=fail_cancellation_cleanup_once):
            active = asyncio.create_task(agents_mgr.run_agent_loop(
                "agent_test", "Draft before explicit cancel", project_id="p1", actor="tester",
                idempotency_key="explicit-tool-cancel", connector=FakeConnector([reply]),
            ))
            await entered.wait()
            active.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await active

            run = next(iter(self.store.docs["agent_runs"].values()))
            self.assertEqual(run["status"], "cancelled")
            self.assertIsNone(run["pending"])
            self.assertTrue(cleanup_failed)
            # The agent is already terminal while its cleanup write is known to
            # have failed. The idempotent retry must close this exact window.
            self.assertEqual(self.invocations()[0]["execution_status"], "started")

            retry_connector = FakeConnector([])
            retry = await agents_mgr.run_agent_loop(
                "agent_test", "Draft before explicit cancel", project_id="p1", actor="tester",
                idempotency_key="explicit-tool-cancel", connector=retry_connector,
            )
            replay = await agents_mgr.run_agent_loop(
                "agent_test", "Draft before explicit cancel", project_id="p1", actor="tester",
                idempotency_key="explicit-tool-cancel", connector=FakeConnector([]),
            )

        self.assertEqual(retry["status"], "cancelled")
        self.assertEqual(retry["error"]["code"], "cancelled")
        self.assertEqual(replay, retry)
        self.assertEqual(retry_connector.calls, [])
        self.assertEqual(domain.await_count, 1)
        self.assertEqual(self.invocations()[0]["execution_status"], "interrupted")
        self.assertTrue(self.invocations()[0]["audit_logged"])
        self.assertEqual(len(self.store.docs.get("plans", {})), 0)

    async def test_cancelled_agent_result_is_replayable(self):
        connector = BlockingConnector([json.dumps({"final": "too late", "actions_taken": []})])
        with patch.object(agents_mgr, "get_agent", return_value=self.agent):
            active = asyncio.create_task(agents_mgr.run_agent_loop(
                "agent_test", "Cancel", project_id="p1", actor="tester",
                idempotency_key="cancel-request", connector=connector,
            ))
            await connector.entered.wait()
            active.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await active
            replay = await agents_mgr.run_agent_loop(
                "agent_test", "Cancel", project_id="p1", actor="tester",
                idempotency_key="cancel-request", connector=FakeConnector([]),
            )
        self.assertEqual(replay["status"], "cancelled")
        self.assertEqual(replay["error"]["code"], "cancelled")

    async def test_projectless_agent_and_tool_audit_events_keep_organization(self):
        replies = [
            json.dumps({"tool": "list_suites", "args": {}, "thought": "project required"}),
            json.dumps({"final": "Tool was not executed", "actions_taken": []}),
        ]
        with patch.object(agents_mgr, "get_agent", return_value=self.agent):
            result = await agents_mgr.run_agent_loop(
                "agent_test", "Projectless audit", actor="tester", org_id="org1",
                connector=FakeConnector(replies),
            )
        self.assertEqual(result["status"], "completed")
        invoked = [event for event in self.audit_events if event.get("action") == "agent_invoked"]
        tool_events = [event for event in self.audit_events if event.get("action") == "tool:list_suites"]
        self.assertEqual(len(invoked), 1)
        self.assertEqual(len(tool_events), 1)
        self.assertEqual(invoked[0]["organization_id"], "org1")
        self.assertEqual(tool_events[0]["organization_id"], "org1")
        self.assertEqual(self.invocations()[0]["execution_status"], "not_executed")

    async def test_agent_loop_honors_step_limit(self):
        connector = FakeConnector([json.dumps({
            "tool": "ask_auditor", "args": {"question": "Proceed?"}, "thought": "ask",
        })])
        with patch.object(agents_mgr, "get_agent", return_value=self.agent):
            result = await agents_mgr.run_agent_loop(
                "agent_test", "Keep working", project_id="p1", actor="tester",
                max_steps=1, connector=connector,
            )
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"]["code"], "max_steps_exceeded")
        persisted = self.store.get("agent_runs", result["agent_run_id"])
        self.assertEqual(persisted["status"], "failed")
        self.assertEqual(persisted["pending"], None)
        self.assertEqual(result["actions_taken"], [{
            "tool": "ask_auditor", "invocation_id": self.invocations()[0]["id"],
            "status": "succeeded", "args_sha256": self.invocations()[0]["args_sha256"],
        }])
        self.assertEqual(persisted["result"]["actions_taken"], result["actions_taken"])

    async def test_agent_loop_honors_model_timeout(self):
        connector = SlowConnector([json.dumps({"final": "too late"})])
        with patch.object(agents_mgr, "get_agent", return_value=self.agent):
            result = await agents_mgr.run_agent_loop(
                "agent_test", "Wait", project_id="p1", actor="tester",
                timeout_s=0.01, connector=connector,
            )
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["error"]["code"], "model_timeout")
        self.assertEqual(result["final"], "")
        self.assertEqual(self.store.get("agent_runs", result["agent_run_id"])["status"], "failed")


if __name__ == "__main__":
    unittest.main()
