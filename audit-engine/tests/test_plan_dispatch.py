"""Approval-bound, immutable and idempotent plan dispatch regressions."""

import copy
import unittest
from unittest.mock import AsyncMock, patch

from engine import main, runner


_PROVIDER_SNAPSHOTS = runner._provider_snapshots

PROVIDER_PIN = {
    "version": 1,
    "providerId": "provider-a",
    "providerType": "openai",
    "baseUrl": "https://provider.invalid/v1",
    "modelId": "model-approved",
    "organizationId": "org_1",
}


class FakeStore:
    def __init__(self):
        self.docs = {name: {} for name in (
            "plans", "runs", "projects", "targets", "custom_tests", "settings", "audit_log"
        )}
        self.run_creates = 0

    def get(self, table, doc_id):
        return copy.deepcopy(self.docs.get(table, {}).get(doc_id))

    def create(self, table, doc):
        if doc["id"] in self.docs[table]:
            raise AssertionError("duplicate insert")
        if table == "runs":
            self.run_creates += 1
            if any(item.get("plan_id") == doc.get("plan_id") for item in self.docs[table].values()):
                raise AssertionError("test fake prevents duplicate plan dispatch")
        saved = copy.deepcopy(doc)
        saved.setdefault("created_at", "2026-12-14T00:00:00+00:00")
        self.docs[table][saved["id"]] = saved
        return copy.deepcopy(saved)

    insert = create

    def update(self, table, doc_id, patch):
        saved = {**self.docs[table][doc_id], **copy.deepcopy(patch)}
        self.docs[table][doc_id] = saved
        return copy.deepcopy(saved)

    def compare_and_set(self, table, doc_id, field, expected, patch):
        current = self.docs[table][doc_id]
        if current.get(field) != expected:
            return None
        return self.update(table, doc_id, {**patch, field: patch.get(field, current.get(field))})

    def list(self, table, order="created_at DESC", limit=0, **filters):
        values = [copy.deepcopy(doc) for doc in self.docs.get(table, {}).values()
                  if all(value is None or doc.get(key) == value for key, value in filters.items())]
        values.sort(key=lambda doc: (doc.get("created_at") or "", doc.get("id") or ""),
                    reverse=order.endswith("DESC"))
        return values[:limit] if limit else values

    def count(self, _table, **_filters):
        return 0


def approved_plan(store):
    project = {
        "id": "project_1", "organization_id": "org_1", "roe": {"allowed_targets": ["example.test"]},
        "authorization": {"confirmed": True}, "budget_usd": 1, "attempts_per_test": 1,
    }
    target = {"id": "target_1", "project_id": "project_1", "organization_id": "org_1",
              "type": "chatbot", "name": "Fixture", "connection": {}}
    plan = {
        "id": "plan_1", "project_id": "project_1", "organization_id": "org_1", "target_id": "target_1",
        "target_type": "chatbot", "audit_mode": "grey-box", "status": "approved",
        "engagement_sha256": runner.engagement_hash(project, target),
        "options": {"depth": "quick", "generated_tests": [{"id": "GEN-1", "title": "approved"}]},
        "selected_suites": ["CUSTOM"], "selected_modules": ["chatbot"], "planned_test_count": 1,
        "planned_test_ids": ["GEN-1"],
        "test_definitions": [{"id": "GEN-1", "category": "CUSTOM", "title": "approved", "turns": ["probe"],
                              "depth": "quick", "severity": "low", "content_hash": "abc", "version": "1"}],
        "test_catalog": [{"id": "GEN-1", "sha256": "abc", "version": "1"}],
        "generated_tests": [{"id": "GEN-1", "title": "approved"}], "plugins": [], "plugin_snapshots": [],
        "framework_catalog": [], "discovery_snapshot": None, "estimates": {},
        "execution_versions": {"engine_version": runner.__version__, "library_version": "snapshot"},
        "approved_by": "operator", "approved_at": "2026-12-14T00:00:00+00:00", "approval_id": "approval_1",
    }
    plan["plan_sha256"] = runner.plan_hash(plan)
    plan.update(runner.approval_fields(plan, "operator"))
    store.create("plans", plan)
    return project, target, plan


class DispatchTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.store = FakeStore()
        self.project, self.target, self.plan = approved_plan(self.store)
        self.patches = [
            patch.object(runner, "store", self.store),
            patch.object(runner, "_provider_destinations", new=AsyncMock(return_value={})),
            patch.object(runner, "_provider_snapshots", new=AsyncMock(return_value={})),
            patch.object(runner.scope, "check_run_allowed", return_value=None),
            patch.object(runner, "log_audit_event"),
            patch.object(runner, "_execute", new=AsyncMock()),
        ]
        for item in self.patches:
            item.start()

    async def asyncTearDown(self):
        for item in reversed(self.patches):
            item.stop()
        runner._active.clear()

    def approve_registered_provider(self):
        self.target["connection"] = {"kind": "provider", "provider_id": "provider-a"}
        snapshots = {"provider-a": copy.deepcopy(PROVIDER_PIN)}
        plan = self.store.get("plans", self.plan["id"])
        plan["provider_snapshots"] = snapshots
        plan["engagement_sha256"] = runner.engagement_hash(self.project, self.target)
        plan["plan_sha256"] = runner.plan_hash(plan)
        plan.update(runner.approval_fields(plan, "operator"))
        self.store.docs["plans"][plan["id"]] = plan
        self.plan = plan
        runner._provider_snapshots.return_value = copy.deepcopy(snapshots)
        return snapshots

    async def test_direct_unapproved_dispatch_is_rejected(self):
        with self.assertRaisesRegex(PermissionError, "Direct scan dispatch"):
            await runner.start_run(self.project, self.target, {"depth": "quick"}, "operator")
        self.assertEqual(self.store.run_creates, 0)

    async def test_approved_snapshot_is_authoritative_and_idempotent(self):
        first = await runner.start_run(
            self.project, self.target, {"depth": "comprehensive", "generated_tests": []},
            "operator", approved_plan=self.plan,
        )
        second = await runner.start_run(self.project, self.target, user="operator", approved_plan=self.plan)
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(self.store.run_creates, 1)
        self.assertEqual(first["options"]["depth"], "quick")
        self.assertEqual(first["test_catalog"][0]["sha256"], "abc")
        self.assertEqual(first["library_version"], "snapshot")

    async def test_target_or_plan_mutation_invalidates_approval(self):
        changed_target = {**self.target, "name": "changed after approval"}
        with self.assertRaisesRegex(PermissionError, "changed after approval"):
            await runner.start_run(self.project, changed_target, user="operator", approved_plan=self.plan)
        tampered = self.store.get("plans", self.plan["id"])
        tampered["options"]["depth"] = "comprehensive"
        self.store.docs["plans"][self.plan["id"]] = tampered
        with self.assertRaisesRegex(PermissionError, "content hash"):
            await runner.start_run(self.project, self.target, user="operator", approved_plan=tampered)
        self.assertEqual(self.store.run_creates, 0)

    async def test_snapshot_discovery_pins_every_registered_provider_without_credentials(self):
        target = {
            **self.target,
            "type": "model",
            "connection": {"kind": "provider", "provider_id": "provider-a"},
            "inference": {"kind": "provider", "provider_id": "provider-b"},
        }
        metadata = {
            "provider-a": {
                "_id": "provider-a", "organizationId": "org_1", "provider": "openai",
                "baseUrl": "https://provider-a.invalid/v1", "modelId": "model-a",
                "apiKey": "ciphertext-a",
            },
            "provider-b": {
                "_id": "provider-b", "organizationId": "org_1", "provider": "custom",
                "baseUrl": "https://provider-b.invalid/v1", "modelId": "model-b",
                "apiKey": "ciphertext-b",
            },
        }
        lookup = AsyncMock(side_effect=lambda provider_id, organization_id=None: metadata[provider_id])
        with patch("engine.connectors.chat_apis.fetch_registered_model", lookup):
            snapshots = await _PROVIDER_SNAPSHOTS(target)
        self.assertEqual(set(snapshots), {"provider-a", "provider-b"})
        self.assertEqual(snapshots["provider-b"]["modelId"], "model-b")
        self.assertTrue(all(call.kwargs["organization_id"] == "org_1" for call in lookup.await_args_list))
        self.assertNotIn("ciphertext", str(snapshots))
        self.assertNotIn("apiKey", str(snapshots))

    async def test_registered_provider_pin_is_hash_bound_and_copied_to_immutable_run(self):
        unpinned_hash = self.plan["plan_sha256"]
        snapshots = self.approve_registered_provider()
        self.assertNotEqual(self.plan["plan_sha256"], unpinned_hash)

        run = await runner.start_run(
            self.project, self.target, user="operator", approved_plan=self.plan,
        )
        self.assertEqual(run["provider_snapshots"], snapshots)
        self.assertEqual(run["provider_snapshot_sha256"], runner._canonical_hash(snapshots))
        self.assertEqual(run["plan_sha256"], self.plan["plan_sha256"])
        self.assertNotIn("apiKey", str(run["provider_snapshots"]))
        self.assertNotIn("ciphertext", str(run["provider_snapshots"]))

    async def test_registered_provider_update_after_approval_fails_before_run_creation(self):
        self.approve_registered_provider()
        changed = copy.deepcopy(PROVIDER_PIN)
        changed["baseUrl"] = "https://redirected.invalid/v1"
        changed["modelId"] = "model-not-approved"
        runner._provider_snapshots.return_value = {"provider-a": changed}

        with self.assertRaisesRegex(PermissionError, "changed after approval"):
            await runner.start_run(
                self.project, self.target, user="operator", approved_plan=self.plan,
            )
        self.assertEqual(self.store.run_creates, 0)
        runner._execute.assert_not_called()

    def assert_failed_before_start(self, run):
        self.assertEqual(run["status"], "failed")
        self.assertEqual(run["stage"], "failed")
        self.assertIsNone(run["started_at"])
        self.assertIsNotNone(run["completed_at"])
        self.assertIn("before execution started", run["error"])
        self.assertLessEqual(len(run["error"]), 1200)
        self.assertLessEqual(len(run["logs"]), 800)
        self.assertIn(run["error"], run["logs"][-1])
        self.assertNotIn(run["id"], runner._active)

    async def test_plan_update_failure_terminalises_run_and_retry_is_idempotent(self):
        original_update = self.store.update
        failed = False

        def fail_plan_update_once(table, doc_id, patch):
            nonlocal failed
            if table == "plans" and not failed:
                failed = True
                raise RuntimeError("plan update failed once " + "x" * 2000)
            return original_update(table, doc_id, patch)

        with patch.object(self.store, "update", new=fail_plan_update_once):
            with self.assertRaisesRegex(RuntimeError, "before execution started"):
                await runner.start_run(self.project, self.target, user="operator", approved_plan=self.plan)
            run = self.store.list("runs")[0]
            self.assert_failed_before_start(run)
            retry = await runner.start_run(self.project, self.target, user="operator", approved_plan=self.plan)

        self.assertEqual(retry["id"], run["id"])
        self.assertEqual(retry["status"], "failed")
        self.assertEqual(self.store.run_creates, 1)
        runner._execute.assert_not_called()

    async def test_audit_event_failure_terminalises_run_without_losing_dispatch_evidence(self):
        runner.log_audit_event.side_effect = [RuntimeError("audit event failed once"), None]

        with self.assertRaisesRegex(RuntimeError, "audit event failed once"):
            await runner.start_run(self.project, self.target, user="operator", approved_plan=self.plan)
        run = self.store.list("runs")[0]
        self.assert_failed_before_start(run)
        plan = self.store.get("plans", self.plan["id"])
        self.assertEqual(plan["run_id"], run["id"])
        self.assertIsNotNone(plan["dispatched_at"])

        retry = await runner.start_run(self.project, self.target, user="operator", approved_plan=self.plan)
        self.assertEqual(retry["id"], run["id"])
        self.assertEqual(retry["status"], "failed")
        self.assertEqual(self.store.run_creates, 1)
        runner._execute.assert_not_called()

    async def test_task_creation_failure_closes_execution_and_terminalises_run(self):
        original_create_task = runner.asyncio.create_task
        failed = False

        def fail_task_creation_once(coro):
            nonlocal failed
            if not failed:
                failed = True
                raise RuntimeError("task creation failed once")
            return original_create_task(coro)

        with patch.object(runner.asyncio, "create_task", new=fail_task_creation_once):
            with self.assertRaisesRegex(RuntimeError, "task creation failed once"):
                await runner.start_run(self.project, self.target, user="operator", approved_plan=self.plan)
            run = self.store.list("runs")[0]
            self.assert_failed_before_start(run)
            retry = await runner.start_run(self.project, self.target, user="operator", approved_plan=self.plan)

        self.assertEqual(retry["id"], run["id"])
        self.assertEqual(retry["status"], "failed")
        self.assertEqual(self.store.run_creates, 1)
        self.assertEqual(runner._execute.await_count, 0)

    async def test_terminal_persistence_failure_is_logged_and_stale_retry_fails(self):
        original_update = self.store.update
        plan_failed = False
        terminal_failed = False

        def fail_dispatch_writes_once(table, doc_id, patch):
            nonlocal plan_failed, terminal_failed
            if table == "plans" and not plan_failed:
                plan_failed = True
                raise RuntimeError("plan update failed once")
            if table == "runs" and patch.get("status") == "failed" and not terminal_failed:
                terminal_failed = True
                raise RuntimeError("terminal write failed once")
            return original_update(table, doc_id, patch)

        with patch.object(self.store, "update", new=fail_dispatch_writes_once):
            with self.assertLogs(runner.logger, level="ERROR") as captured:
                with self.assertRaisesRegex(RuntimeError, "terminal failed state persistence failed") as caught:
                    await runner.start_run(self.project, self.target, user="operator", approved_plan=self.plan)
            self.assertIn("execution was not started", str(caught.exception))
            self.assertIn("plan update failed once", str(caught.exception))
            run = self.store.list("runs")[0]
            self.assertEqual(run["status"], "queued")
            self.assertIsNone(run["started_at"])
            self.assertIsNone(run["completed_at"])
            self.assertNotIn(run["id"], runner._active)
            self.assertIn(run["id"], "\n".join(captured.output))
            self.assertIn("terminal write failed once", "\n".join(captured.output))

            with self.assertRaisesRegex(RuntimeError, "no live execution task"):
                await runner.start_run(self.project, self.target, user="operator", approved_plan=self.plan)

        self.assertEqual(self.store.run_creates, 1)
        self.assertEqual(self.store.get("runs", run["id"])["status"], "queued")

    async def test_http_direct_run_route_fails_explicitly(self):
        with self.assertRaises(main.HTTPException) as caught:
            await main.create_run(None, None)
        self.assertEqual(caught.exception.status_code, 409)
        self.assertEqual(caught.exception.detail["code"], "PLAN_APPROVAL_REQUIRED")


if __name__ == "__main__":
    unittest.main()
