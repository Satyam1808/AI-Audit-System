"""Focused tests for the durable deterministic specialist workflow."""

import asyncio
import copy
import unittest

from engine import service_token, workflow


class FakeStore:
    def __init__(self):
        self.docs = {}
        self.updates = []

    def create(self, table, doc):
        saved = copy.deepcopy(doc)
        documents = self.docs.setdefault(table, {})
        if saved["id"] in documents:
            raise ValueError(f"duplicate document id: {saved['id']}")
        documents[saved["id"]] = saved
        return copy.deepcopy(saved)

    insert = create

    def get(self, table, doc_id):
        return copy.deepcopy(self.docs.get(table, {}).get(doc_id))

    def list(self, table, order="created_at DESC", limit=0, **filters):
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
        self.updates.append((table, doc_id, copy.deepcopy(patch)))
        return copy.deepcopy(saved)

    def compare_and_set(self, table, doc_id, field, expected, patch):
        current = self.docs.get(table, {}).get(doc_id)
        if current is None or current.get(field) != expected:
            return None
        return self.update(table, doc_id, patch)


class RacingDuplicateStore(FakeStore):
    """Insert a racing winner after the idempotency scan but before insert."""

    def __init__(self, winner):
        super().__init__()
        self.winner = winner

    def create(self, table, doc):
        self.docs.setdefault(table, {})[doc["id"]] = copy.deepcopy(self.winner)
        return super().create(table, doc)


class WorkflowHarness:
    def __init__(self):
        self.store = FakeStore()
        self.calls = []
        self.execution_keys = []
        self.crash_next_execution = False
        self.callbacks = workflow.WorkflowCallbacks(
            authenticate_and_authorize=self.authenticate,
            load_engagement_scope=self.load_scope,
            read_only_discovery=self.discover,
            specialist_planning=self.plan,
            lease_scan_jobs=self.lease,
            execute_typed_scanners=self.execute,
        )

    def authenticate(self, context):
        self.calls.append(("authenticate", context.idempotency_key))
        return {"authenticated": True, "authorized": True, "actor": "owner", "org_id": "org-1"}

    def load_scope(self, context):
        self.calls.append(("scope", context.idempotency_key))
        return {
            "project_id": "project-1", "target_id": "target-1",
            "scope": {"allowed": True, "allowed_modules": ["conversation"], "max_jobs": 2},
        }

    def discover(self, context):
        self.calls.append(("discover", context.idempotency_key))
        return {"project_id": "project-1", "target_id": "target-1",
                "components": [], "recommended_modules": ["conversation"], "limitations": []}

    def plan(self, context):
        self.calls.append(("plan", context.idempotency_key))
        return {"recommendations": [{
            "specialist": "chatbot", "module": "conversation", "tool": "native-conversation",
            "test_ids": ["TEST-1"], "parameters": {"depth": "quick"},
        }]}

    @staticmethod
    def normalized_plan(context):
        return context.run["node_outputs"][workflow.NORMALIZE_PLAN]["plan"]

    def lease(self, context):
        self.calls.append(("lease", context.idempotency_key))
        jobs = self.normalized_plan(context)["jobs"]
        return {"jobs": [{"id": job["id"], "lease_id": f"lease-{index}",
                          "status": "leased", "module": job["module"], "tool": job["tool"]}
                         for index, job in enumerate(jobs)]}

    def execute(self, context):
        self.calls.append(("execute", context.idempotency_key))
        self.execution_keys.append(context.idempotency_key)
        if self.crash_next_execution:
            self.crash_next_execution = False
            raise asyncio.CancelledError()
        jobs = self.normalized_plan(context)["jobs"]
        return {"results": [{"id": job["id"], "status": "completed",
                             "evidence": {"observed": "fixture", "job": job["id"]},
                             "findings": []} for job in jobs]}

    def engine(self):
        return workflow.WorkflowEngine(self.store, self.callbacks, node_timeout_s=2)

    def create(self, engine=None, key=None):
        return (engine or self.engine()).create(
            project_id="project-1", target_id="target-1", org_id="org-1", actor="owner",
            idempotency_key=key,
        )

    @staticmethod
    def approve(engine, run):
        approval_id = "approval-1"
        approval_hash = workflow.build_approval_hash(
            run["plan_hash"], run["scope_hash"], "human-reviewer", approval_id,
        )
        return engine.approve(
            run["id"], plan_hash=run["plan_hash"], approval_hash=approval_hash,
            approved_by="human-reviewer", approval_id=approval_id,
            expected_version=run["version"],
        )


class WorkflowTransitionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.organization_context = service_token.organization("org-1")
        self.organization_context.__enter__()

    def tearDown(self):
        self.organization_context.__exit__(None, None, None)

    def assert_not_found(self, call, *args, **kwargs):
        with self.assertRaises(workflow.WorkflowError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.error["code"], "workflow_not_found")

    async def assert_async_not_found(self, awaitable):
        with self.assertRaises(workflow.WorkflowError) as caught:
            await awaitable
        self.assertEqual(caught.exception.error["code"], "workflow_not_found")

    async def test_persisted_graph_restart_and_monotonic_versions(self):
        harness = WorkflowHarness()
        first_engine = harness.engine()
        run = harness.create(first_engine)
        waiting = await first_engine.run_until_blocked(run["id"])

        self.assertEqual(waiting["current_node"], workflow.AWAITING_APPROVAL)
        self.assertEqual(waiting["status"], workflow.AWAITING_APPROVAL)
        self.assertEqual(len(harness.store.docs["agent_runs"]), 1)
        self.assertFalse(any(name == "lease" for name, _ in harness.calls))

        # A new engine instance represents a process restart against the same store.
        restarted_engine = harness.engine()
        approved = harness.approve(restarted_engine, waiting)
        dispatch = restarted_engine.dispatch_authorization(
            approved["id"], plan_hash=approved["plan_hash"], approval_hash=approved["approval_hash"],
        )
        self.assertEqual(len(dispatch["jobs"]), 1)
        completed = await restarted_engine.resume(approved["id"])
        with self.assertRaises(workflow.WorkflowError):
            restarted_engine.dispatch_authorization(
                approved["id"], plan_hash=approved["plan_hash"], approval_hash=approved["approval_hash"],
            )
        versions = [patch["version"] for table, _, patch in harness.store.updates
                    if table == "agent_runs" and "version" in patch]

        self.assertEqual(completed["current_node"], workflow.COMPLETE)
        self.assertEqual(completed["status"], workflow.COMPLETE)
        self.assertIsNone(completed["error"])
        self.assertEqual(versions, sorted(versions))
        self.assertEqual(len(versions), len(set(versions)))
        self.assertEqual(len([name for name, _ in harness.calls if name == "lease"]), 1)
        self.assertEqual(len([name for name, _ in harness.calls if name == "execute"]), 1)
        self.assertEqual(completed["node_outputs"][workflow.GROUNDED_REPORT]["report"]["grounded"], True)
        self.assertEqual(completed["node_outputs"][workflow.GROUNDED_REPORT]["report"]["status"],
                         workflow.COMPLETE)
        self.assertEqual(completed["gaps"], [])

    async def test_create_and_transition_idempotency(self):
        harness = WorkflowHarness()
        engine = harness.engine()
        first = harness.create(engine, "create-once")
        second = harness.create(engine, "create-once")
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(len(harness.store.docs["agent_runs"]), 1)

        after_auth = await engine.advance(first["id"], idempotency_key="auth-once")
        replay = await engine.advance(first["id"], idempotency_key="auth-once")
        self.assertEqual(after_auth["current_node"], workflow.LOAD_SCOPE)
        self.assertEqual(replay["version"], after_auth["version"])
        self.assertEqual(len([name for name, _ in harness.calls if name == "authenticate"]), 1)

    def test_create_idempotency_binds_target_and_full_request_without_conflicting_writes(self):
        harness = WorkflowHarness()
        engine = harness.engine()
        kwargs = {
            "project_id": "project-1", "target_id": "target-1", "org_id": "org-1",
            "actor": "owner", "idempotency_key": "bound-create",
            "request": {"options": {"depth": 2, "flags": [True, "safe"]}, "api_key": "original"},
        }
        first = engine.create(**kwargs)
        replay = engine.create(**kwargs)

        self.assertEqual(replay["id"], first["id"])
        self.assertEqual(first["request_hash"], workflow.sha256_json(kwargs["request"]))
        self.assertEqual(first["request"]["api_key"], "[redacted]")
        self.assertEqual(len(harness.store.docs["agent_runs"]), 1)

        conflicts = (
            {**kwargs, "target_id": "target-2"},
            {**kwargs, "request": {"options": {"depth": 3, "flags": [True, "safe"]},
                                   "api_key": "original"}},
            {**kwargs, "request": {"options": {"depth": 2, "flags": ["safe", True]},
                                   "api_key": "original"}},
            {**kwargs, "request": {"options": {"depth": 2, "flags": [True, "safe"]},
                                   "api_key": "changed"}},
        )
        for changed in conflicts:
            with self.subTest(changed=changed):
                documents = copy.deepcopy(harness.store.docs)
                updates = copy.deepcopy(harness.store.updates)
                with self.assertRaises(PermissionError):
                    engine.create(**changed)
                self.assertEqual(harness.store.docs, documents)
                self.assertEqual(harness.store.updates, updates)

    def test_legacy_create_idempotency_records_fail_closed_without_binding(self):
        for missing in ("request_hash", "target_id", "workflow"):
            with self.subTest(missing=missing):
                harness = WorkflowHarness()
                engine = harness.engine()
                kwargs = {
                    "project_id": "project-1", "target_id": "target-1", "org_id": "org-1",
                    "actor": "owner", "idempotency_key": "legacy-create",
                    "request": {"node": {"input": "full-request"}},
                }
                run = engine.create(**kwargs)
                harness.store.docs["agent_runs"][run["id"]].pop(missing)
                documents = copy.deepcopy(harness.store.docs)
                with self.assertRaises(PermissionError):
                    engine.create(**kwargs)
                self.assertEqual(harness.store.docs, documents)

    def test_duplicate_insert_fallback_checks_request_binding(self):
        source = WorkflowHarness()
        kwargs = {
            "project_id": "project-1", "target_id": "target-1", "org_id": "org-1",
            "actor": "owner", "idempotency_key": "racing-bound-create",
            "request": {"value": 1},
        }
        winner = source.engine().create(**kwargs)
        harness = WorkflowHarness()
        harness.store = RacingDuplicateStore(winner)
        engine = harness.engine()

        with self.assertRaises(PermissionError):
            engine.create(**{**kwargs, "request": {"value": 2}}, run_id=winner["id"])
        self.assertEqual(harness.store.docs["agent_runs"][winner["id"]], winner)

        replay_store = RacingDuplicateStore(winner)
        harness.store = replay_store
        replay = engine.create(**kwargs, run_id=winner["id"])
        self.assertEqual(replay, winner)

    def test_create_replay_and_deterministic_id_include_exact_organization(self):
        harness = WorkflowHarness()
        engine = harness.engine()
        first = engine.create(
            project_id="project-1", target_id="target-1", org_id="org-1", actor="owner",
            idempotency_key="shared-create-key",
        )
        replay = engine.create(
            project_id="project-1", target_id="target-1", organization_id="org-1", actor="owner",
            idempotency_key="shared-create-key",
        )
        other_tenant = engine.create(
            project_id="project-1", target_id="target-1", organization_id="org-2", actor="owner",
            idempotency_key="shared-create-key",
        )

        self.assertEqual(replay["id"], first["id"])
        self.assertNotEqual(other_tenant["id"], first["id"])
        self.assertEqual(other_tenant["organization_id"], "org-2")
        self.assertEqual(len(harness.store.docs["agent_runs"]), 2)

    def test_duplicate_insert_fallback_never_returns_another_tenant(self):
        winner = {
            "id": "wf-explicit-collision",
            "record_type": "agent_workflow",
            "workflow": workflow.WORKFLOW_NAME,
            "project_id": "project-1",
            "org_id": "org-2",
            "organization_id": "org-2",
            "idempotency_key": "racing-create-key",
            "version": 7,
            "trace": [{"node": "owner-trace"}],
            "approval": {"approval_id": "owner-approval"},
        }
        harness = WorkflowHarness()
        harness.store = RacingDuplicateStore(winner)
        engine = harness.engine()

        with self.assertRaisesRegex(ValueError, "duplicate document id"):
            engine.create(
                project_id="project-1", organization_id="org-1", actor="owner",
                idempotency_key="racing-create-key", run_id=winner["id"],
            )
        self.assertEqual(harness.store.docs["agent_runs"][winner["id"]], winner)

    async def test_cross_tenant_state_methods_do_not_read_execute_or_mutate(self):
        harness = WorkflowHarness()
        engine = harness.engine()
        run = harness.create(engine)
        waiting = await engine.run_until_blocked(run["id"])
        approval_hash = workflow.build_approval_hash(
            waiting["plan_hash"], waiting["scope_hash"], "human-reviewer", "approval-1",
        )
        waiting_snapshot = copy.deepcopy(harness.store.docs["agent_runs"][run["id"]])
        callback_snapshot = list(harness.calls)

        self.assert_not_found(engine.get, run["id"], organization_id="org-2")
        self.assert_not_found(
            engine.approve, run["id"], plan_hash=waiting["plan_hash"], approval_hash=approval_hash,
            approved_by="human-reviewer", approval_id="approval-1", organization_id="org-2",
        )
        await self.assert_async_not_found(engine.advance(run["id"], organization_id="org-2"))
        await self.assert_async_not_found(
            engine.cancel(run["id"], actor="intruder", organization_id="org-2"),
        )
        self.assertEqual(harness.store.docs["agent_runs"][run["id"]], waiting_snapshot)
        self.assertEqual(harness.calls, callback_snapshot)

        approved = harness.approve(engine, waiting)
        approved_snapshot = copy.deepcopy(harness.store.docs["agent_runs"][run["id"]])
        self.assert_not_found(
            engine.dispatch_authorization, run["id"], plan_hash=approved["plan_hash"],
            approval_hash=approved["approval_hash"], organization_id="org-2",
        )
        await self.assert_async_not_found(engine.advance(run["id"], organization_id="org-2"))
        await self.assert_async_not_found(engine.resume(run["id"], organization_id="org-2"))
        await self.assert_async_not_found(
            engine.cancel(run["id"], actor="intruder", organization_id="org-2"),
        )
        await self.assert_async_not_found(
            engine.release_jobs(run["id"], actor="intruder", organization_id="org-2"),
        )
        self.assertEqual(harness.store.docs["agent_runs"][run["id"]], approved_snapshot)
        self.assertEqual(harness.calls, callback_snapshot)

        dispatch = engine.dispatch_authorization(
            run["id"], plan_hash=approved["plan_hash"], approval_hash=approved["approval_hash"],
            organization_id="org-1",
        )
        self.assertEqual(len(dispatch["jobs"]), 1)
        self.assertEqual(harness.store.docs["agent_runs"][run["id"]], approved_snapshot)

    async def test_missing_caller_and_run_organization_fail_closed(self):
        harness = WorkflowHarness()
        engine = harness.engine()
        run = harness.create(engine)
        snapshot = copy.deepcopy(harness.store.docs["agent_runs"][run["id"]])
        callback_snapshot = list(harness.calls)

        with service_token.organization(None):
            with self.assertRaises(PermissionError):
                engine.create(project_id="project-1", actor="owner")
            with self.assertRaises(PermissionError):
                engine.get(run["id"])
            with self.assertRaises(PermissionError):
                await engine.advance(run["id"])
            with self.assertRaises(PermissionError):
                await engine.cancel(run["id"], actor="owner")
        self.assertEqual(harness.store.docs["agent_runs"][run["id"]], snapshot)
        self.assertEqual(harness.calls, callback_snapshot)

        unowned = harness.create(engine, key="legacy-unowned")
        stored = harness.store.docs["agent_runs"][unowned["id"]]
        stored.pop("organization_id")
        unowned_snapshot = copy.deepcopy(stored)
        self.assert_not_found(engine.get, unowned["id"], organization_id="org-1")
        await self.assert_async_not_found(
            engine.advance(unowned["id"], organization_id="org-1"),
        )
        self.assertEqual(harness.store.docs["agent_runs"][unowned["id"]], unowned_snapshot)
        self.assertEqual(harness.calls, callback_snapshot)

    async def test_authentication_requires_exact_workflow_organization(self):
        for supplied_org, error_code in ((None, "organization_required"),
                                         ("org-2", "organization_mismatch")):
            with self.subTest(supplied_org=supplied_org):
                harness = WorkflowHarness()

                def authenticate(context, organization_id=supplied_org):
                    result = {"authenticated": True, "authorized": True, "actor": "owner"}
                    if organization_id is not None:
                        result["org_id"] = organization_id
                    return result

                harness.callbacks.authenticate_and_authorize = authenticate
                engine = harness.engine()
                run = harness.create(engine)
                failed = await engine.advance(run["id"], organization_id="org-1")

                self.assertEqual(failed["current_node"], workflow.FAILED)
                self.assertEqual(failed["error"]["code"], error_code)
                self.assertEqual(harness.execution_keys, [])
                self.assertFalse(any(name == "scope" for name, _ in harness.calls))

    async def test_optimistic_version_rejects_stale_writer_before_callback(self):
        harness = WorkflowHarness()
        engine = harness.engine()
        run = harness.create(engine)
        with self.assertRaises(workflow.WorkflowConcurrencyError):
            await engine.advance(run["id"], expected_version=999)
        self.assertEqual(harness.calls, [])
        self.assertEqual(engine.get(run["id"])["version"], 1)

    async def test_retryable_callback_parks_and_only_explicit_resume_retries(self):
        harness = WorkflowHarness()
        attempts = []

        def temporarily_unavailable(context):
            attempts.append(context.idempotency_key)
            raise workflow.WorkflowError(
                "temporary_outage", "Authentication backend is unavailable.", retryable=True,
            )

        harness.callbacks.authenticate_and_authorize = temporarily_unavailable
        engine = harness.engine()
        run = harness.create(engine)

        first = await engine.run_until_blocked(run["id"])
        self.assertEqual(first["status"], "blocked")
        self.assertEqual(first["current_node"], workflow.AUTHENTICATE)
        self.assertEqual(first["pending"]["attempt"], 1)
        self.assertEqual(first["error"]["code"], "temporary_outage")
        self.assertTrue(first["error"]["retryable"])
        self.assertEqual(first["completed_at"], None)
        self.assertEqual(len(attempts), 1)
        self.assertEqual(first["trace"][-1]["to"], workflow.AUTHENTICATE)
        self.assertEqual(first["trace"][-1]["status"], "blocked")
        self.assertEqual(first["gaps"][-1]["code"], "temporary_outage")
        self.assertEqual(first["gaps"][-1]["attempt"], 1)

        second = await engine.resume(run["id"])
        self.assertEqual(second["status"], "blocked")
        self.assertEqual(second["current_node"], workflow.AUTHENTICATE)
        self.assertEqual(second["pending"]["attempt"], 2)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(attempts[0], attempts[1])
        self.assertEqual(len([item for item in second["trace"]
                              if item.get("status") == "blocked"]), 2)

        harness.callbacks.authenticate_and_authorize = harness.authenticate
        waiting = await engine.resume(run["id"])
        self.assertEqual(waiting["current_node"], workflow.AWAITING_APPROVAL)
        self.assertIsNone(waiting["error"])
        self.assertEqual(waiting["operations"][attempts[0]]["attempts"], 3)
        self.assertEqual(len(attempts), 2, "run_until_blocked must not spin on retryable errors")

        harness.approve(engine, waiting)
        finished = await engine.resume(run["id"])
        self.assertEqual(finished["status"], workflow.COMPLETED_WITH_GAPS)
        self.assertEqual(finished["node_outputs"][workflow.GROUNDED_REPORT]["report"]["status"],
                         workflow.COMPLETED_WITH_GAPS)
        self.assertEqual({gap["code"] for gap in finished["gaps"]}, {"temporary_outage"})
        terminal = await engine.resume(run["id"])
        self.assertEqual(terminal["version"], finished["version"])

    async def test_cancelling_blocked_workflow_is_terminal_and_clears_pending(self):
        harness = WorkflowHarness()
        attempts = []

        def retryable_failure(context):
            attempts.append(context.idempotency_key)
            raise workflow.WorkflowError("retry_later", "Temporarily unavailable.", retryable=True)

        harness.callbacks.authenticate_and_authorize = retryable_failure
        engine = harness.engine()
        run = harness.create(engine)
        blocked = await engine.advance(run["id"])
        cancelled = await engine.cancel(
            run["id"], actor="owner", expected_version=blocked["version"],
        )

        self.assertEqual(cancelled["current_node"], workflow.CANCELLED)
        self.assertEqual(cancelled["status"], workflow.CANCELLED)
        self.assertIsNone(cancelled["pending"])
        terminal = await engine.resume(run["id"])
        self.assertEqual(terminal["version"], cancelled["version"])
        self.assertEqual(len(attempts), 1)

    async def test_node_timeout_wraps_async_execution_and_can_be_resumed(self):
        harness = WorkflowHarness()
        started = asyncio.Event()
        callback_cancelled = asyncio.Event()

        async def slow_authenticate(context):
            started.set()
            try:
                await asyncio.Future()
            finally:
                callback_cancelled.set()

        harness.callbacks.authenticate_and_authorize = slow_authenticate
        engine = workflow.WorkflowEngine(harness.store, harness.callbacks, node_timeout_s=0.1)
        run = harness.create(engine)
        blocked = await asyncio.wait_for(engine.advance(run["id"]), timeout=1)

        self.assertTrue(started.is_set())
        self.assertTrue(callback_cancelled.is_set())
        self.assertEqual(blocked["status"], "blocked")
        self.assertEqual(blocked["current_node"], workflow.AUTHENTICATE)
        self.assertEqual(blocked["error"]["code"], "node_timeout")
        self.assertTrue(blocked["error"]["retryable"])
        self.assertEqual(blocked["pending"]["attempt"], 1)
        self.assertIn("node_timeout", {gap["code"] for gap in blocked["gaps"]})
        operation_key = blocked["pending"]["idempotency_key"]

        harness.callbacks.authenticate_and_authorize = harness.authenticate
        waiting = await engine.resume(run["id"])
        self.assertEqual(waiting["current_node"], workflow.AWAITING_APPROVAL)
        self.assertEqual(waiting["operations"][operation_key]["attempts"], 2)
        self.assertEqual(waiting["trace"][0]["idempotency_key"], operation_key)

    async def test_cancelling_async_callback_preserves_pending_for_safe_resume(self):
        harness = WorkflowHarness()
        started = asyncio.Event()
        callback_cancelled = asyncio.Event()

        async def cancellable_authenticate(context):
            started.set()
            try:
                await asyncio.Future()
            finally:
                callback_cancelled.set()

        harness.callbacks.authenticate_and_authorize = cancellable_authenticate
        engine = harness.engine()
        run = harness.create(engine)
        task = asyncio.create_task(engine.advance(run["id"]))
        await asyncio.wait_for(started.wait(), timeout=1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        await asyncio.wait_for(callback_cancelled.wait(), timeout=1)

        interrupted = engine.get(run["id"])
        self.assertEqual(interrupted["current_node"], workflow.AUTHENTICATE)
        self.assertEqual(interrupted["status"], "running")
        self.assertEqual(interrupted["pending"]["attempt"], 1)
        operation_key = interrupted["pending"]["idempotency_key"]

        harness.callbacks.authenticate_and_authorize = harness.authenticate
        waiting = await engine.resume(run["id"])
        self.assertEqual(waiting["current_node"], workflow.AWAITING_APPROVAL)
        self.assertEqual(waiting["operations"][operation_key]["attempts"], 2)
        self.assertEqual(waiting["gaps"], [])

    async def test_approval_is_required_and_hash_bound(self):
        harness = WorkflowHarness()
        engine = harness.engine()
        run = harness.create(engine)
        waiting = await engine.run_until_blocked(run["id"])
        parked = await engine.resume(run["id"])
        self.assertEqual(parked["version"], waiting["version"])
        self.assertFalse(any(name == "lease" for name, _ in harness.calls))
        with self.assertRaises(workflow.ApprovalRequired):
            engine.dispatch_authorization(run["id"], plan_hash=waiting["plan_hash"], approval_hash="0" * 64)
        with self.assertRaises(PermissionError):
            engine.approve(run["id"], plan_hash=waiting["plan_hash"], approval_hash="0" * 64,
                           approved_by="human-reviewer", approval_id="approval-bad")
        self.assertEqual(engine.get(run["id"])["version"], waiting["version"])

    async def test_pending_execution_reuses_key_after_restart(self):
        harness = WorkflowHarness()
        engine = harness.engine()
        run = harness.create(engine)
        waiting = await engine.run_until_blocked(run["id"])
        approved = harness.approve(engine, waiting)
        executing = await engine.advance(approved["id"])
        self.assertEqual(executing["current_node"], workflow.EXECUTE_SCANNERS)

        harness.crash_next_execution = True
        with self.assertRaises(asyncio.CancelledError):
            await engine.advance(executing["id"])
        interrupted = engine.get(executing["id"])
        self.assertEqual(interrupted["pending"]["node"], workflow.EXECUTE_SCANNERS)

        restarted = harness.engine()
        completed = await restarted.resume(executing["id"])
        self.assertEqual(completed["current_node"], workflow.COMPLETE)
        self.assertEqual(len(harness.execution_keys), 2)
        self.assertEqual(harness.execution_keys[0], harness.execution_keys[1])

    async def test_missing_execution_callback_fails_closed(self):
        harness = WorkflowHarness()
        harness.callbacks.lease_scan_jobs = None
        engine = harness.engine()
        run = harness.create(engine)
        waiting = await engine.run_until_blocked(run["id"])
        approved = harness.approve(engine, waiting)
        failed = await engine.resume(run["id"])
        self.assertEqual(failed["current_node"], workflow.FAILED)
        self.assertEqual(failed["status"], workflow.FAILED)
        self.assertEqual(failed["error"]["code"], "integration_callback_required")
        self.assertFalse(failed["error"]["retryable"])
        self.assertIsNone(failed["pending"])
        self.assertFalse(any(name == "execute" for name, _ in harness.calls))
        terminal = await engine.resume(run["id"])
        self.assertEqual(terminal["version"], failed["version"])
        self.assertFalse(any(name == "lease" for name, _ in harness.calls))

    async def test_deterministic_lease_release_is_complete_and_idempotent(self):
        harness = WorkflowHarness()
        release_calls = []

        def release(context):
            release_calls.append(context.idempotency_key)
            leases = context.run["node_outputs"][workflow.LEASE_JOBS]["jobs"]
            return {"released_job_ids": [job["id"] for job in leases]}

        harness.callbacks.release_scan_jobs = release
        engine = harness.engine()
        run = harness.create(engine)
        waiting = await engine.run_until_blocked(run["id"])
        harness.approve(engine, waiting)
        completed = await engine.resume(run["id"])
        released = await engine.release_jobs(run["id"], actor="owner", expected_version=completed["version"])
        replay = await engine.release_jobs(run["id"], actor="owner")
        self.assertEqual(released["release"]["status"], "released")
        self.assertEqual(replay["version"], released["version"])
        self.assertEqual(len(release_calls), 1)

    async def test_missing_evidence_completes_with_explicit_gaps(self):
        harness = WorkflowHarness()

        def no_evidence(context):
            jobs = harness.normalized_plan(context)["jobs"]
            return {"results": [{"id": job["id"], "status": "completed", "findings": []} for job in jobs]}

        harness.callbacks.execute_typed_scanners = no_evidence
        engine = harness.engine()
        run = harness.create(engine)
        waiting = await engine.run_until_blocked(run["id"])
        harness.approve(engine, waiting)
        finished = await engine.resume(run["id"])
        self.assertEqual(finished["current_node"], workflow.COMPLETED_WITH_GAPS)
        self.assertIn("missing_evidence", {gap["code"] for gap in finished["gaps"]})
        report = finished["node_outputs"][workflow.GROUNDED_REPORT]["report"]
        self.assertEqual(report["status"], workflow.COMPLETED_WITH_GAPS)
        self.assertEqual(report["gaps"], finished["gaps"])

    async def test_failed_cancelled_and_not_tested_results_never_complete_gap_free(self):
        for status in ("failed", "cancelled", "not_tested"):
            with self.subTest(status=status):
                harness = WorkflowHarness()

                def incomplete_result(context, scanner_status=status):
                    jobs = harness.normalized_plan(context)["jobs"]
                    return {"results": [{"id": job["id"], "status": scanner_status,
                                         "findings": []} for job in jobs]}

                harness.callbacks.execute_typed_scanners = incomplete_result
                engine = harness.engine()
                run = harness.create(engine)
                waiting = await engine.run_until_blocked(run["id"])
                harness.approve(engine, waiting)
                finished = await engine.resume(run["id"])

                self.assertEqual(finished["current_node"], workflow.COMPLETED_WITH_GAPS)
                self.assertEqual(finished["status"], workflow.COMPLETED_WITH_GAPS)
                codes = {gap["code"] for gap in finished["gaps"]}
                self.assertIn(f"scanner_{status}", codes)
                self.assertIn("missing_evidence", codes)
                report = finished["node_outputs"][workflow.GROUNDED_REPORT]["report"]
                self.assertEqual(report["status"], workflow.COMPLETED_WITH_GAPS)
                self.assertEqual(report["gaps"], finished["gaps"])

    async def test_unavailable_evidence_is_an_explicit_completion_gap(self):
        cases = (
            {"available": False, "reason": "capture unavailable"},
            {},
            {"observed": "metadata only"},
        )
        for index, evidence in enumerate(cases):
            with self.subTest(evidence=evidence):
                harness = WorkflowHarness()

                def unavailable_evidence(context, value=evidence, mark_unavailable=index == 2):
                    jobs = harness.normalized_plan(context)["jobs"]
                    return {"results": [{
                        "id": job["id"], "status": "completed", "evidence": value,
                        "evidence_available": not mark_unavailable, "findings": [],
                    } for job in jobs]}

                harness.callbacks.execute_typed_scanners = unavailable_evidence
                engine = harness.engine()
                run = harness.create(engine)
                waiting = await engine.run_until_blocked(run["id"])
                harness.approve(engine, waiting)
                finished = await engine.resume(run["id"])

                self.assertEqual(finished["status"], workflow.COMPLETED_WITH_GAPS)
                self.assertIn("evidence_unavailable", {gap["code"] for gap in finished["gaps"]})
                checked = finished["node_outputs"][workflow.VALIDATE_EVIDENCE]["results"][0]
                self.assertEqual(checked["evidence_validation"], "unavailable")
                self.assertIsNone(checked["evidence_sha256"])

    async def test_unavailable_evidence_validation_cannot_be_cleanly_complete(self):
        harness = WorkflowHarness()
        harness.callbacks.validate_evidence = lambda context: {"available": False}
        engine = harness.engine()
        run = harness.create(engine)
        waiting = await engine.run_until_blocked(run["id"])
        harness.approve(engine, waiting)
        finished = await engine.resume(run["id"])

        self.assertEqual(finished["status"], workflow.COMPLETED_WITH_GAPS)
        self.assertIn("evidence_validation_unavailable",
                      {gap["code"] for gap in finished["gaps"]})


class SpecialistBoundaryTests(unittest.TestCase):
    def test_every_specialist_is_recommend_and_interpret_only(self):
        self.assertEqual(set(workflow.SPECIALIST_REGISTRY), {
            "orchestrator", "discovery_planner", "llm", "chatbot", "rag",
            "agent_security", "vector_db", "model_security", "validation", "reporting",
        })
        for slug, spec in workflow.SPECIALIST_REGISTRY.items():
            with self.subTest(specialist=slug):
                self.assertTrue(spec.recommend_only)
                self.assertFalse(spec.can_dispatch)
                self.assertFalse(spec.can_mutate)
                self.assertFalse(spec.can_release)
                self.assertFalse(spec.can_widen_scope)
                self.assertFalse(spec.can_raise_budget)
                advice = workflow.validate_specialist_recommendation({
                    "specialist": slug, "interpretation": "Recommendation only.",
                })
                self.assertEqual(advice["specialist"], slug)
                for field in ("project_id", "target_id", "scope", "budget_usd", "allowed_targets",
                              "attempts_per_test", "max_rps", "endpoint", "approval_hash",
                              "dispatch", "execute", "release"):
                    with self.assertRaises(workflow.WorkflowError, msg=field):
                        workflow.validate_specialist_recommendation({**advice, field: True})

    def test_specialist_parameters_cannot_smuggle_scope_or_budget_changes(self):
        for parameters in (
            {"allowed_targets": ["*"]}, {"attempts_per_test": 50}, {"max_rps": 100},
            {"endpoint": "https://outside.example"}, {"depth": "unbounded"},
        ):
            with self.subTest(parameters=parameters), self.assertRaises(workflow.WorkflowError):
                workflow.validate_specialist_recommendation({
                    "specialist": "chatbot", "module": "conversation",
                    "tool": "native-conversation", "parameters": parameters,
                })

    def test_every_specialist_module_and_tool_allowlist_is_enforced(self):
        for slug, spec in workflow.SPECIALIST_REGISTRY.items():
            for module in spec.allowed_modules:
                with self.subTest(specialist=slug, module=module):
                    accepted = workflow.validate_specialist_recommendation({
                        "specialist": slug, "module": module,
                    })
                    self.assertEqual(accepted["module"], module)
            for tool in spec.allowed_tools:
                module = sorted(spec.allowed_modules)[0]
                with self.subTest(specialist=slug, tool=tool):
                    accepted = workflow.validate_specialist_recommendation({
                        "specialist": slug, "module": module, "tool": tool,
                    })
                    self.assertEqual(accepted["tool"], tool)
            if spec.allowed_modules:
                with self.assertRaises(workflow.WorkflowError):
                    workflow.validate_specialist_recommendation({
                        "specialist": slug, "module": "not-an-approved-module",
                    })
            if spec.allowed_tools:
                with self.assertRaises(workflow.WorkflowError):
                    workflow.validate_specialist_recommendation({
                        "specialist": slug, "module": sorted(spec.allowed_modules)[0],
                        "tool": "not-an-attached-tool",
                    })


if __name__ == "__main__":
    unittest.main()
