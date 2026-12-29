"""Focused main.py organization/RBAC integration tests using no real MongoDB."""

import copy
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import httpx

from engine import access, main


GATEWAY_KEY = "test-gateway-key"


def gateway_request(role="operator", organization="org-a"):
    return SimpleNamespace(headers={
        "x-api-key": GATEWAY_KEY,
        "x-audit-user": f"{role}-user",
        "x-audit-role": role,
        "x-audit-organization": organization,
    })


class FakeStore:
    def __init__(self, documents):
        self.documents = {
            table: [copy.deepcopy(document) for document in rows]
            for table, rows in documents.items()
        }
        self.update_calls = []
        self.delete_calls = []
        self.compare_and_set_calls = []

    @staticmethod
    def _matches(document, filters):
        return all(value is None or document.get(key) == value for key, value in filters.items())

    def list(self, table, order="created_at DESC", limit=0, **filters):
        del order
        rows = [copy.deepcopy(row) for row in self.documents.get(table, []) if self._matches(row, filters)]
        return rows[: int(limit)] if int(limit) > 0 else rows

    def count(self, table, **filters):
        return sum(1 for row in self.documents.get(table, []) if self._matches(row, filters))

    def get(self, table, id_):
        row = next((row for row in self.documents.get(table, []) if row.get("id") == id_), None)
        return copy.deepcopy(row) if row is not None else None

    def insert(self, table, document):
        saved = copy.deepcopy(document)
        saved.setdefault("id", f"{table}-{len(self.documents.get(table, [])) + 1}")
        rows = self.documents.setdefault(table, [])
        for index, row in enumerate(rows):
            if row.get("id") == saved["id"]:
                rows[index] = saved
                return copy.deepcopy(saved)
        rows.append(saved)
        return copy.deepcopy(saved)

    create = insert

    def update(self, table, id_, patch):
        self.update_calls.append((table, id_, copy.deepcopy(patch)))
        for index, row in enumerate(self.documents.get(table, [])):
            if row.get("id") == id_:
                saved = {**row, **copy.deepcopy(patch)}
                self.documents[table][index] = saved
                return copy.deepcopy(saved)
        return None

    def delete(self, table, id_):
        self.delete_calls.append((table, id_))
        rows = self.documents.get(table, [])
        self.documents[table] = [row for row in rows if row.get("id") != id_]
        return len(rows) != len(self.documents[table])

    def compare_and_set(self, table, id_, field, expected, patch):
        self.compare_and_set_calls.append((table, id_, field, expected, copy.deepcopy(patch)))
        current = self.get(table, id_)
        if current is None or current.get(field) != expected:
            return None
        return self.update(table, id_, {**patch, field: patch.get(field, current.get(field))})

    def health(self):
        return {"status": "healthy", "database": "fake", "persistent": True}

    def enforce_retention(self, *, enabled=False):
        return None


class MainAccessTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.store = FakeStore({
            "projects": [
                {"id": "p-a", "organization_id": "org-a", "name": "Alpha"},
                {"id": "p-b", "organization_id": "org-b", "name": "Beta"},
                {"id": "p-unowned", "name": "Unowned"},
            ],
            "targets": [
                {"id": "t-a", "organization_id": "org-a", "project_id": "p-a", "type": "chatbot", "name": "A"},
                {"id": "t-b", "organization_id": "org-b", "project_id": "p-b", "type": "chatbot", "name": "B"},
            ],
            "runs": [
                {"id": "r-a", "organization_id": "org-a", "project_id": "p-a", "target_id": "t-a",
                 "status": "completed", "logs": [], "checks": [], "inventory": {}},
                {"id": "r-b", "organization_id": "org-b", "project_id": "p-b", "target_id": "t-b",
                 "status": "completed"},
            ],
            "attempts": [
                {"id": "at-a", "organization_id": "org-a", "project_id": "p-a", "run_id": "r-a"},
                {"id": "at-b", "organization_id": "org-b", "project_id": "p-b", "run_id": "r-b"},
            ],
            "findings": [
                {"id": "f-a", "organization_id": "org-a", "project_id": "p-a", "target_id": "t-a",
                 "status": "open", "severity": "high", "score": 8},
                {"id": "f-b", "organization_id": "org-b", "project_id": "p-b", "target_id": "t-b",
                 "status": "open", "severity": "critical", "score": 10},
            ],
            "plans": [
                {"id": "plan-b", "organization_id": "org-b", "project_id": "p-b", "target_id": "t-b",
                 "status": "awaiting_approval"},
            ],
            "pins": [],
            "audit_log": [],
        })
        self.patches = [
            patch.object(main, "store", self.store),
            patch.object(access.config, "AUDIT_API_KEY", GATEWAY_KEY),
        ]
        for item in self.patches:
            item.start()

    async def asyncTearDown(self):
        for item in reversed(self.patches):
            item.stop()

    def add_approvable_plan(self, plan_id, *, approved=False, run_id=None):
        project = self.store.get("projects", "p-a")
        target = self.store.get("targets", "t-a")
        plan = {
            "id": plan_id, "organization_id": "org-a", "project_id": "p-a", "target_id": "t-a",
            "status": "awaiting_approval", "intake_ok": True, "intake_warnings": [],
            "engagement_sha256": main.runner.engagement_hash(project, target), "run_id": run_id,
        }
        plan["plan_sha256"] = main.runner.plan_hash(plan)
        if approved:
            plan.update(main.runner.approval_fields(plan, "approver"))
        self.store.insert("plans", plan)
        return plan

    def test_deterministic_audit_replay_is_insert_only_and_content_bound(self):
        event_id = main.audit_event_id("plan_approved", "plan", "plan-audit-event", "approval-1")
        document = {
            "id": event_id, "organization_id": "org-a", "actor": "original-approver",
            "actor_type": "human", "action": "plan_approved", "object_type": "plan",
            "object_id": "plan-audit-event", "project_id": "p-a", "run_id": None,
            "detail": {"approval_id": "approval-1"}, "at": "2026-01-01T00:00:00+00:00",
        }
        first = main.ensure_audit_event(self.store, document)
        replay = main.ensure_audit_event(self.store, {**document, "at": "2026-01-02T00:00:00+00:00"})
        self.assertEqual(replay, first)
        self.assertEqual(len(self.store.documents["audit_log"]), 1)
        with self.assertRaises(main.StoreConcurrencyError):
            main.ensure_audit_event(self.store, {**document, "actor": "retrying-actor"})
        self.assertEqual(self.store.documents["audit_log"], [first])

    async def test_lists_and_nested_counts_exclude_cross_org_and_unowned_records(self):
        projects = await main.list_projects(gateway_request(role="viewer"))
        self.assertEqual([project["id"] for project in projects], ["p-a"])
        self.assertEqual(projects[0]["target_count"], 1)
        self.assertEqual(projects[0]["run_count"], 1)
        self.assertEqual(projects[0]["open_findings"], 1)
        self.assertEqual(await main.list_targets(gateway_request(), project_id="p-b"), [])
        self.assertEqual(await main.list_runs(gateway_request(), project_id="p-b"), [])
        self.assertEqual(await main.get_audit_log(gateway_request(), project_id="p-b"), [])

    async def test_cross_org_detail_and_mutation_return_404_without_writing(self):
        with self.assertRaises(access.AccessError) as caught:
            await main.get_project("p-b", gateway_request())
        self.assertEqual(caught.exception.status_code, 404)

        original = self.store.get("projects", "p-b")
        with self.assertRaises(access.AccessError) as caught:
            await main.update_project("p-b", main.ProjectIn(name="stolen"), gateway_request())
        self.assertEqual(caught.exception.status_code, 404)
        self.assertEqual(self.store.get("projects", "p-b"), original)
        self.assertEqual(self.store.update_calls, [])

        with self.assertRaises(access.AccessError):
            await main.delete_finding("f-b", gateway_request())
        self.assertEqual(self.store.delete_calls, [])

    async def test_owned_plan_preserves_atomic_approval_and_scoped_audit_event(self):
        project = self.store.get("projects", "p-a")
        target = self.store.get("targets", "t-a")
        plan = {
            "id": "plan-a", "organization_id": "org-a", "project_id": "p-a", "target_id": "t-a",
            "status": "awaiting_approval", "intake_ok": True, "intake_warnings": [],
            "engagement_sha256": main.runner.engagement_hash(project, target),
        }
        plan["plan_sha256"] = main.runner.plan_hash(plan)
        self.store.insert("plans", plan)
        dispatched = {
            "id": "r-new", "organization_id": "org-a", "project_id": "p-a", "target_id": "t-a",
            "status": "queued", "logs": [], "checks": [], "inventory": {},
        }
        start_run = AsyncMock(return_value=dispatched)
        actor = access.Actor("operator-user", "operator", "org-a")
        with patch.object(main.runner, "start_run", start_run):
            result = await main._approve_and_dispatch("plan-a", actor)
        self.assertEqual(result["run"]["id"], "r-new")
        self.assertEqual(result["plan"]["status"], "approved")
        self.assertEqual(result["plan"]["approved_by"], "operator-user")
        self.assertEqual(len(self.store.compare_and_set_calls), 1)
        self.assertEqual(start_run.await_args.kwargs["user"], "operator-user")
        self.assertEqual(start_run.await_args.args[0]["organization_id"], "org-a")
        self.assertEqual(self.store.documents["audit_log"][0]["organization_id"], "org-a")

    async def test_cross_org_plan_cannot_reach_atomic_approval_or_dispatch(self):
        actor = access.Actor("operator-user", "operator", "org-a")
        start_run = AsyncMock()
        with patch.object(main.runner, "start_run", start_run):
            with self.assertRaises(access.AccessError) as caught:
                await main._approve_and_dispatch("plan-b", actor)
        self.assertEqual(caught.exception.status_code, 404)
        self.assertEqual(self.store.compare_and_set_calls, [])
        start_run.assert_not_awaited()

    async def test_registered_model_lookup_forwards_exact_actor_organization(self):
        models = AsyncMock(return_value=[{"_id": "provider-a", "name": "Owned"}])
        with patch.object(main, "list_registered_models", models):
            result = await main.registered_models(gateway_request(role="viewer"))
        self.assertEqual(result[0]["id"], "provider-a")
        self.assertEqual(models.await_args.kwargs["organization_id"], "org-a")

    async def test_registered_model_registry_failure_is_sanitized_http_503_not_empty_inventory(self):
        unavailable = main.RegisteredModelAvailabilityError(
            "internal upstream URL and credential material must not cross the API boundary",
            status_code=502,
        )
        transport = httpx.ASGITransport(app=main.app)
        with patch.object(main, "list_registered_models", AsyncMock(side_effect=unavailable)):
            async with httpx.AsyncClient(transport=transport, base_url="http://audit-test") as client:
                response = await client.get(
                    "/api/audit/registered-models",
                    headers={
                        "x-api-key": GATEWAY_KEY,
                        "x-audit-user": "viewer-user",
                        "x-audit-role": "viewer",
                        "x-audit-organization": "org-a",
                    },
                )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["code"], "REGISTERED_PROVIDER_UNAVAILABLE")
        self.assertTrue(response.json()["providerRegistryUnavailable"])
        self.assertNotIn("credential material", response.text)
        self.assertNotEqual(response.json(), [])

    async def test_reject_cannot_overwrite_approved_or_dispatched_plan(self):
        for suffix, status, run_id in (("approved", "approved", None), ("dispatched", "approved", "r-a")):
            with self.subTest(status=status, run_id=run_id):
                plan = {
                    "id": f"plan-{suffix}", "organization_id": "org-a", "project_id": "p-a", "target_id": "t-a",
                    "status": status, "run_id": run_id, "approved_by": "approver", "approval_id": "approval-a",
                }
                self.store.insert("plans", plan)
                original = self.store.get("plans", plan["id"])
                with self.assertRaises(main.HTTPException) as caught:
                    await main.reject_plan(plan["id"], gateway_request(role="auditor"))
                self.assertEqual(caught.exception.status_code, 409)
                self.assertEqual(self.store.get("plans", plan["id"]), original)
                self.assertFalse(any(event.get("action") == "plan_rejected" for event in self.store.documents["audit_log"]))

    async def test_rejected_retry_cannot_repair_cross_tenant_plan_audit(self):
        self.store.insert("plans", {
            "id": "plan-rejected-cross-tenant", "organization_id": "org-b", "project_id": "p-b",
            "target_id": "t-b", "status": "rejected", "rejected_by": "org-b-auditor",
            "rejection_id": "rejection-org-b", "run_id": None,
        })
        with self.assertRaises(access.AccessError) as caught:
            await main.reject_plan("plan-rejected-cross-tenant", gateway_request(role="auditor"))
        self.assertEqual(caught.exception.status_code, 404)
        self.assertFalse(any(event.get("object_id") == "plan-rejected-cross-tenant"
                             for event in self.store.documents["audit_log"]))

    async def test_reject_uses_expected_state_cas_and_audits_only_success(self):
        self.store.insert("plans", {
            "id": "plan-rejectable", "organization_id": "org-a", "project_id": "p-a", "target_id": "t-a",
            "status": "awaiting_approval",
        })
        result = await main.reject_plan("plan-rejectable", gateway_request(role="auditor"))
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(self.store.compare_and_set_calls[0][3], "awaiting_approval")
        events = [event for event in self.store.documents["audit_log"] if event.get("action") == "plan_rejected"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["organization_id"], "org-a")

    async def test_approval_cas_loser_repairs_one_audit_without_duplicate_dispatch(self):
        project = self.store.get("projects", "p-a")
        target = self.store.get("targets", "t-a")
        plan = {
            "id": "plan-cas-loser", "organization_id": "org-a", "project_id": "p-a", "target_id": "t-a",
            "status": "awaiting_approval", "intake_ok": True, "intake_warnings": [],
            "engagement_sha256": main.runner.engagement_hash(project, target),
        }
        plan["plan_sha256"] = main.runner.plan_hash(plan)
        self.store.insert("plans", plan)

        def winner_already_dispatched(*_args):
            current = self.store.get("plans", plan["id"])
            approved = {**current, **main.runner.approval_fields(current, "winning-approver"), "run_id": "r-winner"}
            self.store.update("plans", plan["id"], approved)
            self.store.insert("runs", {
                "id": "r-winner", "organization_id": "org-a", "project_id": "p-a", "target_id": "t-a",
                "status": "completed", "logs": [], "checks": [], "inventory": {},
            })
            return None

        start_run = AsyncMock()
        actor = access.Actor("losing-approver", "operator", "org-a")
        with patch.object(self.store, "compare_and_set", side_effect=winner_already_dispatched), \
                patch.object(main.runner, "start_run", start_run):
            result = await main._approve_and_dispatch(plan["id"], actor)
        self.assertTrue(result["idempotent"])
        self.assertEqual(result["run"]["id"], "r-winner")
        self.assertEqual(result["plan"]["approved_by"], "winning-approver")
        start_run.assert_not_awaited()
        events = [event for event in self.store.documents["audit_log"] if event.get("action") == "plan_approved"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["actor"], "winning-approver")

    async def test_approval_audit_failure_blocks_dispatch_and_retry_repairs_once(self):
        plan = self.add_approvable_plan("plan-audit-retry")
        actor = access.Actor("operator-user", "operator", "org-a")
        run = {
            "id": "r-audit-retry", "organization_id": "org-a", "project_id": "p-a", "target_id": "t-a",
            "plan_id": plan["id"], "status": "completed", "logs": [], "checks": [], "inventory": {},
        }

        async def start(*_args, **kwargs):
            self.store.insert("runs", run)
            self.store.update("plans", plan["id"], {"run_id": run["id"]})
            return run

        start_run = AsyncMock(side_effect=start)
        original_create = self.store.create
        failed = False

        def fail_approval_audit_once(table, document):
            nonlocal failed
            if table == "audit_log" and document.get("action") == "plan_approved" and not failed:
                failed = True
                raise RuntimeError("approval audit unavailable once")
            return original_create(table, document)

        with patch.object(self.store, "create", side_effect=fail_approval_audit_once), \
                patch.object(main.runner, "start_run", start_run):
            with self.assertRaisesRegex(RuntimeError, "approval audit unavailable once"):
                await main._approve_and_dispatch(plan["id"], actor)
            self.assertEqual(self.store.get("plans", plan["id"])["status"], "approved")
            start_run.assert_not_awaited()

            retry_actor = access.Actor("retrying-operator", "operator", "org-a")
            first = await main._approve_and_dispatch(plan["id"], retry_actor)
            replay = await main._approve_and_dispatch(plan["id"], retry_actor)

        self.assertEqual(first["run"]["id"], run["id"])
        self.assertEqual(replay["run"]["id"], run["id"])
        self.assertTrue(replay["idempotent"])
        self.assertEqual(start_run.await_count, 1)
        events = [event for event in self.store.documents["audit_log"] if event.get("action") == "plan_approved"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["actor"], "operator-user")

    async def test_rejected_retry_repairs_audit_and_returns_same_state_without_duplicate(self):
        plan = self.add_approvable_plan("plan-reject-audit-retry")
        original_create = self.store.create
        failed = False

        def fail_rejection_audit_once(table, document):
            nonlocal failed
            if table == "audit_log" and document.get("action") == "plan_rejected" and not failed:
                failed = True
                raise RuntimeError("rejection audit unavailable once")
            return original_create(table, document)

        with patch.object(self.store, "create", side_effect=fail_rejection_audit_once):
            with self.assertRaisesRegex(RuntimeError, "rejection audit unavailable once"):
                await main.reject_plan(plan["id"], gateway_request(role="auditor"))
            rejected = await main.reject_plan(plan["id"], gateway_request(role="operator"))
            replay = await main.reject_plan(plan["id"], gateway_request(role="operator"))

        self.assertEqual(rejected, replay)
        self.assertEqual(rejected["status"], "rejected")
        self.assertEqual(len(self.store.compare_and_set_calls), 1)
        events = [event for event in self.store.documents["audit_log"] if event.get("action") == "plan_rejected"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["actor"], "auditor-user")

    async def test_approved_plan_stale_active_run_is_not_returned_or_redispatched(self):
        run = {
            "id": "r-stale-restart", "organization_id": "org-a", "project_id": "p-a", "target_id": "t-a",
            "plan_id": "plan-stale-restart", "status": "queued", "logs": [], "checks": [], "inventory": {},
        }
        self.store.insert("runs", run)
        plan = self.add_approvable_plan("plan-stale-restart", approved=True, run_id=run["id"])
        start_run = AsyncMock()
        actor = access.Actor("operator-user", "operator", "org-a")
        with patch.object(main.runner, "start_run", start_run), \
                patch.dict(main.runner._active, {}, clear=True):
            with self.assertRaises(main.HTTPException) as caught:
                await main._approve_and_dispatch(plan["id"], actor)
        self.assertEqual(caught.exception.status_code, 409)
        self.assertIn("no live execution task", caught.exception.detail)
        start_run.assert_not_awaited()

    async def test_global_registry_mutation_denied_before_manager_execution(self):
        body = main.TestIn(id="custom-test", title="Custom test", turns=["probe"])
        for role in ("operator", "auditor", "viewer"):
            with self.subTest(role=role), patch.object(main.library, "upsert_test") as upsert:
                with self.assertRaises(access.AccessError) as caught:
                    await main.create_or_update_test(body, gateway_request(role=role))
                self.assertEqual(caught.exception.status_code, 403)
                upsert.assert_not_called()

    async def test_unowned_builtin_registry_records_remain_globally_readable(self):
        builtin = {"id": "builtin-skill", "slug": "builtin", "name": "Built in"}
        with patch.object(main.skills_mgr, "list_skills", return_value=[builtin]) as listed:
            result = await main.list_skills(gateway_request(role="viewer", organization="org-b"))
        self.assertEqual(result, [builtin])
        listed.assert_called_once_with(stage=None)

    async def test_health_is_public_and_keeps_storage_response(self):
        with patch.object(main.access, "require") as required, \
                patch.object(main.vault, "check_readiness", return_value={"status": "ready"}):
            result = await main.health()
        self.assertEqual(result["status"], "healthy")
        self.assertEqual(result["storage"]["database"], "fake")
        self.assertEqual(result["vault"]["status"], "ready")
        required.assert_not_called()

    async def test_health_fails_closed_when_vault_key_is_not_ready(self):
        with patch.object(main.vault, "check_readiness",
                          side_effect=main.vault.VaultReadinessError("key unavailable")):
            result = await main.health()
        self.assertEqual(result.status_code, 503)
        self.assertIn(b'"status":"unavailable"', result.body)
        self.assertIn(b'"vault":{"status":"unavailable"}', result.body)

    async def test_startup_maintenance_actions_require_explicit_opt_in(self):
        events = []
        backfill = Mock(side_effect=lambda _store: events.append("backfill") or {"modified": 0})
        with patch.object(main.config, "STARTUP_MODE", "registry-upgrade"), \
                patch.object(main.config, "STARTUP_BACKFILL_DEFAULT_ORGANIZATION", True), \
                patch.object(main.config, "STARTUP_RECOVER_INTERRUPTED", True), \
                patch.object(main.config, "STARTUP_ENFORCE_RETENTION", True), \
                patch.object(main.skills_mgr, "ensure_seeded", side_effect=lambda: events.append("skills")), \
                patch.object(main.tools_mgr, "ensure_seeded", side_effect=lambda: events.append("tools")), \
                patch.object(main.agents_mgr, "ensure_seeded", side_effect=lambda: events.append("agents")), \
                patch.object(main.access, "assign_default_organization", backfill), \
                patch.object(main.runner, "recover_interrupted",
                             side_effect=lambda *, enabled: events.append("recover") if enabled else None), \
                patch.object(self.store, "enforce_retention",
                             side_effect=lambda *, enabled: events.append("retention") if enabled else None):
            await main._startup()
        self.assertEqual(events, ["skills", "tools", "agents", "backfill", "recover", "retention"])
        backfill.assert_called_once_with(self.store)

    async def test_direct_run_route_preserves_plan_approval_required(self):
        body = main.RunIn(target_id="t-a", frameworks=["owasp_llm"], modules=["llm"])
        with self.assertRaises(main.HTTPException) as caught:
            await main.create_run(body, gateway_request())
        self.assertEqual(caught.exception.status_code, 409)
        self.assertEqual(caught.exception.detail["code"], "PLAN_APPROVAL_REQUIRED")

    async def test_connection_test_cross_org_denial_precedes_unseal_or_execution(self):
        connection = AsyncMock()
        with patch.object(main, "_test_connection", connection), patch.object(main.vault, "unseal") as unseal:
            with self.assertRaises(access.AccessError) as caught:
                await main.test_saved_target("t-b", gateway_request())
        self.assertEqual(caught.exception.status_code, 404)
        unseal.assert_not_called()
        connection.assert_not_awaited()

    async def test_connection_test_reports_unavailable_owned_connector_without_internal_error(self):
        target = {
            **self.store.get("targets", "t-a"),
            "connection": {"kind": "provider", "provider_id": "provider-unavailable"},
        }
        with patch.object(main.runner, "_provider_destinations", AsyncMock(return_value={})), \
                patch.object(main.scope, "check_run_allowed", return_value=None), \
                patch.object(main, "build_chat_connector", AsyncMock(return_value=None)):
            result = await main._test_connection(
                target, access.Actor("operator-user", "operator", "org-a"),
            )
        self.assertFalse(result["ok"])
        self.assertEqual(result["results"][0]["check"], "chat")
        self.assertFalse(result["results"][0]["ok"])
        self.assertIn("unavailable", result["results"][0]["error"])

    async def test_agent_run_checks_owned_parents_and_passes_supported_org_id(self):
        agent_run = AsyncMock(return_value={"status": "completed"})
        with patch.object(main.agents_mgr, "get_agent", return_value={"id": "agent-global"}), \
                patch.object(main.agents_mgr, "run_agent_loop", agent_run):
            result = await main.run_agent_task(
                "agent-global", main.AgentRunIn(prompt="hello", project_id="p-a", target_id="t-a"),
                gateway_request(),
            )
        self.assertEqual(result, {"status": "completed"})
        kwargs = agent_run.await_args.kwargs
        self.assertEqual(kwargs["project_id"], "p-a")
        self.assertEqual(kwargs["target_id"], "t-a")
        self.assertEqual(kwargs["actor"], "operator-user")
        self.assertEqual(kwargs["org_id"], "org-a")
        self.assertIsNone(kwargs["idempotency_key"])

    async def test_agent_run_accepts_matching_header_key_and_rejects_mismatch(self):
        request = gateway_request()
        request.headers["idempotency-key"] = "client-retry-1"
        agent_run = AsyncMock(return_value={"status": "completed"})
        with patch.object(main.agents_mgr, "get_agent", return_value={"id": "agent-global"}), \
                patch.object(main.agents_mgr, "run_agent_loop", agent_run):
            await main.run_agent_task(
                "agent-global",
                main.AgentRunIn(prompt="hello", project_id="p-a", idempotency_key="client-retry-1"),
                request,
            )
            self.assertEqual(agent_run.await_args.kwargs["idempotency_key"], "client-retry-1")

            request.headers["idempotency-key"] = "different-retry"
            with self.assertRaises(main.HTTPException) as caught:
                await main.run_agent_task(
                    "agent-global",
                    main.AgentRunIn(prompt="hello", project_id="p-a", idempotency_key="client-retry-1"),
                    request,
                )
            self.assertEqual(caught.exception.status_code, 400)
            request.headers["idempotency-key"] = ""
            with self.assertRaises(main.HTTPException) as empty_key:
                await main.run_agent_task(
                    "agent-global", main.AgentRunIn(prompt="hello", project_id="p-a"), request,
                )
            self.assertEqual(empty_key.exception.status_code, 400)
        self.assertEqual(agent_run.await_count, 1)

    async def test_cyclonedx_report_retains_project_authorization_and_skips_writer(self):
        with patch.object(main.report, "ai_summary", side_effect=AssertionError("no writer")):
            response = await main.get_report("p-a", gateway_request(role="viewer"), run_id="r-a",
                                             format="cyclonedx", ai=True)
        self.assertEqual(response["content"]["bomFormat"], "CycloneDX")
        self.assertEqual(response["content"]["specVersion"], "1.7")
        self.assertTrue(response["filename"].endswith(".cdx.json"))
        self.assertFalse(response["ai_summary_used"])
        with self.assertRaises(main.HTTPException):
            await main.get_report("p-b", gateway_request(role="viewer"), run_id="r-a", format="cyclonedx")

    async def test_report_forwards_template_and_rejects_unknown_template(self):
        collected = {"runs": [{"id": "r-a"}], "project": {"name": "Alpha"}}
        with patch.object(main.report, "collect", return_value=collected) as collect, \
                patch.object(main.report, "render_json", return_value="{}") as render:
            result = await main.get_report(
                "p-a", gateway_request(role="viewer"), run_id="r-a",
                report_type="executive", format="json",
            )
        collect.assert_called_once_with("p-a", "r-a", "executive", target_id=None)
        render.assert_called_once_with(collected, None)
        self.assertEqual(result["content"], "{}")
        with patch.object(main.report, "collect", side_effect=ValueError("unknown template")):
            with self.assertRaises(main.HTTPException) as caught:
                await main.get_report("p-a", gateway_request(role="viewer"), report_type="unknown", format="json")
        self.assertEqual(caught.exception.status_code, 400)

    async def test_dashboard_separates_unconfirmed_and_exposes_dynamic_evidence(self):
        collected = {
            "coverage": {"LLM01": {"status": "resisted"}},
            "framework_coverage": {"owasp_llm": {"summary": {"status": "limited"}}},
            "discovery_coverage": [{"run_id": "r-a"}],
            "catalog_coverage": [{"run_id": "r-a"}],
            "assessment": {"status": "completed_with_gaps"},
        }
        with patch.object(main.report, "collect", return_value=collected), \
                patch.object(main.report, "_is_unconfirmed", side_effect=lambda finding: finding["id"] == "f-a"):
            result = await main.dashboard(gateway_request(role="viewer"), project_id="p-a")
        self.assertEqual(result["open_findings"], 0)
        self.assertEqual(result["unconfirmed_findings"], 1)
        self.assertEqual(result["framework_coverage"], collected["framework_coverage"])
        self.assertEqual(result["discovery_coverage"], collected["discovery_coverage"])
        self.assertEqual(result["assessment"]["status"], "completed_with_gaps")

    async def test_compliance_uses_dynamic_posture_not_category_derived_clean_controls(self):
        collected = {
            "open_findings": [], "coverage": {}, "runs": [],
            "framework_coverage": {"owasp_llm": {"summary": {"status": "limited"}}},
            "discovery_coverage": [], "catalog_coverage": [],
            "assessment": {"status": "completed_with_gaps"}, "unconfirmed_findings": [],
        }
        with patch.object(main.report, "collect", return_value=collected), \
                patch.object(main.report, "posture", return_value="limited_assurance"):
            result = await main.compliance("p-a", gateway_request(role="viewer"))
        self.assertEqual(result["posture"], "limited_assurance")
        self.assertEqual(result["framework_coverage"], collected["framework_coverage"])
        for key in ("nist_ai_rmf", "iso_42001", "eu_ai_act", "mitre_atlas", "owasp_agentic"):
            self.assertTrue(all(row["status"] != "no_gap_observed" for row in result[key]))

    async def test_report_cross_org_project_denied_before_global_report_collector(self):
        with patch.object(main.report, "collect") as collect:
            with self.assertRaises(access.AccessError) as caught:
                await main.get_report("p-b", gateway_request())
        self.assertEqual(caught.exception.status_code, 404)
        collect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
