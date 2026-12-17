"""Startup cutover regressions using only in-memory documents."""

import copy
import os
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from engine import access, main, runner
from engine.store import Store


class FakeCollection:
    def __init__(self, documents):
        self.documents = documents

    def update_many(self, _query, update):
        modified = 0
        for document in self.documents:
            if document.get("organization_id") in (None, ""):
                document["organization_id"] = update["$set"]["organization_id"]
                modified += 1
        return SimpleNamespace(modified_count=modified)


class FakeDatabase:
    def __init__(self, documents):
        self.documents = documents

    def __getitem__(self, table):
        return FakeCollection(self.documents.setdefault(table, []))


class FakeStore:
    def __init__(self, documents):
        self.documents = copy.deepcopy(documents)
        self._db = FakeDatabase(self.documents)

    @staticmethod
    def _matches(document, filters):
        return all(value is None or document.get(key) == value for key, value in filters.items())

    def list(self, table, order="created_at DESC", limit=0, **filters):
        del order
        rows = [copy.deepcopy(row) for row in self.documents.get(table, [])
                if self._matches(row, filters)]
        return rows[: int(limit)] if int(limit) > 0 else rows

    def get(self, table, id_):
        row = next((row for row in self.documents.get(table, []) if row.get("id") == id_), None)
        return copy.deepcopy(row) if row is not None else None

    def insert(self, table, document):
        saved = copy.deepcopy(document)
        rows = self.documents.setdefault(table, [])
        for index, row in enumerate(rows):
            if row.get("id") == saved.get("id"):
                rows[index] = saved
                return copy.deepcopy(saved)
        rows.append(saved)
        return copy.deepcopy(saved)

    def update(self, table, id_, patch):
        for index, row in enumerate(self.documents.get(table, [])):
            if row.get("id") == id_:
                saved = {**row, **copy.deepcopy(patch)}
                self.documents[table][index] = saved
                return copy.deepcopy(saved)
        return None

    def delete(self, table, id_):
        rows = self.documents.get(table, [])
        self.documents[table] = [row for row in rows if row.get("id") != id_]
        return len(rows) != len(self.documents[table])

    def delete_where(self, table, **filters):
        rows = self.documents.get(table, [])
        kept = [row for row in rows if not self._matches(row, filters)]
        self.documents[table] = kept
        return len(rows) - len(kept)

    def enforce_retention(self, *, enabled=False):
        # Exercise the real retention policy against this in-memory adapter.
        return Store.enforce_retention(self, enabled=enabled)


def historical_documents():
    return {
        "projects": [
            {"id": "p-owned", "organization_id": "org-a", "retention_days": 1,
             "historical_sha256": "project-hash"},
            {"id": "p-unowned", "name": "Unowned migrated history",
             "historical_sha256": "unowned-project-hash"},
        ],
        "runs": [
            {"id": "r-active", "organization_id": "org-a", "project_id": "p-owned",
             "target_id": "t-owned", "status": "running", "started_at": "2000-01-01T00:00:00Z",
             "completed_at": None, "plan_sha256": "active-plan-hash"},
            {"id": "r-expired", "organization_id": "org-a", "project_id": "p-owned",
             "target_id": "t-owned", "status": "completed", "started_at": "1999-01-01T00:00:00Z",
             "completed_at": "2000-01-01T00:00:00Z", "plan_sha256": "expired-plan-hash"},
            {"id": "r-recent", "organization_id": "org-a", "project_id": "p-owned",
             "target_id": "t-owned", "status": "completed", "started_at": "2998-01-01T00:00:00Z",
             "completed_at": "2999-01-01T00:00:00Z", "plan_sha256": "recent-plan-hash"},
        ],
        "attempts": [
            {"id": "a-active", "organization_id": "org-a", "project_id": "p-owned",
             "run_id": "r-active", "sha256": "active-attempt-hash"},
            {"id": "a-expired", "organization_id": "org-a", "project_id": "p-owned",
             "run_id": "r-expired", "sha256": "expired-attempt-hash"},
            {"id": "a-recent", "organization_id": "org-a", "project_id": "p-owned",
             "run_id": "r-recent", "sha256": "recent-attempt-hash"},
        ],
        "plans": [
            {"id": "plan-historical", "organization_id": "org-a", "status": "approved",
             "plan_sha256": "immutable-historical-plan-hash"},
        ],
        "skills": [
            {"id": "skill_judge-rubrics", "organization_id": "org-a", "slug": "judge-rubrics",
             "builtin": True, "config": {"rubrics": {}}, "definition_sha256": "old-registry-hash"},
        ],
        "settings": [
            {"id": "migration-version", "organization_id": "org-a", "value": "verified"},
        ],
        "audit_log": [],
    }


class StartupPreservationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.store = FakeStore(historical_documents())
        self.real_backfill = access.assign_default_organization
        self.backfill = Mock(side_effect=self.real_backfill)
        self.seeders = {
            "skills": Mock(),
            "tools": Mock(),
            "agents": Mock(),
        }
        self.patches = [
            patch.object(main, "store", self.store),
            patch.object(runner, "store", self.store),
            patch.object(main.config, "AUDIT_API_KEY", "test-gateway-key"),
            patch.object(main.config, "STARTUP_MODE", "preserve"),
            patch.object(main.config, "STARTUP_BACKFILL_DEFAULT_ORGANIZATION", False),
            patch.object(main.config, "STARTUP_RECOVER_INTERRUPTED", False),
            patch.object(main.config, "STARTUP_ENFORCE_RETENTION", False),
            patch.object(main.skills_mgr, "ensure_seeded", self.seeders["skills"]),
            patch.object(main.tools_mgr, "ensure_seeded", self.seeders["tools"]),
            patch.object(main.agents_mgr, "ensure_seeded", self.seeders["agents"]),
            patch.object(main.access, "assign_default_organization", self.backfill),
            patch.dict(os.environ, {"ENGINE_HOST": "127.0.0.1"}),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()

    def assert_no_registry_or_backfill_action(self):
        for seeder in self.seeders.values():
            seeder.assert_not_called()
        self.backfill.assert_not_called()

    async def test_preservation_default_changes_no_historical_document(self):
        before = copy.deepcopy(self.store.documents)

        await main._startup()

        self.assertEqual(self.store.documents, before)
        self.assertEqual(self.store.get("runs", "r-active")["status"], "running")
        self.assertIsNotNone(self.store.get("runs", "r-expired"))
        self.assertIsNotNone(self.store.get("attempts", "a-expired"))
        self.assertNotIn("organization_id", self.store.get("projects", "p-unowned"))
        self.assertEqual(self.store.get("plans", "plan-historical")["plan_sha256"],
                         "immutable-historical-plan-hash")
        self.assertEqual(self.store.get("skills", "skill_judge-rubrics")["definition_sha256"],
                         "old-registry-hash")
        self.assert_no_registry_or_backfill_action()
        with self.assertRaises(access.AccessError) as caught:
            access.assert_project(self.store, access.Actor("user", "admin", "default"), "p-unowned")
        self.assertEqual(caught.exception.status_code, 404)

    async def test_recovery_and_retention_primitives_also_default_to_preserved(self):
        before = copy.deepcopy(self.store.documents)

        self.assertEqual(runner.recover_interrupted(), 0)
        self.store.enforce_retention()

        self.assertEqual(self.store.documents, before)

    async def test_explicit_recovery_changes_only_active_run(self):
        before = copy.deepcopy(self.store.documents)

        with patch.object(main.config, "STARTUP_RECOVER_INTERRUPTED", True):
            await main._startup()

        active = self.store.get("runs", "r-active")
        self.assertEqual(active["status"], "interrupted")
        self.assertEqual(active["error"], "Engine restarted while the run was in progress.")
        self.assertIsNotNone(active["completed_at"])
        self.assertEqual(active["plan_sha256"], "active-plan-hash")
        self.assertEqual(self.store.get("runs", "r-expired"), before["runs"][1])
        self.assertEqual(self.store.get("runs", "r-recent"), before["runs"][2])
        for table in ("projects", "attempts", "plans", "skills", "settings", "audit_log"):
            self.assertEqual(self.store.documents[table], before[table])
        self.assert_no_registry_or_backfill_action()

    async def test_explicit_retention_deletes_only_expired_terminal_run_and_attempts(self):
        before = copy.deepcopy(self.store.documents)

        with patch.object(main.config, "STARTUP_ENFORCE_RETENTION", True):
            await main._startup()

        self.assertIsNone(self.store.get("runs", "r-expired"))
        self.assertIsNone(self.store.get("attempts", "a-expired"))
        self.assertEqual(self.store.get("runs", "r-active"), before["runs"][0])
        self.assertEqual(self.store.get("runs", "r-recent"), before["runs"][2])
        self.assertEqual(self.store.get("attempts", "a-active"), before["attempts"][0])
        self.assertEqual(self.store.get("attempts", "a-recent"), before["attempts"][2])
        for table in ("projects", "plans", "skills", "settings"):
            self.assertEqual(self.store.documents[table], before[table])
        events = self.store.documents["audit_log"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["action"], "retention_purged")
        self.assertEqual(events[0]["detail"], {"runs": 1, "attempts": 1, "retention_days": 1})
        self.assert_no_registry_or_backfill_action()

    async def test_explicit_backfill_claims_only_unowned_history(self):
        before = copy.deepcopy(self.store.documents)

        with patch.object(main.config, "STARTUP_BACKFILL_DEFAULT_ORGANIZATION", True):
            await main._startup()

        self.assertEqual(self.store.get("projects", "p-unowned")["organization_id"], "default")
        self.assertEqual(self.store.get("projects", "p-unowned")["historical_sha256"],
                         "unowned-project-hash")
        self.assertEqual(self.store.get("projects", "p-owned"), before["projects"][0])
        for table in ("runs", "attempts", "plans", "skills", "settings", "audit_log"):
            self.assertEqual(self.store.documents[table], before[table])
        self.backfill.assert_called_once_with(self.store)
        for seeder in self.seeders.values():
            seeder.assert_not_called()

    async def test_registry_upgrade_does_not_activate_historical_maintenance(self):
        before = copy.deepcopy(self.store.documents)

        with patch.object(main.config, "STARTUP_MODE", "registry-upgrade"):
            await main._startup()

        for seeder in self.seeders.values():
            seeder.assert_called_once_with()
        self.backfill.assert_not_called()
        self.assertEqual(self.store.documents, before)

    async def test_unknown_startup_mode_fails_before_historical_writes(self):
        before = copy.deepcopy(self.store.documents)
        with patch.object(main.config, "STARTUP_MODE", "ambiguous"), self.assertRaises(RuntimeError):
            await main._startup()
        self.assertEqual(self.store.documents, before)
        self.assert_no_registry_or_backfill_action()


if __name__ == "__main__":
    unittest.main()
