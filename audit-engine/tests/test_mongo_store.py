"""Integration tests for the MongoDB store (local MongoDB, no MCP)."""

import os
import sys
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

# Point this at a disposable MongoDB deployment for integration runs. Never
# default an explicitly configured rehearsal to an unrelated local database.
_BASE_URI = os.getenv("AUDIT_TEST_MONGODB_URI", "mongodb://127.0.0.1:27017").rstrip("/")
_GLOBAL_DB = f"audit_store_global_{uuid.uuid4().hex}"
# The module-level engine store must never touch the real ai-audit-llm DB in
# tests. Set this before importing engine.store/config.
os.environ["MONGODB_URI"] = f"{_BASE_URI}/{_GLOBAL_DB}"
os.environ["MONGODB_DB"] = _GLOBAL_DB
os.environ["MONGODB_SERVER_SELECTION_TIMEOUT_MS"] = "2000"
os.environ["MONGODB_CONNECT_TIMEOUT_MS"] = "2000"

from pymongo import MongoClient  # noqa: E402
from pymongo.errors import DuplicateKeyError  # noqa: E402

from engine import store as store_module  # noqa: E402
from engine.store import (  # noqa: E402
    ACTIVE_RUN_STATUSES,
    TABLES,
    Store,
    StoreUnavailable,
    new_id,
    now_iso,
)

_DATABASES = {_GLOBAL_DB}
_CLEANUP = MongoClient(_BASE_URI, serverSelectionTimeoutMS=2000)


def _database_name(label: str) -> str:
    name = f"audit_store_{label}_{uuid.uuid4().hex}"
    _DATABASES.add(name)
    return name


def _drop_database(name: str) -> None:
    # Deliberately drop only a random DB created by this test module.
    if name in _DATABASES:
        _CLEANUP.drop_database(name)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.database = _database_name("case")
        self.uri = f"{_BASE_URI}/{self.database}"
        self.store = Store(mongodb_uri=self.uri, database=self.database)

    def tearDown(self):
        self.store.close()
        _drop_database(self.database)

    def other_store(self) -> Store:
        other = Store(mongodb_uri=self.uri, database=self.database)
        self.addCleanup(other.close)
        return other

    def test_public_constants_and_timestamps(self):
        self.assertEqual(TABLES, (
            "projects", "targets", "runs", "attempts", "findings", "settings", "pins",
            "skills", "tools", "agents", "plans", "audit_log", "custom_tests",
            "agent_runs", "tool_invocations", "workflow_jobs", "frameworks", "controls",
            "discoveries", "remediation_tasks",
            "langgraph_checkpoints", "langgraph_checkpoint_writes",
            "encryption_keys", "intake_artifacts", "kb_documents",
        ))
        self.assertEqual(ACTIVE_RUN_STATUSES, frozenset(("queued", "running", "paused")))
        self.assertTrue(new_id("run_").startswith("run_"))
        self.assertEqual(len(new_id()), 12)
        self.assertIn("+00:00", now_iso())

    def test_crud_insert_upsert_create_and_native_id_projection(self):
        created = "2020-01-02T03:04:05+00:00"
        saved = self.store.insert("projects", {
            "id": "project_public", "name": "before", "obsolete": True, "created_at": created,
        })
        self.assertEqual(saved["created_at"], created)
        self.assertNotIn("_id", saved)
        self.assertNotIn("_rev", saved)
        raw = self.store._db.projects.find_one({"_id": "project_public"})
        self.assertEqual(raw["_id"], raw["id"])
        self.assertEqual(raw["_rev"], 1)

        fetched = self.store.get("projects", "project_public")
        self.assertEqual(fetched, saved)
        self.assertNotIn("_id", fetched)
        self.assertNotIn("_rev", fetched)

        updated = self.store.update("projects", "project_public", {"name": "after", "new_field": 7})
        self.assertEqual(updated["name"], "after")
        self.assertEqual(updated["created_at"], created)
        self.assertEqual(updated["new_field"], 7)
        self.assertEqual(self.store._db.projects.find_one({"_id": "project_public"})["_rev"], 2)
        self.assertIsNone(self.store.update("projects", "missing", {"name": "none"}))

        # insert() intentionally remains the whole-document upsert used by
        # seeds, unlike update()'s shallow patch.
        replacement = self.store.insert("projects", {"id": "project_public", "name": "replacement"})
        self.assertNotIn("obsolete", replacement)
        self.assertNotIn("new_field", replacement)
        self.assertNotIn("obsolete", self.store.get("projects", "project_public"))

        created_only = self.store.create("projects", {"id": "insert_only", "name": "once"})
        self.assertEqual(created_only["id"], "insert_only")
        with self.assertRaises(DuplicateKeyError):
            self.store.create("projects", {"id": "insert_only", "name": "twice"})
        self.assertTrue(self.store.delete("projects", "insert_only"))
        self.assertFalse(self.store.delete("projects", "insert_only"))
        self.assertIsNone(self.store.get("projects", "insert_only"))

    def test_filters_stable_order_limit_count_and_validation(self):
        docs = [
            {"id": "b", "project_id": "p1", "target_id": "t1", "run_id": "r1", "created_at": "2024-01-01"},
            {"id": "a", "project_id": "p1", "target_id": "t1", "run_id": "r1", "created_at": "2024-01-01"},
            {"id": "c", "project_id": "p1", "target_id": "t2", "run_id": "r2", "created_at": "2024-01-02"},
            {"id": "d", "project_id": "p2", "target_id": "t2", "run_id": "r2", "created_at": "2024-01-03"},
        ]
        for doc in docs:
            self.store.insert("attempts", doc)
        self.assertEqual([x["id"] for x in self.store.list("attempts", order="created_at ASC")],
                         ["a", "b", "c", "d"])
        self.assertEqual([x["id"] for x in self.store.list("attempts", order="created_at DESC")],
                         ["d", "c", "a", "b"])
        self.assertEqual([x["id"] for x in self.store.list("attempts", project_id="p1", order="created_at ASC")],
                         ["a", "b", "c"])
        self.assertEqual(self.store.count("attempts", target_id="t2"), 2)
        self.assertEqual(self.store.count("attempts", project_id=None), 4)
        self.assertEqual(self.store.count("attempts", id="a"), 1)
        self.assertEqual(len(self.store.list("attempts", limit=2)), 2)
        self.assertEqual(len(self.store.list("attempts", limit=-1)), 4)
        self.assertEqual(self.store.delete_where("attempts", run_id="r1"), 2)
        self.assertEqual(self.store.count("attempts"), 2)
        with self.assertRaises(ValueError):
            self.store.list("attempts", status="completed")
        with self.assertRaises(ValueError):
            self.store.list("attempts", order="created_at; DROP")
        with self.assertRaises(ValueError):
            self.store.count("attempts", **{"nested.key": 1})
        for node_collection in ("users", "llmproviders"):
            with self.assertRaises(ValueError):
                self.store.insert(node_collection, {"id": "must-not-touch"})
        with self.assertRaises(ValueError):
            self.store.get("not valid", "x")

    def test_settings_helpers(self):
        marker = object()
        self.assertIs(self.store.get_setting("missing", marker), marker)
        self.store.set_setting("roles", {"judge": {"model": "one"}, "nested.key": {"x": 1}})
        self.assertEqual(self.store.get_setting("roles")["nested.key"], {"x": 1})
        self.store.set_setting("roles", {"judge": {"model": "two"}})
        self.assertEqual(self.store.get_setting("roles"), {"judge": {"model": "two"}})
        self.assertEqual(self.store.count("settings"), 1)

    def test_dotted_nested_keys_survive_insert_update_and_upsert(self):
        config = {
            "required_by_target": {
                "model": ["connection.model_path|connection.upload_id", "context.source_path"],
            },
            "literal.dotted": {"another.key": "unchanged"},
        }
        self.store.insert("skills", {"id": "skill_dotted", "slug": "dotted", "config": config})
        patched = self.store.update("skills", "skill_dotted", {"enabled": False})
        self.assertEqual(patched["config"], config)
        raw = self.store._db.skills.find_one({"_id": "skill_dotted"})
        self.assertEqual(raw["config"]["literal.dotted"]["another.key"], "unchanged")
        self.assertEqual(raw["config"]["required_by_target"]["model"][0],
                         "connection.model_path|connection.upload_id")
        replacement = self.store.insert("skills", {"id": "skill_dotted", "slug": "dotted", "config": config})
        self.assertEqual(replacement["config"], config)

    def test_cas_retries_preserve_distinct_top_level_fields(self):
        self.store.insert("projects", {"id": "cas", "name": "base"})
        other = self.other_store()
        starts = threading.Barrier(10)

        def patch(index):
            target = self.store if index % 2 else other
            starts.wait()
            return target.update("projects", "cas", {f"field_{index}": index})

        with ThreadPoolExecutor(max_workers=10) as executor:
            results = list(executor.map(patch, range(10)))
        self.assertEqual(len(results), 10)
        final = self.store.get("projects", "cas")
        for index in range(10):
            self.assertEqual(final[f"field_{index}"], index)
        self.assertNotIn("_rev", final)
        self.assertEqual(self.store._db.projects.find_one({"_id": "cas"})["_rev"], 11)

    def test_unique_slug_and_finding_indexes(self):
        for table in ("skills", "tools", "agents"):
            self.store.create(table, {"id": f"{table}_one", "slug": "shared"})
            with self.assertRaises(DuplicateKeyError):
                self.store.create(table, {"id": f"{table}_two", "slug": "shared"})
            index = self.store._db[table].index_information()[f"ux_{table}_slug"]
            self.assertTrue(index["unique"])
        self.store.create("findings", {"id": "f1", "target_id": "t1", "fingerprint": "fp"})
        with self.assertRaises(DuplicateKeyError):
            self.store.create("findings", {"id": "f2", "target_id": "t1", "fingerprint": "fp"})
        # Same target, different fingerprint remains valid historical data.
        self.store.create("findings", {"id": "f3", "target_id": "t1", "fingerprint": "other"})
        index = self.store._db.findings.index_information()["ux_findings_target_fingerprint"]
        self.assertTrue(index["unique"])

    def test_agent_run_and_tool_invocation_idempotency_slots_are_unique(self):
        for table, index_name in (
            ("agent_runs", "ux_agent_runs_idempotency"),
            ("tool_invocations", "ux_tool_invocations_idempotency"),
        ):
            self.store.create(table, {"id": f"{table}_one", "idempotency_slot": "same-key"})
            with self.assertRaises(DuplicateKeyError):
                self.store.create(table, {"id": f"{table}_two", "idempotency_slot": "same-key"})
            # Legacy records without the slot remain preservable and do not
            # participate in the partial uniqueness constraint.
            self.store.create(table, {"id": f"{table}_legacy"})
            index = self.store._db[table].index_information()[index_name]
            self.assertTrue(index["unique"])
            self.assertIn("partialFilterExpression", index)

    def test_active_slot_lifecycle_and_cross_store_uniqueness(self):
        other = self.other_store()
        run = self.store.create("runs", {
            "id": "run_one", "project_id": "p", "target_id": "target", "status": "queued",
        })
        self.assertNotIn("active_slot", run)
        self.assertEqual(self.store._db.runs.find_one({"_id": "run_one"})["active_slot"], "target")
        with self.assertRaises(DuplicateKeyError):
            other.create("runs", {
                "id": "run_two", "project_id": "p", "target_id": "target", "status": "running",
            })
        self.store.update("runs", "run_one", {"status": "paused"})
        self.assertEqual(self.store._db.runs.find_one({"_id": "run_one"})["active_slot"], "target")
        self.store.update("runs", "run_one", {"status": "completed"})
        self.assertNotIn("active_slot", self.store._db.runs.find_one({"_id": "run_one"}))
        self.assertNotIn("active_slot", self.store.get("runs", "run_one"))
        other.create("runs", {"id": "run_two", "target_id": "target", "status": "running"})
        index = self.store._db.runs.index_information()["ux_runs_active_target"]
        self.assertTrue(index["unique"])
        self.assertIn("partialFilterExpression", index)

        # Terminal/inactive records never retain a caller-supplied slot.
        self.store.insert("runs", {
            "id": "terminal", "target_id": "free", "status": "failed", "active_slot": "free",
        })
        self.assertNotIn("active_slot", self.store._db.runs.find_one({"_id": "terminal"}))

    def test_active_slot_atomic_race_allows_exactly_one_run(self):
        stores = (self.store, self.other_store())
        barrier = threading.Barrier(2)

        def start(index):
            barrier.wait()
            try:
                stores[index].create("runs", {
                    "id": f"racer_{index}", "target_id": "race_target", "status": "queued",
                })
                return "inserted"
            except DuplicateKeyError:
                return "conflict"

        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = list(executor.map(start, range(2)))
        self.assertEqual(sorted(outcomes), ["conflict", "inserted"])
        self.assertEqual(self.store.count("runs", target_id="race_target"), 1)

    def test_active_slot_conflict_does_not_partially_update(self):
        self.store.create("runs", {"id": "r1", "target_id": "t1", "status": "running"})
        self.store.create("runs", {"id": "r2", "target_id": "t2", "status": "running"})
        with self.assertRaises(DuplicateKeyError):
            self.store.update("runs", "r1", {"target_id": "t2"})
        unchanged = self.store.get("runs", "r1")
        self.assertEqual(unchanged["target_id"], "t1")
        self.assertEqual(unchanged["status"], "running")

    def test_approval_cas_race_has_exactly_one_winner(self):
        self.store.create("plans", {
            "id": "plan-race", "project_id": "p", "target_id": "t", "status": "awaiting_approval",
        })
        stores = (self.store, self.other_store())
        barrier = threading.Barrier(2)

        def approve(index):
            barrier.wait()
            return stores[index].compare_and_set(
                "plans", "plan-race", "status", "awaiting_approval",
                {"status": "approved", "approval_id": f"approval-{index}"},
            )

        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = list(executor.map(approve, range(2)))
        self.assertEqual(sum(result is not None for result in outcomes), 1)
        final = self.store.get("plans", "plan-race")
        self.assertEqual(final["status"], "approved")
        self.assertIn(final["approval_id"], ("approval-0", "approval-1"))
        self.assertIsNone(self.store.compare_and_set(
            "plans", "plan-race", "status", "awaiting_approval", {"status": "approved"},
        ))

    def test_retention_purges_old_runs_attempts_and_writes_audit(self):
        self.store.insert("projects", {"id": "p", "organization_id": "org-retention", "retention_days": 1})
        self.store.insert("runs", {
            "id": "old", "project_id": "p", "target_id": "t", "status": "completed",
            "completed_at": "2000-01-01T00:00:00Z",
        })
        self.store.insert("runs", {
            "id": "new", "project_id": "p", "target_id": "t", "status": "completed",
            "completed_at": "2999-01-01T00:00:00Z",
        })
        self.store.insert("runs", {
            "id": "bad_date", "project_id": "p", "target_id": "t", "status": "completed",
            "completed_at": "not-a-date",
        })
        self.store.insert("attempts", {"id": "old_a", "project_id": "p", "run_id": "old"})
        self.store.insert("attempts", {"id": "new_a", "project_id": "p", "run_id": "new"})
        # Retention is deliberately destructive and must be explicitly enabled.
        self.store.enforce_retention(enabled=True)
        self.assertIsNone(self.store.get("runs", "old"))
        self.assertIsNone(self.store.get("attempts", "old_a"))
        self.assertIsNotNone(self.store.get("runs", "new"))
        self.assertIsNotNone(self.store.get("attempts", "new_a"))
        self.assertIsNotNone(self.store.get("runs", "bad_date"))
        events = self.store.list("audit_log", project_id="p")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["action"], "retention_purged")
        self.assertEqual(events[0]["organization_id"], "org-retention")
        self.assertEqual(events[0]["detail"], {"runs": 1, "attempts": 1, "retention_days": 1})

    def test_global_audit_helper_uses_configured_mongo_store(self):
        event = store_module.log_audit_event(
            actor="tester", action="unit_test", object_type="project", object_id="p",
            project_id="p", run_id="r", detail={"literal.key": "preserved"},
        )
        self.addCleanup(store_module.store.delete, "audit_log", event["id"])
        self.assertEqual(event["actor_type"], "human")
        self.assertEqual(event["detail"], {"literal.key": "preserved"})
        self.assertEqual(store_module.store.get("audit_log", event["id"]), event)

    def test_health_close_and_no_sqlite_fallback(self):
        health = self.store.health()
        self.assertEqual(health["status"], "healthy")
        self.assertEqual(health["database"], self.database)
        write_concern = self.store._client.options.write_concern.document
        self.assertEqual(write_concern["w"], "majority")
        self.assertTrue(write_concern["j"])
        self.assertEqual(write_concern["wtimeout"], 10000)
        with tempfile.TemporaryDirectory(prefix="audit-no-sqlite-") as temporary:
            forbidden = Path(temporary) / "must-not-be-created.db"
            second = Store(path=forbidden, mongodb_uri=self.uri, database=self.database)
            second.close()
            self.assertFalse(forbidden.exists())
        self.store.close()
        self.store.close()
        with self.assertRaises(StoreUnavailable):
            self.store.health()
        with self.assertRaises(StoreUnavailable):
            self.store.list("projects")


def tearDownModule():
    try:
        store_module.store.close()
    finally:
        for name in list(_DATABASES):
            _drop_database(name)
        _CLEANUP.close()


if __name__ == "__main__":
    unittest.main()
