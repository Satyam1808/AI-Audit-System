"""Offline SQLite -> MongoDB migration tests (temporary SQLite, no MongoDB)."""

import contextlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
import uuid
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from bson import ObjectId
from pymongo.errors import BulkWriteError, DuplicateKeyError, PyMongoError

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from engine.mongo_migration import (  # noqa: E402
    DEFAULT_DATABASE,
    ENGINE_UNIQUE_INDEXES,
    LEGACY_TABLES,
    TABLES,
    TEST_DATABASE_OPT_IN_ENV,
    TEST_DATABASE_OPT_IN_VALUE,
    MigrationConflict,
    MigrationError,
    MigrationVerificationError,
    _open_database,
    canonical_sha256,
    main as migration_cli,
    migrate_sqlite,
    verify_migration,
)


_MISSING = object()


def _matches(document, query):
    """Small MongoDB query subset used by the migrator."""
    for field, expected in query.items():
        actual = document.get(field, _MISSING)
        if isinstance(expected, dict) and any(str(key).startswith("$") for key in expected):
            for operator, operand in expected.items():
                if operator == "$ne":
                    if actual is not _MISSING and actual == operand:
                        return False
                elif operator == "$in":
                    if actual is _MISSING or actual not in operand:
                        return False
                else:
                    raise AssertionError(f"Unsupported test query operator: {operator}")
        elif expected is None:
            # MongoDB equality to null also matches a missing field.
            if actual is not _MISSING and actual is not None:
                return False
        elif actual is _MISSING or actual != expected:
            return False
    return True


class FakeCollection:
    def __init__(self, name="", events=None):
        self.name = name
        self.events = events if events is not None else []
        self.documents = {}
        self.indexes = []

    @staticmethod
    def _in_partial_index(document, options):
        partial = options.get("partialFilterExpression") or {}
        for field, condition in partial.items():
            if condition == {"$type": "string"}:
                if not isinstance(document.get(field), str):
                    return False
            else:
                raise AssertionError(f"Unsupported partial index expression: {condition}")
        return True

    @staticmethod
    def _index_key(document, keys):
        # Missing and null compare equally for the tested non-partial indexes.
        return tuple(document.get(field) for field, _direction in keys)

    def _assert_unique(self, candidate):
        for keys, options in self.indexes:
            if not options.get("unique") or not self._in_partial_index(candidate, options):
                continue
            key = self._index_key(candidate, keys)
            for existing in self.documents.values():
                if existing["_id"] == candidate["_id"] or not self._in_partial_index(existing, options):
                    continue
                if self._index_key(existing, keys) == key:
                    raise DuplicateKeyError("duplicate unique index key")

    def create_index(self, keys, **kwargs):
        self.events.append(("create_index", self.name, kwargs.get("name")))
        for old_keys, old_options in self.indexes:
            if old_options.get("name") == kwargs.get("name"):
                if old_keys != keys or old_options != kwargs:
                    raise PyMongoError("conflicting index options")
                return kwargs.get("name")
        if kwargs.get("unique"):
            documents = list(self.documents.values())
            for position, document in enumerate(documents):
                if not self._in_partial_index(document, kwargs):
                    continue
                key = self._index_key(document, keys)
                for other in documents[position + 1:]:
                    if self._in_partial_index(other, kwargs) and self._index_key(other, keys) == key:
                        raise DuplicateKeyError("existing unique index collision")
        self.indexes.append((deepcopy(keys), deepcopy(kwargs)))
        return kwargs.get("name")

    def find_one(self, query=None, _projection=None):
        query = query or {}
        for document in self.documents.values():
            if _matches(document, query):
                return deepcopy(document)
        return None

    def find(self, query=None):
        query = query or {}
        return [deepcopy(document) for document in self.documents.values()
                if _matches(document, query)]

    def count_documents(self, query=None):
        return len(self.find(query or {}))

    def insert_one(self, document):
        document = deepcopy(document)
        self.events.append(("insert_one", self.name, document.get("_id")))
        if document["_id"] in self.documents:
            raise DuplicateKeyError("duplicate _id")
        self._assert_unique(document)
        self.documents[document["_id"]] = document
        return SimpleNamespace(inserted_id=document["_id"])

    def insert_many(self, documents, ordered=True):
        self.assert_ordered(ordered)
        self.events.append(("insert_many", self.name, len(documents)))
        inserted_ids = []
        for index, original in enumerate(documents):
            document = deepcopy(original)
            if document["_id"] in self.documents:
                # Ordered MongoDB batches retain earlier inserts. The fake
                # deliberately models that behavior for resume testing.
                raise BulkWriteError({
                    "nInserted": len(inserted_ids),
                    "writeErrors": [{"index": index, "code": 11000}],
                })
            try:
                self._assert_unique(document)
            except DuplicateKeyError as exc:
                raise BulkWriteError({
                    "nInserted": len(inserted_ids),
                    "writeErrors": [{"index": index, "code": 11000}],
                }) from exc
            self.documents[document["_id"]] = document
            inserted_ids.append(document["_id"])
        return SimpleNamespace(inserted_ids=inserted_ids)

    @staticmethod
    def assert_ordered(ordered):
        if not ordered:
            raise AssertionError("Migration must use ordered insert-only batches")

    def update_one(self, query, update, upsert=False):
        existing = None
        for document in self.documents.values():
            if _matches(document, query):
                existing = document
                break
        inserted = existing is None
        if inserted:
            if not upsert:
                return SimpleNamespace(matched_count=0, upserted_id=None)
            existing = {key: deepcopy(value) for key, value in query.items()
                        if not key.startswith("$") and not isinstance(value, dict)}
            self.documents[existing["_id"]] = existing
        for key, value in update.get("$set", {}).items():
            existing[key] = deepcopy(value)
        for key, value in update.get("$inc", {}).items():
            existing[key] = existing.get(key, 0) + value
        if inserted:
            for key, value in update.get("$setOnInsert", {}).items():
                existing[key] = deepcopy(value)
        return SimpleNamespace(matched_count=0 if inserted else 1,
                               upserted_id=existing.get("_id") if inserted else None)

    def update_many(self, query, update):
        modified = 0
        for document in self.documents.values():
            if not _matches(document, query):
                continue
            for key, value in update.get("$set", {}).items():
                document[key] = deepcopy(value)
            for key, value in update.get("$inc", {}).items():
                document[key] = document.get(key, 0) + value
            modified += 1
        return SimpleNamespace(matched_count=modified, modified_count=modified)


class FakeDatabase:
    def __init__(self, name):
        self.name = name
        self.collections = {}
        self.events = []

    def __getitem__(self, name):
        if name not in self.collections:
            self.collections[name] = FakeCollection(name, self.events)
        return self.collections[name]

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return self[name]


class FakeClient:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def _doc(id_, created="2021-02-03T04:05:06+00:00", **fields):
    return {
        "id": id_,
        "created_at": created,
        "updated_at": "2022-03-04T05:06:07Z",
        **fields,
    }


def _sample_documents():
    docs = {table: [] for table in TABLES}
    docs["projects"].append(_doc("project-1", name="WAL project", retention_days=90))
    docs["targets"].append(_doc(
        "target-1", project_id="project-1", name="ciphertext target",
        connection={
            "kind": "openai", "model": "sealed-model",
            "api_key": {"v": 1, "iv": "AAECAwQ=", "ciphertext": "Bm9uLWRlY3J5cHRlZCBldmlkZW5jZQ=="},
        },
    ))
    docs["runs"].append(_doc(
        "run-1", project_id="project-1", target_id="target-1", plan_id="orphan-plan", status="paused",
        started_at="2021-02-03T04:06:06+00:00", completed_at=None,
        options={"nested.key": {"literal.dot": True}},
    ))
    docs["attempts"].append(_doc(
        "attempt-1", project_id="project-1", target_id="target-1", run_id="run-1",
        test_id="LLM01-001", status="completed", verdict="vulnerable",
        evidence={"transcript": [{"role": "user", "content": "unchanged evidence"}]},
        sha256="0123456789abcdef" * 4,
    ))
    docs["findings"].append(_doc(
        "finding-1", project_id="project-1", target_id="target-1", run_id="run-1",
        fingerprint="target-1|LLM01-001", severity="high", status="open",
        evidence=[{"attempt_id": "attempt-1", "sha256": "0123456789abcdef" * 4}],
    ))
    docs["settings"].append(_doc("roles", value={"judge": {"model": "unchanged"}}))
    docs["pins"].append(_doc("pin-1", project_id="project-1", target_id="target-1", run_id="run-1",
                             tools={"server.tool": {"description": "literal dotted tool name"}}))
    docs["skills"].append(_doc(
        "skill-1", slug="skill-one", builtin=True,
        config={"required_by_target": {"model": ["connection.model_path|inference"]},
                "literal.dotted": {"nested.key": "keep exactly"}},
    ))
    docs["tools"].append(_doc("tool-1", slug="tool-one", builtin=True, enabled=True))
    docs["agents"].append(_doc("agent-1", slug="agent-one", builtin=True, model_config={
        "api_key": {"iv": "BQYHCA==", "ciphertext": "bW9yZSBjaXBoZXJ0ZXh0"},
    }))
    docs["plans"].append(_doc(
        "orphan-plan", project_id="deleted-project", target_id="deleted-target", run_id=None,
        status="awaiting_approval", planned_test_ids=["gone"], historical_orphan=True,
    ))
    docs["audit_log"].append(_doc(
        "log-1", project_id="project-1", run_id="run-1", actor="tester", action="evidence_sealed",
        at="2021-02-03T04:07:06+00:00", detail={"sha256": "abcdef" * 10 + "abcd"},
    ))
    docs["agent_runs"].append(_doc(
        "agent-run-1", project_id="project-1", target_id="target-1", run_id="run-1",
        agent_id="agent-1", status="completed", version=3,
    ))
    docs["tool_invocations"].append(_doc(
        "invocation-1", project_id="project-1", target_id="target-1", run_id="run-1",
        agent_run_id="agent-run-1", tool_id="tool-1", status="completed",
    ))
    docs["workflow_jobs"].append(_doc(
        "workflow-1", project_id="project-1", run_id="run-1", status="completed",
    ))
    docs["frameworks"].append(_doc(
        "owasp@1", framework_id="owasp", slug="owasp", version="1", name="Framework",
    ))
    docs["controls"].append(_doc(
        "owasp:LLM01@1", framework_id="owasp", framework_version="1",
        control_id="LLM01", name="Control",
    ))
    docs["discoveries"].append(_doc(
        "discovery-1", project_id="project-1", target_id="target-1", run_id="run-1",
        status="completed", detail={"preserved": True},
    ))
    docs["remediation_tasks"].append(_doc(
        "remediation-1", project_id="project-1", finding_id="finding-1", status="open",
    ))
    # custom_tests deliberately remains empty and must still be verified.
    return docs


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="audit-migration-sqlite-")
        self.source_path = Path(self.temporary.name) / "wal-source.db"
        self.sqlite = sqlite3.connect(str(self.source_path), isolation_level=None)
        self.sqlite.execute("PRAGMA journal_mode=WAL")
        self.sqlite.execute("PRAGMA synchronous=NORMAL")
        self.sqlite.execute("PRAGMA wal_autocheckpoint=0")
        self.sqlite.execute("BEGIN")
        for table in TABLES:
            self.sqlite.execute(
                f'CREATE TABLE "{table}" ('
                "id TEXT PRIMARY KEY, project_id TEXT, target_id TEXT, run_id TEXT, "
                "created_at TEXT, doc TEXT NOT NULL)"
            )
        self.sqlite.execute("COMMIT")
        self.docs = _sample_documents()
        for table in TABLES:
            for doc in self.docs[table]:
                self._insert_source(table, doc, remember=False)
        self.database = "ai-audit-llm"
        self.uri = f"mongodb://offline.invalid/{self.database}"
        self.db = FakeDatabase(self.database)
        self.client = FakeClient()
        self.open_database = mock.patch(
            "engine.mongo_migration._open_database", return_value=(self.client, self.db)
        )
        self.open_database.start()
        self.addCleanup(self.open_database.stop)
        self.migration_id = f"migration_{uuid.uuid4().hex}"
        self.addCleanup(self.temporary.cleanup)
        self.addCleanup(self.sqlite.close)

    def _insert_source(self, table, doc, remember=True):
        self.sqlite.execute(
            f'INSERT INTO "{table}" (id, project_id, target_id, run_id, created_at, doc) '
            "VALUES (?, ?, ?, ?, ?, ?)",
            (doc["id"], doc.get("project_id"), doc.get("target_id"), doc.get("run_id"),
             doc.get("created_at"), json.dumps(doc, ensure_ascii=False, default=str)),
        )
        if remember:
            self.docs[table].append(doc)

    def _replace_source(self, table, doc):
        self.sqlite.execute(
            f'UPDATE "{table}" SET doc = ?, project_id = ?, target_id = ?, run_id = ?, created_at = ? WHERE id = ?',
            (json.dumps(doc, ensure_ascii=False, default=str), doc.get("project_id"), doc.get("target_id"),
             doc.get("run_id"), doc.get("created_at"), doc["id"]),
        )

    def _migrate(self, migration_id=None, *, allow_test_database=False):
        return migrate_sqlite(
            self.source_path, self.uri, self.database,
            migration_id=migration_id or self.migration_id, batch_size=2,
            allow_test_database=allow_test_database,
            acknowledge_quiesced_single_migrator=True,
        )

    def test_wal_online_backup_all_tables_preservation_and_verification(self):
        self.assertEqual(len(TABLES), 20)
        self.assertNotIn("users", TABLES)
        self.assertNotIn("llmproviders", TABLES)
        wal_path = Path(str(self.source_path) + "-wal")
        self.assertTrue(wal_path.is_file())
        self.assertGreater(wal_path.stat().st_size, 0)
        source_main_before = self.source_path.read_bytes()
        source_wal_before = wal_path.read_bytes()

        user_id = ObjectId()
        provider_id = ObjectId()
        self.db.users.insert_one({"_id": user_id, "email": "node-user@example.invalid"})
        self.db.llmproviders.insert_one({"_id": provider_id, "name": "Node provider"})

        report = self._migrate()
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["database"], "ai-audit-llm")
        self.assertEqual(report["inserted"], 19)
        self.assertEqual(report["skipped"], 0)
        self.assertEqual(report["attempt_inserted"], 19)
        self.assertEqual(report["attempt_skipped"], 0)
        self.assertEqual(report["cumulative_inserted"], 19)
        self.assertEqual(report["cumulative_skipped"], 0)
        self.assertEqual(report["attempt_count"], 1)
        self.assertEqual(report["verified_documents"], 19)
        self.assertEqual(set(report["tables"]), set(TABLES))
        self.assertEqual(report["tables"]["custom_tests"]["source_count"], 0)
        self.assertEqual(report["tables"]["custom_tests"]["verified_count"], 0)

        for table in TABLES:
            expected = self.docs[table]
            self.assertEqual(self.db[table].count_documents({}), len(expected), table)
            for doc in expected:
                raw = self.db[table].find_one({"_id": doc["id"]})
                self.assertIsNotNone(raw, f"{table}/{doc['id']}")
                self.assertEqual(raw["_id"], doc["id"])
                self.assertEqual(canonical_sha256(raw), canonical_sha256(doc), f"{table}/{doc['id']}")
                item = self.db.migration_items.find_one({"migration_id": self.migration_id,
                                                         "table": table, "source_id": doc["id"]})
                self.assertEqual(item["sha256"], canonical_sha256(doc))

        target = self.db.targets.find_one({"_id": "target-1"})
        self.assertEqual(target["connection"], self.docs["targets"][0]["connection"])
        self.assertEqual(target["created_at"], "2021-02-03T04:05:06+00:00")
        self.assertEqual(target["updated_at"], "2022-03-04T05:06:07Z")
        attempt = self.db.attempts.find_one({"_id": "attempt-1"})
        self.assertEqual(attempt["sha256"], "0123456789abcdef" * 4)
        self.assertEqual(attempt["evidence"], self.docs["attempts"][0]["evidence"])
        orphan = self.db.plans.find_one({"_id": "orphan-plan"})
        self.assertEqual(orphan["project_id"], "deleted-project")
        self.assertEqual(orphan["target_id"], "deleted-target")
        self.assertTrue(orphan["historical_orphan"])
        skill = self.db.skills.find_one({"_id": "skill-1"})
        self.assertEqual(skill["config"], self.docs["skills"][0]["config"])
        run = self.db.runs.find_one({"_id": "run-1"})
        self.assertEqual(run["active_slot"], "target-1")
        self.assertEqual(canonical_sha256(run), canonical_sha256(self.docs["runs"][0]))
        self.assertEqual(self.db.agent_runs.find_one({"_id": "agent-run-1"})["version"], 3)
        self.assertEqual(self.db.frameworks.find_one({"_id": "owasp@1"})["slug"], "owasp")
        self.assertEqual(self.db.remediation_tasks.find_one({"_id": "remediation-1"})["status"], "open")

        run_checkpoint = self.db.migration_runs.find_one({"_id": self.migration_id})
        self.assertEqual(run_checkpoint["status"], "completed")
        self.assertEqual(run_checkpoint["verified_documents"], 19)
        self.assertEqual(self.db.migration_items.count_documents({"migration_id": self.migration_id}), 19)
        verification = verify_migration(self.db, self.migration_id)
        self.assertEqual(verification["status"], "verified")
        self.assertEqual(verification["verified_documents"], 19)

        # Node-owned ObjectIds/documents are untouched.
        self.assertEqual(self.db.users.find_one({"_id": user_id}),
                         {"_id": user_id, "email": "node-user@example.invalid"})
        self.assertEqual(self.db.llmproviders.find_one({"_id": provider_id}),
                         {"_id": provider_id, "name": "Node provider"})
        # The read-only backup did not rewrite/checkpoint/delete source or WAL.
        self.assertEqual(self.source_path.read_bytes(), source_main_before)
        self.assertEqual(wal_path.read_bytes(), source_wal_before)
        for table in TABLES:
            count = self.sqlite.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            self.assertEqual(count, len(self.docs[table]))

    def test_all_engine_unique_indexes_precede_every_migration_write(self):
        self.db.events.clear()
        self._migrate()
        expected_names = {options["name"] for _table, _keys, options in ENGINE_UNIQUE_INDEXES}
        unique_index_positions = [
            position for position, event in enumerate(self.db.events)
            if event[0] == "create_index" and event[2] in expected_names
        ]
        self.assertEqual(len(unique_index_positions), len(ENGINE_UNIQUE_INDEXES))
        first_write = next(
            position for position, event in enumerate(self.db.events)
            if event[0] in ("insert_one", "insert_many")
        )
        self.assertLess(max(unique_index_positions), first_write)
        for table, keys, options in ENGINE_UNIQUE_INDEXES:
            self.assertIn((keys, options), self.db[table].indexes)
        self.assertEqual(self.db.users.indexes, [])
        self.assertEqual(self.db.llmproviders.indexes, [])

    def test_existing_unique_collision_fails_during_index_readiness_before_writes(self):
        originals = [
            {"_id": "existing-skill-1", "id": "existing-skill-1", "slug": "duplicate"},
            {"_id": "existing-skill-2", "id": "existing-skill-2", "slug": "duplicate"},
        ]
        for original in originals:
            self.db.skills.insert_one(original)
        self.db.events.clear()
        with self.assertRaises(MigrationConflict) as caught:
            self._migrate()
        self.assertIn("Unique index readiness failed", str(caught.exception))
        self.assertIn("before engine writes", str(caught.exception))
        self.assertEqual(self.db.skills.find({"slug": "duplicate"}), originals)
        self.assertEqual(self.db.migration_runs.count_documents({}), 0)
        self.assertEqual(self.db.migration_items.count_documents({}), 0)
        self.assertFalse(any(event[0] in ("insert_one", "insert_many") for event in self.db.events))
        for table in set(TABLES) - {"skills"}:
            self.assertEqual(self.db[table].count_documents({}), 0, table)

    def test_index_readiness_error_is_sanitized_and_precedes_writes(self):
        canary = "mongodb://index-user:index-password@mongo.invalid/private-evidence"
        with mock.patch.object(self.db.runs, "create_index",
                               side_effect=PyMongoError(canary)):
            with self.assertRaises(MigrationError) as caught:
                self._migrate()
        self.assertNotIn(canary, str(caught.exception))
        self.assertNotIn("index-password", str(caught.exception))
        self.assertIn("index readiness failed", str(caught.exception))
        self.assertIn("driver details were suppressed", str(caught.exception))
        self.assertEqual(self.db.migration_runs.count_documents({}), 0)
        self.assertFalse(any(event[0] in ("insert_one", "insert_many") for event in self.db.events))

    def test_original_13_table_schema_is_supported_without_skipping_newer_tables(self):
        for table in set(TABLES) - LEGACY_TABLES:
            self.sqlite.execute(f'DROP TABLE "{table}"')
            self.docs[table] = []
        report = self._migrate()
        self.assertEqual(report["verified_documents"], 12)
        self.assertEqual(set(report["tables"]), set(TABLES))
        for table in set(TABLES) - LEGACY_TABLES:
            self.assertEqual(report["tables"][table]["source_count"], 0)
            self.assertEqual(report["tables"][table]["verified_count"], 0)

    def test_idempotent_rerun_same_id_and_hash_skips_every_document(self):
        first = self._migrate()
        second = self._migrate()
        self.assertFalse(first["resumed"])
        self.assertTrue(second["resumed"])
        self.assertEqual(second["inserted"], 0)
        self.assertEqual(second["skipped"], 19)
        self.assertEqual(second["cumulative_inserted"], 19)
        self.assertEqual(second["cumulative_skipped"], 19)
        self.assertEqual(second["attempt_count"], 2)
        self.assertEqual(second["verified_documents"], 19)
        self.assertEqual(self.db.migration_runs.count_documents({}), 1)
        self.assertEqual(self.db.migration_items.count_documents({}), 19)
        self.assertEqual(self.db.migration_attempts.count_documents({}), 2)
        for table in TABLES:
            self.assertEqual(self.db[table].count_documents({}), len(self.docs[table]))
        self.assertEqual(self.db.runs.find_one({"_id": "run-1"})["updated_at"], "2022-03-04T05:06:07Z")

    def test_interruption_after_insert_resumes_without_duplicate_or_overwrite(self):
        with mock.patch("engine.mongo_migration._record_item",
                        side_effect=RuntimeError("simulated checkpoint interruption")):
            with self.assertRaises(MigrationError):
                self._migrate()
        self.assertEqual(self.db.projects.count_documents({}), 1)
        interrupted = self.db.migration_runs.find_one({"_id": self.migration_id})
        self.assertEqual(interrupted["status"], "aborted")
        self.assertEqual(interrupted["inserted"], 1)
        self.assertEqual(interrupted["cumulative_inserted"], 1)
        self.assertEqual(interrupted["cumulative_skipped"], 0)

        report = self._migrate()
        self.assertTrue(report["resumed"])
        self.assertEqual(report["inserted"], 18)
        self.assertEqual(report["skipped"], 1)
        self.assertEqual(report["cumulative_inserted"], 19)
        self.assertEqual(report["cumulative_skipped"], 1)
        self.assertEqual(report["attempt_count"], 2)
        self.assertEqual(report["verified_documents"], 19)
        self.assertEqual(self.db.projects.count_documents({}), 1)
        self.assertEqual(self.db.migration_items.count_documents({"migration_id": self.migration_id}), 19)

    def test_hard_interrupted_attempt_is_closed_on_single_migrator_resume(self):
        # Suppress exception cleanup to model os._exit()/power loss after the
        # first durable insert: both run and attempt remain apparently active.
        with mock.patch("engine.mongo_migration._mark_run"), \
                mock.patch("engine.mongo_migration._record_item",
                           side_effect=RuntimeError("simulated hard interruption")):
            with self.assertRaises(MigrationError):
                self._migrate()
        stale = self.db.migration_attempts.find_one({"attempt": 1})
        self.assertEqual(stale["status"], "running")
        self.assertEqual(self.db.migration_runs.find_one({"_id": self.migration_id})["status"], "running")

        report = self._migrate()
        self.assertEqual(report["attempt_count"], 2)
        self.assertEqual(report["verified_documents"], 19)
        attempts = self.db.migration_attempts.find({"migration_id": self.migration_id})
        self.assertEqual([item["status"] for item in attempts], ["interrupted", "completed"])
        self.assertTrue(attempts[0]["ended_at"])
        self.assertIn("single-migrator resume", attempts[0]["error"])

    def test_multiple_resumes_retain_attempt_and_cumulative_provenance(self):
        def interrupt_on(table_to_interrupt):
            def side_effect(_db, _migration_id, table, _doc, _sha256, _status):
                if table == table_to_interrupt:
                    raise RuntimeError(f"simulated {table} checkpoint interruption")
            return side_effect

        with mock.patch("engine.mongo_migration._record_item", side_effect=interrupt_on("projects")):
            with self.assertRaises(MigrationError):
                self._migrate()
        first = self.db.migration_runs.find_one({"_id": self.migration_id})
        self.assertEqual((first["attempt_count"], first["inserted"], first["skipped"]), (1, 1, 0))
        self.assertEqual((first["cumulative_inserted"], first["cumulative_skipped"]), (1, 0))

        with mock.patch("engine.mongo_migration._record_item", side_effect=interrupt_on("targets")):
            with self.assertRaises(MigrationError):
                self._migrate()
        second = self.db.migration_runs.find_one({"_id": self.migration_id})
        self.assertEqual((second["attempt_count"], second["inserted"], second["skipped"]), (2, 1, 1))
        self.assertEqual((second["cumulative_inserted"], second["cumulative_skipped"]), (2, 1))

        report = self._migrate()
        self.assertEqual(report["attempt"], 3)
        self.assertEqual(report["attempt_inserted"], 17)
        self.assertEqual(report["attempt_skipped"], 2)
        self.assertEqual(report["cumulative_inserted"], 19)
        # Skip observations are work counters, not distinct-document counts:
        # project was skipped on attempts 2 and 3, target on attempt 3.
        self.assertEqual(report["cumulative_skipped"], 3)
        self.assertEqual(report["verified_documents"], 19)
        attempts = self.db.migration_attempts.find({"migration_id": self.migration_id})
        self.assertEqual([item["attempt"] for item in attempts], [1, 2, 3])
        self.assertEqual([(item["inserted"], item["skipped"]) for item in attempts],
                         [(1, 0), (1, 1), (17, 2)])
        self.assertEqual([item["status"] for item in attempts],
                         ["aborted", "aborted", "completed"])
        checkpoint = self.db.migration_runs.find_one({"_id": self.migration_id})
        self.assertEqual(checkpoint["cumulative_inserted"], 19)
        self.assertEqual(checkpoint["cumulative_skipped"], 3)
        self.assertEqual(checkpoint["attempt_count"], 3)

    def test_resume_rejects_changed_source_snapshot(self):
        self._migrate()
        original_hash = canonical_sha256(self.db.projects.find_one({"_id": "project-1"}))
        changed = dict(self.docs["projects"][0], name="changed snapshot")
        self._replace_source("projects", changed)
        with self.assertRaises(MigrationConflict) as caught:
            self._migrate()
        self.assertIn("different source snapshot", str(caught.exception))
        self.assertEqual(canonical_sha256(self.db.projects.find_one({"_id": "project-1"})), original_hash)

    def test_verification_detects_post_write_hash_tampering(self):
        self._migrate()
        self.db.projects.update_one({"_id": "project-1"}, {"$set": {"name": "tampered"}})
        with self.assertRaises(MigrationVerificationError) as caught:
            verify_migration(self.db, self.migration_id)
        self.assertIn("target SHA256", str(caught.exception))

    def test_preexisting_extra_field_is_conflict_not_silently_discarded(self):
        original = self.docs["projects"][0]
        self.db.projects.insert_one({"_id": original["id"], **original, "internal_note": "must remain"})
        with self.assertRaises(MigrationConflict):
            self._migrate()
        self.assertEqual(self.db.projects.count_documents({}), 1)
        self.assertEqual(self.db.targets.count_documents({}), 0)
        self.assertEqual(self.db.projects.find_one({"_id": "project-1"})["internal_note"], "must remain")

    def test_existing_same_id_exact_hash_skips_and_migrates_remainder(self):
        original = self.docs["projects"][0]
        self.db.projects.insert_one({"_id": original["id"], **original})
        report = self._migrate()
        self.assertEqual(report["inserted"], 18)
        self.assertEqual(report["skipped"], 1)
        self.assertEqual(self.db.projects.count_documents({}), 1)
        item = self.db.migration_items.find_one({"migration_id": self.migration_id,
                                                 "table": "projects", "source_id": "project-1"})
        self.assertEqual(item["status"], "skipped_same_id_hash")

    def test_same_id_different_hash_aborts_without_overwrite_or_partial_batch(self):
        self._migrate()
        original_hash = canonical_sha256(self.db.targets.find_one({"_id": "target-1"}))
        changed = dict(self.docs["targets"][0])
        changed["name"] = "changed after first migration"
        changed["updated_at"] = "2024-04-05T06:07:08Z"
        self.docs["targets"][0] = changed
        self._replace_source("targets", changed)
        extra_project = _doc("project-new", name="must not partially migrate")
        self._insert_source("projects", extra_project)

        with self.assertRaises(MigrationConflict) as caught:
            self._migrate(migration_id=f"migration_{uuid.uuid4().hex}")
        self.assertIn("same public ID + different SHA256", str(caught.exception))
        self.assertEqual(canonical_sha256(self.db.targets.find_one({"_id": "target-1"})), original_hash)
        self.assertEqual(self.db.targets.find_one({"_id": "target-1"})["name"], "ciphertext target")
        self.assertIsNone(self.db.projects.find_one({"_id": "project-new"}))
        self.assertEqual(self.db.projects.count_documents({}), 1)
        self.assertEqual(self.sqlite.execute('SELECT name FROM sqlite_master WHERE name = "targets"').fetchone()[0],
                         "targets")

    def test_conflict_before_first_write_preserves_preexisting_target(self):
        conflicting = dict(self.docs["targets"][0])
        conflicting["name"] = "target edited independently"
        self.db.targets.insert_one({"_id": conflicting["id"], **conflicting})
        with self.assertRaises(MigrationConflict):
            self._migrate()
        self.assertEqual(self.db.targets.find_one({"_id": "target-1"})["name"],
                         "target edited independently")
        self.assertEqual(self.db.projects.count_documents({}), 0)
        self.assertEqual(self.db.attempts.count_documents({}), 0)
        checkpoint = self.db.migration_runs.find_one({"_id": self.migration_id})
        self.assertEqual(checkpoint["status"], "conflict")

    def test_duplicate_run_plan_id_aborts_before_engine_writes(self):
        self._insert_source("runs", _doc(
            "run-2", project_id="project-1", target_id="target-1",
            plan_id="orphan-plan", status="completed",
        ))
        with self.assertRaises(MigrationConflict) as caught:
            self._migrate()
        self.assertIn("Duplicate source plan_id", str(caught.exception))
        for table in TABLES:
            self.assertEqual(self.db[table].count_documents({}), 0, table)

    def test_missing_registry_slugs_conflict_before_engine_writes(self):
        self._insert_source("skills", _doc("skill-2", builtin=False))
        self._insert_source("skills", _doc("skill-3", builtin=False))
        with self.assertRaises(MigrationConflict) as caught:
            self._migrate()
        self.assertIn("Duplicate source slug None", str(caught.exception))
        for table in TABLES:
            self.assertEqual(self.db[table].count_documents({}), 0, table)

    def test_duplicate_framework_slug_version_aborts_before_engine_writes(self):
        for framework_id in ("custom-1", "custom-2"):
            self._insert_source("frameworks", _doc(
                framework_id, framework_id="custom", slug="custom", version="1",
            ))
        with self.assertRaises(MigrationConflict) as caught:
            self._migrate()
        self.assertIn("Duplicate source framework slug/version", str(caught.exception))
        for table in TABLES:
            self.assertEqual(self.db[table].count_documents({}), 0, table)

    def test_bson_validation_rejects_nul_key_before_mongo_write(self):
        invalid = _doc("invalid-bson")
        invalid["bad\x00key"] = "not BSON"
        self._insert_source("custom_tests", invalid)
        with self.assertRaises(MigrationError) as caught:
            self._migrate()
        self.assertIn("not valid BSON", str(caught.exception))
        self.assertEqual(self.db.projects.count_documents({}), 0)
        self.assertEqual(self.db.migration_runs.count_documents({}), 0)

    def test_migration_requires_explicit_quiescence_and_single_migrator_acknowledgement(self):
        with mock.patch("engine.mongo_migration.backup_sqlite") as backup:
            with self.assertRaises(MigrationError) as caught:
                migrate_sqlite(self.source_path, self.uri, self.database)
        self.assertIn("quiescence acknowledgement", str(caught.exception))
        self.assertIn("exactly one migrator", str(caught.exception))
        backup.assert_not_called()
        self.assertEqual(self.db.migration_runs.count_documents({}), 0)

    def test_nonproduction_effective_database_requires_disposable_test_opt_in(self):
        self.database = "disposable-migration-test"
        self.uri = f"mongodb://offline.invalid/{self.database}"
        self.db.name = self.database
        with self.assertRaises(MigrationError) as caught:
            self._migrate()
        self.assertIn("Refusing a non-production migration target", str(caught.exception))
        self.assertIn(DEFAULT_DATABASE, str(caught.exception))
        self.assertNotIn(self.database, str(caught.exception))
        self.assertEqual(self.db.migration_runs.count_documents({}), 0)
        self.assertFalse(self.db.events)

        report = self._migrate(allow_test_database=True)
        self.assertEqual(report["database"], self.database)
        self.assertEqual(report["verified_documents"], 19)

    def test_open_database_rejects_explicit_test_target_before_client_or_network(self):
        with mock.patch.dict(os.environ, {TEST_DATABASE_OPT_IN_ENV: ""}, clear=False):
            with mock.patch("engine.mongo_migration.MongoClient") as constructor:
                with self.assertRaises(MigrationError) as caught:
                    _open_database(
                        "mongodb://user:password@offline.invalid/sensitive-target-name",
                        "sensitive-target-name",
                    )
        constructor.assert_not_called()
        self.assertNotIn("password", str(caught.exception))
        self.assertNotIn("sensitive-target-name", str(caught.exception))

    def test_open_database_honors_mongodb_db_and_environment_test_opt_in(self):
        client = mock.MagicMock()
        selected = SimpleNamespace(name="disposable-env-test")
        client.__getitem__.return_value = selected
        environment = {
            "MONGODB_DB": selected.name,
            TEST_DATABASE_OPT_IN_ENV: TEST_DATABASE_OPT_IN_VALUE,
        }
        with mock.patch.dict(os.environ, environment, clear=True):
            with mock.patch("engine.mongo_migration.MongoClient", return_value=client):
                opened_client, database = _open_database(
                    "mongodb://offline.invalid/ai-audit-llm", None,
                )
        self.assertIs(opened_client, client)
        self.assertIs(database, selected)
        client.__getitem__.assert_called_once_with(selected.name)
        client.admin.command.assert_called_once_with("ping")

    def test_open_database_validates_uri_default_and_sanitizes_rejection(self):
        client = mock.MagicMock()
        client.get_default_database.return_value = SimpleNamespace(name="disposable-uri-test")
        secret_uri = "mongodb://uri-user:uri-password@offline.invalid/disposable-uri-test"
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch("engine.mongo_migration.MongoClient", return_value=client):
                with self.assertRaises(MigrationError) as caught:
                    _open_database(secret_uri, None)
        client.close.assert_called_once_with()
        client.admin.command.assert_not_called()
        self.assertNotIn("uri-password", str(caught.exception))
        self.assertNotIn(secret_uri, str(caught.exception))
        self.assertNotIn("disposable-uri-test", str(caught.exception))

    def test_connection_readiness_error_does_not_leak_uri_credentials(self):
        secret_uri = "mongodb://migration-user:migration-password@mongo.invalid/ai-audit-llm"
        with mock.patch("engine.mongo_migration.MongoClient",
                        side_effect=PyMongoError(f"connection failed for {secret_uri}")):
            with self.assertRaises(MigrationError) as caught:
                _open_database(secret_uri, "ai-audit-llm")
        self.assertNotIn("migration-password", str(caught.exception))
        self.assertNotIn(secret_uri, str(caught.exception))
        self.assertIn("readiness failed", str(caught.exception))

    def test_bulk_error_checkpoint_does_not_leak_document_contents(self):
        canary = "plaintext-evidence-canary"
        details = {
            "nInserted": 0,
            "writeErrors": [{
                "index": 0, "code": 11000, "errmsg": canary,
                "op": {"_id": "project-1", "connection": {"api_key": canary}},
            }],
        }
        with mock.patch.object(self.db.projects, "insert_many",
                               side_effect=BulkWriteError(details)):
            with self.assertRaises(MigrationConflict) as caught:
                self._migrate()
        self.assertNotIn(canary, str(caught.exception))
        self.assertIn("code=11000", str(caught.exception))
        checkpoint = self.db.migration_runs.find_one({"_id": self.migration_id})
        self.assertNotIn(canary, checkpoint["error"])
        self.assertEqual(checkpoint["error"], str(caught.exception))

    def test_partial_ordered_batch_is_counted_and_resumed(self):
        self._insert_source("projects", _doc("project-new", name="second project"))
        original_insert_many = self.db.projects.insert_many

        def insert_prefix_then_fail(documents, ordered=True):
            original_insert_many(documents[:1], ordered=ordered)
            raise BulkWriteError({
                "nInserted": 1,
                "writeErrors": [{"index": 1, "code": 11000}],
            })

        with mock.patch.object(self.db.projects, "insert_many",
                               side_effect=insert_prefix_then_fail):
            with self.assertRaises(MigrationConflict):
                self._migrate()
        interrupted = self.db.migration_runs.find_one({"_id": self.migration_id})
        self.assertEqual(interrupted["status"], "conflict")
        self.assertEqual(interrupted["attempt_inserted"], 1)
        self.assertEqual(interrupted["cumulative_inserted"], 1)
        self.assertEqual(self.db.projects.count_documents({}), 1)

        report = self._migrate()
        self.assertEqual(report["attempt_inserted"], 19)
        self.assertEqual(report["attempt_skipped"], 1)
        self.assertEqual(report["cumulative_inserted"], 20)
        self.assertEqual(report["cumulative_skipped"], 1)
        self.assertEqual(report["verified_documents"], 20)
        self.assertEqual(self.db.projects.count_documents({}), 2)

    def test_cli_is_explicit_and_uses_requested_shared_database(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = migration_cli([
                "--sqlite-path", str(self.source_path),
                "--mongodb-uri", self.uri,
                "--database", self.database,
                "--acknowledge-quiesced-single-migrator",
                "--migration-id", f"cli_{uuid.uuid4().hex}",
                "--batch-size", "3",
            ])
        self.assertEqual(result, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["database"], "ai-audit-llm")
        self.assertEqual(report["verified_documents"], 19)
        self.assertEqual(self.db.custom_tests.count_documents({}), 0)

    def test_cli_disposable_database_flag_is_explicit(self):
        self.database = "disposable-cli-test"
        self.uri = f"mongodb://offline.invalid/{self.database}"
        self.db.name = self.database
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = migration_cli([
                "--sqlite-path", str(self.source_path),
                "--mongodb-uri", self.uri,
                "--database", self.database,
                "--allow-disposable-test-database",
                "--acknowledge-quiesced-single-migrator",
                "--migration-id", f"cli_{uuid.uuid4().hex}",
            ])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(stdout.getvalue())["database"], self.database)


if __name__ == "__main__":
    unittest.main()
