"""Explicit, insert-only migration from the legacy SQLite store to MongoDB.

The source is copied through SQLite's online backup API, so committed records
in a WAL are included without modifying the live database. Nothing in this
module runs on import. Existing MongoDB records are never replaced or deleted;
a same-ID/different-hash record aborts the run for operator review.

CLI example (run only when the operator is ready)::

    python -m engine.mongo_migration --sqlite-path data/audit.db \
        --mongodb-uri mongodb://127.0.0.1:27017/ai-audit-llm \
        --database ai-audit-llm --acknowledge-quiesced-single-migrator

The production target is always ``ai-audit-llm``. A different database requires
the explicit disposable-test opt-in described by ``--help``. Migration is not
concurrently safe merely because MongoDB enforces unique indexes: stop writers
and run exactly one migrator before supplying the acknowledgement flag.

Use a new ``--migration-id`` for a deliberately different source snapshot.
Reusing an ID resumes only the exact same snapshot. Regardless of migration
ID, an existing target document with the same ID and a different hash aborts.
"""

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from bson import BSON
from pymongo import ASCENDING, MongoClient
from pymongo.errors import BulkWriteError, ConfigurationError, DuplicateKeyError, PyMongoError

TABLES = (
    "projects", "targets", "runs", "attempts", "findings", "settings", "pins",
    "skills", "tools", "agents", "plans", "audit_log", "custom_tests",
    "agent_runs", "tool_invocations", "workflow_jobs", "frameworks", "controls",
    "discoveries", "remediation_tasks",
)
# These are the tables in the original SQLite schema. Later engine tables are
# migrated whenever present, but an old 13-table source remains valid.
LEGACY_TABLES = frozenset(TABLES[:13])
ACTIVE_RUN_STATUSES = frozenset(("queued", "running", "paused"))
DEFAULT_MONGODB_URI = "mongodb://127.0.0.1:27017/ai-audit-llm"
DEFAULT_DATABASE = "ai-audit-llm"
TEST_DATABASE_OPT_IN_ENV = "AUDIT_MIGRATION_ALLOW_DISPOSABLE_TEST_DATABASE"
TEST_DATABASE_OPT_IN_VALUE = "I_UNDERSTAND_DISPOSABLE_TEST_ONLY"

# Keep these local so importing the migrator never imports the global Store or
# opens a runtime connection. They mirror every unique index in
# Store.ensure_indexes; Node-owned users/llmproviders are deliberately absent.
ENGINE_UNIQUE_INDEXES = (
    ("runs", [("active_slot", ASCENDING)], {
        "name": "ux_runs_active_target", "unique": True,
        "partialFilterExpression": {"active_slot": {"$type": "string"}},
    }),
    ("runs", [("plan_id", ASCENDING)], {
        "name": "ux_runs_plan", "unique": True,
        "partialFilterExpression": {"plan_id": {"$type": "string"}},
    }),
    ("findings", [("target_id", ASCENDING), ("fingerprint", ASCENDING)], {
        "name": "ux_findings_target_fingerprint", "unique": True,
    }),
    ("skills", [("slug", ASCENDING)], {"name": "ux_skills_slug", "unique": True}),
    ("tools", [("slug", ASCENDING)], {"name": "ux_tools_slug", "unique": True}),
    ("agents", [("slug", ASCENDING)], {"name": "ux_agents_slug", "unique": True}),
    ("frameworks", [("slug", ASCENDING), ("version", ASCENDING)], {
        "name": "ux_frameworks_slug_version", "unique": True,
    }),
)
_INTERNAL_FIELDS = frozenset(("_id", "_rev", "active_slot"))


class MigrationError(RuntimeError):
    """Base class for a failed migration; source and target are not cleaned up."""


class MigrationConflict(MigrationError):
    """A checkpoint or existing target document conflicts with the source."""


class MigrationVerificationError(MigrationError):
    """Post-write IDs, counts, BSON, manifests, or hashes did not verify."""


def _bulk_error_summary(exc: BulkWriteError) -> str:
    """Return counts/indexes/codes only; driver details can contain documents."""
    details = exc.details if isinstance(exc.details, dict) else {}
    errors = details.get("writeErrors") or []
    descriptions = [
        f"index={error.get('index', '?')},code={error.get('code', '?')}"
        for error in errors if isinstance(error, dict)
    ]
    concern_errors = details.get("writeConcernErrors") or []
    concern_codes = [
        str(error.get("code", "?")) for error in concern_errors if isinstance(error, dict)
    ]
    summary = f"nInserted={details.get('nInserted', 0)}"
    if descriptions:
        summary += "; " + "; ".join(descriptions)
    if concern_codes:
        summary += "; writeConcernCodes=" + ",".join(concern_codes)
    return summary


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _public_document(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Return the logical engine document, excluding Mongo persistence fields."""
    doc = {k: v for k, v in raw.items() if k not in _INTERNAL_FIELDS}
    if "_id" in raw:
        doc["id"] = raw["_id"]
    return doc


def _canonical_json(value: Any) -> bytes:
    # Python's JSON encoder also gives deterministic representations for the
    # non-finite floats accepted by the legacy json.dumps(default=str) store.
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=True).encode("utf-8")


def canonical_sha256(doc: Dict[str, Any]) -> str:
    """Canonical logical-document SHA256 used by checkpoints and verification."""
    return hashlib.sha256(_canonical_json(_public_document(doc))).hexdigest()


def _manifest_sha256(items: Iterable[Tuple[str, str]]) -> str:
    payload = [[source_id, sha256] for source_id, sha256 in sorted(items)]
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


def backup_sqlite(sqlite_path: os.PathLike, backup_path: os.PathLike) -> None:
    """Make a consistent read-only online backup, including committed WAL data."""
    source_path = Path(sqlite_path).expanduser().resolve()
    if not source_path.is_file():
        raise MigrationError(f"SQLite source does not exist: {source_path}")
    destination = Path(backup_path)
    source: Optional[sqlite3.Connection] = None
    target: Optional[sqlite3.Connection] = None
    try:
        # mode=ro prevents accidental creation or modification of the source.
        source = sqlite3.connect(f"{source_path.as_uri()}?mode=ro", uri=True, timeout=30.0)
        source.execute("PRAGMA query_only=ON")
        target = sqlite3.connect(str(destination))
        source.backup(target)
        integrity = target.execute("PRAGMA integrity_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise MigrationError(f"SQLite backup integrity_check failed: {integrity!r}")
    except sqlite3.Error as exc:
        raise MigrationError(f"SQLite online backup failed for {source_path}: {exc}") from exc
    finally:
        if target is not None:
            target.close()
        if source is not None:
            source.close()


def load_snapshot(backup_path: os.PathLike) -> Dict[str, List[Dict[str, Any]]]:
    """Read and strictly validate every supported table from a backup copy.

    Tables added after the original 13-table schema may be absent. No present
    engine table is skipped, and all original tables remain mandatory.
    """
    connection = sqlite3.connect(str(backup_path))
    documents: Dict[str, List[Dict[str, Any]]] = {}
    try:
        connection.execute("PRAGMA query_only=ON")
        existing_tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        for table in TABLES:
            if table not in LEGACY_TABLES and table not in existing_tables:
                documents[table] = []
                continue
            try:
                rows = connection.execute(f'SELECT id, doc FROM "{table}" ORDER BY id').fetchall()
            except sqlite3.Error as exc:
                raise MigrationError(f"SQLite source is missing readable table {table}: {exc}") from exc
            table_docs: List[Dict[str, Any]] = []
            seen: Set[str] = set()
            for source_id, raw_json in rows:
                if not isinstance(source_id, str) or not source_id:
                    raise MigrationError(f"{table} contains a non-string/empty public ID: {source_id!r}")
                if source_id in seen:
                    raise MigrationError(f"{table}/{source_id} appears more than once")
                seen.add(source_id)
                try:
                    doc = json.loads(raw_json)
                except (TypeError, json.JSONDecodeError) as exc:
                    raise MigrationError(f"{table}/{source_id} has invalid JSON: {exc}") from exc
                if not isinstance(doc, dict) or doc.get("id") != source_id:
                    raise MigrationError(f"{table}/{source_id} JSON must be an object with the identical public id")
                reserved = _INTERNAL_FIELDS.intersection(doc)
                if reserved:
                    raise MigrationError(
                        f"{table}/{source_id} contains reserved persistence fields {sorted(reserved)}; "
                        "manual review is required so no source field is discarded"
                    )
                try:
                    BSON.encode({"_id": source_id, **doc})
                    canonical_sha256(doc)
                except Exception as exc:
                    raise MigrationError(f"{table}/{source_id} is not valid BSON/canonical JSON: {exc}") from exc
                table_docs.append(doc)
            documents[table] = table_docs
    finally:
        connection.close()
    return documents


def _native_document(table: str, doc: Dict[str, Any]) -> Dict[str, Any]:
    raw = dict(doc)
    raw["_id"] = doc["id"]
    # Migrated active runs participate immediately in the unique active-slot
    # guard. This internal field is excluded from logical source hashes.
    if table == "runs" and doc.get("status") in ACTIVE_RUN_STATUSES and doc.get("target_id"):
        raw["active_slot"] = doc["target_id"]
    BSON.encode(raw)
    return raw


def _checkpoint_id(migration_id: str, table: str, source_id: str) -> str:
    digest = hashlib.sha256(f"{migration_id}\0{table}\0{source_id}".encode("utf-8")).hexdigest()
    return f"item_{digest}"


def _expected_manifest(documents: Dict[str, List[Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    return {
        table: {
            "count": len(docs),
            "manifest_sha256": _manifest_sha256((doc["id"], canonical_sha256(doc)) for doc in docs),
        }
        for table, docs in documents.items()
    }


def _test_database_opted_in(allow_test_database: bool = False) -> bool:
    return bool(
        allow_test_database
        or os.getenv(TEST_DATABASE_OPT_IN_ENV, "").strip() == TEST_DATABASE_OPT_IN_VALUE
    )


def _validate_target_database(database_name: Optional[str],
                              allow_test_database: bool = False) -> None:
    """Refuse arbitrary production targets before any migration write."""
    if not database_name or database_name == DEFAULT_DATABASE:
        return
    if not _test_database_opted_in(allow_test_database):
        # Do not echo configuration or driver text into operator-facing errors.
        raise MigrationError(
            f"Refusing a non-production migration target; the production database is {DEFAULT_DATABASE}. "
            "Use a different database only for a disposable test deployment with "
            f"--allow-disposable-test-database or {TEST_DATABASE_OPT_IN_ENV}={TEST_DATABASE_OPT_IN_VALUE}"
        )


def _open_database(mongodb_uri: Optional[str], database: Optional[str], *,
                   allow_test_database: bool = False):
    uri = mongodb_uri if mongodb_uri is not None else os.getenv("MONGODB_URI", DEFAULT_MONGODB_URI)
    # Match Store: an explicit argument overrides MONGODB_DB, which overrides
    # the URI default, with ai-audit-llm as the final fallback.
    requested_database = database or os.getenv("MONGODB_DB", "").strip() or None
    _validate_target_database(requested_database, allow_test_database)
    client: Optional[MongoClient] = None
    try:
        client = MongoClient(
            uri,
            maxPoolSize=int(os.getenv("MONGODB_MAX_POOL_SIZE", "20")),
            serverSelectionTimeoutMS=int(os.getenv("MONGODB_SERVER_SELECTION_TIMEOUT_MS", "5000")),
            connectTimeoutMS=int(os.getenv("MONGODB_CONNECT_TIMEOUT_MS", "5000")),
            socketTimeoutMS=int(os.getenv("MONGODB_SOCKET_TIMEOUT_MS", "30000")),
            waitQueueTimeoutMS=int(os.getenv("MONGODB_WAIT_QUEUE_TIMEOUT_MS", "5000")),
            retryWrites=True,
            w="majority",
            journal=True,
            wTimeoutMS=int(os.getenv("MONGODB_WRITE_TIMEOUT_MS", "10000")),
        )
        if requested_database:
            db = client[requested_database]
        else:
            try:
                db = client.get_default_database()
            except ConfigurationError:
                db = client[DEFAULT_DATABASE]
        # Also validate the effective URI/default selection, not just the flag.
        _validate_target_database(db.name, allow_test_database)
        client.admin.command("ping")
    except MigrationError:
        if client is not None:
            client.close()
        raise
    except (PyMongoError, ValueError, TypeError) as exc:
        if client is not None:
            client.close()
        # Driver errors may repeat the URI, including its username/password.
        raise MigrationError(
            f"MongoDB connection/readiness failed ({type(exc).__name__}); "
            "verify the URI, credentials, network and timeout settings"
        ) from exc
    return client, db


def _prepare_engine_indexes(db) -> None:
    """Establish Store's unique guards before any engine document is written.

    MongoDB builds a unique index only when existing records satisfy it. Thus a
    pre-existing collision fails here, before migration writes, without dropping
    an index or deleting/replacing either conflicting document.
    """
    for table, keys, options in ENGINE_UNIQUE_INDEXES:
        try:
            db[table].create_index(keys, **options)
        except DuplicateKeyError as exc:
            raise MigrationConflict(
                f"Unique index readiness failed for {table}/{options['name']} before engine writes "
                "(DuplicateKeyError); existing duplicates were preserved and driver details were suppressed"
            ) from exc
        except PyMongoError as exc:
            raise MigrationError(
                f"Application unique index readiness failed for {table}/{options['name']} "
                f"before engine writes ({type(exc).__name__}); no records were deleted and "
                "driver details were suppressed"
            ) from exc


def _prepare_checkpoints(db) -> None:
    db.migration_items.create_index(
        [("migration_id", ASCENDING), ("table", ASCENDING)],
        name="ix_migration_items_run_table",
    )
    db.migration_runs.create_index(
        [("status", ASCENDING), ("updated_at", ASCENDING)],
        name="ix_migration_runs_status_updated",
    )
    db.migration_attempts.create_index(
        [("migration_id", ASCENDING), ("attempt", ASCENDING)],
        name="ux_migration_attempts_run_attempt", unique=True,
    )


def _mark_run(db, migration_id: str, status: str, error: str = "",
              attempt_id: Optional[str] = None) -> None:
    now = _now()
    db.migration_runs.update_one(
        {"_id": migration_id},
        {"$set": {
            "status": status, "error": error[-8000:], "updated_at": now,
            "current_attempt_status": status,
        }},
    )
    if attempt_id:
        db.migration_attempts.update_one(
            {"_id": attempt_id},
            {"$set": {
                "status": status, "error": error[-8000:],
                "ended_at": now, "updated_at": now,
            }},
        )


def _record_item(db, migration_id: str, table: str, doc: Dict[str, Any],
                 sha256: str, status: str) -> None:
    now = _now()
    db.migration_items.update_one(
        {"_id": _checkpoint_id(migration_id, table, doc["id"])},
        {
            "$set": {
                "migration_id": migration_id,
                "table": table,
                "source_id": doc["id"],
                "sha256": sha256,
                "status": status,
                "updated_at": now,
                "verified_at": now,
            },
            "$setOnInsert": {"created_at": now},
        },
        upsert=True,
    )


def _start_attempt(db, migration_id: str, existing_run: Optional[Dict[str, Any]]):
    """Start durable per-attempt provenance and retain earlier cumulative work."""
    previous = existing_run or {}
    attempt = int(previous.get("attempt_count", 0)) + 1
    attempt_id = f"{migration_id}:attempt_{attempt}"
    # Runs written by older migrator versions only have their last attempt's
    # counters; use those as the best available cumulative baseline once.
    cumulative_inserted = int(previous.get("cumulative_inserted", previous.get("inserted", 0)))
    cumulative_skipped = int(previous.get("cumulative_skipped", previous.get("skipped", 0)))
    now = _now()
    # A hard process kill cannot run _mark_run(). Under the mandatory quiesced,
    # single-migrator contract, any earlier still-running attempt is therefore
    # stale when a later resume starts; retain it as interrupted provenance
    # instead of leaving multiple attempts apparently active forever.
    db.migration_attempts.update_many(
        {"migration_id": migration_id, "status": "running"},
        {"$set": {
            "status": "interrupted",
            "error": "Attempt did not complete before a subsequent single-migrator resume.",
            "ended_at": now,
            "updated_at": now,
        }},
    )
    db.migration_runs.update_one(
        {"_id": migration_id},
        {"$set": {
            "attempt_count": attempt,
            "current_attempt_id": attempt_id,
            "current_attempt_status": "running",
            "status": "running",
            "error": "",
            "attempt_started_at": now,
            "attempt_inserted": 0,
            "attempt_skipped": 0,
            # Legacy top-level fields now always mean this attempt only.
            "inserted": 0,
            "skipped": 0,
            "cumulative_inserted": cumulative_inserted,
            "cumulative_skipped": cumulative_skipped,
            "updated_at": now,
        }},
    )
    db.migration_attempts.insert_one({
        "_id": attempt_id,
        "migration_id": migration_id,
        "attempt": attempt,
        "status": "running",
        "error": "",
        "inserted": 0,
        "skipped": 0,
        "started_at": now,
        "updated_at": now,
    })
    return attempt, attempt_id, cumulative_inserted, cumulative_skipped


def _record_progress(db, migration_id: str, attempt_id: str,
                     inserted: int = 0, skipped: int = 0) -> None:
    """Persist attempt and cumulative counters after each skip/inserted batch."""
    if not inserted and not skipped:
        return
    now = _now()
    db.migration_runs.update_one(
        {"_id": migration_id},
        {
            "$inc": {
                "inserted": inserted,
                "skipped": skipped,
                "attempt_inserted": inserted,
                "attempt_skipped": skipped,
                "cumulative_inserted": inserted,
                "cumulative_skipped": skipped,
            },
            "$set": {"updated_at": now},
        },
    )
    db.migration_attempts.update_one(
        {"_id": attempt_id},
        {
            "$inc": {"inserted": inserted, "skipped": skipped},
            "$set": {"updated_at": now},
        },
    )


def _preflight(db, migration_id: str, documents: Dict[str, List[Dict[str, Any]]]):
    """Detect every knowable conflict before inserting any engine document."""
    hashes: Dict[Tuple[str, str], str] = {}
    already_present: Set[Tuple[str, str]] = set()
    seen_active: Dict[str, str] = {}
    seen_slugs: Dict[Tuple[str, bytes], str] = {}
    seen_findings: Dict[bytes, str] = {}
    seen_plans: Dict[str, str] = {}
    seen_frameworks: Dict[bytes, str] = {}

    for table in TABLES:
        for doc in documents[table]:
            source_id = doc["id"]
            key = (table, source_id)
            digest = canonical_sha256(doc)
            hashes[key] = digest
            # Validate the final native representation, including active_slot.
            try:
                _native_document(table, doc)
            except Exception as exc:
                raise MigrationError(f"{table}/{source_id} failed final BSON validation: {exc}") from exc

            item = db.migration_items.find_one({"_id": _checkpoint_id(migration_id, table, source_id)})
            if item and item.get("sha256") != digest:
                raise MigrationConflict(
                    f"Checkpoint conflict at {table}/{source_id}: same migration ID + different hash. "
                    "Use the original snapshot to resume, or a new migration ID for a new snapshot."
                )
            target = db[table].find_one({"_id": source_id})
            if target is not None:
                if target.get("id") != source_id:
                    raise MigrationConflict(
                        f"Target conflict at {table}/{source_id}: native _id and embedded public id differ; "
                        "manual review is required and no record was replaced"
                    )
                target_hash = canonical_sha256(target)
                if target_hash != digest:
                    raise MigrationConflict(
                        f"Target conflict at {table}/{source_id}: same public ID + different SHA256 "
                        f"(source={digest}, target={target_hash}). No record was replaced; resolve it explicitly."
                    )
                already_present.add(key)

            if table in ("skills", "tools", "agents"):
                # The store's unique slug indexes also index missing/null values.
                slug = doc.get("slug")
                slug_key = (table, _canonical_json(slug))
                other_source = seen_slugs.get(slug_key)
                if other_source and other_source != source_id:
                    raise MigrationConflict(f"Duplicate source slug {slug!r} in {table}: {other_source}, {source_id}")
                seen_slugs[slug_key] = source_id
                other = db[table].find_one({"slug": slug, "_id": {"$ne": source_id}}, {"_id": 1})
                if other:
                    raise MigrationConflict(
                        f"Target slug conflict in {table}: {slug!r} belongs to {other['_id']}, not {source_id}"
                    )

            if table == "findings":
                # This compound unique index is not partial: missing/null values
                # can conflict just like ordinary strings.
                target_id = doc.get("target_id")
                fingerprint = doc.get("fingerprint")
                fp_key = _canonical_json([target_id, fingerprint])
                other_source = seen_findings.get(fp_key)
                if other_source and other_source != source_id:
                    raise MigrationConflict(f"Duplicate source finding fingerprint for {other_source} and {source_id}")
                seen_findings[fp_key] = source_id
                other = db.findings.find_one({
                    "target_id": target_id, "fingerprint": fingerprint,
                    "_id": {"$ne": source_id},
                }, {"_id": 1})
                if other:
                    raise MigrationConflict(
                        f"Target finding fingerprint conflict: {source_id} and {other['_id']}"
                    )

            if table == "runs" and isinstance(doc.get("plan_id"), str):
                # ux_runs_plan is partial on string plan_id, including "".
                plan_id = doc["plan_id"]
                other_source = seen_plans.get(plan_id)
                if other_source and other_source != source_id:
                    raise MigrationConflict(
                        f"Duplicate source plan_id {plan_id!r}: {other_source}, {source_id}"
                    )
                seen_plans[plan_id] = source_id
                other = db.runs.find_one({"plan_id": plan_id, "_id": {"$ne": source_id}}, {"_id": 1})
                if other:
                    raise MigrationConflict(
                        f"Target run plan conflict: {source_id} and {other['_id']} share plan_id {plan_id!r}"
                    )

            if table == "frameworks":
                # Match ux_frameworks_slug_version, including missing/nulls.
                slug = doc.get("slug")
                version = doc.get("version")
                framework_key = _canonical_json([slug, version])
                other_source = seen_frameworks.get(framework_key)
                if other_source and other_source != source_id:
                    raise MigrationConflict(
                        f"Duplicate source framework slug/version for {other_source} and {source_id}"
                    )
                seen_frameworks[framework_key] = source_id
                other = db.frameworks.find_one({
                    "slug": slug, "version": version, "_id": {"$ne": source_id},
                }, {"_id": 1})
                if other:
                    raise MigrationConflict(
                        f"Target framework slug/version conflict: {source_id} and {other['_id']}"
                    )

            if table == "runs" and doc.get("status") in ACTIVE_RUN_STATUSES and doc.get("target_id"):
                target_id = str(doc["target_id"])
                other_source = seen_active.get(target_id)
                if other_source and other_source != source_id:
                    raise MigrationConflict(
                        f"Multiple active source runs for target {target_id}: {other_source}, {source_id}. "
                        "All history is preserved; resolve active states before migration."
                    )
                seen_active[target_id] = source_id
                other = db.runs.find_one({
                    "target_id": doc["target_id"], "status": {"$in": sorted(ACTIVE_RUN_STATUSES)},
                    "_id": {"$ne": source_id},
                }, {"_id": 1})
                if other:
                    raise MigrationConflict(
                        f"Active-run conflict for target {target_id}: source {source_id}, target {other['_id']}"
                    )
    return hashes, already_present


def verify_migration(db, migration_id: str) -> Dict[str, Any]:
    """Verify exact migrated IDs/counts/hashes against durable checkpoints.

    Extra pre-existing target records are reported but never deleted. For every
    source ID, Mongo's unique _id plus the explicit $in count proves exactly one
    matching target document exists.
    """
    run = db.migration_runs.find_one({"_id": migration_id})
    if not run:
        raise MigrationVerificationError(f"Migration run not found: {migration_id}")
    expected = run.get("tables") or {}
    items = list(db.migration_items.find({"migration_id": migration_id}))
    by_table: Dict[str, List[Dict[str, Any]]] = {table: [] for table in TABLES}
    for item in items:
        table = item.get("table")
        if table in by_table:
            by_table[table].append(item)

    table_reports: Dict[str, Dict[str, Any]] = {}
    total_verified = 0
    for table in TABLES:
        table_items = by_table[table]
        expected_table = expected.get(table) or {}
        expected_count = int(expected_table.get("count", -1))
        if len(table_items) != expected_count:
            raise MigrationVerificationError(
                f"{table}: checkpoint count {len(table_items)} != source count {expected_count}; resume is required"
            )
        pairs = [(item["source_id"], item["sha256"]) for item in table_items]
        manifest = _manifest_sha256(pairs)
        if manifest != expected_table.get("manifest_sha256"):
            raise MigrationVerificationError(f"{table}: checkpoint manifest differs from source manifest")
        ids = [source_id for source_id, _ in pairs]
        matched_count = db[table].count_documents({"_id": {"$in": ids}}) if ids else 0
        if matched_count != expected_count:
            raise MigrationVerificationError(
                f"{table}: exact target ID count {matched_count} != source count {expected_count}"
            )
        for source_id, digest in pairs:
            raw = db[table].find_one({"_id": source_id})
            if raw is None:
                raise MigrationVerificationError(f"{table}/{source_id}: target document disappeared")
            try:
                BSON.encode(raw)
            except Exception as exc:
                raise MigrationVerificationError(f"{table}/{source_id}: invalid target BSON: {exc}") from exc
            if raw.get("id") != source_id:
                raise MigrationVerificationError(f"{table}/{source_id}: native _id and public id differ")
            actual = canonical_sha256(raw)
            if actual != digest:
                raise MigrationVerificationError(
                    f"{table}/{source_id}: target SHA256 {actual} != source SHA256 {digest}"
                )
        total_verified += expected_count
        table_reports[table] = {
            "source_count": expected_count,
            "verified_count": expected_count,
            "matched_target_id_count": matched_count,
            "target_total_count": db[table].count_documents({}),
            "manifest_sha256": manifest,
        }
    return {
        "migration_id": migration_id,
        "database": db.name,
        "status": "verified",
        "verified_documents": total_verified,
        "tables": table_reports,
    }


def migrate_sqlite(sqlite_path: os.PathLike, mongodb_uri: Optional[str] = None,
                   database: Optional[str] = None, *, migration_id: Optional[str] = None,
                   batch_size: int = 500, allow_test_database: bool = False,
                   acknowledge_quiesced_single_migrator: bool = False) -> Dict[str, Any]:
    """Migrate one consistent SQLite snapshot with resumable insert-only batches.

    ``inserted``/``skipped`` are per-attempt counters. Their cumulative forms
    sum work observed over all attempts; a repeatedly resumed document can thus
    contribute a skip to more than one attempt. Each attempt is also retained in
    ``migration_attempts``. There is no cross-collection transaction, so a hard
    process failure between MongoDB operations can require the normal resume and
    verification path to reconcile target state.
    """
    if int(batch_size) <= 0:
        raise ValueError("batch_size must be positive")
    if not acknowledge_quiesced_single_migrator:
        raise MigrationError(
            "Refusing migration without an explicit quiescence acknowledgement. Stop every SQLite "
            "and MongoDB application writer, ensure exactly one migrator is running, then pass "
            "--acknowledge-quiesced-single-migrator. Unique indexes do not make concurrent migration safe."
        )
    batch_size = int(batch_size)
    source_path = Path(sqlite_path).expanduser().resolve()
    with tempfile.TemporaryDirectory(prefix="audit-sqlite-online-backup-") as temporary:
        backup_path = Path(temporary) / "audit-snapshot.db"
        backup_sqlite(source_path, backup_path)
        documents = load_snapshot(backup_path)

    expected = _expected_manifest(documents)
    snapshot_sha256 = _manifest_sha256(
        (table, table_manifest["manifest_sha256"]) for table, table_manifest in expected.items()
    )
    client, db = _open_database(
        mongodb_uri, database, allow_test_database=allow_test_database,
    )
    run_id = migration_id or "sqlite_" + hashlib.sha256(
        f"{source_path}\0{db.name}".encode("utf-8")
    ).hexdigest()[:24]
    run_exists = False
    attempt_id: Optional[str] = None
    inserted = 0
    skipped = 0
    try:
        # Keep this check here as well as in _open_database so test doubles and
        # alternate clients cannot bypass the effective-target safeguard.
        _validate_target_database(db.name, allow_test_database)
        _prepare_engine_indexes(db)
        _prepare_checkpoints(db)
        existing_run = db.migration_runs.find_one({"_id": run_id})
        resumed = existing_run is not None
        if existing_run:
            run_exists = True
            if existing_run.get("snapshot_sha256") != snapshot_sha256 or existing_run.get("tables") != expected:
                raise MigrationConflict(
                    f"Migration {run_id} belongs to a different source snapshot. "
                    "Resume with the original snapshot or choose a new --migration-id."
                )
        else:
            now = _now()
            db.migration_runs.insert_one({
                "_id": run_id,
                "source_path": str(source_path),
                "target_database": db.name,
                "snapshot_sha256": snapshot_sha256,
                "tables": expected,
                "status": "running",
                "error": "",
                "attempt_count": 0,
                "inserted": 0,
                "skipped": 0,
                "attempt_inserted": 0,
                "attempt_skipped": 0,
                "cumulative_inserted": 0,
                "cumulative_skipped": 0,
                "created_at": now,
                "updated_at": now,
            })
            run_exists = True
        attempt, attempt_id, cumulative_inserted, cumulative_skipped = _start_attempt(
            db, run_id, existing_run,
        )
        hashes, already_present = _preflight(db, run_id, documents)

        for table in TABLES:
            batch: List[Dict[str, Any]] = []
            for doc in documents[table]:
                key = (table, doc["id"])
                if key in already_present:
                    _record_item(db, run_id, table, doc, hashes[key], "skipped_same_id_hash")
                    skipped += 1
                    _record_progress(db, run_id, attempt_id, skipped=1)
                    continue
                batch.append(doc)
                if len(batch) >= batch_size:
                    native = [_native_document(table, item) for item in batch]
                    db[table].insert_many(native, ordered=True)
                    inserted += len(batch)
                    # Record physical insert progress before item checkpoints;
                    # an interrupted checkpoint must not erase earlier work.
                    _record_progress(db, run_id, attempt_id, inserted=len(batch))
                    for item in batch:
                        _record_item(db, run_id, table, item, hashes[(table, item["id"])], "inserted")
                    batch = []
            if batch:
                native = [_native_document(table, item) for item in batch]
                db[table].insert_many(native, ordered=True)
                inserted += len(batch)
                _record_progress(db, run_id, attempt_id, inserted=len(batch))
                for item in batch:
                    _record_item(db, run_id, table, item, hashes[(table, item["id"])], "inserted")

        verification = verify_migration(db, run_id)
        now = _now()
        db.migration_runs.update_one(
            {"_id": run_id},
            {"$set": {
                "status": "completed", "error": "", "inserted": inserted, "skipped": skipped,
                "attempt_inserted": inserted, "attempt_skipped": skipped,
                "current_attempt_status": "completed",
                "verified_documents": verification["verified_documents"],
                "completed_at": now, "updated_at": now,
            }},
        )
        db.migration_attempts.update_one(
            {"_id": attempt_id},
            {"$set": {
                "status": "completed", "error": "",
                "inserted": inserted, "skipped": skipped,
                "verified_documents": verification["verified_documents"],
                "completed_at": now, "ended_at": now, "updated_at": now,
            }},
        )
        current_run = db.migration_runs.find_one({"_id": run_id}) or {}
        cumulative_inserted = int(current_run.get(
            "cumulative_inserted", cumulative_inserted + inserted,
        ))
        cumulative_skipped = int(current_run.get(
            "cumulative_skipped", cumulative_skipped + skipped,
        ))
        return {
            "migration_id": run_id,
            "database": db.name,
            "source_path": str(source_path),
            "snapshot_sha256": snapshot_sha256,
            "status": "completed",
            "resumed": resumed,
            "attempt": attempt,
            "attempt_count": attempt,
            "inserted": inserted,
            "skipped": skipped,
            "attempt_inserted": inserted,
            "attempt_skipped": skipped,
            "cumulative_inserted": cumulative_inserted,
            "cumulative_skipped": cumulative_skipped,
            "verified_documents": verification["verified_documents"],
            "tables": verification["tables"],
        }
    except BulkWriteError as exc:
        error = (
            "Insert-only MongoDB batch failed; no existing record was replaced: "
            + _bulk_error_summary(exc)
        )
        # Ordered batches may have committed a prefix. Preserve that reported
        # physical work before marking the conflict; a resume will skip and
        # verify those IDs rather than inserting them again.
        details = exc.details if isinstance(exc.details, dict) else {}
        try:
            partial_inserted = max(0, int(details.get("nInserted", 0)))
        except (TypeError, ValueError):
            partial_inserted = 0
        if partial_inserted and run_exists and attempt_id:
            inserted += partial_inserted
            _record_progress(db, run_id, attempt_id, inserted=partial_inserted)
        if run_exists:
            _mark_run(db, run_id, "conflict", error, attempt_id)
        raise MigrationConflict(error) from exc
    except MigrationConflict as exc:
        if run_exists:
            _mark_run(db, run_id, "conflict", str(exc), attempt_id)
        raise
    except Exception as exc:
        # Other driver errors can contain URIs or server echoes of documents.
        error_text = (
            f"{type(exc).__name__} (driver details suppressed)"
            if isinstance(exc, PyMongoError) and not isinstance(exc, MigrationError)
            else str(exc)
        )
        if run_exists:
            _mark_run(db, run_id, "aborted", error_text, attempt_id)
        if isinstance(exc, MigrationError):
            raise
        raise MigrationError(
            f"Migration aborted without deleting source or target records: {error_text}"
        ) from exc
    finally:
        client.close()


# Short import-friendly alias; neither name triggers work on import.
migrate = migrate_sqlite


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sqlite-path", default=os.getenv(
        "AUDIT_SQLITE_PATH", str(Path(__file__).resolve().parent.parent / "data" / "audit.db")))
    parser.add_argument("--mongodb-uri", default=os.getenv("MONGODB_URI", DEFAULT_MONGODB_URI))
    parser.add_argument("--database", default=(os.getenv("MONGODB_DB") or "").strip() or None,
                        help=f"Target DB; production permits only {DEFAULT_DATABASE}")
    parser.add_argument(
        "--allow-disposable-test-database", action="store_true",
        help="TEST ONLY: permit a non-ai-audit-llm target on a disposable deployment",
    )
    parser.add_argument(
        "--acknowledge-quiesced-single-migrator", action="store_true",
        help="Confirm all application writers are stopped and exactly one migrator is running",
    )
    parser.add_argument("--migration-id", default=None,
                        help="Resume ID for the exact same snapshot; defaults to source path + target DB")
    parser.add_argument("--batch-size", type=int, default=500)
    args = parser.parse_args(argv)
    try:
        report = migrate_sqlite(
            args.sqlite_path, args.mongodb_uri, args.database,
            migration_id=args.migration_id, batch_size=args.batch_size,
            allow_test_database=args.allow_disposable_test_database,
            acknowledge_quiesced_single_migrator=args.acknowledge_quiesced_single_migrator,
        )
    except MigrationError as exc:
        print(f"MIGRATION FAILED SAFELY: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
