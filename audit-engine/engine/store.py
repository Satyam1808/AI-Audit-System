"""MongoDB document store.

MongoDB is the engine's system of record. Public string IDs are stored in
``_id``; revisions and the active-run slot are persistence implementation
details and are removed from returned documents. There is deliberately no
SQLite fallback (SQLite is supported only by the explicit migration tool).
"""

import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from pymongo import ASCENDING, DESCENDING, IndexModel, MongoClient
from pymongo.errors import ConfigurationError, DuplicateKeyError, PyMongoError

from . import config

TABLES = (
    "projects", "targets", "runs", "attempts", "findings", "settings", "pins",
    "skills", "tools", "agents", "plans", "audit_log", "custom_tests",
    "agent_runs", "tool_invocations", "workflow_jobs", "frameworks", "controls",
    "discoveries", "remediation_tasks",
    "langgraph_checkpoints", "langgraph_checkpoint_writes",
    "encryption_keys", "intake_artifacts", "kb_documents",
)
INDEXED = (
    "project_id", "target_id", "run_id", "organization_id", "plan_id",
    "framework_id", "finding_id", "agent_run_id", "status", "slug",
)
# Query allowlists are collection-specific. A field being indexed somewhere in
# the schema must not make it a valid filter on every other collection.
FILTERABLE = {
    "projects": frozenset(("id", "organization_id")),
    "targets": frozenset(("id", "project_id", "organization_id")),
    "runs": frozenset(("id", "project_id", "target_id", "organization_id", "plan_id", "status")),
    "attempts": frozenset(("id", "project_id", "target_id", "run_id", "organization_id")),
    "findings": frozenset(("id", "project_id", "target_id", "run_id", "organization_id", "status")),
    "settings": frozenset(("id", "organization_id")),
    "pins": frozenset(("id", "project_id", "target_id", "run_id", "organization_id")),
    "skills": frozenset(("id", "organization_id", "slug", "status")),
    "tools": frozenset(("id", "organization_id", "slug", "status")),
    "agents": frozenset(("id", "organization_id", "slug", "status")),
    "plans": frozenset(("id", "project_id", "target_id", "run_id", "organization_id", "status")),
    "audit_log": frozenset(("id", "project_id", "run_id", "organization_id")),
    "custom_tests": frozenset(("id", "project_id", "organization_id", "status")),
    "agent_runs": frozenset(("id", "project_id", "target_id", "organization_id", "status")),
    "tool_invocations": frozenset(("id", "run_id", "agent_run_id", "organization_id", "status")),
    "workflow_jobs": frozenset(("id", "run_id", "organization_id", "status")),
    "frameworks": frozenset(("id", "organization_id", "framework_id", "slug", "status")),
    "controls": frozenset(("id", "organization_id", "framework_id", "status")),
    "discoveries": frozenset(("id", "project_id", "target_id", "run_id", "plan_id", "organization_id", "status")),
    "remediation_tasks": frozenset(("id", "project_id", "target_id", "run_id", "finding_id", "organization_id", "status")),
    "langgraph_checkpoints": frozenset(("id", "organization_id", "project_id", "run_id", "thread_id")),
    "langgraph_checkpoint_writes": frozenset(("id", "organization_id", "thread_id")),
    "encryption_keys": frozenset(("id", "organization_id", "project_id", "status")),
    "intake_artifacts": frozenset(("id", "organization_id", "project_id", "target_id", "kind")),
    "kb_documents": frozenset(("id", "organization_id", "project_id", "collection", "status")),
}
ACTIVE_RUN_STATUSES = frozenset(("queued", "running", "paused"))
TERMINAL_RUN_STATUSES = frozenset(("completed", "incomplete", "completed_with_gaps", "failed", "cancelled", "interrupted"))
_TABLE_RE = re.compile(r"^[a-z_]+$")
_ORDER_RE = re.compile(r"^[a-z_]+ (ASC|DESC)$", re.IGNORECASE)
_INTERNAL_FIELDS = frozenset(("_id", "_rev", "active_slot"))


class StoreError(RuntimeError):
    """Base class for store failures which must not look like empty data."""


class StoreUnavailable(StoreError):
    """MongoDB is unavailable, unconfigured, or this store has been closed."""


class StoreReadinessError(StoreError):
    """MongoDB is reachable but its required indexes cannot be prepared."""


class StoreConcurrencyError(StoreError):
    """An optimistic update kept conflicting after the bounded retry loop."""


def _validate_table(table: str) -> None:
    if not isinstance(table, str) or not _TABLE_RE.fullmatch(table) or table not in TABLES:
        raise ValueError(f"invalid table name: {table!r}")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4().hex[:12]}"


class Store:
    """Thread-safe MongoDB store using one pooled client per instance.

    ``path`` remains as the first argument for source compatibility with the
    old constructor. It is never opened; use ``mongodb_uri`` and ``database``
    to select an explicit MongoDB deployment/database (especially in tests).
    """

    def __init__(self, path=config.DB_PATH, mongodb_uri: Optional[str] = None,
                 database: Optional[str] = None):
        del path
        self._closed = False
        self._client = None
        self._uri = config.MONGODB_URI if mongodb_uri is None else mongodb_uri
        self._requested_database = database or config.MONGODB_DB
        try:
            # A single MongoClient owns the connection pool. Majority,
            # journaled writes and finite waits are mandatory for every store.
            self._client = MongoClient(
                self._uri,
                maxPoolSize=config.MONGODB_MAX_POOL_SIZE,
                serverSelectionTimeoutMS=config.MONGODB_SERVER_SELECTION_TIMEOUT_MS,
                connectTimeoutMS=config.MONGODB_CONNECT_TIMEOUT_MS,
                socketTimeoutMS=config.MONGODB_SOCKET_TIMEOUT_MS,
                waitQueueTimeoutMS=config.MONGODB_WAIT_QUEUE_TIMEOUT_MS,
                retryWrites=True,
                w="majority",
                journal=True,
                wTimeoutMS=config.MONGODB_WRITE_TIMEOUT_MS,
            )
            if self._requested_database:
                self._db = self._client[self._requested_database]
            else:
                try:
                    self._db = self._client.get_default_database()
                except ConfigurationError:
                    self._db = self._client[config.MONGODB_DEFAULT_DB]
            self.database_name = self._db.name
            self._client.admin.command("ping")
        except (PyMongoError, ValueError, TypeError) as exc:
            if self._client is not None:
                self._client.close()
            self._closed = True
            raise StoreUnavailable(f"MongoDB startup ping failed for database {database or config.MONGODB_DB or '<uri default>'}: {exc}") from exc
        try:
            self.ensure_indexes()
        except PyMongoError as exc:
            self._client.close()
            self._closed = True
            raise StoreReadinessError(
                f"MongoDB index preparation failed for database {self.database_name}: {exc}. "
                "Existing records were not dropped or modified."
            ) from exc

    # --------------------------------------------------------------- internals
    def _collection(self, table: str):
        if self._closed:
            raise StoreUnavailable("MongoDB store is closed; refusing to treat it as empty")
        return self._db[table]

    @staticmethod
    def _public(raw: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if raw is None:
            return None
        doc = {k: v for k, v in raw.items() if k not in _INTERNAL_FIELDS}
        doc["id"] = raw["_id"]
        return doc

    @staticmethod
    def _clean(doc: Dict[str, Any]) -> Dict[str, Any]:
        clean = {k: v for k, v in dict(doc).items() if k not in _INTERNAL_FIELDS}
        clean.setdefault("id", new_id())
        if not isinstance(clean["id"], str) or not clean["id"]:
            raise ValueError("document id must be a non-empty string")
        return clean

    @staticmethod
    def _mongo_doc(table: str, doc: Dict[str, Any], revision: int) -> Dict[str, Any]:
        raw = dict(doc)
        raw["_id"] = raw["id"]
        raw["_rev"] = revision
        if table == "runs":
            if raw.get("status") in ACTIVE_RUN_STATUSES and raw.get("target_id"):
                raw["active_slot"] = raw["target_id"]
            else:
                raw.pop("active_slot", None)
        return raw

    @staticmethod
    def _revision_filter(raw: Dict[str, Any]) -> Dict[str, Any]:
        query: Dict[str, Any] = {"_id": raw["_id"]}
        if "_rev" in raw:
            query["_rev"] = raw["_rev"]
        else:
            # Documents loaded by the insert-only migration predate revisions.
            query["_rev"] = {"$exists": False}
        return query

    @staticmethod
    def _next_revision(raw: Dict[str, Any]) -> int:
        try:
            return int(raw.get("_rev") or 0) + 1
        except (TypeError, ValueError):
            return 1

    # ------------------------------------------------------------------ indexes
    def ensure_indexes(self) -> None:
        """Create all required indexes without deleting conflicting records."""
        specs: Dict[str, List[IndexModel]] = {
            "projects": [IndexModel([("created_at", DESCENDING)], name="ix_projects_created")],
            "targets": [
                IndexModel([("created_at", DESCENDING)], name="ix_targets_created"),
                IndexModel([("project_id", ASCENDING), ("created_at", DESCENDING)], name="ix_targets_project_created"),
            ],
            "runs": [
                IndexModel([("created_at", DESCENDING)], name="ix_runs_created"),
                IndexModel([("project_id", ASCENDING), ("created_at", DESCENDING)], name="ix_runs_project_created"),
                IndexModel([("target_id", ASCENDING), ("created_at", DESCENDING)], name="ix_runs_target_created"),
                IndexModel(
                    [("active_slot", ASCENDING)], name="ux_runs_active_target", unique=True,
                    partialFilterExpression={"active_slot": {"$type": "string"}},
                ),
                IndexModel(
                    [("plan_id", ASCENDING)], name="ux_runs_plan", unique=True,
                    partialFilterExpression={"plan_id": {"$type": "string"}},
                ),
                IndexModel([("plan_id", ASCENDING)], name="ix_runs_plan"),
                IndexModel([("organization_id", ASCENDING), ("created_at", DESCENDING)], name="ix_runs_org_created"),
            ],
            "attempts": [
                IndexModel([("created_at", DESCENDING)], name="ix_attempts_created"),
                IndexModel([("run_id", ASCENDING), ("created_at", DESCENDING)], name="ix_attempts_run_created"),
                IndexModel([("project_id", ASCENDING), ("created_at", DESCENDING)], name="ix_attempts_project_created"),
                IndexModel([("target_id", ASCENDING), ("created_at", DESCENDING)], name="ix_attempts_target_created"),
            ],
            "findings": [
                IndexModel([("created_at", DESCENDING)], name="ix_findings_created"),
                IndexModel([("project_id", ASCENDING), ("created_at", DESCENDING)], name="ix_findings_project_created"),
                IndexModel([("target_id", ASCENDING), ("created_at", DESCENDING)], name="ix_findings_target_created"),
                IndexModel([("target_id", ASCENDING), ("fingerprint", ASCENDING)],
                           name="ux_findings_target_fingerprint", unique=True),
            ],
            "settings": [IndexModel([("created_at", DESCENDING)], name="ix_settings_created")],
            "pins": [
                IndexModel([("created_at", DESCENDING)], name="ix_pins_created"),
                IndexModel([("project_id", ASCENDING)], name="ix_pins_project"),
                IndexModel([("target_id", ASCENDING)], name="ix_pins_target"),
                IndexModel([("run_id", ASCENDING)], name="ix_pins_run"),
            ],
            "plans": [
                IndexModel([("created_at", DESCENDING)], name="ix_plans_created"),
                IndexModel([("project_id", ASCENDING), ("created_at", DESCENDING)], name="ix_plans_project_created"),
                IndexModel([("target_id", ASCENDING), ("created_at", DESCENDING)], name="ix_plans_target_created"),
                IndexModel([("run_id", ASCENDING)], name="ix_plans_run"),
            ],
            "audit_log": [
                IndexModel([("created_at", DESCENDING)], name="ix_audit_created"),
                IndexModel([("at", DESCENDING)], name="ix_audit_at"),
                IndexModel([("project_id", ASCENDING), ("created_at", DESCENDING)], name="ix_audit_project_created"),
                IndexModel([("run_id", ASCENDING), ("created_at", DESCENDING)], name="ix_audit_run_created"),
            ],
            "custom_tests": [IndexModel([("created_at", DESCENDING)], name="ix_custom_tests_created")],
            "agent_runs": [
                IndexModel([("created_at", DESCENDING)], name="ix_agent_runs_created"),
                IndexModel([("project_id", ASCENDING), ("created_at", DESCENDING)], name="ix_agent_runs_project"),
                IndexModel([("organization_id", ASCENDING), ("created_at", DESCENDING)], name="ix_agent_runs_org"),
                IndexModel(
                    [("idempotency_slot", ASCENDING)], name="ux_agent_runs_idempotency", unique=True,
                    partialFilterExpression={"idempotency_slot": {"$type": "string"}},
                ),
            ],
            "tool_invocations": [
                IndexModel([("created_at", DESCENDING)], name="ix_tool_invocations_created"),
                IndexModel([("run_id", ASCENDING), ("created_at", DESCENDING)], name="ix_tool_invocations_run"),
                IndexModel([("organization_id", ASCENDING), ("created_at", DESCENDING)], name="ix_tool_invocations_org"),
                IndexModel(
                    [("idempotency_slot", ASCENDING)], name="ux_tool_invocations_idempotency", unique=True,
                    partialFilterExpression={"idempotency_slot": {"$type": "string"}},
                ),
            ],
            "workflow_jobs": [
                IndexModel([("created_at", DESCENDING)], name="ix_workflow_jobs_created"),
                IndexModel([("run_id", ASCENDING), ("created_at", DESCENDING)], name="ix_workflow_jobs_run"),
            ],
            "frameworks": [
                IndexModel([("created_at", DESCENDING)], name="ix_frameworks_created"),
                IndexModel([("slug", ASCENDING), ("version", ASCENDING)], name="ux_frameworks_slug_version", unique=True),
            ],
            "controls": [
                IndexModel([("created_at", DESCENDING)], name="ix_controls_created"),
                IndexModel([("framework_id", ASCENDING)], name="ix_controls_framework"),
            ],
            "discoveries": [
                IndexModel([("created_at", DESCENDING)], name="ix_discoveries_created"),
                IndexModel([("target_id", ASCENDING), ("created_at", DESCENDING)], name="ix_discoveries_target"),
            ],
            "remediation_tasks": [
                IndexModel([("created_at", DESCENDING)], name="ix_remediation_tasks_created"),
                IndexModel([("project_id", ASCENDING), ("created_at", DESCENDING)], name="ix_remediation_tasks_project"),
            ],
            "langgraph_checkpoints": [
                IndexModel([("created_at", DESCENDING)], name="ix_lg_cp_created"),
                IndexModel([("thread_id", ASCENDING), ("created_at", DESCENDING)], name="ix_lg_cp_thread"),
            ],
            "langgraph_checkpoint_writes": [
                IndexModel([("created_at", DESCENDING)], name="ix_lg_writes_created"),
                IndexModel([("thread_id", ASCENDING), ("created_at", DESCENDING)], name="ix_lg_writes_thread"),
            ],
            "encryption_keys": [
                IndexModel([("created_at", DESCENDING)], name="ix_enc_keys_created"),
                IndexModel([("project_id", ASCENDING)], name="ix_enc_keys_project"),
            ],
            "intake_artifacts": [
                IndexModel([("created_at", DESCENDING)], name="ix_intake_art_created"),
                IndexModel([("target_id", ASCENDING), ("created_at", DESCENDING)], name="ix_intake_art_target"),
            ],
            "kb_documents": [
                IndexModel([("created_at", DESCENDING)], name="ix_kb_docs_created"),
                IndexModel([("collection", ASCENDING), ("created_at", DESCENDING)], name="ix_kb_docs_collection"),
            ],
        }
        for table in TABLES:
            specs.setdefault(table, [IndexModel([("created_at", DESCENDING)], name=f"ix_{table}_created")])
        for table in ("skills", "tools", "agents"):
            specs[table] = [
                IndexModel([("created_at", DESCENDING)], name=f"ix_{table}_created"),
                IndexModel([("slug", ASCENDING)], name=f"ux_{table}_slug", unique=True),
            ]
        for table in TABLES:
            if table not in ("settings", "frameworks", "controls"):
                specs[table].append(IndexModel(
                    [("organization_id", ASCENDING)], name=f"ix_{table}_organization"
                ))
            self._collection(table).create_indexes(specs[table])

    # ------------------------------------------------------------------ write
    def insert(self, table: str, doc: Dict[str, Any]) -> Dict[str, Any]:
        """Insert or wholly replace a document, preserving legacy seed semantics."""
        _validate_table(table)
        doc = self._clean(doc)
        doc.setdefault("created_at", now_iso())
        doc["updated_at"] = now_iso()
        collection = self._collection(table)
        for attempt in range(config.MONGODB_CAS_RETRIES):
            current = collection.find_one({"_id": doc["id"]})
            if current is None:
                raw = self._mongo_doc(table, doc, 1)
                try:
                    collection.insert_one(raw)
                    return dict(doc)
                except DuplicateKeyError:
                    # Retry only a same-_id insertion race. A slug, finding or
                    # active-slot conflict belongs to a different record.
                    if collection.find_one({"_id": doc["id"]}) is None:
                        raise
            else:
                raw = self._mongo_doc(table, doc, self._next_revision(current))
                result = collection.replace_one(self._revision_filter(current), raw, upsert=False)
                if result.matched_count == 1:
                    return dict(doc)
            if attempt + 1 < config.MONGODB_CAS_RETRIES:
                time.sleep(min(0.002 * (attempt + 1), 0.025))
        raise StoreConcurrencyError(f"insert replacement kept conflicting for {table}/{doc['id']}")

    def create(self, table: str, doc: Dict[str, Any]) -> Dict[str, Any]:
        """Insert-only variant for callers which need duplicate/conflict errors."""
        _validate_table(table)
        doc = self._clean(doc)
        doc.setdefault("created_at", now_iso())
        doc["updated_at"] = now_iso()
        self._collection(table).insert_one(self._mongo_doc(table, doc, 1))
        return dict(doc)

    def update(self, table: str, id_: str, patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Shallow-patch a document using revision-checked whole-document CAS.

        Each retry re-reads and reapplies the patch, so concurrent patches to
        distinct top-level fields do not overwrite one another. User keys are
        never interpreted as MongoDB update paths (dotted keys stay literal).
        """
        _validate_table(table)
        collection = self._collection(table)
        for attempt in range(config.MONGODB_CAS_RETRIES):
            current = collection.find_one({"_id": id_})
            if current is None:
                return None
            doc = self._public(current)
            doc.update(patch)
            # This odd ID-changing behavior existed in the JSON/SQLite store;
            # retain it without weakening the native _id/public-id invariant.
            if doc.get("id") != id_:
                return self.insert(table, doc)
            doc = self._clean(doc)
            doc.setdefault("created_at", now_iso())
            doc["updated_at"] = now_iso()
            raw = self._mongo_doc(table, doc, self._next_revision(current))
            try:
                result = collection.replace_one(self._revision_filter(current), raw, upsert=False)
            except DuplicateKeyError:
                # Unique slugs/fingerprints/active slots are real conflicts,
                # not optimistic revision misses, and must not be retried away.
                raise
            if result.matched_count == 1:
                return dict(doc)
            if attempt + 1 < config.MONGODB_CAS_RETRIES:
                time.sleep(min(0.002 * (attempt + 1), 0.025))
        raise StoreConcurrencyError(f"update kept conflicting for {table}/{id_}")

    def compare_and_set(self, table: str, id_: str, field: str, expected: Any,
                        patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Atomically transition a document only while ``field == expected``.

        Used for approval/dispatch gates where a read followed by a normal patch
        would allow two approvers to dispatch the same plan.
        """
        _validate_table(table)
        if not re.fullmatch(r"[a-z_]+", field):
            raise ValueError("invalid transition field")
        collection = self._collection(table)
        for attempt in range(config.MONGODB_CAS_RETRIES):
            current = collection.find_one({"_id": id_, field: expected})
            if current is None:
                return None
            doc = self._public(current)
            doc.update(patch)
            doc["updated_at"] = now_iso()
            raw = self._mongo_doc(table, doc, self._next_revision(current))
            query = self._revision_filter(current)
            query[field] = expected
            result = collection.replace_one(query, raw, upsert=False)
            if result.matched_count == 1:
                return doc
            if attempt + 1 < config.MONGODB_CAS_RETRIES:
                time.sleep(min(0.002 * (attempt + 1), 0.025))
        raise StoreConcurrencyError(f"transition kept conflicting for {table}/{id_}")

    def delete(self, table: str, id_: str) -> bool:
        _validate_table(table)
        result = self._collection(table).delete_one({"_id": id_})
        return result.deleted_count > 0

    def delete_where(self, table: str, **filters) -> int:
        _validate_table(table)
        result = self._collection(table).delete_many(self._where(table, filters))
        return result.deleted_count

    # ------------------------------------------------------------------- read
    def get(self, table: str, id_: str) -> Optional[Dict[str, Any]]:
        _validate_table(table)
        return self._public(self._collection(table).find_one({"_id": id_}))

    def list(self, table: str, order: str = "created_at DESC", limit: int = 0, **filters) -> List[Dict[str, Any]]:
        _validate_table(table)
        if not isinstance(order, str) or not _ORDER_RE.fullmatch(order):
            raise ValueError(f"invalid order clause: {order!r}")
        field, direction_text = order.rsplit(" ", 1)
        direction = ASCENDING if direction_text.upper() == "ASC" else DESCENDING
        cursor = self._collection(table).find(self._where(table, filters)).sort(
            [(field, direction), ("_id", ASCENDING)]
        )
        if limit:
            numeric_limit = int(limit)
            if numeric_limit > 0:
                cursor = cursor.limit(numeric_limit)
        return [self._public(raw) for raw in cursor]

    def count(self, table: str, **filters) -> int:
        _validate_table(table)
        return self._collection(table).count_documents(self._where(table, filters))

    @staticmethod
    def _where(table: str, filters: Dict[str, Any]) -> Dict[str, Any]:
        query: Dict[str, Any] = {}
        allowed = FILTERABLE[table]
        for key, value in filters.items():
            if value is None:
                continue
            if key not in allowed:
                raise ValueError(f"cannot filter {table} on {key}")
            query["_id" if key == "id" else key] = value
        return query

    # --------------------------------------------------------------- retention
    def enforce_retention(self, *, enabled: bool = False) -> None:
        """Purge expired terminal runs only after explicit operator activation.

        The disabled default is intentional for preservation/verification
        startup. Active, paused, queued, and unrecognized historical states are
        never retention candidates, even when an operator enables purging.
        """
        if not enabled:
            return
        for project in self.list("projects"):
            try:
                days = int(project.get("retention_days") or 0)
            except (TypeError, ValueError):
                continue
            if days <= 0:
                continue
            cutoff = datetime.now(timezone.utc) - timedelta(days=days)
            runs_purged, attempts_purged = 0, 0
            for run in self.list("runs", project_id=project["id"]):
                if run.get("status") not in TERMINAL_RUN_STATUSES:
                    continue
                stamp = run.get("completed_at") or run.get("started_at")
                if not stamp:
                    continue
                try:
                    at = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
                except ValueError:
                    continue
                if at.tzinfo is None:
                    at = at.replace(timezone.utc)
                if at.astimezone(timezone.utc) >= cutoff:
                    continue
                attempts_purged += self.delete_where("attempts", run_id=run["id"])
                if self.delete("runs", run["id"]):
                    runs_purged += 1
            if runs_purged or attempts_purged:
                self.insert("audit_log", {
                    "id": new_id("log_"), "project_id": project["id"], "run_id": None,
                    "organization_id": project.get("organization_id"),
                    "actor": "system", "actor_type": "system", "action": "retention_purged",
                    "object_type": "project", "object_id": project["id"],
                    "detail": {"runs": runs_purged, "attempts": attempts_purged, "retention_days": days},
                    "at": now_iso(),
                })

    # --------------------------------------------------------------- settings
    def get_setting(self, key: str, default=None):
        doc = self.get("settings", key)
        return doc.get("value", default) if doc else default

    def set_setting(self, key: str, value) -> None:
        self.insert("settings", {"id": key, "value": value})

    # --------------------------------------------------------------- lifecycle
    def health(self) -> Dict[str, Any]:
        """Ping MongoDB or raise; an unavailable database is never an empty store."""
        if self._closed:
            raise StoreUnavailable("MongoDB store is closed")
        try:
            self._client.admin.command("ping")
        except PyMongoError as exc:
            raise StoreUnavailable(f"MongoDB health check failed for {self.database_name}: {exc}") from exc
        return {"status": "healthy", "database": self.database_name, "persistent": True}

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._client.close()


def audit_event_id(action: str, object_type: str, object_id: str, binding: str) -> str:
    """Return a stable audit ID for one logical, retry-repairable transition."""
    canonical = json.dumps({
        "action": action, "object_type": object_type, "object_id": object_id, "binding": binding,
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "log_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


_AUDIT_IDENTITY_FIELDS = (
    "id", "organization_id", "actor", "actor_type", "action", "object_type", "object_id",
    "project_id", "run_id", "detail",
)


def _matching_audit_event(existing: Optional[Dict[str, Any]], expected: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(existing, dict):
        raise StoreConcurrencyError("An audit event uniqueness conflict could not be reconciled.")
    if any(existing.get(key) != expected.get(key) for key in _AUDIT_IDENTITY_FIELDS):
        raise StoreConcurrencyError(
            f"Audit event {expected.get('id')} is already bound to different immutable content."
        )
    return existing


def ensure_audit_event(store_: Any, document: Dict[str, Any]) -> Dict[str, Any]:
    """Insert one deterministic audit event, or return its identical persisted copy.

    Unlike the legacy upsert helper, this path is insert-only. A retry can repair
    a transition whose first audit write failed, and a uniqueness loser cannot
    overwrite the winning event or manufacture a second historical record.
    """
    if not isinstance(document.get("id"), str) or not document["id"]:
        raise ValueError("A deterministic audit event ID is required.")
    existing = store_.get("audit_log", document["id"])
    if existing is not None:
        return _matching_audit_event(existing, document)
    create = getattr(store_, "create", None)
    if not callable(create):
        raise StoreError("Insert-only storage is required for deterministic audit events.")
    try:
        return create("audit_log", document)
    except DuplicateKeyError:
        return _matching_audit_event(store_.get("audit_log", document["id"]), document)


store = Store()


def log_audit_event(actor: str, action: str, object_type: str = "", object_id: str = "",
                    detail: Optional[Dict[str, Any]] = None, project_id: Optional[str] = None,
                    run_id: Optional[str] = None, actor_type: str = "human",
                    organization_id: Optional[str] = None, event_id: Optional[str] = None) -> Dict[str, Any]:
    """Append a tenant-owned audit event whenever its parent has an owner."""
    if organization_id is None and run_id:
        parent_run = store.get("runs", run_id)
        if parent_run:
            organization_id = parent_run.get("organization_id")
            project_id = project_id or parent_run.get("project_id")
    if organization_id is None and project_id:
        project = store.get("projects", project_id)
        organization_id = (project or {}).get("organization_id")
    document = {
        "id": event_id or new_id("log_"),
        "project_id": project_id,
        "run_id": run_id,
        "organization_id": organization_id,
        "actor": actor or "system",
        "actor_type": actor_type,
        "action": action,
        "object_type": object_type,
        "object_id": object_id,
        "detail": detail or {},
        "at": now_iso(),
    }
    if event_id:
        return ensure_audit_event(store, document)
    return store.insert("audit_log", document)
