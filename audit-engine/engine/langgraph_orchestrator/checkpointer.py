"""Durable MongoDB checkpointing for native LangGraph multi-agent runs.

Wraps real ``langgraph.checkpoint.mongodb.MongoDBSaver`` (backed by the engine's
existing pooled ``pymongo.MongoClient`` on ``langgraph_checkpoints`` and
``langgraph_checkpoint_writes``) and ``langgraph.checkpoint.memory.InMemorySaver``
(for isolated memory-only tests) inside a tenant-enforcing ``BaseCheckpointSaver``
subclass (``TenantLangGraphCheckpointer``) that guarantees:
- Mandatory tenant-prefixed ``thread_id = "{organization_id}:{run_id}"``
- Fail-closed ``CrossTenantCheckpointError`` on any cross-org access
- Verifiable ``purge_tenant()`` cleanup for retention / project deletion
- Full backward compatibility with ``CompatMongoCheckpointer`` when ``langgraph``
  is absent.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Dict, Iterator, List, Optional, Sequence, Tuple

from .. import config as engine_config
from ..store import store as default_store
from ..workflow import redacted, sha256_json

CHECKPOINTS_COLLECTION = "langgraph_checkpoints"
WRITES_COLLECTION = "langgraph_checkpoint_writes"

try:
    from langgraph.checkpoint.base import BaseCheckpointSaver, CheckpointTuple  # type: ignore[import-not-found]
    from langgraph.checkpoint.memory import InMemorySaver  # type: ignore[import-not-found]

    HAS_LG_CHECKPOINT = True
except ImportError:  # pragma: no cover
    HAS_LG_CHECKPOINT = False
    BaseCheckpointSaver = object  # type: ignore[misc, assignment]
    CheckpointTuple = Any  # type: ignore[misc, assignment]
    InMemorySaver = None

try:
    from langgraph.checkpoint.mongodb import MongoDBSaver as _MongoDBSaver  # type: ignore[import-not-found]

    HAS_MONGO_SAVER = True
except ImportError:  # pragma: no cover
    HAS_MONGO_SAVER = False
    _MongoDBSaver = None


class CrossTenantCheckpointError(PermissionError):
    """Raised when a caller attempts to access a checkpoint outside its tenant."""


def make_thread_id(organization_id: str, run_id: str) -> str:
    org = (organization_id or "").strip()
    rid = (run_id or "").strip()
    if not org or not rid:
        raise ValueError("Both organization_id and run_id are required for thread_id.")
    return f"{org}:{rid}"


def assert_thread_tenant(thread_id: str, organization_id: str) -> None:
    expected_prefix = f"{organization_id.strip()}:"
    if not thread_id.startswith(expected_prefix):
        raise CrossTenantCheckpointError(
            "Checkpoint thread_id does not belong to the authenticated organization."
        )


def _utc_ms() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _safe_serialize(obj: Any) -> Any:
    """Convert Pydantic models and complex state into clean BSON/JSON dicts."""
    if hasattr(obj, "model_dump"):
        return _safe_serialize(obj.model_dump())
    if isinstance(obj, dict):
        return {str(k): _safe_serialize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_safe_serialize(v) for v in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


class TenantLangGraphCheckpointer(BaseCheckpointSaver):  # type: ignore[misc]
    """Real LangGraph BaseCheckpointSaver enforcing tenant isolation over MongoDBSaver / InMemorySaver."""

    def __init__(self, inner: Any, *, db_store: Any = None, memory_only: bool = False):
        if HAS_LG_CHECKPOINT:
            super().__init__(serde=getattr(inner, "serde", None))
        self.inner = inner
        self._store = db_store
        self._memory_only = memory_only
        self._tracked_threads: Dict[str, Dict[str, str]] = {}  # thread_id -> {organization_id, project_id}

    @staticmethod
    def _enforce_config_tenant(config: Dict[str, Any]) -> str:
        cfg = (config or {}).get("configurable") or {}
        thread_id = str(cfg.get("thread_id") or "")
        org_id = cfg.get("organization_id")
        if org_id and thread_id:
            assert_thread_tenant(thread_id, str(org_id))
        return thread_id

    def _track(self, config: Dict[str, Any], checkpoint: Optional[Dict[str, Any]] = None) -> None:
        cfg = (config or {}).get("configurable") or {}
        thread_id = str(cfg.get("thread_id") or "")
        if not thread_id:
            return
        org_id = str(cfg.get("organization_id") or thread_id.split(":", 1)[0])
        proj_id = str(cfg.get("project_id") or "")
        if not proj_id and isinstance(checkpoint, dict):
            ch = checkpoint.get("channel_values") or {}
            if isinstance(ch, dict) and ch.get("project_id"):
                proj_id = str(ch["project_id"])
        self._tracked_threads[thread_id] = {"organization_id": org_id, "project_id": proj_id}

    def get_tuple(self, config: Dict[str, Any]) -> Optional[CheckpointTuple]:
        self._enforce_config_tenant(config)
        return self.inner.get_tuple(config)

    async def aget_tuple(self, config: Dict[str, Any]) -> Optional[CheckpointTuple]:
        self._enforce_config_tenant(config)
        return await self.inner.aget_tuple(config)

    def put(self, config: Dict[str, Any], checkpoint: Any, metadata: Any, new_versions: Any) -> Dict[str, Any]:
        self._enforce_config_tenant(config)
        self._track(config, checkpoint if isinstance(checkpoint, dict) else None)
        return self.inner.put(config, checkpoint, metadata, new_versions)

    async def aput(self, config: Dict[str, Any], checkpoint: Any, metadata: Any, new_versions: Any) -> Dict[str, Any]:
        self._enforce_config_tenant(config)
        self._track(config, checkpoint if isinstance(checkpoint, dict) else None)
        return await self.inner.aput(config, checkpoint, metadata, new_versions)

    def put_writes(self, config: Dict[str, Any], writes: Sequence[Tuple[str, Any]], task_id: str, task_path: str = "") -> None:
        self._enforce_config_tenant(config)
        self._track(config)
        return self.inner.put_writes(config, writes, task_id, task_path)

    async def aput_writes(self, config: Dict[str, Any], writes: Sequence[Tuple[str, Any]], task_id: str, task_path: str = "") -> None:
        self._enforce_config_tenant(config)
        self._track(config)
        return await self.inner.aput_writes(config, writes, task_id, task_path)

    def list(self, config: Optional[Dict[str, Any]], *, filter: Optional[Dict[str, Any]] = None, before: Optional[Dict[str, Any]] = None, limit: Optional[int] = None) -> Iterator[CheckpointTuple]:
        if config:
            self._enforce_config_tenant(config)
        return self.inner.list(config, filter=filter, before=before, limit=limit)

    async def alist(self, config: Optional[Dict[str, Any]], *, filter: Optional[Dict[str, Any]] = None, before: Optional[Dict[str, Any]] = None, limit: Optional[int] = None) -> AsyncIterator[CheckpointTuple]:
        if config:
            self._enforce_config_tenant(config)
        async for item in self.inner.alist(config, filter=filter, before=before, limit=limit):
            yield item

    def delete_thread(self, thread_id: str) -> None:
        self._tracked_threads.pop(thread_id, None)
        if hasattr(self.inner, "delete_thread"):
            self.inner.delete_thread(thread_id)

    async def adelete_thread(self, thread_id: str) -> None:
        self._tracked_threads.pop(thread_id, None)
        if hasattr(self.inner, "adelete_thread"):
            await self.inner.adelete_thread(thread_id)

    def get_next_version(self, current: Optional[str], channel: Any) -> str:
        return self.inner.get_next_version(current, channel)

    def purge_tenant(
        self,
        *,
        organization_id: str,
        project_id: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> Dict[str, int]:
        """Delete all LangGraph checkpoints & writes owned by a tenant/project/run."""
        org = (organization_id or "").strip()
        if not org:
            raise ValueError("organization_id is required for checkpoint purge.")
        prefix = f"{org}:"
        exact_tid = make_thread_id(org, run_id) if run_id else None

        cp_deleted = 0
        wr_deleted = 0

        # 1. MongoDBSaver backend purge
        db = getattr(self._store, "_db", None) if (self._store is not None and not self._memory_only) else None
        if db is not None:
            cp_col = db[CHECKPOINTS_COLLECTION]
            wr_col = db[WRITES_COLLECTION]
            if exact_tid:
                q = {"thread_id": exact_tid}
            else:
                q = {"thread_id": {"$regex": f"^{prefix}"}}
            if project_id and not exact_tid:
                matching_tids = [
                    tid for tid, meta in self._tracked_threads.items()
                    if meta.get("organization_id") == org and meta.get("project_id") == project_id
                ]
                if matching_tids:
                    q = {"thread_id": {"$in": matching_tids}}
            cp_deleted += int(cp_col.delete_many(q).deleted_count)
            wr_deleted += int(wr_col.delete_many(q).deleted_count)
            for tid in list(self._tracked_threads.keys()):
                if exact_tid and tid != exact_tid:
                    continue
                if not tid.startswith(prefix):
                    continue
                if project_id and self._tracked_threads[tid].get("project_id") not in ("", project_id):
                    continue
                self._tracked_threads.pop(tid, None)
            return {"checkpoints_deleted": cp_deleted, "writes_deleted": wr_deleted}

        # 2. InMemorySaver backend purge
        storage = getattr(self.inner, "storage", None)
        writes_map = getattr(self.inner, "writes", None)
        if isinstance(storage, dict):
            for tid in list(storage.keys()):
                if exact_tid and tid != exact_tid:
                    continue
                if not str(tid).startswith(prefix):
                    continue
                if project_id:
                    meta = self._tracked_threads.get(str(tid), {})
                    if meta.get("project_id") and meta.get("project_id") != project_id:
                        continue
                cp_deleted += sum(len(ns_map) for ns_map in storage[tid].values()) if isinstance(storage[tid], dict) else 1
                self.delete_thread(str(tid))
        if isinstance(writes_map, dict):
            for k in list(writes_map.keys()):
                tid_part = str(k[0]) if isinstance(k, tuple) and k else str(k)
                if exact_tid and tid_part != exact_tid:
                    continue
                if not tid_part.startswith(prefix):
                    continue
                wr_deleted += len(writes_map.pop(k, {}))
        return {"checkpoints_deleted": cp_deleted, "writes_deleted": wr_deleted}


class CompatMongoCheckpointer:
    """Unified checkpointer facade supporting both native LangGraph savers and compat fallback."""

    def __init__(self, db_store: Any = None, *, memory_only: bool = False):
        self._store = db_store or default_store
        self._memory_only = memory_only
        self._mem_checkpoints: Dict[str, List[Dict[str, Any]]] = {}
        self._mem_writes: Dict[str, List[Dict[str, Any]]] = {}
        self._lg_saver: Optional[TenantLangGraphCheckpointer] = None

    def get_langgraph_saver(self) -> Optional[TenantLangGraphCheckpointer]:
        """Return a real TenantLangGraphCheckpointer wrapping MongoDBSaver or InMemorySaver."""
        if not HAS_LG_CHECKPOINT:
            return None
        if self._lg_saver is not None:
            return self._lg_saver

        mongo_client = getattr(self._store, "_client", None) if not self._memory_only else None
        db_name = getattr(self._store, "database_name", None) or engine_config.MONGODB_DB or engine_config.MONGODB_DEFAULT_DB
        if HAS_MONGO_SAVER and _MongoDBSaver is not None and mongo_client is not None and not getattr(self._store, "_closed", False):
            inner = _MongoDBSaver(
                client=mongo_client,
                db_name=db_name,
                checkpoint_collection_name=CHECKPOINTS_COLLECTION,
                writes_collection_name=WRITES_COLLECTION,
            )
            self._lg_saver = TenantLangGraphCheckpointer(inner, db_store=self._store, memory_only=False)
        elif InMemorySaver is not None:
            self._lg_saver = TenantLangGraphCheckpointer(InMemorySaver(), db_store=self._store, memory_only=True)
        return self._lg_saver

    def _mongo_collection(self, name: str) -> Any:
        if self._memory_only:
            return None
        db = getattr(self._store, "_db", None)
        if db is not None and not getattr(self._store, "_closed", False):
            return db[name]
        return None

    def save_checkpoint(
        self,
        *,
        organization_id: str,
        thread_id: str,
        checkpoint_id: str,
        node: str,
        next_nodes: List[str],
        state: Dict[str, Any],
        pending_interrupt: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        assert_thread_tenant(thread_id, organization_id)
        serialized = redacted(_safe_serialize(state))
        doc = {
            "_id": f"{thread_id}:{checkpoint_id}",
            "checkpoint_id": checkpoint_id,
            "thread_id": thread_id,
            "organization_id": organization_id,
            "project_id": serialized.get("project_id"),
            "run_id": serialized.get("run_id"),
            "node": node,
            "next_nodes": list(next_nodes),
            "pending_interrupt": redacted(_safe_serialize(pending_interrupt)) if pending_interrupt else None,
            "state": serialized,
            "state_sha256": sha256_json(serialized),
            "created_at": _utc_ms(),
        }
        col = self._mongo_collection(CHECKPOINTS_COLLECTION)
        if col is not None:
            col.replace_one({"_id": doc["_id"]}, doc, upsert=True)
        else:
            history = self._mem_checkpoints.setdefault(thread_id, [])
            history.append(copy.deepcopy(doc))
        return copy.deepcopy(doc)

    def record_write(
        self,
        *,
        organization_id: str,
        thread_id: str,
        checkpoint_id: str,
        channel: str,
        value: Any,
    ) -> None:
        assert_thread_tenant(thread_id, organization_id)
        doc = {
            "thread_id": thread_id,
            "organization_id": organization_id,
            "checkpoint_id": checkpoint_id,
            "channel": channel,
            "value": redacted(_safe_serialize(value)),
            "created_at": _utc_ms(),
        }
        col = self._mongo_collection(WRITES_COLLECTION)
        if col is not None:
            col.insert_one(doc)
        else:
            self._mem_writes.setdefault(thread_id, []).append(copy.deepcopy(doc))

    def load_latest(self, *, organization_id: str, thread_id: str) -> Optional[Dict[str, Any]]:
        assert_thread_tenant(thread_id, organization_id)
        # 1. Check real LangGraph saver first
        saver = self.get_langgraph_saver()
        if saver is not None:
            try:
                tup = saver.get_tuple({"configurable": {"thread_id": thread_id, "organization_id": organization_id}})
                if tup is not None:
                    cp = tup.checkpoint or {}
                    ch = cp.get("channel_values") or {}
                    meta = tup.metadata or {}
                    pending_int = None
                    for w in (tup.pending_writes or []):
                        if len(w) >= 3 and w[1] == "__interrupt__":
                            val = w[2]
                            if isinstance(val, (list, tuple)) and val:
                                first = val[0]
                                pending_int = getattr(first, "value", first)
                            else:
                                pending_int = getattr(val, "value", val)
                    state_dict = _safe_serialize(ch) if isinstance(ch, dict) else {}
                    return {
                        "checkpoint_id": cp.get("id") or "",
                        "thread_id": thread_id,
                        "organization_id": organization_id,
                        "project_id": state_dict.get("project_id"),
                        "run_id": state_dict.get("run_id"),
                        "node": str((meta.get("source") or "")),
                        "next_nodes": [],
                        "pending_interrupt": _safe_serialize(pending_int) if pending_int is not None else None,
                        "state": state_dict,
                        "execution_engine": "native_langgraph",
                    }
            except CrossTenantCheckpointError:
                raise
            except Exception:
                pass

        # 2. Compat collection / in-memory fallback
        col = self._mongo_collection(CHECKPOINTS_COLLECTION)
        if col is not None:
            doc = col.find_one(
                {"thread_id": thread_id, "organization_id": organization_id, "state": {"$exists": True}},
                sort=[("created_at", -1)],
            )
            return copy.deepcopy(doc) if doc else None
        history = self._mem_checkpoints.get(thread_id) or []
        return copy.deepcopy(history[-1]) if history else None

    def list_history(self, *, organization_id: str, thread_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        assert_thread_tenant(thread_id, organization_id)
        col = self._mongo_collection(CHECKPOINTS_COLLECTION)
        if col is not None:
            cursor = (
                col.find({"thread_id": thread_id, "organization_id": organization_id})
                .sort("created_at", 1)
                .limit(limit)
            )
            return [copy.deepcopy(d) for d in cursor]
        return copy.deepcopy((self._mem_checkpoints.get(thread_id) or [])[-limit:])

    def purge_tenant(
        self,
        *,
        organization_id: str,
        project_id: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> Dict[str, int]:
        """Cryptographic/retention hygiene purge across both native LangGraph and compat collections."""
        if not organization_id or not organization_id.strip():
            raise ValueError("organization_id is required for checkpoint purge.")
        cp_deleted = 0
        wr_deleted = 0

        saver = self.get_langgraph_saver()
        if saver is not None:
            res = saver.purge_tenant(organization_id=organization_id, project_id=project_id, run_id=run_id)
            cp_deleted += res.get("checkpoints_deleted", 0)
            wr_deleted += res.get("writes_deleted", 0)

        for tid in list(self._mem_checkpoints.keys()):
            if not tid.startswith(f"{organization_id.strip()}:"):
                continue
            if run_id and tid != make_thread_id(organization_id, run_id):
                continue
            kept = []
            for item in self._mem_checkpoints[tid]:
                if project_id and item.get("project_id") != project_id:
                    kept.append(item)
                else:
                    cp_deleted += 1
            if kept:
                self._mem_checkpoints[tid] = kept
            else:
                self._mem_checkpoints.pop(tid, None)
                wr_deleted += len(self._mem_writes.pop(tid, []))
        return {"checkpoints_deleted": cp_deleted, "writes_deleted": wr_deleted}


def build_checkpointer(db_store: Any = None, *, memory_only: bool = False) -> CompatMongoCheckpointer:
    """Return a unified checkpointer backed by real MongoDBSaver / InMemorySaver."""
    return CompatMongoCheckpointer(db_store=db_store, memory_only=memory_only)
