"""Organization-scoped authorization for the trusted Node audit gateway.

The Node backend authenticates a bearer token against the *current* Mongo user
and forwards only ``x-audit-user``, ``x-audit-role`` and
``x-audit-organization``.  Those identity headers are trusted only together
with the configured shared ``AUDIT_API_KEY``; a service token by itself is not
an audit identity.

This module deliberately has no import-time store connection or migration side
effects. Call :func:`assign_default_organization` only from an explicitly
operator-enabled startup action or operator migration, then use the scoped
helpers for every engine read and write. Preservation startup does not backfill:
documents without an exact ``organization_id`` match are never treated as
belonging to the caller, including legacy/orphaned documents left unowned.
"""

from __future__ import annotations

import hmac
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Mapping, Optional

from fastapi import HTTPException

from . import config, service_token

DEFAULT_ORGANIZATION_ID = "default"
ROLES = ("admin", "operator", "auditor", "viewer")
_ORGANIZATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

# Canonical permissions.  Endpoint-oriented aliases below keep main.py integration
# readable without accidentally granting a similarly named unknown permission.
PERMISSION_MATRIX = {
    "admin": frozenset(("*",)),
    "operator": frozenset((
        "read", "create", "edit", "delete", "review", "plans", "approve",
        "run", "cancel", "target_execute", "tool_execute", "agent_execute",
    )),
    "auditor": frozenset(("read", "review", "plans")),
    "viewer": frozenset(("read",)),
}
# Public alias for callers which prefer the role-first name.
ROLE_PERMISSIONS = PERMISSION_MATRIX

_PERMISSION_ALIASES = {
    "list": "read",
    "view": "read",
    "write": "edit",
    "update": "edit",
    "remove": "delete",
    "plan": "plans",
    "plan.create": "plans",
    "plans.create": "plans",
    "plan.edit": "plans",
    "plans.edit": "plans",
    "plan.reject": "plans",
    "plans.reject": "plans",
    "plan.approve": "approve",
    "plans.approve": "approve",
    "run.approve": "approve",
    "runs.approve": "approve",
    "run.create": "run",
    "runs.create": "run",
    "run.start": "run",
    "runs.start": "run",
    "run.pause": "run",
    "runs.pause": "run",
    "run.resume": "run",
    "runs.resume": "run",
    "run.retest": "run",
    "runs.retest": "run",
    "run.cancel": "cancel",
    "runs.cancel": "cancel",
    "target.test": "target_execute",
    "targets.test": "target_execute",
    "target.execute": "target_execute",
    "targets.execute": "target_execute",
    "tool": "tool_execute",
    "tools": "tool_execute",
    "tool.execute": "tool_execute",
    "tools.execute": "tool_execute",
    "tool.probe": "tool_execute",
    "tools.probe": "tool_execute",
    "tool.prepare": "tool_execute",
    "tools.prepare": "tool_execute",
    "agent": "agent_execute",
    "agents": "agent_execute",
    "agent.execute": "agent_execute",
    "agents.execute": "agent_execute",
    "agent.run": "agent_execute",
    "agents.run": "agent_execute",
    "registry.admin": "registry_admin",
    "registry.manage": "registry_admin",
    "settings.admin": "registry_admin",
    "settings.manage": "registry_admin",
}

# Keep this list limited to engine-owned documents.  In particular, Node-owned
# users and llmproviders are forbidden even when a caller supplies a custom list.
ENGINE_COLLECTIONS = (
    "projects", "targets", "runs", "attempts", "findings", "settings", "pins",
    "skills", "tools", "agents", "plans", "audit_log", "custom_tests",
    "agent_runs", "tool_invocations", "workflow_jobs", "frameworks", "controls",
    "discoveries", "remediation_tasks",
)
_NODE_COLLECTIONS = frozenset(("users", "llmproviders"))


class AccessError(HTTPException):
    """Sanitized HTTP authorization/authentication failure."""

    def __init__(self, status_code: int, code: str, message: str):
        super().__init__(status_code=status_code, detail={"code": code, "message": message})


def _headers(value: Any) -> Mapping[str, Any]:
    return getattr(value, "headers", value)


def _header(value: Any, name: str) -> str:
    headers = _headers(value)
    if headers is None:
        return ""
    try:
        raw = headers.get(name, "")
    except AttributeError:
        raw = ""
    return raw.strip() if isinstance(raw, str) else ""


def _validate_organization(value: Any) -> str:
    organization_id = value.strip() if isinstance(value, str) else ""
    if not _ORGANIZATION_RE.fullmatch(organization_id):
        raise AccessError(403, "INVALID_ORGANIZATION", "A valid organization is required.")
    return organization_id


@dataclass(frozen=True)
class Actor:
    """Validated identity parsed from trusted gateway headers."""

    sub: str
    role: str
    organization_id: str

    def __post_init__(self) -> None:
        sub = self.sub.strip() if isinstance(self.sub, str) else ""
        role = self.role.strip().lower() if isinstance(self.role, str) else ""
        if not sub or len(sub) > 256 or any(ord(char) < 32 for char in sub):
            raise AccessError(401, "AUDIT_IDENTITY_REQUIRED", "A valid gateway user is required.")
        if role not in ROLES:
            raise AccessError(403, "INVALID_ROLE", "A valid platform role is required.")
        object.__setattr__(self, "sub", sub)
        object.__setattr__(self, "role", role)
        object.__setattr__(self, "organization_id", _validate_organization(self.organization_id))

    @property
    def username(self) -> str:
        return self.sub

    @classmethod
    def from_headers(cls, headers: Mapping[str, Any]) -> "Actor":
        return cls(
            sub=_header(headers, "x-audit-user"),
            role=_header(headers, "x-audit-role"),
            organization_id=_header(headers, "x-audit-organization"),
        )

    @classmethod
    def from_request(cls, request: Any) -> "Actor":
        return cls.from_headers(request.headers)


def normalize_permission(permission: str) -> str:
    if not isinstance(permission, str) or not permission.strip():
        return ""
    key = re.sub(r"[:\/\-\s]+", ".", permission.strip().lower())
    key = re.sub(r"\.+", ".", key).strip(".")
    if key in _PERMISSION_ALIASES:
        return _PERMISSION_ALIASES[key]
    # Resource-specific CRUD/review names all map to the same role capability.
    for suffix, canonical in (
        (".read", "read"), (".list", "read"), (".create", "create"),
        (".edit", "edit"), (".update", "edit"), (".delete", "delete"),
        (".review", "review"),
    ):
        if key.endswith(suffix):
            return canonical
    return key


def can(actor: Actor, permission: str) -> bool:
    if not isinstance(actor, Actor):
        return False
    normalized = normalize_permission(permission)
    granted = PERMISSION_MATRIX[actor.role]
    return "*" in granted or normalized in granted


def require_actor(actor: Actor, permission: str) -> Actor:
    if not isinstance(actor, Actor):
        raise AccessError(401, "AUDIT_IDENTITY_REQUIRED", "A gateway actor is required.")
    if not can(actor, permission):
        raise AccessError(
            403,
            "PERMISSION_DENIED",
            f"Role '{actor.role}' does not have '{normalize_permission(permission) or 'unknown'}' permission.",
        )
    service_token.remember_organization(actor.organization_id)
    return actor


def require(request: Any, permission: str, *, api_key: Optional[str] = None) -> Actor:
    """Authenticate the gateway and authorize one permission.

    ``api_key`` is an explicit test/configuration override.  Production callers
    use ``config.AUDIT_API_KEY``.  If no key is configured this fails closed;
    forwarded identity headers alone are never sufficient.
    """

    configured_key = config.AUDIT_API_KEY if api_key is None else api_key
    if not isinstance(configured_key, str) or not configured_key.strip():
        raise AccessError(
            503,
            "GATEWAY_AUTH_NOT_CONFIGURED",
            "AUDIT_API_KEY must be configured before audit gateway requests can be trusted.",
        )
    supplied = _header(request, "x-api-key")
    if not supplied or not hmac.compare_digest(supplied, configured_key.strip()):
        raise AccessError(401, "INVALID_GATEWAY_KEY", "Missing or invalid x-api-key.")
    return require_actor(Actor.from_request(request), permission)


def scope_filter(actor: Actor, filters: Optional[Mapping[str, Any]] = None, **extra: Any) -> Dict[str, Any]:
    """Force the actor's tenant, overriding any caller-supplied tenant filter."""

    require_actor(actor, "read")
    scoped = dict(filters or {})
    scoped.update(extra)
    scoped.pop("organizationId", None)
    scoped["organization_id"] = actor.organization_id
    return scoped


def scoped_list(
    store: Any,
    actor: Actor,
    table: str,
    *,
    order: str = "created_at DESC",
    limit: int = 0,
    permission: str = "read",
    **filters: Any,
):
    require_actor(actor, permission)
    requested_organization = filters.get("organization_id", filters.get("organizationId"))
    if requested_organization is not None and requested_organization != actor.organization_id:
        return []
    return store.list(
        table,
        order=order,
        limit=limit,
        **scope_filter(actor, filters),
    )


def scoped_count(store: Any, actor: Actor, table: str, *, permission: str = "read", **filters: Any) -> int:
    require_actor(actor, permission)
    requested_organization = filters.get("organization_id", filters.get("organizationId"))
    if requested_organization is not None and requested_organization != actor.organization_id:
        return 0
    return store.count(table, **scope_filter(actor, filters))


def scoped_get(
    store: Any,
    actor: Actor,
    table: str,
    id_: str,
    *,
    permission: str = "read",
    what: Optional[str] = None,
) -> Dict[str, Any]:
    require_actor(actor, permission)
    document = store.get(table, id_)
    # Do not infer ownership from a parent or fall back to the default tenant.
    if not isinstance(document, dict) or document.get("organization_id") != actor.organization_id:
        raise AccessError(404, "NOT_FOUND", f"{what or table.rstrip('s')} not found.")
    return document


def assert_document(
    actor: Actor,
    document: Optional[Mapping[str, Any]],
    *,
    what: str = "document",
) -> Mapping[str, Any]:
    require_actor(actor, "read")
    if not isinstance(document, Mapping) or document.get("organization_id") != actor.organization_id:
        raise AccessError(404, "NOT_FOUND", f"{what} not found.")
    return document


def assert_project(store: Any, actor: Actor, project_id: str, permission: str = "read"):
    return scoped_get(store, actor, "projects", project_id, permission=permission, what="project")


def assert_target(store: Any, actor: Actor, target_id: str, permission: str = "read"):
    return scoped_get(store, actor, "targets", target_id, permission=permission, what="target")


def assert_run(store: Any, actor: Actor, run_id: str, permission: str = "read"):
    return scoped_get(store, actor, "runs", run_id, permission=permission, what="run")


def assert_plan(store: Any, actor: Actor, plan_id: str, permission: str = "read"):
    return scoped_get(store, actor, "plans", plan_id, permission=permission, what="plan")


def assert_attempt(store: Any, actor: Actor, attempt_id: str, permission: str = "read"):
    return scoped_get(store, actor, "attempts", attempt_id, permission=permission, what="attempt")


def assert_finding(store: Any, actor: Actor, finding_id: str, permission: str = "read"):
    return scoped_get(store, actor, "findings", finding_id, permission=permission, what="finding")


def _owned_payload(actor: Actor, document: Mapping[str, Any]) -> Dict[str, Any]:
    if not isinstance(document, Mapping):
        raise AccessError(400, "INVALID_DOCUMENT", "A document object is required.")
    owned = dict(document)
    owned.pop("organizationId", None)
    owned["organization_id"] = actor.organization_id
    return owned


def scoped_insert(
    store: Any,
    actor: Actor,
    table: str,
    document: Mapping[str, Any],
    *,
    permission: str = "create",
):
    """Organization-stamped insert/upsert which cannot replace another tenant."""

    require_actor(actor, permission)
    owned = _owned_payload(actor, document)
    id_ = owned.get("id")
    if isinstance(id_, str) and id_:
        existing = store.get(table, id_)
        if existing is not None:
            assert_document(actor, existing, what=table.rstrip("s"))
    return store.insert(table, owned)


def scoped_create(
    store: Any,
    actor: Actor,
    table: str,
    document: Mapping[str, Any],
    *,
    permission: str = "create",
):
    require_actor(actor, permission)
    return store.create(table, _owned_payload(actor, document))


def scoped_update(
    store: Any,
    actor: Actor,
    table: str,
    id_: str,
    patch: Mapping[str, Any],
    *,
    permission: str = "edit",
    what: Optional[str] = None,
):
    scoped_get(store, actor, table, id_, permission=permission, what=what)
    owned_patch = _owned_payload(actor, patch)
    if "id" in owned_patch and owned_patch["id"] != id_:
        raise AccessError(400, "IMMUTABLE_ID", "A document id cannot be changed by a scoped update.")
    owned_patch["id"] = id_
    updated = store.update(table, id_, owned_patch)
    if updated is None:
        raise AccessError(404, "NOT_FOUND", f"{what or table.rstrip('s')} not found.")
    return updated


def scoped_delete(
    store: Any,
    actor: Actor,
    table: str,
    id_: str,
    *,
    permission: str = "delete",
    what: Optional[str] = None,
) -> bool:
    scoped_get(store, actor, table, id_, permission=permission, what=what)
    if not store.delete(table, id_):
        raise AccessError(404, "NOT_FOUND", f"{what or table.rstrip('s')} not found.")
    return True


def scoped_delete_where(
    store: Any,
    actor: Actor,
    table: str,
    *,
    permission: str = "delete",
    **filters: Any,
) -> int:
    require_actor(actor, permission)
    documents = scoped_list(store, actor, table, permission=permission, **filters)
    deleted = 0
    for document in documents:
        # Re-check ownership at the mutation boundary and tolerate an object
        # already removed by a concurrent cascade.
        scoped_get(store, actor, table, document["id"], permission=permission)
        deleted += bool(store.delete(table, document["id"]))
    return deleted


def assign_default_organization(
    store_or_db: Any,
    organization_id: str = DEFAULT_ORGANIZATION_ID,
    *,
    collections: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Explicit one-time backfill for unowned engine documents only.

    This function is never called on import.  It refuses Node-owned collections,
    updates only missing/null/empty ownership, and leaves every other document
    byte-for-byte untouched.  Scoped helpers continue to deny any unowned record
    left after the migration.
    """

    organization_id = _validate_organization(organization_id)
    selected = tuple(ENGINE_COLLECTIONS if collections is None else collections)
    unknown = set(selected).difference(ENGINE_COLLECTIONS)
    if unknown or _NODE_COLLECTIONS.intersection(selected):
        raise ValueError(f"refusing organization backfill for non-engine collections: {sorted(unknown)}")
    if len(set(selected)) != len(selected):
        raise ValueError("backfill collections must not contain duplicates")

    db = getattr(store_or_db, "_db", store_or_db)
    modified: Dict[str, int] = {}
    unowned = {
        "$or": (
            {"organization_id": {"$exists": False}},
            {"organization_id": None},
            {"organization_id": ""},
        )
    }
    for table in selected:
        result = db[table].update_many(unowned, {"$set": {"organization_id": organization_id}})
        modified[table] = int(result.modified_count)
    return {
        "organization_id": organization_id,
        "modified": sum(modified.values()),
        "collections": modified,
    }


# Short, integration-friendly aliases.
get_scoped = scoped_get
list_scoped = scoped_list
count_scoped = scoped_count
insert_scoped = scoped_insert
update_scoped = scoped_update
delete_scoped = scoped_delete
