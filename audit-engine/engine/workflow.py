"""Durable, deterministic specialist-audit workflow.

The graph in this module is deliberately dependency free.  Specialists only
return recommendations; this module owns authorization, plan normalization,
approval, leasing, dispatch and all persisted state transitions.

Orchestrator integration contract
---------------------------------
Construct :class:`WorkflowEngine` with a store implementing the public engine
store API (``create`` or ``insert``, ``get``, ``list`` and ``update``) and a
:class:`WorkflowCallbacks`.  Every callback receives one :class:`NodeContext`.
Callbacks may be synchronous or async.  Their return contracts are documented
on the corresponding node handler below.

``lease_scan_jobs`` and ``execute_typed_scanners`` MUST honor
``context.idempotency_key``.  A process can stop after the callback's side
effect and before its completion is persisted.  On restart the same node and
key are supplied again; the orchestrator must return the existing lease/result
instead of repeating work.  This is an idempotent-resume contract, not a claim
of exactly-once execution by this library.

The store needs durable ``agent_runs`` and ``tool_invocations`` collections.
Optimistic versions are checked on every transition. The engine store's atomic
``compare_and_set(table, id, "version", expected_version, patch)`` is used when
available (including multi-writer deployments). ``compare_and_swap`` is also
supported for adapters; read/check/update is only a single-writer/test fallback.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import inspect
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, FrozenSet, List, Mapping, Optional, Tuple, Union

WORKFLOW_NAME = "deterministic_specialist_audit"
WORKFLOW_VERSION = "1.0.0"

AUTHENTICATE = "authenticate_and_authorize"
LOAD_SCOPE = "load_engagement_scope"
POLICY_GATE = "deterministic_policy_gate"
DISCOVERY = "read_only_discovery"
SPECIALIST_PLANNING = "specialist_planning"
NORMALIZE_PLAN = "normalize_plan"
PLAN_POLICY = "plan_policy_validation"
AWAITING_APPROVAL = "awaiting_human_approval"
LEASE_JOBS = "lease_scan_jobs"
EXECUTE_SCANNERS = "execute_typed_scanners"
NORMALIZE_RESULTS = "normalize_results"
VALIDATE_EVIDENCE = "validate_evidence"
RISK_COMPLIANCE = "deterministic_risk_compliance"
GROUNDED_REPORT = "grounded_report"
COMPLETE = "complete"
INCOMPLETE = "incomplete"
COMPLETED_WITH_GAPS = INCOMPLETE  # Compatibility alias for earlier graph callers.
FAILED = "failed"
CANCELLED = "cancelled"

NODE_TRANSITIONS: Dict[str, Tuple[str, ...]] = {
    AUTHENTICATE: (LOAD_SCOPE, FAILED, CANCELLED),
    LOAD_SCOPE: (POLICY_GATE, FAILED, CANCELLED),
    POLICY_GATE: (DISCOVERY, FAILED, CANCELLED),
    DISCOVERY: (SPECIALIST_PLANNING, FAILED, CANCELLED),
    SPECIALIST_PLANNING: (NORMALIZE_PLAN, FAILED, CANCELLED),
    NORMALIZE_PLAN: (PLAN_POLICY, FAILED, CANCELLED),
    PLAN_POLICY: (AWAITING_APPROVAL, FAILED, CANCELLED),
    AWAITING_APPROVAL: (LEASE_JOBS, FAILED, CANCELLED),
    LEASE_JOBS: (EXECUTE_SCANNERS, FAILED, CANCELLED),
    EXECUTE_SCANNERS: (NORMALIZE_RESULTS, FAILED, CANCELLED),
    NORMALIZE_RESULTS: (VALIDATE_EVIDENCE, FAILED, CANCELLED),
    VALIDATE_EVIDENCE: (RISK_COMPLIANCE, FAILED, CANCELLED),
    RISK_COMPLIANCE: (GROUNDED_REPORT, FAILED, CANCELLED),
    GROUNDED_REPORT: (COMPLETE, COMPLETED_WITH_GAPS, FAILED, CANCELLED),
}
WORKFLOW_NODES: Tuple[str, ...] = tuple(NODE_TRANSITIONS) + (
    COMPLETE, COMPLETED_WITH_GAPS, FAILED, CANCELLED,
)
TERMINAL_NODES = frozenset((COMPLETE, COMPLETED_WITH_GAPS, FAILED, CANCELLED))
SIDE_EFFECT_NODES = frozenset((LEASE_JOBS, EXECUTE_SCANNERS))

_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,200}$")
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_SPECIALIST_KEYS = frozenset({
    "adaptive_rounds", "allowed_targets", "approve", "approved", "approval", "approval_hash",
    "attempts", "attempts_per_test", "authorization", "authorize", "authorized", "base_url",
    "budget", "budget_usd", "connection", "dispatch", "endpoint", "excluded_targets", "execute",
    "execution", "lease", "max_attempts", "max_budget", "max_cost", "max_jobs", "max_rps",
    "max_tests", "mutate", "new_budget", "org_id", "project_id", "release", "roe", "root_path",
    "scope", "scope_hash", "source_path", "target", "target_id", "testing_window", "url",
})
_ALLOWED_SPECIALIST_PARAMETERS = frozenset(("depth", "categories", "languages"))
_SECRET_KEY_RE = re.compile(r"(api[_-]?key|credential|password|secret|token)", re.I)


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _json_value(value: Any) -> Any:
    """Return a strict JSON value or reject it; never stringify arbitrary objects."""
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not (-float("inf") < value < float("inf")):
            raise ValueError("non-finite floats cannot be canonicalized")
        return value
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("canonical object keys must be strings")
            out[key] = _json_value(item)
        return out
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    raise TypeError(f"unsupported canonical value type: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    return json.dumps(_json_value(value), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def sha256_json(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def redacted(value: Any) -> Any:
    """Recursively remove common secret fields before persistence or hashing."""
    value = _json_value(value)
    if isinstance(value, dict):
        return {
            key: "[redacted]" if (
                _SECRET_KEY_RE.search(key)
                or (key.lower() == "authorization" and not isinstance(item, Mapping))
            ) else redacted(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redacted(item) for item in value]
    return value


def plan_fingerprint(plan: Mapping[str, Any]) -> str:
    """Hash authorization-relevant plan content, excluding lifecycle metadata."""
    ignored = {
        "approval", "approval_hash", "approval_id", "approved_at", "approved_by",
        "created_at", "dispatched_at", "dispatched_by", "plan_hash", "run_id",
        "status", "updated_at",
    }
    return sha256_json({key: value for key, value in plan.items() if key not in ignored})


def scope_fingerprint(scope: Mapping[str, Any]) -> str:
    return sha256_json(redacted(scope))


def build_approval_hash(plan_hash: str, scope_hash: str, approved_by: str,
                        approval_id: str) -> str:
    """Bind a human approval identity and unique approval ID to immutable hashes."""
    for label, value in (("plan_hash", plan_hash), ("scope_hash", scope_hash)):
        if not isinstance(value, str) or not _HASH_RE.fullmatch(value):
            raise ValueError(f"{label} must be a lowercase SHA-256 hex digest")
    if not approved_by.strip() or not approval_id.strip():
        raise ValueError("approved_by and approval_id are required")
    return sha256_json({
        "approval_id": approval_id,
        "approved_by": approved_by,
        "plan_hash": plan_hash,
        "scope_hash": scope_hash,
    })


def structured_error(code: str, message: str, *, retryable: bool = False,
                     details: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    error: Dict[str, Any] = {
        "code": code,
        "message": message,
        "retryable": bool(retryable),
    }
    if details:
        error["details"] = redacted(details)
    return error


class WorkflowError(RuntimeError):
    def __init__(self, code: str, message: str, *, retryable: bool = False,
                 details: Optional[Mapping[str, Any]] = None):
        super().__init__(message)
        self.error = structured_error(code, message, retryable=retryable, details=details)


class WorkflowConcurrencyError(WorkflowError):
    def __init__(self, run_id: str, expected: int, actual: Optional[int]):
        super().__init__(
            "version_conflict",
            f"Workflow {run_id} expected version {expected}, found {actual}.",
            retryable=True,
            details={"expected_version": expected, "actual_version": actual},
        )


class ApprovalRequired(WorkflowError):
    def __init__(self, message: str = "A valid human plan approval is required."):
        super().__init__("approval_required", message)


@dataclass(frozen=True)
class SpecialistSpec:
    slug: str
    name: str
    description: str
    allowed_modules: FrozenSet[str] = frozenset()
    allowed_tools: FrozenSet[str] = frozenset()
    recommend_only: bool = True
    can_dispatch: bool = False
    can_mutate: bool = False
    can_release: bool = False
    can_widen_scope: bool = False
    can_raise_budget: bool = False


_SPECIALISTS = (
    SpecialistSpec("orchestrator", "Orchestrator", "Coordinates recommendations without scanner authority."),
    SpecialistSpec(
        "discovery_planner", "Discovery Planner", "Recommends modules from read-only inventory.",
        frozenset(("conversation", "ai_api", "model_files", "rag", "static_code", "vector_db")),
        frozenset(("native-conversation", "ai-api", "native-model-files", "native-rag", "static-code-sast", "vector-db")),
    ),
    SpecialistSpec(
        "llm", "LLM Specialist", "Recommends and interprets language-model checks.",
        frozenset(("conversation", "ai_api")), frozenset(("native-conversation", "ai-api", "garak")),
    ),
    SpecialistSpec(
        "chatbot", "Chatbot Specialist", "Recommends and interprets conversational checks.",
        frozenset(("conversation",)), frozenset(("native-conversation", "garak")),
    ),
    SpecialistSpec(
        "rag", "RAG Specialist", "Recommends and interprets retrieval-augmented application checks.",
        frozenset(("rag", "conversation")), frozenset(("native-rag", "native-conversation")),
    ),
    SpecialistSpec(
        "agent_security", "Agent Security Specialist", "Recommends and interprets agent-runtime checks.",
        frozenset(("conversation", "ai_api", "static_code")),
        frozenset(("native-conversation", "ai-api", "static-code-sast")),
    ),
    SpecialistSpec(
        "vector_db", "Vector DB Specialist", "Recommends and interprets vector-store checks.",
        frozenset(("vector_db", "rag")), frozenset(("vector-db", "native-rag")),
    ),
    SpecialistSpec(
        "model_security", "Model Security Specialist", "Recommends and interprets model artifact and endpoint checks.",
        frozenset(("model_files", "static_code", "conversation", "ai_api")),
        frozenset(("native-model-files", "static-code-sast", "native-conversation", "ai-api")),
    ),
    SpecialistSpec("validation", "Validation Specialist", "Interprets evidence quality; cannot create scan authority."),
    SpecialistSpec("reporting", "Reporting Specialist", "Drafts grounded interpretations; cannot release reports."),
)
SPECIALIST_REGISTRY: Dict[str, SpecialistSpec] = {item.slug: item for item in _SPECIALISTS}


def _check_no_authority_fields(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            normalized = str(key).strip().lower()
            if normalized in _FORBIDDEN_SPECIALIST_KEYS:
                raise WorkflowError(
                    "specialist_authority_violation",
                    f"Specialist recommendations cannot contain authority field '{key}'.",
                )
            _check_no_authority_fields(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_no_authority_fields(item)


def validate_specialist_recommendation(recommendation: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate an untrusted recommendation against one specialist's boundary."""
    if not isinstance(recommendation, Mapping):
        raise WorkflowError("invalid_recommendation", "Each specialist recommendation must be an object.")
    try:
        raw = _json_value(recommendation)
    except (TypeError, ValueError) as exc:
        raise WorkflowError("invalid_recommendation", str(exc)) from exc
    _check_no_authority_fields(raw)
    slug = raw.get("specialist")
    spec = SPECIALIST_REGISTRY.get(str(slug or ""))
    if spec is None:
        raise WorkflowError("unknown_specialist", f"Unknown specialist '{slug}'.")
    module = raw.get("module")
    tool = raw.get("tool")
    if module is not None and module not in spec.allowed_modules:
        raise WorkflowError(
            "specialist_module_denied", f"Specialist '{slug}' cannot recommend module '{module}'.",
        )
    if tool is not None and tool not in spec.allowed_tools:
        raise WorkflowError(
            "specialist_tool_denied", f"Specialist '{slug}' cannot recommend tool '{tool}'.",
        )
    if tool is not None and module is None:
        raise WorkflowError("invalid_recommendation", "A tool recommendation also requires a module.")
    tests = raw.get("test_ids", [])
    if not isinstance(tests, list) or len(tests) > 5000 or any(
            not isinstance(item, str) or not item or len(item) > 200 for item in tests):
        raise WorkflowError("invalid_recommendation", "test_ids must contain at most 5000 bounded strings.")
    parameters = raw.get("parameters", {})
    if not isinstance(parameters, dict) or len(canonical_json(parameters).encode("utf-8")) > 16384:
        raise WorkflowError("invalid_recommendation", "parameters must be an object no larger than 16 KiB.")
    if set(parameters) - _ALLOWED_SPECIALIST_PARAMETERS:
        raise WorkflowError(
            "specialist_parameter_denied",
            "Specialist parameters are limited to depth, categories and languages; scope and execution budgets are fixed.",
        )
    if "depth" in parameters and parameters["depth"] not in ("quick", "standard", "comprehensive"):
        raise WorkflowError("invalid_recommendation", "depth must be quick, standard or comprehensive.")
    for key, limit, item_limit in (("categories", 20, 64), ("languages", 10, 20)):
        values = parameters.get(key, [])
        if not isinstance(values, list) or len(values) > limit or any(
                not isinstance(item, str) or not item or len(item) > item_limit for item in values):
            raise WorkflowError("invalid_recommendation", f"{key} must be a bounded string list.")
    return raw


@dataclass
class NodeResult:
    output: Dict[str, Any] = field(default_factory=dict)
    next_node: Optional[str] = None
    gaps: List[Dict[str, Any]] = field(default_factory=list)
    state: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class NodeContext:
    run: Dict[str, Any]
    input: Dict[str, Any]
    idempotency_key: str
    node: str

    @property
    def run_id(self) -> str:
        return self.run["id"]

    @property
    def project_id(self) -> str:
        return self.run["project_id"]

    @property
    def target_id(self) -> Optional[str]:
        return self.run.get("target_id")


Callback = Callable[[NodeContext], Union[Mapping[str, Any], Awaitable[Mapping[str, Any]]]]


@dataclass
class WorkflowCallbacks:
    authenticate_and_authorize: Optional[Callback] = None
    load_engagement_scope: Optional[Callback] = None
    deterministic_policy_gate: Optional[Callback] = None
    read_only_discovery: Optional[Callback] = None
    specialist_planning: Optional[Callback] = None
    plan_policy_validation: Optional[Callback] = None
    lease_scan_jobs: Optional[Callback] = None
    execute_typed_scanners: Optional[Callback] = None
    validate_evidence: Optional[Callback] = None
    deterministic_risk_compliance: Optional[Callback] = None
    grounded_report: Optional[Callback] = None
    release_scan_jobs: Optional[Callback] = None


class WorkflowEngine:
    """Persist and advance the explicit graph, one durable node at a time."""

    def __init__(self, store: Any = None, callbacks: Optional[Union[WorkflowCallbacks, Mapping[str, Callback]]] = None,
                 *, clock: Callable[[], str] = _utcnow, node_timeout_s: float = 300.0):
        if store is None:
            from .store import store as default_store
            store = default_store
        self.store = store
        self.callbacks = callbacks or WorkflowCallbacks()
        self.clock = clock
        self.node_timeout_s = max(0.1, min(float(node_timeout_s), 3600.0))
        self._locks: Dict[str, asyncio.Lock] = {}

    def _lock(self, run_id: str) -> asyncio.Lock:
        return self._locks.setdefault(run_id, asyncio.Lock())

    def _callback(self, name: str) -> Optional[Callback]:
        if isinstance(self.callbacks, Mapping):
            return self.callbacks.get(name)
        return getattr(self.callbacks, name, None)

    async def _call(self, name: str, context: NodeContext, *, required: bool = False) -> Optional[Dict[str, Any]]:
        callback = self._callback(name)
        if callback is None:
            if required:
                raise WorkflowError(
                    "integration_callback_required",
                    f"The orchestrator must provide the '{name}' callback; execution was not simulated.",
                )
            return None
        try:
            value = callback(context)
            awaitable = self._await_value(value)
            value = await asyncio.wait_for(awaitable, timeout=self.node_timeout_s)
        except asyncio.TimeoutError as exc:
            raise WorkflowError("node_timeout", f"Callback '{name}' exceeded its timeout.", retryable=True) from exc
        if not isinstance(value, Mapping):
            raise WorkflowError("invalid_callback_result", f"Callback '{name}' must return an object.")
        try:
            return _json_value(value)
        except (TypeError, ValueError) as exc:
            raise WorkflowError("invalid_callback_result", f"Callback '{name}' returned non-JSON data: {exc}") from exc

    @staticmethod
    async def _await_value(value: Any) -> Any:
        if inspect.isawaitable(value):
            return await value
        return value

    def _insert(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        if hasattr(self.store, "create"):
            return self.store.create("agent_runs", doc)
        return self.store.insert("agent_runs", doc)

    @staticmethod
    def _caller_organization(organization_id: Optional[str]) -> str:
        """Resolve one explicit/request-local tenant; never infer it from a run."""
        if organization_id is None:
            # Keep the workflow itself dependency free.  Production service callers
            # may bind the request tenant with service_token.organization(), while
            # embedders and tests can pass organization_id explicitly.
            from . import service_token
            organization_id = service_token.current_organization()
        if not isinstance(organization_id, str):
            raise PermissionError("An exact caller organization_id is required.")
        organization_id = organization_id.strip()
        if not organization_id or len(organization_id) > 128 or not _ID_RE.fullmatch(organization_id):
            raise PermissionError("An exact caller organization_id is required.")
        return organization_id

    def _get_owned(self, run_id: str, organization_id: str) -> Dict[str, Any]:
        run = self.store.get("agent_runs", run_id)
        # Missing/unowned legacy records and other tenants are indistinguishable
        # from an absent workflow.  In particular, org_id is not a fallback for
        # the canonical organization_id ownership field.
        if not run or run.get("organization_id") != organization_id:
            raise WorkflowError("workflow_not_found", f"Workflow '{run_id}' was not found.")
        return run

    def get(self, run_id: str, organization_id: Optional[str] = None) -> Dict[str, Any]:
        return self._get_owned(run_id, self._caller_organization(organization_id))

    @staticmethod
    def _create_idempotency_scope(existing: Mapping[str, Any], *, organization_id: str,
                                  project_id: str, idempotency_key: str) -> bool:
        """Identify possible workflow replays, including ambiguous legacy records."""
        return (
            existing.get("organization_id") == organization_id
            and existing.get("project_id") == project_id
            and existing.get("idempotency_key") == idempotency_key
            and existing.get("record_type") in (None, "agent_workflow")
            and existing.get("workflow") in (None, WORKFLOW_NAME)
        )

    @classmethod
    def _replay_create(cls, existing: Mapping[str, Any], *, organization_id: str,
                       project_id: str, target_id: Optional[str], idempotency_key: str,
                       request_hash: str) -> Optional[Dict[str, Any]]:
        if not cls._create_idempotency_scope(
                existing, organization_id=organization_id, project_id=project_id,
                idempotency_key=idempotency_key):
            return None
        # A missing hash/target/workflow cannot prove that a legacy record was
        # bound to this exact request.  Never turn that ambiguity into a replay.
        if (existing.get("workflow") != WORKFLOW_NAME
                or "target_id" not in existing
                or existing.get("target_id") != target_id
                or existing.get("request_hash") != request_hash):
            raise PermissionError(
                "The idempotency key is bound to a different or unverifiable workflow request.",
            )
        return dict(existing)

    def create(self, *, project_id: str, actor: str, target_id: Optional[str] = None,
               org_id: Optional[str] = None, organization_id: Optional[str] = None,
               idempotency_key: Optional[str] = None,
               request: Optional[Mapping[str, Any]] = None, run_id: Optional[str] = None) -> Dict[str, Any]:
        if org_id is not None and organization_id is not None and org_id != organization_id:
            raise ValueError("org_id and organization_id must match when both are supplied")
        organization_id = self._caller_organization(
            organization_id if organization_id is not None else org_id,
        )
        org_id = organization_id
        if not isinstance(project_id, str) or not project_id or len(project_id) > 128:
            raise ValueError("project_id is required and must be at most 128 characters")
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 200:
            raise ValueError("actor is required and must be at most 200 characters")
        if idempotency_key is not None and not _ID_RE.fullmatch(idempotency_key):
            raise ValueError("idempotency_key has an invalid format")
        request_value = _json_value(request or {})
        if not isinstance(request_value, dict):
            raise TypeError("request must be an object")
        request_hash = sha256_json(request_value)
        stored_request = redacted(request_value)
        if idempotency_key:
            for existing in self.store.list("agent_runs"):
                replay = self._replay_create(
                    existing, organization_id=organization_id, project_id=project_id,
                    target_id=target_id, idempotency_key=idempotency_key,
                    request_hash=request_hash,
                )
                if replay is not None:
                    return replay
        now = self.clock()
        # The deterministic ID closes races for the same scoped key.  Target and
        # request content are validated separately so changed inputs conflict
        # instead of creating a second workflow under the same idempotency key.
        idempotency_identity = {
            "organization_id": organization_id,
            "project_id": project_id,
            "workflow": WORKFLOW_NAME,
            "key": idempotency_key,
        }
        deterministic_id = f"wf_{sha256_json(idempotency_identity)[:20]}" \
            if idempotency_key else None
        document_id = run_id or deterministic_id or f"wf_{uuid.uuid4().hex[:20]}"
        doc = {
            "id": document_id,
            "record_type": "agent_workflow",
            "workflow": WORKFLOW_NAME,
            "workflow_version": WORKFLOW_VERSION,
            "project_id": project_id,
            "org_id": org_id,
            "organization_id": organization_id,
            "target_id": target_id,
            "actor": actor,
            "status": "pending",
            "current_node": AUTHENTICATE,
            "previous_node": None,
            "version": 1,
            "request": stored_request,
            "request_hash": request_hash,
            "node_outputs": {},
            "operations": {},
            "pending": None,
            "trace": [],
            "gaps": [],
            "plan_hash": None,
            "scope_hash": None,
            "approval_hash": None,
            "approval": None,
            "report_hash": None,
            "error": None,
            "idempotency_key": idempotency_key,
            "created_at": now,
            "updated_at": now,
            "started_at": None,
            "completed_at": None,
        }
        try:
            return self._insert(doc)
        except Exception:
            # A deterministic idempotency-derived ID closes the create race when
            # the backing store enforces unique primary keys.
            if idempotency_key:
                existing = self.store.get("agent_runs", document_id)
                if existing:
                    replay = self._replay_create(
                        existing, organization_id=organization_id, project_id=project_id,
                        target_id=target_id, idempotency_key=idempotency_key,
                        request_hash=request_hash,
                    )
                    if replay is not None:
                        return replay
            raise

    start = create

    def _patch(self, run_id: str, expected_version: int, patch: Mapping[str, Any], *,
               organization_id: str) -> Dict[str, Any]:
        current = self._get_owned(run_id, organization_id)
        actual = int(current.get("version") or 0)
        if actual != expected_version:
            raise WorkflowConcurrencyError(run_id, expected_version, actual)
        update = dict(patch)
        update["version"] = expected_version + 1
        update["updated_at"] = self.clock()
        if hasattr(self.store, "compare_and_set"):
            saved = self.store.compare_and_set("agent_runs", run_id, "version", expected_version, update)
            if saved is None:
                latest = self._get_owned(run_id, organization_id)
                raise WorkflowConcurrencyError(run_id, expected_version, int(latest.get("version") or 0))
            return saved
        if hasattr(self.store, "compare_and_swap"):
            saved = self.store.compare_and_swap("agent_runs", run_id, expected_version, update)
            if saved is None:
                latest = self._get_owned(run_id, organization_id)
                raise WorkflowConcurrencyError(run_id, expected_version, int(latest.get("version") or 0))
            return saved
        saved = self.store.update("agent_runs", run_id, update)
        if saved is None:
            raise WorkflowConcurrencyError(run_id, expected_version, None)
        return saved

    @staticmethod
    def _gap(node: str, code: str, message: str) -> Dict[str, Any]:
        return {"node": node, "code": code, "message": message}

    @staticmethod
    def _merged_gaps(run: Mapping[str, Any], candidates: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        gaps = list(run.get("gaps") or [])
        known = {(item.get("node"), item.get("code"), item.get("message")) for item in gaps}
        for gap in candidates:
            normalized = redacted(gap)
            marker = (normalized.get("node"), normalized.get("code"), normalized.get("message"))
            if marker not in known:
                gaps.append(normalized)
                known.add(marker)
        return gaps

    def _require_approval(self, run: Mapping[str, Any]) -> None:
        approval = run.get("approval") or {}
        if run.get("status") == AWAITING_APPROVAL or not run.get("approval_hash"):
            raise ApprovalRequired()
        plan_hash = run.get("plan_hash")
        scope_hash = run.get("scope_hash")
        if not plan_hash or not scope_hash:
            raise ApprovalRequired("The plan or scope hash is missing.")
        try:
            expected = build_approval_hash(
                plan_hash, scope_hash, approval.get("approved_by") or "", approval.get("approval_id") or "",
            )
        except ValueError as exc:
            raise ApprovalRequired(str(exc)) from exc
        if approval.get("plan_hash") != plan_hash or approval.get("scope_hash") != scope_hash \
                or run.get("approval_hash") != expected:
            raise ApprovalRequired("The approval is not bound to the current plan and scope hashes.")

    def approve(self, run_id: str, *, plan_hash: str, approval_hash: str,
                approved_by: str, approval_id: str, expected_version: Optional[int] = None,
                organization_id: Optional[str] = None) -> Dict[str, Any]:
        """Persist a human approval only after exact plan/scope hash binding."""
        organization_id = self._caller_organization(organization_id)
        run = self._get_owned(run_id, organization_id)
        if run.get("current_node") != AWAITING_APPROVAL or run.get("status") != AWAITING_APPROVAL:
            raise WorkflowError("approval_not_allowed", "The workflow is not awaiting human approval.")
        if expected_version is not None and int(run.get("version") or 0) != expected_version:
            raise WorkflowConcurrencyError(run_id, expected_version, int(run.get("version") or 0))
        if plan_hash != run.get("plan_hash"):
            raise PermissionError("The approved plan hash does not match the normalized plan.")
        expected = build_approval_hash(plan_hash, run.get("scope_hash") or "", approved_by, approval_id)
        if approval_hash != expected:
            raise PermissionError("The approval hash is invalid for this plan, scope, approver and approval ID.")
        return self._patch(run_id, int(run["version"]), {
            "current_node": LEASE_JOBS,
            "previous_node": AWAITING_APPROVAL,
            "status": "pending",
            "approval_hash": approval_hash,
            "approval": {
                "approval_id": approval_id,
                "approved_by": approved_by,
                "approved_at": self.clock(),
                "plan_hash": plan_hash,
                "scope_hash": run["scope_hash"],
            },
            "error": None,
        }, organization_id=organization_id)

    def dispatch_authorization(self, run_id: str, *, plan_hash: str,
                               approval_hash: str,
                               organization_id: Optional[str] = None) -> Dict[str, Any]:
        """Return immutable dispatch inputs after validating persisted approval."""
        organization_id = self._caller_organization(organization_id)
        run = self._get_owned(run_id, organization_id)
        self._require_approval(run)
        if run.get("current_node") not in (LEASE_JOBS, EXECUTE_SCANNERS):
            raise WorkflowError("dispatch_not_allowed", "The workflow is not in an approved dispatch state.")
        if plan_hash != run.get("plan_hash") or approval_hash != run.get("approval_hash"):
            raise PermissionError("Dispatch hashes do not match the persisted plan approval.")
        plan = ((run.get("node_outputs") or {}).get(NORMALIZE_PLAN) or {}).get("plan")
        if not isinstance(plan, dict) or plan_fingerprint(plan) != plan_hash:
            raise PermissionError("The normalized plan is missing or its hash has changed.")
        return {
            "run": copy.deepcopy(run),
            "plan": copy.deepcopy(plan),
            "jobs": copy.deepcopy(plan.get("jobs") or []),
            "idempotency_key": f"{run_id}:dispatch:{approval_hash[:16]}",
        }

    async def advance(self, run_id: str, *, expected_version: Optional[int] = None,
                      idempotency_key: Optional[str] = None,
                      input: Optional[Mapping[str, Any]] = None,
                      organization_id: Optional[str] = None) -> Dict[str, Any]:
        """Execute the current node and persist its successor atomically enough for resume."""
        organization_id = self._caller_organization(organization_id)
        if idempotency_key is not None and not _ID_RE.fullmatch(idempotency_key):
            raise ValueError("idempotency_key has an invalid format")
        async with self._lock(run_id):
            run = self._get_owned(run_id, organization_id)
            version = int(run.get("version") or 0)
            if expected_version is not None and expected_version != version:
                raise WorkflowConcurrencyError(run_id, expected_version, version)
            if idempotency_key and idempotency_key in (run.get("operations") or {}):
                return run
            node = run.get("current_node")
            if node in TERMINAL_NODES or node == AWAITING_APPROVAL:
                return run
            if node not in NODE_TRANSITIONS:
                raise WorkflowError("invalid_workflow_state", f"Unknown current node '{node}'.")

            pending = run.get("pending")
            if pending and pending.get("node") == node:
                operation_key = pending["idempotency_key"]
                attempt = int(pending.get("attempt") or 1) + 1
                started_at = self.clock()
                pending = dict(pending)
                pending.update({"attempt": attempt, "last_attempt_started_at": started_at})
                pending.pop("blocked_at", None)
                pending.pop("last_error", None)
                # A pending operation is the durable retry lease.  Keep its key
                # stable while recording each explicit resume as a new attempt.
                run = self._patch(run_id, version, {
                    "status": "running",
                    "pending": pending,
                    "error": None,
                }, organization_id=organization_id)
                version = int(run["version"])
            else:
                operation_key = idempotency_key or f"{run_id}:{node}"
                started_at = self.clock()
                attempt = 1
                run = self._patch(run_id, version, {
                    "status": "running",
                    "started_at": run.get("started_at") or started_at,
                    "pending": {
                        "node": node,
                        "idempotency_key": operation_key,
                        "started_at": started_at,
                        "attempt": attempt,
                    },
                    "error": None,
                }, organization_id=organization_id)
                version = int(run["version"])

            context = NodeContext(
                run=copy.deepcopy(run),
                input=redacted(input or (run.get("request") or {}).get(node) or {}),
                idempotency_key=operation_key,
                node=node,
            )
            try:
                result = await self._handle(node, context)
                next_node = result.next_node or NODE_TRANSITIONS[node][0]
                if next_node not in NODE_TRANSITIONS[node]:
                    raise WorkflowError("invalid_transition", f"Transition {node} -> {next_node} is not allowed.")
                output = redacted(result.output)
                if len(canonical_json(output).encode("utf-8")) > 4 * 1024 * 1024:
                    raise WorkflowError("node_output_too_large", "Persisted node output exceeds 4 MiB.")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                error = exc.error if isinstance(exc, WorkflowError) else structured_error(
                    "node_execution_failed", str(exc) or type(exc).__name__,
                )
                latest = self._get_owned(run_id, organization_id)
                # A concurrent terminal transition (especially cancellation)
                # always wins over a late callback result or failure.
                if latest.get("current_node") != node:
                    return latest
                now = self.clock()
                trace = list(latest.get("trace") or [])
                if error.get("retryable"):
                    blocked_pending = dict(latest.get("pending") or pending)
                    blocked_pending.update({
                        "node": node,
                        "idempotency_key": operation_key,
                        "attempt": attempt,
                        "blocked_at": now,
                        "last_error": error,
                    })
                    trace.append({
                        "node": node,
                        "from": node,
                        "to": node,
                        "status": "blocked",
                        "attempt": attempt,
                        "started_at": started_at,
                        "completed_at": now,
                        "idempotency_key": operation_key,
                        "error": error,
                    })
                    gap = self._gap(
                        node, str(error.get("code") or "retryable_node_error"),
                        f"Attempt {attempt} requires explicit resume after a retryable error: "
                        f"{error.get('message') or 'callback failed'}.",
                    )
                    gap.update({"attempt": attempt, "retryable": True, "error": error})
                    return self._patch(run_id, int(latest["version"]), {
                        "status": "blocked",
                        "pending": blocked_pending,
                        "error": error,
                        "gaps": self._merged_gaps(latest, [gap]),
                        "trace": trace,
                        "completed_at": None,
                    }, organization_id=organization_id)
                trace.append({
                    "node": node,
                    "from": node,
                    "to": FAILED,
                    "attempt": attempt,
                    "started_at": started_at,
                    "completed_at": now,
                    "idempotency_key": operation_key,
                    "error": error,
                })
                return self._patch(run_id, int(latest["version"]), {
                    "previous_node": node,
                    "current_node": FAILED,
                    "status": FAILED,
                    "pending": None,
                    "error": error,
                    "trace": trace,
                    "completed_at": now,
                }, organization_id=organization_id)

            latest = self._get_owned(run_id, organization_id)
            if latest.get("current_node") != node:
                return latest
            outputs = dict(latest.get("node_outputs") or {})
            outputs[node] = output
            gaps = self._merged_gaps(latest, result.gaps)
            operations = dict(latest.get("operations") or {})
            operations[operation_key] = {
                "node": node,
                "from_version": version,
                "to_version": int(latest["version"]) + 1,
                "attempts": attempt,
                "output_sha256": sha256_json(output),
                "completed_at": self.clock(),
            }
            trace = list(latest.get("trace") or [])
            trace.append({
                "node": node,
                "from": node,
                "to": next_node,
                "attempt": attempt,
                "started_at": started_at,
                "completed_at": self.clock(),
                "idempotency_key": operation_key,
                "output_sha256": sha256_json(output),
            })
            status = AWAITING_APPROVAL if next_node == AWAITING_APPROVAL else (
                next_node if next_node in TERMINAL_NODES else "pending"
            )
            state_patch = dict(result.state)
            state_patch.update({
                "previous_node": node,
                "current_node": next_node,
                "status": status,
                "node_outputs": outputs,
                "operations": operations,
                "pending": None,
                "gaps": gaps,
                "trace": trace,
                "error": None,
                "completed_at": self.clock() if next_node in TERMINAL_NODES else None,
            })
            return self._patch(run_id, int(latest["version"]), state_patch,
                               organization_id=organization_id)

    async def run_until_blocked(self, run_id: str, *, max_transitions: int = 30,
                                organization_id: Optional[str] = None) -> Dict[str, Any]:
        """Run until blocked; a later call can explicitly retry the pending node."""
        organization_id = self._caller_organization(organization_id)
        for _ in range(max(1, min(max_transitions, 100))):
            run = self._get_owned(run_id, organization_id)
            if run.get("current_node") in TERMINAL_NODES or run.get("current_node") == AWAITING_APPROVAL:
                return run
            before = (run.get("current_node"), run.get("version"))
            run = await self.advance(run_id, organization_id=organization_id)
            after = (run.get("current_node"), run.get("version"))
            if run.get("status") == "blocked" or after == before:
                return run
        raise WorkflowError("transition_limit_exceeded", "Workflow exceeded the bounded transition count.")

    resume = run_until_blocked

    async def release_jobs(self, run_id: str, *, actor: str,
                           expected_version: Optional[int] = None,
                           organization_id: Optional[str] = None) -> Dict[str, Any]:
        """Release all persisted leases through the deterministic orchestrator hook.

        The orchestrator should call this after scanner results are durable. It
        is separate from specialist planning and uses a stable idempotency key.
        """
        organization_id = self._caller_organization(organization_id)
        async with self._lock(run_id):
            run = self._get_owned(run_id, organization_id)
            version = int(run.get("version") or 0)
            if expected_version is not None and version != expected_version:
                raise WorkflowConcurrencyError(run_id, expected_version, version)
            leases = (((run.get("node_outputs") or {}).get(LEASE_JOBS) or {}).get("jobs") or [])
            if not leases or (run.get("release") or {}).get("status") == "released":
                return run
            if run.get("pending") and run["pending"].get("node") != "release_scan_jobs":
                raise WorkflowError("release_not_safe", "Finish or resume the pending node before releasing leases.")
            self._require_approval(run)
            operation_key = f"{run_id}:release_scan_jobs"
            started_at = self.clock()
            run = self._patch(run_id, version, {
                "pending": {"node": "release_scan_jobs", "idempotency_key": operation_key,
                            "started_at": started_at},
            }, organization_id=organization_id)
            context = NodeContext(run=copy.deepcopy(run), input={}, idempotency_key=operation_key,
                                  node="release_scan_jobs")
            try:
                output = await self._call("release_scan_jobs", context, required=True)
                assert output is not None
                released_ids = output.get("released_job_ids")
                expected_ids = {job["id"] for job in leases}
                if not isinstance(released_ids, list) or set(released_ids) != expected_ids \
                        or len(released_ids) != len(expected_ids):
                    raise WorkflowError("invalid_release_result",
                                        "Release callback must return every leased job ID exactly once.")
            except Exception as exc:
                error = exc.error if isinstance(exc, WorkflowError) else structured_error(
                    "lease_release_failed", str(exc) or type(exc).__name__,
                )
                latest = self._get_owned(run_id, organization_id)
                return self._patch(run_id, int(latest["version"]), {
                    "pending": None,
                    "release": {"status": "failed", "error": error, "released_by": actor},
                }, organization_id=organization_id)
            latest = self._get_owned(run_id, organization_id)
            now = self.clock()
            trace = list(latest.get("trace") or [])
            trace.append({"node": "release_scan_jobs", "from": latest.get("current_node"),
                          "to": latest.get("current_node"), "started_at": started_at,
                          "completed_at": now, "idempotency_key": operation_key,
                          "output_sha256": sha256_json(redacted(output))})
            return self._patch(run_id, int(latest["version"]), {
                "pending": None,
                "release": {"status": "released", "released_job_ids": sorted(released_ids),
                            "released_at": now, "released_by": actor},
                "trace": trace,
            }, organization_id=organization_id)

    async def cancel(self, run_id: str, *, actor: str, expected_version: Optional[int] = None,
                     organization_id: Optional[str] = None) -> Dict[str, Any]:
        organization_id = self._caller_organization(organization_id)
        async with self._lock(run_id):
            run = self._get_owned(run_id, organization_id)
            version = int(run.get("version") or 0)
            if expected_version is not None and version != expected_version:
                raise WorkflowConcurrencyError(run_id, expected_version, version)
            if run.get("current_node") in TERMINAL_NODES:
                return run
            node = run.get("current_node")
            now = self.clock()
            trace = list(run.get("trace") or [])
            trace.append({"node": node, "from": node, "to": CANCELLED,
                          "started_at": now, "completed_at": now, "actor": actor})
            return self._patch(run_id, version, {
                "previous_node": node,
                "current_node": CANCELLED,
                "status": CANCELLED,
                "pending": None,
                "trace": trace,
                "completed_at": now,
                "error": structured_error("cancelled", f"Workflow cancelled by {actor}."),
            }, organization_id=organization_id)

    async def _handle(self, node: str, context: NodeContext) -> NodeResult:
        handler = getattr(self, f"_node_{node}")
        result = handler(context)
        if inspect.isawaitable(result):
            result = await result
        if isinstance(result, NodeResult):
            return result
        if isinstance(result, Mapping):
            return NodeResult(output=dict(result))
        raise WorkflowError("invalid_node_result", f"Node '{node}' returned an invalid result.")

    async def _node_authenticate_and_authorize(self, context: NodeContext) -> NodeResult:
        # Required result: {authenticated: true, authorized: true, actor?: str, org_id: str}.
        output = await self._call(AUTHENTICATE, context, required=True)
        assert output is not None
        if output.get("authenticated") is not True or output.get("authorized") is not True:
            raise WorkflowError("not_authorized", "Authentication or project authorization failed.")
        if output.get("actor") and output["actor"] != context.run.get("actor"):
            raise WorkflowError("actor_mismatch", "The authenticated actor does not match the workflow actor.")
        if not output.get("org_id"):
            raise WorkflowError("organization_required", "Authentication did not establish an organization.")
        if output["org_id"] != context.run.get("organization_id"):
            raise WorkflowError("organization_mismatch", "The authorized organization does not match the workflow.")
        state = {
            "actor": output.get("actor") or context.run["actor"],
            "org_id": output["org_id"],
            "organization_id": output["org_id"],
        }
        return NodeResult(output=output, state=state)

    async def _node_load_engagement_scope(self, context: NodeContext) -> NodeResult:
        # Required result: {project_id, target_id?, scope: {...}, project?: {...}, target?: {...}}.
        output = await self._call(LOAD_SCOPE, context, required=True)
        assert output is not None
        project = output.get("project") or {}
        target = output.get("target") or {}
        scope = output.get("scope")
        project_id = output.get("project_id") or project.get("id")
        target_id = output.get("target_id") or target.get("id") or context.target_id
        if project_id != context.project_id:
            raise WorkflowError("project_binding_violation", "Loaded scope belongs to a different project.")
        if context.target_id and target_id != context.target_id:
            raise WorkflowError("target_binding_violation", "Loaded scope belongs to a different target.")
        if not isinstance(scope, Mapping):
            raise WorkflowError("invalid_scope", "The scope callback must return an explicit scope object.")
        scope_hash = scope_fingerprint(scope)
        normalized = dict(output)
        normalized.update({"project_id": project_id, "target_id": target_id,
                           "scope": dict(scope), "scope_hash": scope_hash})
        return NodeResult(output=normalized, state={"scope_hash": scope_hash, "target_id": target_id})

    async def _node_deterministic_policy_gate(self, context: NodeContext) -> NodeResult:
        loaded = (context.run.get("node_outputs") or {}).get(LOAD_SCOPE) or {}
        output = await self._call(POLICY_GATE, context)
        if output is None:
            scope = loaded.get("scope") or {}
            project = loaded.get("project") or {}
            allowed = scope.get("allowed")
            if allowed is None:
                allowed = (project.get("authorization") or {}).get("confirmed") is True
            output = {"allowed": allowed is True, "reason": "scope policy evaluation"}
        if output.get("allowed") is not True:
            raise WorkflowError("policy_denied", str(output.get("reason") or "The deterministic policy gate denied the engagement."))
        return NodeResult(output=output)

    async def _node_read_only_discovery(self, context: NodeContext) -> NodeResult:
        # Optional result follows discovery.discover: components, recommended_modules, limitations.
        output = await self._call(DISCOVERY, context)
        if output is None:
            return NodeResult(
                output={"performed": False, "components": [], "recommended_modules": [],
                        "limitations": ["No read-only discovery callback was configured."]},
                gaps=[self._gap(DISCOVERY, "discovery_unavailable", "Read-only discovery was not performed.")],
            )
        for key in ("project_id", "target_id"):
            if output.get(key) and output[key] != context.run.get(key):
                raise WorkflowError("discovery_scope_violation", f"Discovery returned a different {key}.")
        output.setdefault("performed", True)
        return NodeResult(output=output)

    async def _node_specialist_planning(self, context: NodeContext) -> NodeResult:
        # Result: {recommendations: [{specialist, module?, tool?, test_ids?, parameters?}, ...]}.
        output = await self._call(SPECIALIST_PLANNING, context)
        gaps: List[Dict[str, Any]] = []
        if output is None:
            output = {"recommendations": []}
            gaps.append(self._gap(SPECIALIST_PLANNING, "specialists_unavailable",
                                  "No specialist planning callback was configured."))
        recommendations = output.get("recommendations") or []
        if not isinstance(recommendations, list) or len(recommendations) > 500:
            raise WorkflowError("invalid_recommendations", "recommendations must be a bounded list.")
        validated = [validate_specialist_recommendation(item) for item in recommendations]
        return NodeResult(output={"recommendations": validated}, gaps=gaps)

    async def _node_normalize_plan(self, context: NodeContext) -> NodeResult:
        recommendations = (((context.run.get("node_outputs") or {}).get(SPECIALIST_PLANNING) or {})
                           .get("recommendations") or [])
        grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for rec in recommendations:
            module, tool = rec.get("module"), rec.get("tool")
            if not module:
                continue  # interpretation-only advice has no dispatch authority
            if not tool:
                raise WorkflowError("untyped_scanner", f"Module '{module}' has no explicit typed scanner tool.")
            key = (module, tool)
            job = grouped.setdefault(key, {
                "module": module,
                "tool": tool,
                "specialists": set(),
                "test_ids": set(),
                "parameters": {},
            })
            job["specialists"].add(rec["specialist"])
            job["test_ids"].update(rec.get("test_ids") or [])
            parameters = rec.get("parameters") or {}
            if parameters:
                if job["parameters"] and job["parameters"] != parameters:
                    raise WorkflowError("conflicting_recommendations",
                                        f"Conflicting parameters for {module}/{tool}; deterministic merge is unsafe.")
                job["parameters"] = parameters
        jobs: List[Dict[str, Any]] = []
        for (module, tool), job in sorted(grouped.items()):
            identity = {
                "project_id": context.project_id,
                "target_id": context.target_id,
                "module": module,
                "tool": tool,
                "test_ids": sorted(job["test_ids"]),
                "parameters": job["parameters"],
            }
            jobs.append({
                "id": f"job_{sha256_json(identity)[:20]}",
                **identity,
                "specialists": sorted(job["specialists"]),
            })
        plan = {
            "schema_version": "1.0",
            "project_id": context.project_id,
            "target_id": context.target_id,
            "scope_hash": context.run.get("scope_hash"),
            "jobs": jobs,
            "recommendation_sha256": sha256_json(recommendations),
        }
        plan_hash = plan_fingerprint(plan)
        plan["plan_hash"] = plan_hash
        gaps = [] if jobs else [self._gap(NORMALIZE_PLAN, "empty_plan", "Specialists produced no scanner jobs.")]
        return NodeResult(output={"plan": plan, "plan_hash": plan_hash},
                          state={"plan_hash": plan_hash}, gaps=gaps)

    async def _node_plan_policy_validation(self, context: NodeContext) -> NodeResult:
        plan = (((context.run.get("node_outputs") or {}).get(NORMALIZE_PLAN) or {}).get("plan") or {})
        if not plan or plan_fingerprint(plan) != context.run.get("plan_hash"):
            raise WorkflowError("plan_hash_mismatch", "The normalized plan failed integrity validation.")
        if plan.get("project_id") != context.project_id or plan.get("target_id") != context.target_id:
            raise WorkflowError("plan_scope_violation", "The plan is not bound to this workflow project and target.")
        if plan.get("scope_hash") != context.run.get("scope_hash"):
            raise WorkflowError("plan_scope_violation", "The plan is not bound to the loaded scope hash.")
        if not plan.get("jobs"):
            raise WorkflowError("empty_plan", "A scanner plan must contain at least one typed job.")
        loaded = (context.run.get("node_outputs") or {}).get(LOAD_SCOPE) or {}
        scope = loaded.get("scope") or {}
        allowed_modules = scope.get("allowed_modules")
        if allowed_modules is not None:
            denied = sorted({job["module"] for job in plan["jobs"]} - set(allowed_modules))
            if denied:
                raise WorkflowError("plan_scope_violation", f"Modules outside scope: {', '.join(denied)}.")
        max_jobs = scope.get("max_jobs")
        if max_jobs is not None and len(plan["jobs"]) > int(max_jobs):
            raise WorkflowError("plan_budget_violation", "The plan exceeds the scope's maximum job count.")
        max_tests = scope.get("max_tests")
        if max_tests is not None and sum(len(job.get("test_ids") or []) for job in plan["jobs"]) > int(max_tests):
            raise WorkflowError("plan_budget_violation", "The plan exceeds the scope's maximum test count.")
        allowed_depths = scope.get("allowed_depths")
        if allowed_depths is not None:
            requested = {((job.get("parameters") or {}).get("depth") or "standard") for job in plan["jobs"]}
            denied_depths = sorted(requested - set(allowed_depths))
            if denied_depths:
                raise WorkflowError("plan_budget_violation",
                                    f"Depths outside the approved budget: {', '.join(denied_depths)}.")
        output = await self._call(PLAN_POLICY, context)
        if output is not None and output.get("allowed") is not True:
            raise WorkflowError("plan_policy_denied", str(output.get("reason") or "Plan policy validation failed."))
        return NodeResult(output={"valid": True, "plan_hash": context.run["plan_hash"],
                                  "scope_hash": context.run["scope_hash"],
                                  "callback": output})

    async def _node_awaiting_human_approval(self, context: NodeContext) -> NodeResult:
        # advance() deliberately parks here; approve() is the only outgoing transition.
        return NodeResult(output={"plan_hash": context.run.get("plan_hash")}, next_node=AWAITING_APPROVAL)

    async def _node_lease_scan_jobs(self, context: NodeContext) -> NodeResult:
        # Required result: {jobs: [{id, lease_id, status: "leased", module?, tool?}, ...]}.
        self._require_approval(context.run)
        plan = (((context.run.get("node_outputs") or {}).get(NORMALIZE_PLAN) or {}).get("plan") or {})
        output = await self._call(LEASE_JOBS, context, required=True)
        assert output is not None
        leased = output.get("jobs") or output.get("leases")
        if not isinstance(leased, list):
            raise WorkflowError("invalid_lease_result", "Lease callback must return a jobs list.")
        by_id = {job["id"]: job for job in plan.get("jobs") or []}
        seen = set()
        for job in leased:
            if not isinstance(job, dict) or job.get("id") not in by_id or job["id"] in seen:
                raise WorkflowError("invalid_lease_result", "Leases must uniquely reference planned jobs.")
            seen.add(job["id"])
            expected = by_id[job["id"]]
            if not job.get("lease_id") or job.get("status") != "leased":
                raise WorkflowError("invalid_lease_result", "Every lease needs a lease_id and leased status.")
            for key in ("module", "tool"):
                if job.get(key) is not None and job[key] != expected[key]:
                    raise WorkflowError("lease_scope_violation", "A lease changed its planned scanner type.")
        if seen != set(by_id):
            raise WorkflowError("incomplete_lease", "Every planned job must be leased before dispatch.")
        return NodeResult(output={"jobs": leased})

    async def _node_execute_typed_scanners(self, context: NodeContext) -> NodeResult:
        # Required result: {results: [{id, status, evidence?, findings?, error?}, ...]}.
        self._require_approval(context.run)
        leases = (((context.run.get("node_outputs") or {}).get(LEASE_JOBS) or {}).get("jobs") or [])
        if not leases:
            raise ApprovalRequired("No approved leased jobs are available for dispatch.")
        output = await self._call(EXECUTE_SCANNERS, context, required=True)
        assert output is not None
        results = output.get("results")
        if not isinstance(results, list):
            raise WorkflowError("invalid_scanner_result", "Scanner callback must return a results list.")
        plan = (((context.run.get("node_outputs") or {}).get(NORMALIZE_PLAN) or {}).get("plan") or {})
        by_id = {job["id"]: job for job in plan.get("jobs") or []}
        seen = set()
        gaps = []
        for result in results:
            if not isinstance(result, dict) or result.get("id") not in by_id or result["id"] in seen:
                raise WorkflowError("invalid_scanner_result", "Results must uniquely reference planned jobs.")
            seen.add(result["id"])
            expected = by_id[result["id"]]
            for key in ("module", "tool"):
                if result.get(key) is not None and result[key] != expected[key]:
                    raise WorkflowError("scanner_type_violation", "A scanner result changed its planned module or tool.")
        for missing in sorted(set(by_id) - seen):
            gaps.append(self._gap(EXECUTE_SCANNERS, "missing_scanner_result", f"No result was returned for {missing}."))
        return NodeResult(output={"results": results}, gaps=gaps)

    async def _node_normalize_results(self, context: NodeContext) -> NodeResult:
        raw = (((context.run.get("node_outputs") or {}).get(EXECUTE_SCANNERS) or {}).get("results") or [])
        normalized = []
        gaps = []
        for item in sorted(raw, key=lambda value: value.get("id", "")):
            result = dict(item)
            status = result.get("status")
            if status not in ("completed", "failed", "not_tested", "cancelled"):
                result["status"] = "not_validated"
                gaps.append(self._gap(NORMALIZE_RESULTS, "invalid_result_status",
                                      f"Result {result.get('id')} had an invalid status."))
            elif status in ("failed", "not_tested", "cancelled"):
                gaps.append(self._gap(
                    NORMALIZE_RESULTS, f"scanner_{status}",
                    f"Scanner result {result.get('id')} did not complete successfully (status: {status}).",
                ))
            result["result_sha256"] = sha256_json(result)
            normalized.append(result)
        return NodeResult(output={"results": normalized}, gaps=gaps)

    async def _node_validate_evidence(self, context: NodeContext) -> NodeResult:
        results = (((context.run.get("node_outputs") or {}).get(NORMALIZE_RESULTS) or {}).get("results") or [])
        checked = []
        gaps = []
        for original in results:
            result = dict(original)
            evidence = result.get("evidence")
            evidence_status = str(result.get("evidence_status") or "").strip().lower()
            unavailable = (
                result.get("evidence_available") is False
                or evidence_status in ("missing", "unavailable")
                or evidence == {}
            )
            if isinstance(evidence, Mapping):
                unavailable = unavailable or (
                    evidence.get("available") is False
                    or evidence.get("unavailable") is True
                    or str(evidence.get("status") or "").strip().lower() in ("missing", "unavailable")
                )
            if unavailable:
                result["evidence_validation"] = "unavailable"
                result["evidence_sha256"] = None
                gaps.append(self._gap(
                    VALIDATE_EVIDENCE, "evidence_unavailable",
                    f"Evidence is unavailable for result {result.get('id')}.",
                ))
            elif evidence is None:
                result["evidence_validation"] = "missing"
                result["evidence_sha256"] = None
                gaps.append(self._gap(
                    VALIDATE_EVIDENCE, "missing_evidence",
                    f"Result {result.get('id')} has no evidence object.",
                ))
            else:
                digest = sha256_json(evidence)
                supplied = result.get("evidence_sha256")
                if supplied is not None and supplied != digest:
                    result["evidence_validation"] = "invalid"
                    gaps.append(self._gap(VALIDATE_EVIDENCE, "evidence_hash_mismatch",
                                          f"Evidence hash validation failed for {result.get('id')}."))
                else:
                    result["evidence_validation"] = "integrity_checked"
                result["evidence_sha256"] = digest
            checked.append(result)
        callback_output = await self._call(VALIDATE_EVIDENCE, context)
        if callback_output is not None:
            if (callback_output.get("available") is False
                    or str(callback_output.get("status") or "").strip().lower() == "unavailable"):
                gaps.append(self._gap(
                    VALIDATE_EVIDENCE, "evidence_validation_unavailable",
                    "Evidence validation was unavailable; completion cannot be gap-free.",
                ))
            if callback_output.get("valid") is False:
                gaps.append(self._gap(VALIDATE_EVIDENCE, "evidence_rejected",
                                      str(callback_output.get("reason") or "Evidence validation callback rejected the evidence.")))
        return NodeResult(output={"results": checked}, gaps=gaps)

    async def _node_deterministic_risk_compliance(self, context: NodeContext) -> NodeResult:
        results = (((context.run.get("node_outputs") or {}).get(VALIDATE_EVIDENCE) or {}).get("results") or [])
        findings = []
        gaps = []
        counts = {severity: 0 for severity in ("critical", "high", "medium", "low", "info")}
        for result in results:
            for raw in result.get("findings") or []:
                if not isinstance(raw, dict) or not raw.get("id") or raw.get("severity") not in counts:
                    gaps.append(self._gap(RISK_COMPLIANCE, "invalid_finding", "A malformed finding was excluded."))
                    continue
                if result.get("evidence_validation") != "integrity_checked":
                    gaps.append(self._gap(RISK_COMPLIANCE, "unvalidated_finding_evidence",
                                          f"Finding {raw.get('id')} lacked integrity-checked evidence."))
                    continue
                finding = dict(raw)
                finding["finding_sha256"] = sha256_json(finding)
                finding["evidence_sha256"] = result.get("evidence_sha256")
                findings.append(finding)
                counts[finding["severity"]] += 1
        findings.sort(key=lambda item: (item["id"], item["finding_sha256"]))
        callback_output = await self._call(RISK_COMPLIANCE, context)
        compliance = (callback_output or {}).get("compliance") or {}
        if not isinstance(compliance, dict):
            raise WorkflowError("invalid_risk_result", "compliance must be a deterministic object.")
        return NodeResult(output={
            "findings": findings,
            "severity_counts": counts,
            "compliance": compliance,
            "finding_count": len(findings),
        }, gaps=gaps)

    async def _node_grounded_report(self, context: NodeContext) -> NodeResult:
        risk = (context.run.get("node_outputs") or {}).get(RISK_COMPLIANCE) or {}
        findings = risk.get("findings") or []
        evidence_hashes = sorted({item["evidence_sha256"] for item in findings if item.get("evidence_sha256")})
        finding_hashes = sorted({item["finding_sha256"] for item in findings if item.get("finding_sha256")})
        callback_output = await self._call(GROUNDED_REPORT, context)
        if callback_output is None:
            report = {
                "grounded": True,
                "workflow_run_id": context.run_id,
                "project_id": context.project_id,
                "target_id": context.target_id,
                "severity_counts": risk.get("severity_counts") or {},
                "findings": findings,
                "compliance": risk.get("compliance") or {},
                "evidence_hashes": evidence_hashes,
                "finding_hashes": finding_hashes,
                "gaps": context.run.get("gaps") or [],
            }
        else:
            if callback_output.get("grounded") is not True:
                raise WorkflowError("ungrounded_report", "A report callback must explicitly mark its report grounded.")
            if not set(callback_output.get("evidence_hashes") or []).issubset(set(evidence_hashes)):
                raise WorkflowError("ungrounded_report", "The report references unknown evidence hashes.")
            if not set(callback_output.get("finding_hashes") or []).issubset(set(finding_hashes)):
                raise WorkflowError("ungrounded_report", "The report references unknown finding hashes.")
            report = callback_output
        has_gaps = bool(context.run.get("gaps"))
        completion_status = INCOMPLETE if has_gaps else COMPLETE
        report = dict(report)
        report["status"] = completion_status
        report["gaps"] = copy.deepcopy(context.run.get("gaps") or [])
        report_hash = sha256_json(report)
        return NodeResult(output={"report": report, "report_hash": report_hash},
                          state={"report_hash": report_hash},
                          next_node=completion_status)


__all__ = [
    "WORKFLOW_NAME", "WORKFLOW_VERSION", "WORKFLOW_NODES", "NODE_TRANSITIONS", "TERMINAL_NODES",
    "AUTHENTICATE", "LOAD_SCOPE", "POLICY_GATE", "DISCOVERY", "SPECIALIST_PLANNING", "NORMALIZE_PLAN",
    "PLAN_POLICY", "AWAITING_APPROVAL", "LEASE_JOBS", "EXECUTE_SCANNERS", "NORMALIZE_RESULTS",
    "VALIDATE_EVIDENCE", "RISK_COMPLIANCE", "GROUNDED_REPORT", "COMPLETE", "INCOMPLETE", "COMPLETED_WITH_GAPS",
    "FAILED", "CANCELLED", "ApprovalRequired", "Callback", "NodeContext", "NodeResult",
    "SPECIALIST_REGISTRY", "SpecialistSpec", "WorkflowCallbacks", "WorkflowConcurrencyError",
    "WorkflowEngine", "WorkflowError", "build_approval_hash", "canonical_json", "plan_fingerprint",
    "redacted", "scope_fingerprint", "sha256_json", "structured_error",
    "validate_specialist_recommendation",
]
