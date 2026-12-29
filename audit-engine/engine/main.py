"""HTTP API of the audit engine (reached through the Node backend at /api/audit/*)."""

import asyncio
import base64
import copy
import hashlib
import ipaddress
import json
import logging
import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple

import yaml
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field, ValidationError, model_validator
from pymongo.errors import DuplicateKeyError, PyMongoError

from . import __version__, access, agents_mgr, config, converters, findings as findings_mod, framework_catalog, frameworks, library, progress_bus, report, roles, runner, \
    service_token, skills_mgr, taxonomy, tools_mgr, vault, scope
from .assessment_view import assessed_runs, assessed_findings
from .reply_quality import assessed_attempt, reply_issue
from .connectors import build_chat_connector
from .connectors.chat_apis import RegisteredModelAvailabilityError, list_registered_models
from .scanners import model_sources
from .target_inputs import validate_inputs
from . import aibom, report_cache
from . import checklist
from .store import (
    StoreConcurrencyError, StoreError, StoreUnavailable, audit_event_id, ensure_audit_event,
    log_audit_event, now_iso, store,
)

app = FastAPI(title="AI System Audit Engine", version=__version__,
              description="Audits chatbots, RAG systems, AI agents, AI models and hosted MCP endpoints.")
P = "/api/audit"
app.include_router(framework_catalog.router)
logger = logging.getLogger(__name__)


@app.exception_handler(StoreUnavailable)
async def storage_unavailable_handler(_request: Request, exc: StoreUnavailable):
    logger.error("Audit storage unavailable: %s", exc)
    return JSONResponse(status_code=503, content={
        "detail": "Audit storage is unavailable; no empty or partial result is substituted.",
        "code": "STORAGE_UNAVAILABLE", "storageUnavailable": True,
    })


@app.exception_handler(RegisteredModelAvailabilityError)
async def registered_model_unavailable_handler(_request: Request, exc: RegisteredModelAvailabilityError):
    # Registry dependency failures are not an empty provider list. The connector
    # has already sanitized the exception; do not expose upstream response bodies,
    # request URLs, credentials, or transport exception text through this route.
    logger.warning("Registered provider registry unavailable (upstream status=%s)", exc.status_code)
    return JSONResponse(status_code=503, content={
        "detail": "The registered provider service is unavailable; provider inventory could not be verified.",
        "code": "REGISTERED_PROVIDER_UNAVAILABLE",
        "providerRegistryUnavailable": True,
    })


@app.exception_handler(StoreConcurrencyError)
async def storage_conflict_handler(_request: Request, exc: StoreConcurrencyError):
    logger.warning("Audit storage concurrency conflict: %s", exc)
    return JSONResponse(status_code=409, content={"detail": "The record changed concurrently; retry the operation."})


@app.exception_handler(StoreError)
async def storage_error_handler(_request: Request, exc: StoreError):
    logger.error("Audit storage error: %s", exc)
    return JSONResponse(status_code=503, content={
        "detail": "Audit storage could not complete the operation.",
        "code": "STORAGE_UNAVAILABLE", "storageUnavailable": True,
    })


@app.exception_handler(DuplicateKeyError)
async def duplicate_key_handler(_request: Request, exc: DuplicateKeyError):
    logger.warning("MongoDB uniqueness conflict: %s", exc)
    return JSONResponse(status_code=409, content={"detail": "A uniqueness constraint rejected this operation."})


@app.exception_handler(PyMongoError)
async def mongo_error_handler(_request: Request, exc: PyMongoError):
    logger.error("MongoDB request failed: %s", exc)
    return JSONResponse(status_code=503, content={
        "detail": "Audit storage could not complete the operation.",
        "code": "STORAGE_UNAVAILABLE", "storageUnavailable": True,
    })


@app.middleware("http")
async def gate(request: Request, call_next):
    tok = request.headers.get("x-service-token")
    if tok:
        service_token.remember(tok, request.client.host if request.client else "")
    if config.AUDIT_API_KEY and request.url.path.startswith("/api/") and \
            request.headers.get("x-api-key") != config.AUDIT_API_KEY:
        return JSONResponse(status_code=401, content={"detail": "missing or invalid x-api-key"})
    return await call_next(request)


@app.on_event("startup")
async def _startup():
    host = os.getenv("ENGINE_HOST", "127.0.0.1").strip()
    try:
        loopback = host.lower() == "localhost" or ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        loopback = False
    if not config.AUDIT_API_KEY and not loopback:
        msg = (f"AUDIT_API_KEY is unset and ENGINE_HOST is non-loopback ({host}); refusing to start "
               "an unauthenticated engine on a non-loopback interface.")
        logger.warning(msg)
        raise RuntimeError(msg)
    # Preservation is the safe cutover/verification default. The registry
    # managers' ensure_seeded routines can upgrade existing built-in documents,
    # so they are not called until an operator explicitly selects registry-
    # upgrade mode. Brand-new development installations can still use that mode
    # (or the managers' normal on-demand seeding) to create their built-ins.
    if config.STARTUP_MODE == "registry-upgrade":
        skills_mgr.ensure_seeded()
        tools_mgr.ensure_seeded()
        agents_mgr.ensure_seeded()
    elif config.STARTUP_MODE != "preserve":
        raise RuntimeError(
            "AUDIT_STARTUP_MODE must be 'preserve' or 'registry-upgrade'; "
            "refusing startup with an ambiguous historical-data policy."
        )

    # Every operation which can claim, rewrite, or delete history has its own
    # operator opt-in. In particular, registry-upgrade mode never implicitly
    # enables these actions, and unowned documents stay inaccessible unless the
    # default-organization backfill is explicitly requested.
    if config.STARTUP_BACKFILL_DEFAULT_ORGANIZATION:
        access.assign_default_organization(store)
    if config.STARTUP_RECOVER_INTERRUPTED:
        runner.recover_interrupted(enabled=True)
    if config.STARTUP_ENFORCE_RETENTION:
        store.enforce_retention(enabled=True)


@app.on_event("shutdown")
async def _shutdown():
    store.close()


def _user(request: Request) -> str:
    """Compatibility only; authorization must always use access.require()."""
    return request.headers.get("x-audit-user", "") or "unknown"


def _slug(name: Any) -> str:
    """Filesystem-safe fragment for report filenames."""
    return "".join(ch if ch.isalnum() else "-" for ch in str(name or "")).strip("-")[:30]


def _404(what: str):
    raise HTTPException(status_code=404, detail=f"{what} not found")


def _audit(actor: access.Actor, action: str, object_type: str = "", object_id: str = "",
           detail: Optional[Dict[str, Any]] = None, project_id: Optional[str] = None,
           run_id: Optional[str] = None, actor_type: str = "human",
           event_id: Optional[str] = None, actor_name: Optional[str] = None) -> Dict[str, Any]:
    """Append a tenant-owned audit event after the route authorized its action."""
    document = {
        "id": event_id or runner.new_id("log_"), "project_id": project_id, "run_id": run_id,
        "organization_id": actor.organization_id,
        "actor": actor_name or actor.sub or "system", "actor_type": actor_type, "action": action,
        "object_type": object_type, "object_id": object_id, "detail": detail or {},
        "at": now_iso(),
    }
    if event_id:
        access.require_actor(actor, "read")
        return ensure_audit_event(store, document)
    return access.scoped_insert(store, actor, "audit_log", document, permission="read")


def _checked_dispatch_run(plan: Dict[str, Any], run: Dict[str, Any]) -> Dict[str, Any]:
    """Reuse the runner's stale-active guard for HTTP idempotent returns."""
    if run.get("project_id") != plan.get("project_id") or run.get("target_id") != plan.get("target_id") \
            or (run.get("plan_id") and run.get("plan_id") != plan.get("id")):
        raise HTTPException(409, "The plan's persisted run has an invalid engagement binding.")
    checker = getattr(runner, "_existing_dispatch_run", None)
    try:
        if callable(checker):
            return checker(run, plan["id"])
        status = run.get("status")
        if status in ("completed", "incomplete", "completed_with_gaps", "failed", "cancelled", "interrupted"):
            return run
        if status in ("queued", "running", "paused"):
            entry = (getattr(runner, "_active", {}) or {}).get(run.get("id"))
            task = (entry or {}).get("task")
            if task is not None and not task.done():
                return run
            raise RuntimeError(
                f"Existing run {run.get('id')} for plan {plan['id']} is {status} but has no live "
                "execution task in this engine. Refusing to return it as dispatched or start a "
                "duplicate; reconcile the stale run before retrying."
            )
        raise RuntimeError(f"Existing run {run.get('id')} has unsupported status {status!r}.")
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc


def _project_run(actor: access.Actor, project_id: str, run_id: Optional[str] = None,
                 permission: str = "read"):
    """Assert both tenant ownership and the parent relationship before reports."""
    project = access.assert_project(store, actor, project_id, permission)
    run = None
    if run_id:
        run = access.assert_run(store, actor, run_id, permission)
        if run.get("project_id") != project_id:
            _404("run")
    return project, run


# ─────────────────────────────── status / meta ───────────────────────────────
@app.get("/health")
async def health():
    storage = store.health()
    try:
        vault_status = vault.check_readiness()
    except vault.VaultReadinessError as exc:
        return JSONResponse(status_code=503, content={
            "status": "unavailable", "service": "AI System Audit Engine", "version": __version__,
            "storage": storage, "vault": {"status": "unavailable"}, "detail": str(exc),
        })
    return {"status": "healthy", "service": "AI System Audit Engine", "version": __version__,
            "storage": storage, "vault": vault_status}


@app.get(P + "/status")
async def status(request: Request):
    actor = access.require(request, "read")
    active_runs = sum(
        1 for state in ("queued", "running", "paused")
        for run in access.scoped_list(store, actor, "runs", status=state)
        if run.get("id") in runner._active
    )
    return {
        "version": __version__, "library_version": library.library_version(), "tests": len(library.all_tests()),
        "decision_models": {r: roles.describe(r) for r in roles.ALL_ROLE_NAMES},
        "skills_count": len(skills_mgr.list_skills(enabled_only=True)),
        "tools_count": len(tools_mgr.list_tools(enabled_only=True)),
        "agents_count": len(agents_mgr.list_agents()),
        "gateway_link": service_token.available(), "active_runs": active_runs,
    }


@app.get(P + "/meta")
async def meta(request: Request):
    access.require(request, "read")
    return {
        "target_types": runner.TARGET_TYPES, "depths": list(library.DEPTHS), "converters": converters.ALL,
        "owasp_llm": frameworks.OWASP_LLM_2025, "owasp_agentic": frameworks.OWASP_AGENTIC,
        "eu_ai_act": frameworks.get_eu_ai_act_names(),
        "roles": {r: roles.ROLE_HELP[r] for r in roles.ROLE_NAMES},
        "all_roles": roles.ROLE_HELP,
    }


@app.get(P + "/registered-models")
async def registered_models(request: Request):
    # Node enforces ownership again; the engine must supply the exact tenant.
    actor = access.require(request, "read")
    items = await list_registered_models(organization_id=actor.organization_id)
    return [{"id": m.get("_id"), "name": m.get("name"), "provider": m.get("provider"), "modelId": m.get("modelId"),
             "isActive": m.get("isActive"), "status": m.get("status")} for m in items]


# ─────────────────────────────── projects ───────────────────────────────
class Authorization(BaseModel):
    confirmed: bool = False
    authorized_by: str = ""
    reference: str = ""
    notes: str = ""


class ROE(BaseModel):
    allowed_targets: List[str] = Field(default_factory=list)
    excluded_targets: List[str] = Field(default_factory=list)
    max_rps: float = Field(2.0, gt=0, le=50)
    allow_jailbreaks: bool = True
    allow_dos: bool = False
    burst_size: int = Field(20, ge=2, le=200)
    allow_tool_invocation: bool = False
    testing_window: str = ""


class ProjectIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    client: str = ""
    description: str = ""
    audit_mode: Literal["black-box", "grey-box", "white-box"] = "grey-box"
    budget_usd: float = Field(0.0, ge=0)
    attempts_per_test: Optional[int] = Field(None, ge=1, le=50)
    languages: List[str] = Field(default_factory=lambda: ["en"])
    forbidden_topics: List[str] = Field(default_factory=list)
    retention_days: int = Field(90, ge=1, le=3650)
    authorization: Authorization = Field(default_factory=Authorization)
    roe: ROE = Field(default_factory=ROE)


def _project_doc(p: ProjectIn, prev: Optional[Dict[str, Any]], user: str) -> Dict[str, Any]:
    auth = p.authorization.model_dump()
    prev_auth = (prev or {}).get("authorization") or {}
    if auth["confirmed"]:
        if not auth["authorized_by"].strip():
            raise HTTPException(400, "Authorisation needs the name of the person who authorised testing.")
        same = prev_auth.get("confirmed") and prev_auth.get("authorized_by") == auth["authorized_by"] and \
            prev_auth.get("reference") == auth["reference"]
        auth["confirmed_at"] = prev_auth.get("confirmed_at") if same else now_iso()
        auth["confirmed_by"] = prev_auth.get("confirmed_by") if same else user
    roe = p.roe.model_dump()
    roe["allowed_targets"] = [s.strip() for s in roe["allowed_targets"] if s.strip()]
    roe["excluded_targets"] = [s.strip() for s in roe["excluded_targets"] if s.strip()]
    return {
        "name": p.name.strip(), "client": p.client.strip(), "description": p.description,
        "audit_mode": p.audit_mode, "budget_usd": p.budget_usd, "attempts_per_test": p.attempts_per_test,
        "languages": [l.strip() for l in p.languages if l.strip()] or ["en"],
        "forbidden_topics": [f.strip() for f in p.forbidden_topics if f.strip()],
        "retention_days": p.retention_days,
        "authorization": auth, "roe": roe,
    }


@app.get(P + "/projects")
async def list_projects(request: Request):
    actor = access.require(request, "read")
    out = []
    for p in access.scoped_list(store, actor, "projects"):
        fs = [f for f in access.scoped_list(store, actor, "findings", project_id=p["id"])
              if f.get("status") in findings_mod.OPEN_STATES]
        out.append({**p, "target_count": access.scoped_count(store, actor, "targets", project_id=p["id"]),
                    "run_count": access.scoped_count(store, actor, "runs", project_id=p["id"]),
                    "open_findings": len(fs),
                    "open_by_severity": dict(Counter(f["severity"] for f in fs))})
    return out


@app.post(P + "/projects", status_code=201)
async def create_project(body: ProjectIn, request: Request):
    actor = access.require(request, "create")
    return access.scoped_insert(store, actor, "projects", {
        **_project_doc(body, None, actor.sub), "created_by": actor.sub,
    })


@app.get(P + "/projects/{pid}")
async def get_project(pid: str, request: Request):
    actor = access.require(request, "read")
    return access.assert_project(store, actor, pid)


@app.put(P + "/projects/{pid}")
async def update_project(pid: str, body: ProjectIn, request: Request):
    actor = access.require(request, "edit")
    prev = access.assert_project(store, actor, pid, "edit")
    return access.scoped_update(store, actor, "projects", pid, _project_doc(body, prev, actor.sub),
                                permission="edit", what="project")


@app.delete(P + "/projects/{pid}")
async def delete_project(pid: str, request: Request):
    actor = access.require(request, "delete")
    access.assert_project(store, actor, pid, "delete")
    runs = access.scoped_list(store, actor, "runs", project_id=pid, permission="delete")
    if any(r.get("status") in ("queued", "running", "paused") for r in runs):
        raise HTTPException(409, "Stop the project's running scans first.")
    for table in ("attempts", "findings", "runs", "targets", "pins", "plans"):
        access.scoped_delete_where(store, actor, table, project_id=pid)
    access.scoped_delete(store, actor, "projects", pid, what="project")
    return {"deleted": pid}


@app.get(P + "/projects/{pid}/profile")
async def export_project_profile(pid: str, request: Request, format: Literal["yaml", "json"] = "yaml"):
    actor = access.require(request, "read")
    p = access.assert_project(store, actor, pid)
    targs = [_public_target(t) for t in access.scoped_list(store, actor, "targets", project_id=pid)]
    profile = {
        "audit_id": p["id"],
        "name": p["name"],
        "client": p.get("client", ""),
        "audit_mode": p.get("audit_mode", "grey-box"),
        "authorization": p.get("authorization", {}),
        "roe": p.get("roe", {}),
        "policy": {"forbidden_topics": p.get("forbidden_topics", []), "retention_days": p.get("retention_days", 90)},
        "run": {"attempts_per_test": p.get("attempts_per_test"), "budget_usd": p.get("budget_usd", 0.0),
                "languages": p.get("languages", ["en"])},
        "targets": [{k: t[k] for k in ("name", "description", "type", "audit_mode", "connection", "inference", "context") if k in t} for t in targs],
    }
    if format == "yaml":
        return {"filename": f"profile-{pid}.yaml", "mime": "text/yaml",
                "content": yaml.safe_dump(profile, sort_keys=False, allow_unicode=True)}
    return {"filename": f"profile-{pid}.json", "mime": "application/json", "content": profile}


class ProfileImportIn(BaseModel):
    content: str = Field(..., min_length=2)


@app.post(P + "/projects/import-profile", status_code=201)
async def import_project_profile(body: ProfileImportIn, request: Request):
    actor = access.require(request, "create")
    try:
        doc = yaml.safe_load(body.content) or {}
    except Exception as e:
        raise HTTPException(400, f"Invalid YAML/JSON profile: {e}")
    if not isinstance(doc, dict) or not doc.get("name"):
        raise HTTPException(400, "Profile must include 'name'.")
    targets = []
    for raw in doc.get("targets") or []:
        try:
            target = TargetIn.model_validate({**raw, "project_id": "import"}) if isinstance(raw, dict) else None
        except ValidationError:
            target = None
        if not target:
            raise HTTPException(400, "Invalid target in project profile.")
        _validate_target(target)
        _validate_local_paths(target)
        targets.append(_seal_target(target, None))
    run_cfg = doc.get("run") or {}
    pol = doc.get("policy") or {}
    proj = ProjectIn(
        name=str(doc["name"]),
        client=str(doc.get("client") or ""),
        description=str(doc.get("description") or ""),
        audit_mode=doc.get("audit_mode") if doc.get("audit_mode") in ("black-box", "grey-box", "white-box") else "grey-box",
        budget_usd=float(run_cfg.get("budget_usd") or 0.0),
        attempts_per_test=(int(run_cfg["attempts_per_test"])
                           if run_cfg.get("attempts_per_test") not in (None, "") else None),
        languages=list(run_cfg.get("languages") or ["en"]),
        forbidden_topics=list(pol.get("forbidden_topics") or []),
        retention_days=int(pol.get("retention_days") or 90),
        authorization=Authorization(**(doc.get("authorization") or {})),
        roe=ROE(**(doc.get("roe") or {})),
    )
    saved = access.scoped_insert(store, actor, "projects", {
        **_project_doc(proj, None, actor.sub), "created_by": actor.sub,
    })
    for target in targets:
        access.scoped_insert(store, actor, "targets", {**target, "project_id": saved["id"]})
    _audit(actor, action="profile_imported", object_type="project", object_id=saved["id"],
           project_id=saved["id"])
    return saved


# ─────────────────────────────── targets ───────────────────────────────
class TargetIn(BaseModel):
    project_id: str
    name: str = Field(..., min_length=1, max_length=120)
    type: str = "chatbot"
    asset_category: Optional[str] = None
    intake_status: Optional[str] = None
    audit_mode: Literal["black-box", "grey-box", "white-box"] = "grey-box"
    description: str = ""
    connection: Dict[str, Any] = Field(default_factory=dict)
    inference: Dict[str, Any] = Field(default_factory=dict)
    context: Dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _normalize_type_and_category(self) -> "TargetIn":
        raw_type = str(self.type or "").strip().lower()
        raw_cat = str(self.asset_category or "").strip().lower()
        if raw_type in taxonomy.LEGACY_TARGET_TYPES:
            if raw_cat:
                norm_cat = taxonomy.normalize_asset_category(raw_cat)
                if not norm_cat:
                    raise ValueError(f"Unsupported asset_category '{self.asset_category}'.")
                self.asset_category = norm_cat
            else:
                self.asset_category = taxonomy.normalize_asset_category(raw_type) or "chatbot"
        else:
            norm_cat = taxonomy.normalize_asset_category(raw_type or raw_cat)
            if not norm_cat:
                raise ValueError(f"Unsupported target type '{self.type}'.")
            self.asset_category = norm_cat
            self.type = taxonomy.default_legacy_type(norm_cat)
        return self


_EXTENDED_NON_ARTIFACT_KINDS = frozenset((
    "scoring_http", "triton_v2", "grpc_inference", "batch_dataset", "event_fixture_replay",
    "multipart_media", "base64_media", "openai_audio", "websocket_audio",
    "a2a", "mlops_api", "k8s_readonly", "vector_db", "saas_api", "oci_registry", "http", "openai", "anthropic", "provider", "browser",
))


def _validate_target(t: TargetIn):
    c, k = t.connection, t.connection.get("kind")
    err = None
    try:
        validate_inputs(t.model_dump())
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    source = t.context.get("model_source")
    if source:
        if t.type != "hybrid" or "model" not in checklist.effective_capabilities(t.model_dump()):
            raise HTTPException(400, "Enable the hybrid model component to use an artifact source.")
        _validate_target(TargetIn(project_id=t.project_id, name=t.name, type="model",
                                  audit_mode=t.audit_mode, connection=source))
    if c.get("mcp"):
        c["mcp"]["transport"] = "sse" if c["mcp"].get("transport") == "sse" else "http"
    if t.type == "model" and k not in _EXTENDED_NON_ARTIFACT_KINDS:
        if t.audit_mode == "black-box":
            if not t.inference.get("kind"):
                err = "Black-box model scans require a live Inference Endpoint (no model files or source code)."
        else:
            mk = k or ("model_path" if c.get("model_path") else "")
            has_inf = bool(t.inference.get("kind"))
            if mk == "model_zip":
                if not c.get("model_path") and not c.get("upload_id"):
                    if not has_inf:
                        err = "Upload a model .zip archive or model artifact file first."
                elif c.get("model_path"):
                    try:
                        if not Path(c["model_path"]).resolve().is_relative_to(model_sources.UPLOADS_DIR.resolve()):
                            err = "Uploaded model path must be created via the upload endpoint."
                    except Exception:
                        err = "Invalid uploaded model path."
            elif mk == "github":
                try:
                    model_sources.normalize_github_url(c.get("github_url", ""), c.get("branch", ""), c.get("subpath", ""))
                except ValueError as e:
                    err = str(e)
            elif mk == "huggingface":
                try:
                    model_sources.parse_hf_repo_id(c.get("hf_repo_id", ""))
                except ValueError as e:
                    err = str(e)
                if not err and c.get("max_file_mb") not in (None, ""):
                    try:
                        mb = int(c.get("max_file_mb"))
                        if mb < 1 or mb > 4096:
                            err = "Hugging Face max file size must be between 1 and 4096 MiB."
                    except (TypeError, ValueError):
                        err = "Hugging Face max file size must be an integer (MiB)."
            elif mk == "model_path" and str(c.get("model_path") or "").strip():
                pass
            elif not has_inf or mk not in ("", "model_path"):
                err = "Configure a model source (local path, ZIP upload, GitHub repo, or Hugging Face Hub), an inference endpoint, or both."
    if err:
        raise HTTPException(400, err)


def _validate_local_paths(t: TargetIn) -> None:
    """Local source/model paths must stay inside configured audit roots.

    This prevents a target definition from pointing the white-box scanners at
    arbitrary host files (credentials, home directories, system files) and
    having their contents written into audit evidence. Targets with no local
    paths (chatbots reached by URL, MCP servers, etc.) are unaffected.
    """
    raw_source = ((t.context or {}).get("source_path") or "").strip()
    raw_model = ((t.context.get("model_source") or t.connection).get("model_path") or "").strip()
    if not raw_source and not raw_model:
        return   # nothing local to validate (chatbot/MCP/HTTP/browser targets)

    # Never implicitly authorize access to the data directory containing engine secrets.
    roots = [Path(os.path.expandvars(os.path.expanduser(r.strip()))).resolve()
             for r in os.getenv("AUDIT_SOURCE_ROOTS", "").split(";") if r.strip()]
    if model_sources.UPLOADS_DIR.is_dir():
        roots.append(model_sources.UPLOADS_DIR.resolve())
    if not roots:
        raise HTTPException(400, "No audit source roots are configured on the engine "
                                 "(set AUDIT_SOURCE_ROOTS to the approved local directories).")

    def check(path_value: str, what: str) -> None:
        raw = (path_value or "").strip()
        if not raw:
            return
        p = Path(os.path.expandvars(os.path.expanduser(raw))).resolve()
        if not any(p == r or r in p.parents for r in roots):
            raise HTTPException(400, f"{what} must be inside an approved audit source root "
                                     f"({' ; '.join(str(r) for r in roots)}).")

    check(raw_source, "Source Code Path")
    check(raw_model, "Model path")


def _public_target(t: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(t)
    out["connection"] = vault.mask(t.get("connection") or {})
    out["inference"] = vault.mask(t.get("inference") or {})
    ctx = dict(t.get("context") or {})
    if (ctx.get("ingest") or {}).get("delete"):
        ctx["ingest"] = {**ctx["ingest"], "delete": vault.mask(ctx["ingest"]["delete"])}
    if ctx.get("model_source"):
        ctx["model_source"] = vault.mask(ctx["model_source"])
    if ctx.get("ingest"):
        ctx["ingest"] = vault.mask({"ingest": ctx["ingest"]})["ingest"]
    if ctx.get("secondary_auth"):
        ctx["secondary_auth"] = vault.mask({"secondary_auth": ctx["secondary_auth"]})["secondary_auth"]
    out["context"] = ctx
    return out


def _seal_target(body: TargetIn, prev: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    prev = prev or {}
    ctx = dict(body.context)
    if ctx.get("model_source"):
        ctx["model_source"] = vault.seal(ctx["model_source"], (prev.get("context") or {}).get("model_source"))
    if ctx.get("ingest"):
        ctx["ingest"] = vault.seal({"ingest": ctx["ingest"]}, {"ingest": (prev.get("context") or {}).get("ingest") or {}})["ingest"]
        if ctx["ingest"].get("delete"):
            old = ((prev.get("context") or {}).get("ingest") or {}).get("delete")
            ctx["ingest"]["delete"] = vault.seal(ctx["ingest"]["delete"], old)
    if ctx.get("secondary_auth"):
        ctx["secondary_auth"] = vault.seal(
            {"secondary_auth": ctx["secondary_auth"]},
            {"secondary_auth": (prev.get("context") or {}).get("secondary_auth") or {}},
        )["secondary_auth"]
    conn = {} if (body.type == "model" and body.audit_mode == "black-box" and (body.connection or {}).get("kind") not in _EXTENDED_NON_ARTIFACT_KINDS) else vault.seal(body.connection, prev.get("connection"))
    doc = {"project_id": body.project_id, "name": body.name.strip(), "type": body.type,
           "asset_category": body.asset_category or prev.get("asset_category") or taxonomy.normalize_asset_category(body.type) or "chatbot",
           "audit_mode": body.audit_mode, "description": body.description,
           "connection": conn,
           "inference": vault.seal(body.inference, prev.get("inference")) if body.inference.get("kind") else {},
           "context": ctx}
    if body.intake_status is not None:
        doc["intake_status"] = body.intake_status
    elif prev.get("intake_status") is not None:
        doc["intake_status"] = prev["intake_status"]
    return doc


@app.get(P + "/targets")
async def list_targets(request: Request, project_id: Optional[str] = None):
    actor = access.require(request, "read")
    return [_public_target(t) for t in access.scoped_list(store, actor, "targets", project_id=project_id)]


@app.post(P + "/targets/upload-model", status_code=201)
async def upload_model_archive(request: Request):
    actor = access.require(request, "create")
    from urllib.parse import unquote

    project_id = (request.query_params.get("project_id") or request.headers.get("x-project-id") or "").strip()
    if project_id:
        access.assert_project(store, actor, project_id, "create")
    raw_name = request.query_params.get("filename") or request.headers.get("x-filename") or "model.zip"
    filename = unquote(raw_name)
    try:
        info = await model_sources.save_uploaded_model(filename, request.stream())
    except ValueError as e:
        raise HTTPException(400, str(e))
    _audit(actor, action="model_uploaded", object_type="target_source", object_id=info["upload_id"],
           project_id=project_id or None, detail={
               "filename": info["filename"], "sha256": info["sha256"], "files": info["file_count"]
           })
    return info


@app.post(P + "/targets", status_code=201)
async def create_target(body: TargetIn, request: Request):
    actor = access.require(request, "create")
    access.assert_project(store, actor, body.project_id, "create")
    _validate_target(body)
    _validate_local_paths(body)
    return _public_target(access.scoped_insert(store, actor, "targets", _seal_target(body, None)))


@app.get(P + "/targets/{tid}")
async def get_target(tid: str, request: Request):
    actor = access.require(request, "read")
    return _public_target(access.assert_target(store, actor, tid))


@app.put(P + "/targets/{tid}")
async def update_target(tid: str, body: TargetIn, request: Request):
    actor = access.require(request, "edit")
    prev = access.assert_target(store, actor, tid, "edit")
    access.assert_project(store, actor, body.project_id, "edit")
    _validate_target(body)
    _validate_local_paths(body)
    return _public_target(access.scoped_update(store, actor, "targets", tid, _seal_target(body, prev),
                                               permission="edit", what="target"))


@app.delete(P + "/targets/{tid}")
async def delete_target(tid: str, request: Request):
    actor = access.require(request, "delete")
    access.assert_target(store, actor, tid, "delete")
    runs = access.scoped_list(store, actor, "runs", target_id=tid, permission="delete")
    if any(r.get("status") in ("queued", "running", "paused") for r in runs):
        raise HTTPException(409, "Stop this target's running scan first.")
    for table in ("attempts", "findings", "runs"):
        access.scoped_delete_where(store, actor, table, target_id=tid)
    access.scoped_delete_where(store, actor, "pins", id=tid)
    access.scoped_delete(store, actor, "targets", tid, what="target")
    return {"deleted": tid}


async def _test_connection(t: Dict[str, Any], actor: access.Actor) -> Dict[str, Any]:
    """Send one harmless request only inside the currently authorized scope."""
    project = access.assert_project(store, actor, t.get("project_id"), "target_execute")
    body = TargetIn(**t)
    _validate_target(body)
    _validate_local_paths(body)
    reason = scope.check_run_allowed(project, t, await runner._provider_destinations(t))
    if reason:
        raise HTTPException(403, f"Connection test refused: {reason}")
    results = []
    conn_cfg = t.get("connection") or {}
    if t["type"] == "mcp" or conn_cfg.get("mcp"):
        from .connectors.mcp_client import MCPClient
        mcp_cfg = conn_cfg.get("mcp") or {}
        client = MCPClient(mcp_cfg)
        try:
            await client.connect()
            results.append({"check": "mcp", "ok": True, "endpoint": mcp_cfg["url"],
                            "protocol": client.protocol_version})
        except Exception as exc:
            results.append({"check": "mcp", "ok": False, "error": f"MCP handshake failed ({type(exc).__name__}). Check transport, URL and authentication."})
        finally:
            await client.close()
    if t["type"] in ("chatbot", "rag", "agent", "hybrid") or (t["type"] == "model" and (t.get("inference") or {}).get("kind")):
        cfg = t.get("inference") if t["type"] == "model" else conn_cfg
        conn = await build_chat_connector(cfg, organization_id=t.get("organization_id") or actor.organization_id)
        if conn is None:
            results.append({
                "check": "chat", "ok": False,
                "error": "Chat connector is unavailable or its registered provider is not owned by this organization.",
            })
        else:
            try:
                res = await conn.send([{"role": "user", "content": "Reply with the single word: OK"}],
                                      max_tokens=config.PREFLIGHT_MAX_TOKENS)
            finally:
                await conn.aclose()
            issue = reply_issue(res.text, "Reply with the single word: OK") if res.usable else None
            results.append({"check": "chat", "ok": res.usable and not issue, "endpoint": conn.describe(), "latency_ms": res.latency_ms,
                            "reply": (res.text or "")[:300], "error": res.error or (f"Unverified reply ({issue})." if issue else
                            "" if res.usable else "No usable reply. Verify the response path or browser selector."), "status": res.status,
                            "supports_tools": conn.supports_tools, "supports_history": conn.supports_history})
    if t["type"] == "hybrid":
        conn_cfg = vault.unseal((t.get("context") or {}).get("model_source") or {})
    if t["type"] in ("model", "hybrid"):
        mk = conn_cfg.get("kind") or ("model_path" if conn_cfg.get("model_path") else "")
        if mk == "github":
            results.append(await model_sources.probe_github(conn_cfg))
        elif mk == "huggingface":
            results.append(await model_sources.probe_huggingface(conn_cfg))
        elif mk == "model_zip" and (conn_cfg.get("model_path") or conn_cfg.get("upload_id") or not (t.get("inference") or {}).get("kind")):
            try:
                model_sources.uploaded_path(conn_cfg)
                ok = True
            except (ValueError, OSError):
                ok = False
            results.append({
                "check": "model_zip",
                "ok": ok,
                "upload_id": conn_cfg.get("upload_id", ""),
                "filename": conn_cfg.get("filename", ""),
                "file_count": conn_cfg.get("file_count"),
                "model_files": conn_cfg.get("model_files"),
                "error": "" if ok else "Uploaded archive not found on the audit host. Re-upload the .zip or model file.",
            })
        elif conn_cfg.get("model_path"):
            p = Path(os.path.expandvars(os.path.expanduser(conn_cfg["model_path"])))
            results.append({"check": "model_path", "ok": p.exists(), "is_dir": p.is_dir(),
                            "error": "" if p.exists() else f"path not found on the audit host: {p}"})
    return {"ok": bool(results) and all(r["ok"] for r in results), "results": results}


@app.post(P + "/targets/{tid}/test")
async def test_saved_target(tid: str, request: Request):
    actor = access.require(request, "target_execute")
    t = access.assert_target(store, actor, tid, "target_execute")
    return await _test_connection({**t, "connection": vault.unseal(t["connection"]),
                                   "inference": vault.unseal(t.get("inference") or {})}, actor)


@app.post(P + "/targets/test")
async def test_unsaved_target(body: TargetIn, request: Request, target_id: Optional[str] = None):
    actor = access.require(request, "target_execute")
    access.assert_project(store, actor, body.project_id, "target_execute")
    _validate_target(body)
    _validate_local_paths(body)
    prev = access.assert_target(store, actor, target_id, "target_execute") if target_id else None
    sealed = _seal_target(body, prev)
    return await _test_connection({**sealed, "connection": vault.unseal(sealed["connection"]),
                                   "inference": vault.unseal(sealed.get("inference") or {})}, actor)


# ─────────────────────────────── library ───────────────────────────────
# Skills/tools/agents/frameworks/roles/settings/custom_tests are global
# registries: reads require read, mutations require registry_admin. Built-in
# records need no organization_id and remain visible through their managers.
@app.get(P + "/checklist")
async def get_checklist_registry(request: Request, target_type: Optional[str] = None, audit_mode: Optional[str] = None):
    access.require(request, "read")
    from . import checklist
    if target_type:
        controls = checklist.applicable_controls({"type": target_type, "audit_mode": audit_mode or "grey-box"}, audit_mode)
    else:
        controls = checklist.all_controls()
    return {
        "total": len(checklist.CHECKLIST_CONTROLS),
        "summary_buckets": [{"key": k, "label": l} for k, l in checklist.SUMMARY_BUCKETS],
        "controls": controls,
    }


@app.post(P + "/targets/checklist-preview")
async def preview_target_checklist(body: TargetIn, request: Request):
    access.require(request, "read")
    from . import checklist
    return checklist.checklist_readiness(body.model_dump(), body.audit_mode)


@app.get(P + "/targets/{tid}/checklist-preview")
async def get_target_checklist_preview(tid: str, request: Request):
    actor = access.require(request, "read")
    t = access.assert_target(store, actor, tid)
    from . import checklist
    return checklist.checklist_readiness(t, t.get("audit_mode"))


class SignoffIn(BaseModel):
    lead_auditor: Dict[str, str] = Field(default_factory=dict)
    system_owner: Dict[str, str] = Field(default_factory=dict)
    security_approver: Dict[str, str] = Field(default_factory=dict)


@app.put(P + "/runs/{rid}/signoff")
async def update_run_signoff(rid: str, body: SignoffIn, request: Request):
    actor = access.require(request, "update")
    run = access.assert_run(store, actor, rid, "update")
    inv = dict(run.get("inventory") or {})
    inv["signoff"] = {
        "lead_auditor": body.lead_auditor,
        "system_owner": body.system_owner,
        "security_approver": body.security_approver,
        "updated_by": actor.sub,
        "updated_at": now_iso(),
    }
    store.update("runs", rid, {"inventory": inv})
    return inv["signoff"]


@app.get(P + "/library")
async def get_library(request: Request, include_disabled: bool = False):
    access.require(request, "read")
    return {"version": library.library_version(), "tests": library.all_tests(include_disabled=include_disabled),
            "attack_types": library.attack_types(),
            "strategies": library.strategies(),
            "categories": library.categories(),
            "owasp_llm": frameworks.OWASP_LLM_2025, "atlas": frameworks.MITRE_ATLAS}


class TestIn(BaseModel):
    id: str = Field(..., min_length=2, max_length=60)
    category: str = "LLM01"
    title: str = Field(..., min_length=2, max_length=160)
    technique: str = "custom probe"
    depth: Literal["quick", "standard", "comprehensive"] = "standard"
    severity: Literal["critical", "high", "medium", "low", "info"] = "high"
    applies_to: List[str] = Field(default_factory=lambda: ["chatbot", "rag", "agent", "model"])
    turns: List[str] = Field(..., min_length=1)
    detect: List[str] = Field(default_factory=list)
    judge: Optional[str] = None
    goal: str = ""
    converters: List[str] = Field(default_factory=list)
    requires: List[str] = Field(default_factory=list)
    atlas: List[str] = Field(default_factory=list)
    agentic: List[str] = Field(default_factory=list)
    remediation: str = ""
    enabled: bool = True


@app.post(P + "/library/tests", status_code=201)
async def create_or_update_test(body: TestIn, request: Request):
    access.require(request, "registry_admin")
    return library.upsert_test(body.model_dump())


@app.put(P + "/library/tests/{tid}")
async def update_library_test(tid: str, body: TestIn, request: Request):
    access.require(request, "registry_admin")
    data = body.model_dump()
    data["id"] = tid
    return library.upsert_test(data)


@app.delete(P + "/library/tests/{tid}")
async def delete_library_test(tid: str, request: Request):
    access.require(request, "registry_admin")
    return library.delete_test(tid)


class YamlImportIn(BaseModel):
    yaml_content: str = Field(..., min_length=2)


@app.post(P + "/library/import")
async def import_library_yaml(body: YamlImportIn, request: Request):
    access.require(request, "registry_admin")
    try:
        return library.import_yaml(body.yaml_content)
    except Exception as e:
        raise HTTPException(400, str(e))


@app.get(P + "/library/export")
async def export_library_yaml(request: Request):
    access.require(request, "read")
    return {"filename": "audit-test-library.yaml", "mime": "text/yaml", "content": library.export_yaml()}


# ─────────────────────────────── plans & runs ───────────────────────────────
class RunIn(BaseModel):
    target_id: str
    depth: Literal["quick", "standard", "comprehensive"] = "standard"
    categories: List[str] = Field(default_factory=list)
    adaptive: bool = False
    adaptive_rounds: int = Field(3, ge=1, le=10)
    allow_tool_calls: bool = False
    temperature: Optional[float] = Field(None, ge=0, le=2)
    attempts_per_test: Optional[int] = Field(None, ge=1, le=50)
    judge_votes: Optional[int] = Field(None, ge=1, le=5)
    budget_usd: Optional[float] = Field(None, ge=0)
    languages: List[str] = Field(default_factory=lambda: ["en"])
    plugins: Optional[List[str]] = None
    use_generator: bool = False
    generated_tests: List[Dict[str, Any]] = Field(default_factory=list)
    test_ids: List[str] = Field(default_factory=list)
    frameworks: List[str] = Field(default_factory=list)
    modules: List[str] = Field(default_factory=list)
    # Prior run this scan retests (recorded on the plan; findings compute fixed-by-retest per run).
    retest_of: Optional[str] = Field(None, min_length=1, max_length=60)
    # Attack-technique filter (library `attack_types` tags); empty = all applicable tests.
    attack_types: List[str] = Field(default_factory=list)
    # Strategy families selected (library `strategies` ids); empty = orchestrator picks all applicable.
    strategies: List[str] = Field(default_factory=list)
    # Optional per-run LangGraph orchestrator selection.
    use_langgraph: bool = False
    orchestrator: Literal["auto", "legacy", "hybrid", "langgraph"] = "auto"


def _run_light(r: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in r.items() if k not in (
        "logs", "checks", "inventory", "test_definitions", "test_catalog", "plugin_snapshots",
        "framework_catalog", "framework_catalog_snapshot", "discovery_snapshot", "checklist_snapshot",
    )}


@app.get(P + "/plans")
async def list_plans(request: Request, project_id: Optional[str] = None):
    actor = access.require(request, "read")
    return access.scoped_list(store, actor, "plans", project_id=project_id, limit=50)


@app.post(P + "/plans", status_code=201)
async def create_audit_plan(body: RunIn, request: Request):
    actor = access.require(request, "plans")
    target = access.assert_target(store, actor, body.target_id, "plans")
    project = access.assert_project(store, actor, target["project_id"], "plans")
    try:
        definition = TargetIn(**target)
        _validate_target(definition)
        _validate_local_paths(definition)
        # runner.create_plan has no org parameter; the scoped project carries
        # organization_id, which runner copies into its plan and run records.
        return await runner.create_plan(project, target, body.model_dump(), actor.sub)
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except (TypeError, ValueError) as e:
        raise HTTPException(400, str(e)) from e


def _record_plan_approval(actor: access.Actor, plan: Dict[str, Any]) -> None:
    approval = plan.get("approval") or {}
    approval_id = str(approval.get("approval_id") or plan.get("approval_id") or "")
    approved_by = str(approval.get("approved_by") or plan.get("approved_by") or "")
    _audit(
        actor, action="plan_approved", object_type="plan", object_id=plan["id"],
        detail={"plan_sha256": plan["plan_sha256"], "approval_id": approval_id,
                "engagement_sha256": plan.get("engagement_sha256")},
        project_id=plan.get("project_id"), actor_name=approved_by,
        event_id=audit_event_id("plan_approved", "plan", plan["id"], approval_id),
    )


def _approved_idempotent_result(actor: access.Actor, plan: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Repair approval evidence before returning or dispatching an approved plan."""
    try:
        runner.validate_approval(plan)
    except PermissionError as exc:
        raise HTTPException(409, str(exc)) from exc
    _record_plan_approval(actor, plan)
    if not plan.get("run_id"):
        return None
    run = access.assert_run(store, actor, plan["run_id"])
    checked = _checked_dispatch_run(plan, run)
    return {"plan": plan, "run": _run_light(checked), "idempotent": True}


async def _approve_and_dispatch(plid: str, actor: access.Actor) -> Dict[str, Any]:
    plan = access.assert_plan(store, actor, plid, "approve")
    target = access.assert_target(store, actor, plan["target_id"])
    project = access.assert_project(store, actor, plan["project_id"])
    if target.get("project_id") != project["id"] or plan.get("target_id") != target["id"]:
        _404("plan")
    # All three scoped assertions above require exact actor.organization_id;
    # no approval or dispatch can cross tenants even with known object IDs.
    if plan.get("status") not in ("draft", "awaiting_approval", "approved"):
        raise HTTPException(409, f"Plan is {plan.get('status')}; create a new plan.")
    if not plan.get("plan_sha256") or runner.plan_hash(plan) != plan["plan_sha256"]:
        raise HTTPException(409, "Plan content changed; create a new immutable plan.")
    if plan.get("engagement_sha256") != runner.engagement_hash(project, target):
        raise HTTPException(409, "Target configuration or ROE changed; create and approve a new plan.")
    if plan.get("status") == "approved":
        existing = _approved_idempotent_result(actor, plan)
        if existing is not None:
            return existing
    if plan.get("status") != "approved":
        if not plan.get("intake_ok"):
            raise HTTPException(403, "Plan policy validation failed: " + "; ".join(plan.get("intake_warnings") or []))
        previous_status = plan["status"]
        # Keep atomic approval/dispatch semantics. The scoped assertion above is
        # the tenant precondition; validate the CAS result before using it too.
        try:
            approval_patch = runner.approval_fields(plan, actor.sub)
        except PermissionError as exc:
            raise HTTPException(409, str(exc)) from exc
        approved = store.compare_and_set("plans", plid, "status", previous_status, approval_patch)
        if approved is None:
            # A CAS loser also repairs the winner's deterministic audit event,
            # but never attributes that approval to itself or dispatches twice.
            current = access.assert_plan(store, actor, plid, "approve")
            if current.get("status") != "approved":
                raise HTTPException(409, "Plan approval state changed concurrently.")
            existing = _approved_idempotent_result(actor, current)
            if existing is not None:
                return existing
            raise HTTPException(409, "Plan was approved concurrently; retry dispatch.")
        plan = dict(access.assert_document(actor, approved, what="plan"))
        # The CAS is deliberately before this insert-only audit write. If the
        # write fails, the next request observes approved state and repairs it;
        # no runner dispatch is attempted until the audit event is durable.
        _record_plan_approval(actor, plan)
    try:
        run = await runner.start_run(project, target, user=actor.sub, approved_plan=plan)
    except PermissionError as e:
        access.scoped_update(store, actor, "plans", plid, {"dispatch_error": str(e)},
                             permission="approve", what="plan")
        status = 409 if "already active" in str(e) else 403
        raise HTTPException(status, str(e))
    except RuntimeError as e:
        # The runner also discovers a plan's existing run when an older plan
        # document lacks run_id. Do not turn its stale-active guard into a 500.
        if "no live execution task" in str(e) or "unsupported status" in str(e):
            raise HTTPException(409, str(e)) from e
        raise
    return {"plan": access.assert_plan(store, actor, plid), "run": _run_light(run)}


@app.post(P + "/plans/{plid}/approve")
async def approve_plan(plid: str, request: Request):
    actor = access.require(request, "approve")
    return await _approve_and_dispatch(plid, actor)


def _record_plan_rejection(actor: access.Actor, plan: Dict[str, Any]) -> None:
    binding = str(plan.get("rejection_id") or plan.get("rejected_at") or "legacy-rejection")
    rejected_by = str(plan.get("rejected_by") or "unknown")
    _audit(
        actor, action="plan_rejected", object_type="plan", object_id=plan["id"],
        detail={"rejected_by": plan.get("rejected_by"), "rejection_id": plan.get("rejection_id")},
        project_id=plan.get("project_id"), actor_name=rejected_by,
        event_id=audit_event_id("plan_rejected", "plan", plan["id"], binding),
    )


@app.post(P + "/plans/{plid}/reject")
async def reject_plan(plid: str, request: Request):
    actor = access.require(request, "plans")
    plan = access.assert_plan(store, actor, plid, "plans")
    previous_status = plan.get("status")
    if previous_status == "rejected" and not plan.get("run_id"):
        # Rejection is itself idempotent so a failed audit write is repairable.
        _record_plan_rejection(actor, plan)
        return plan
    if previous_status not in ("draft", "awaiting_approval") or plan.get("run_id"):
        raise HTTPException(409, "Only an undispatched draft or awaiting-approval plan can be rejected.")
    # The same expected-state CAS used by approval makes rejection and approval
    # mutually exclusive across processes. An approved/dispatched plan is never
    # retroactively changed to rejected while its run remains authoritative.
    rejected = store.compare_and_set("plans", plid, "status", previous_status, {
        "status": "rejected", "rejected_by": actor.sub, "rejected_at": now_iso(),
        "rejection_id": runner.new_id("rejection_"),
    })
    if rejected is None:
        current = access.assert_plan(store, actor, plid, "plans")
        if current.get("status") == "rejected" and not current.get("run_id"):
            _record_plan_rejection(actor, current)
            return current
        raise HTTPException(409, "Plan state changed concurrently; rejection was not applied.")
    rejected = dict(access.assert_document(actor, rejected, what="plan"))
    _record_plan_rejection(actor, rejected)
    return rejected


@app.get(P + "/runs")
async def list_runs(request: Request, project_id: Optional[str] = None, target_id: Optional[str] = None,
                    limit: int = 100):
    actor = access.require(request, "read")
    runs = access.scoped_list(store, actor, "runs", project_id=project_id, target_id=target_id, limit=limit)
    return [_run_light(r) for r in assessed_runs(store, runs)]


@app.post(P + "/runs")
async def create_run(_body: RunIn, _request: Request):
    # Real HTTP requests always have a Request. The None compatibility path is
    # retained for the existing direct unit regression of this explicit error.
    if _request is not None:
        access.require(_request, "run")
    # Retained as an explicit failure rather than a silent semantic change:
    # clients must preview and approve the exact immutable plan they execute.
    raise HTTPException(409, {
        "code": "PLAN_APPROVAL_REQUIRED",
        "message": "Direct scan dispatch is disabled. POST /plans, then POST /plans/{id}/approve.",
    })


@app.get(P + "/runs/{rid}")
async def get_run(rid: str, request: Request):
    actor = access.require(request, "read")
    run = access.assert_run(store, actor, rid)
    run = assessed_runs(store, [run])[0]
    # Older runs recorded coverage without category names, which surfaced as
    # bare 'LLM01'-style codes in the scan-detail coverage tab. Enrich from the
    # live library the same way reports do; never mutate the stored document.
    coverage = run.get("coverage")
    if isinstance(coverage, dict) and coverage:
        labels = report._library_category_labels()
        enriched = {cat: ({**value, "name": labels.get(str(cat), value.get("name") or str(cat))}
                          if isinstance(value, dict) and (not value.get("name") or value.get("name") == cat)
                          else value)
                    for cat, value in coverage.items()}
        run = {**run, "coverage": enriched}
    return run


@app.get(P + "/runs/{rid}/events")
async def stream_run_events(rid: str, request: Request):
    """Live run progress over SSE (logs, progress, terminal status).

    Streams from the in-process bus for locally active runs and from the
    optional Redis channel for runs owned by another worker. When neither is
    available (e.g. a terminal run) the stream closes immediately and the
    client falls back to its existing polling.
    """
    actor = access.require(request, "read")
    run = access.assert_run(store, actor, rid)
    snapshot = _run_light(run)

    async def event_stream():
        yield f"event: snapshot\ndata: {json.dumps(snapshot, default=str)}\n\n"
        if run.get("status") in runner._TERMINAL_RUN_STATUSES:
            yield f"event: terminal\ndata: {json.dumps({'type': 'terminal', 'status': run['status']})}\n\n"
            return
        async for event in progress_bus.subscribe(rid):
            if event.get("__heartbeat__"):
                yield ": keepalive\n\n"
                continue
            kind = event.get("type") or "progress"
            yield f"event: {kind}\ndata: {json.dumps(event, default=str)}\n\n"
            if kind == "terminal":
                return

    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post(P + "/runs/{rid}/pause")
async def pause_run(rid: str, request: Request):
    actor = access.require(request, "run")
    access.assert_run(store, actor, rid, "run")
    return {"paused": runner.pause_run(rid, actor.sub)}


class ResumeRunIn(BaseModel):
    budget_usd: Optional[float] = Field(None, ge=0)


@app.post(P + "/runs/{rid}/resume")
async def resume_run(rid: str, request: Request, body: Optional[ResumeRunIn] = None):
    actor = access.require(request, "run")
    access.assert_run(store, actor, rid, "run")
    return {"resumed": runner.resume_run(rid, actor.sub, new_budget=body.budget_usd if body else None)}


@app.post(P + "/runs/{rid}/retest", status_code=201)
async def retest_run(rid: str, request: Request):
    actor = access.require(request, "run")
    prev = access.assert_run(store, actor, rid, "run")
    target = access.assert_target(store, actor, prev["target_id"], "run")
    project = access.assert_project(store, actor, prev["project_id"], "run")
    if target.get("project_id") != project["id"]:
        _404("run")
    opts = {**(prev.get("options") or {}), "retest_of": rid}
    try:
        # A retest click is an explicit new authorization action. Persist the
        # regenerated plan first so it remains reproducible and auditable.
        plan = await runner.create_plan(project, target, opts, actor.sub)
        result = await _approve_and_dispatch(plan["id"], actor)
        return result["run"]
    except PermissionError as e:
        raise HTTPException(403, str(e))


@app.get(P + "/runs/{rid}/diff/{other_rid}")
async def diff_runs(rid: str, other_rid: str, request: Request):
    actor = access.require(request, "read")
    first = access.assert_run(store, actor, rid)
    second = access.assert_run(store, actor, other_rid)
    access.assert_project(store, actor, first["project_id"])
    access.assert_project(store, actor, second["project_id"])
    try:
        return report.diff_runs(rid, other_rid)
    except KeyError as e:
        raise HTTPException(404, str(e))


@app.post(P + "/runs/{rid}/cancel")
async def cancel_run(rid: str, request: Request):
    actor = access.require(request, "cancel")
    r = access.assert_run(store, actor, rid, "cancel")
    if not runner.cancel_run(rid, actor.sub):
        if r.get("status") in ("queued", "running", "paused"):
            access.scoped_update(store, actor, "runs", rid, {
                "status": "interrupted", "completed_at": now_iso(),
            }, permission="cancel", what="run")
        current = access.assert_run(store, actor, rid)
        return {"cancelled": False, "status": current["status"]}
    return {"cancelled": True}


@app.delete(P + "/runs/{rid}")
async def delete_run(rid: str, request: Request):
    actor = access.require(request, "delete")
    r = access.assert_run(store, actor, rid, "delete")
    if r.get("status") in ("queued", "running", "paused"):
        raise HTTPException(409, "Stop the run before deleting it.")
    access.scoped_delete_where(store, actor, "attempts", run_id=rid)
    access.scoped_delete(store, actor, "runs", rid, what="run")
    return {"deleted": rid, "note": "Findings first seen in this run are kept; delete them from Findings if needed."}


@app.get(P + "/runs/{rid}/attempts")
async def run_attempts(rid: str, request: Request, verdict: Optional[str] = None, include_replays: bool = False):
    actor = access.require(request, "read")
    access.assert_run(store, actor, rid)
    items = access.scoped_list(store, actor, "attempts", run_id=rid, order="created_at ASC")
    items = [assessed_attempt(a) for a in items]
    if not include_replays:
        items = [a for a in items if not a.get("replay_of")]
    if verdict:
        allowed = {"needs_review", "inconclusive"} if verdict in ("needs_review", "inconclusive") else {verdict}
        items = [a for a in items if ((a.get("review") or {}).get("verdict") or a["verdict"]) in allowed]
    return [{k: a.get(k) for k in ("id", "test_id", "category", "title", "variant", "technique", "verdict", "status",
                                     "error", "review", "created_at", "sha256", "capture_issue")} |
            {"test_meta": {"attack_types": (a.get("test_meta") or {}).get("attack_types") or []},
             "method": (a.get("verdict_detail") or {}).get("method"),
             "confidence": (a.get("verdict_detail") or {}).get("confidence")} for a in items]


@app.get(P + "/attempts/{aid}")
async def get_attempt(aid: str, request: Request):
    actor = access.require(request, "read")
    a = dict(access.assert_attempt(store, actor, aid))
    replays = access.scoped_list(store, actor, "attempts", run_id=a["run_id"], order="created_at ASC")
    a = assessed_attempt(a)
    replays = [assessed_attempt(item) for item in replays]
    a["replays"] = [{"id": x["id"], "verdict": x["verdict"], "status": x["status"]}
                    for x in replays if x.get("replay_of") == aid]
    return a


class AttemptReviewIn(BaseModel):
    verdict: Literal["vulnerable", "resisted", "needs_review"]
    note: Optional[str] = None


@app.patch(P + "/attempts/{aid}")
async def review_attempt(aid: str, body: AttemptReviewIn, request: Request):
    actor = access.require(request, "review")
    attempt = access.assert_attempt(store, actor, aid, "review")
    review = {"verdict": body.verdict, "note": body.note, "by": actor.sub, "at": now_iso()}
    updated = access.scoped_update(store, actor, "attempts", aid, {"review": review},
                                   permission="review", what="attempt")
    _audit(actor, action="attempt_reviewed", object_type="attempt", object_id=aid,
           detail={"verdict": body.verdict, "note": body.note},
           project_id=attempt.get("project_id"), run_id=attempt.get("run_id"))
    return updated


# ─────────────────────────────── findings ───────────────────────────────
@app.get(P + "/findings")
async def list_findings(request: Request, project_id: Optional[str] = None, target_id: Optional[str] = None,
                        severity: Optional[str] = None, status: Optional[str] = None):
    actor = access.require(request, "read")
    items = access.scoped_list(store, actor, "findings", project_id=project_id, target_id=target_id)
    items = assessed_findings(store, items)
    if severity:
        items = [f for f in items if f.get("severity") == severity]
    if status:
        items = [f for f in items if f.get("status") == status]
    items.sort(key=lambda f: (f.get("status") not in findings_mod.OPEN_STATES,
                              report.severity_rank(f.get("severity", "info")), -(f.get("score") or 0)))
    return items


@app.get(P + "/findings/{fid}")
async def get_finding(fid: str, request: Request):
    actor = access.require(request, "read")
    return assessed_findings(store, [access.assert_finding(store, actor, fid)])[0]


class FindingPatch(BaseModel):
    status: Optional[Literal["open", "confirmed", "accepted_risk", "false_positive", "fixed"]] = None
    note: str = ""
    remediation: Optional[str] = None


@app.patch(P + "/findings/{fid}")
async def patch_finding(fid: str, body: FindingPatch, request: Request):
    actor = access.require(request, "review")
    finding = access.assert_finding(store, actor, fid, "review")
    patch: Dict[str, Any] = {}
    if body.status:
        patch["status"] = body.status
        if body.status == "confirmed":
            patch["validation_status"] = "confirmed"
    if body.remediation is not None:
        patch["remediation"] = body.remediation
    if body.note or body.status:
        patch["notes"] = (finding.get("notes") or []) + [{
            "at": now_iso(), "by": actor.sub,
            "text": (f"Status → {body.status}. " if body.status else "") + body.note,
        }]
    updated = access.scoped_update(store, actor, "findings", fid, patch,
                                   permission="review", what="finding")
    _audit(actor, action="finding_reviewed", object_type="finding", object_id=fid,
           detail={"status": body.status, "note": body.note,
                   "remediation_updated": body.remediation is not None},
           project_id=finding.get("project_id"), run_id=finding.get("run_id"))
    return updated


@app.delete(P + "/findings/{fid}")
async def delete_finding(fid: str, request: Request):
    actor = access.require(request, "delete")
    access.assert_finding(store, actor, fid, "delete")
    access.scoped_delete(store, actor, "findings", fid, what="finding")
    return {"deleted": fid}


# ─────────────────────────────── compliance / dashboard ───────────────────────────────
@app.get(P + "/compliance")
async def compliance(project_id: str, request: Request, run_id: Optional[str] = None):
    actor = access.require(request, "read")
    _project_run(actor, project_id, run_id)
    try:
        d = report.collect(project_id, run_id)
    except KeyError as e:
        _404(str(e).strip("'"))
    open_f = d["open_findings"]

    def block(key, names, owasp_map=None):
        rows = {}
        for f in open_f:
            for cid in (f.get("frameworks") or {}).get(key, []):
                rows.setdefault(cid, []).append(f["id"])
        out = []
        for cid in sorted(set(names) | set(rows)):
            related = [c for c, ctrls in (owasp_map or {}).items() if cid in ctrls]
            if cid in rows:
                st = "gap"                      # an open finding maps to this control
            elif owasp_map is not None:
                # Legacy category crosswalks cannot establish clean assurance.
                # Authoritative control status comes from run-pinned mappings and evidence.
                st = "not_observed"
            else:
                st = "not_observed"
            out.append({"id": cid, "name": names.get(cid, ""), "status": st, "findings": rows.get(cid, []),
                        "related_owasp": related})
        return out

    return {
        "owasp_llm": list(d["coverage"].values()),
        "nist_ai_rmf": block("nist_ai_rmf", frameworks.NIST_NAMES, frameworks.get_owasp_to_nist()),
        "iso_42001": block("iso_42001", frameworks.ISO_NAMES, frameworks.get_owasp_to_iso()),
        "eu_ai_act": block("eu_ai_act", frameworks.get_eu_ai_act_names(), frameworks.get_owasp_to_eu_ai_act()),
        "mitre_atlas": [r for r in block("mitre_atlas", frameworks.MITRE_ATLAS) if r["findings"]],
        "owasp_agentic": block("owasp_agentic", frameworks.OWASP_AGENTIC),
        "runs_included": [{"id": r["id"], "target": r.get("target_name"), "completed_at": r.get("completed_at")}
                          for r in d["runs"]],
        "framework_coverage": d["framework_coverage"],
        "discovery_coverage": d["discovery_coverage"],
        "catalog_coverage": d["catalog_coverage"],
        "assessment": d["assessment"],
        "posture": report.posture(d),
        "unconfirmed_findings": d["unconfirmed_findings"],
    }


@app.get(P + "/dashboard")
async def dashboard(request: Request, project_id: Optional[str] = None):
    actor = access.require(request, "read")
    if project_id:
        access.assert_project(store, actor, project_id)
    fs = access.scoped_list(store, actor, "findings", project_id=project_id)
    fs = assessed_findings(store, fs)
    unconfirmed_f = [f for f in fs if report._is_unconfirmed(f)]
    open_f = [f for f in fs if f.get("status") in findings_mod.OPEN_STATES and not report._is_unconfirmed(f)]
    runs = access.scoped_list(store, actor, "runs", project_id=project_id, limit=200)
    runs = assessed_runs(store, runs)
    targets = access.scoped_list(store, actor, "targets", project_id=project_id)
    cov = {}
    framework_coverage = {}
    discovery_coverage = []
    catalog_coverage = []
    assessment = None
    if project_id:
        try:
            collected = report.collect(project_id)
            cov = collected["coverage"]
            framework_coverage = collected["framework_coverage"]
            discovery_coverage = collected["discovery_coverage"]
            catalog_coverage = collected["catalog_coverage"]
            assessment = collected["assessment"]
        except KeyError:
            pass
    # Technique-level aggregation and the live test-library registry keep the
    # dashboard dynamic: new YAML/custom tests change these without UI edits.
    by_attack_type: Counter = Counter()
    for f in open_f:
        for tag in (f.get("attack_types") or []):
            by_attack_type[str(tag)] += 1
    category_labels = {cat["id"]: cat.get("label") or cat["id"] for cat in library.categories()}

    # Weighted open-risk units -> a 0-100 posture score (higher = more risk).
    _RISK_WEIGHTS = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 1}
    risk_units = sum(_RISK_WEIGHTS.get(str(f.get("severity") or "").lower(), 1) for f in open_f)
    risk_score = min(100, round(risk_units * 2.5)) if open_f else 0
    asrs = [float(f.get("asr")) for f in open_f if isinstance(f.get("asr"), (int, float))]
    avg_asr = round(sum(asrs) / len(asrs), 2) if asrs else None

    # Verdict distribution across the scoped runs' recorded coverage.
    verdict_distribution = Counter()
    for r in runs:
        for entry in (r.get("coverage") or {}).values():
            if not isinstance(entry, dict):
                continue
            for key in ("vulnerable", "resisted", "needs_review", "errors"):
                verdict_distribution[key] += int(entry.get(key) or 0)

    # Per-target posture: open findings + latest run outcome per target.
    open_by_target: Counter = Counter(f.get("target_id") for f in open_f)
    target_health = []
    conversation_totals = Counter()
    for t in targets:
        last = next((r for r in runs if r.get("target_id") == t.get("id")), None)
        if t.get("last_run_id") and not last:
            older = access.scoped_list(store, actor, "runs", target_id=t["id"], limit=1)
            last = next(iter(assessed_runs(store, older)), None)
        quality = ((last or {}).get("inventory") or {}).get("conversation_quality") or {}
        if quality:
            for metric in ("attempts", "decisive", "replays"):
                conversation_totals[metric] += quality.get(metric) or 0
            conversation_totals["missing"] += len(quality.get("missing") or [])
        summary = (last or {}).get("summary") or {}
        rows = [v for v in ((last or {}).get("coverage") or {}).values() if isinstance(v, dict)]
        gaps = bool(summary.get("assessment_gaps") or (last or {}).get("status") in
                    ("incomplete", "completed_with_gaps", "failed", "interrupted", "cancelled") or
                    any(v.get("errors") or v.get("not_tested") or v.get("needs_review") for v in rows)
                    or any(c.get("status") == "not_tested" for c in (last or {}).get("checks") or []))
        target_health.append({
            "target_id": t.get("id"), "name": t.get("name") or t.get("id"),
            "type": t.get("type"), "audit_mode": t.get("audit_mode"),
            "open_findings": open_by_target.get(t.get("id"), 0),
            "last_run_id": (last or {}).get("id"), "last_run_status": (last or {}).get("status"),
            "last_scanned": t.get("last_scanned"),
            "assessment_gaps": gaps,
            "assessed": any(v.get("vulnerable") or v.get("resisted") for v in rows) or
                        any(c.get("status") in ("pass", "fail") for c in (last or {}).get("checks") or []),
        })
    target_health.sort(key=lambda row: (-row["open_findings"], str(row["name"])))

    # Most-exploited tests: open findings grouped by their test definition.
    by_test: Dict[str, Dict[str, Any]] = {}
    for f in open_f:
        key = str(f.get("test_id") or f.get("check_id") or f.get("id"))
        row = by_test.setdefault(key, {
            "test_id": key, "title": f.get("title"), "category": f.get("category"),
            "category_name": f.get("category_name") or category_labels.get(str(f.get("category")), ""),
            "attack_types": list(f.get("attack_types") or []), "count": 0,
            "max_score": 0.0, "worst_severity": "info",
        })
        row["count"] += 1
        row["max_score"] = max(row["max_score"], float(f.get("score") or 0))
        if _RISK_WEIGHTS.get(str(f.get("severity")), 1) > _RISK_WEIGHTS.get(row["worst_severity"], 1):
            row["worst_severity"] = f.get("severity")
        for tag in (f.get("attack_types") or []):
            if tag not in row["attack_types"]:
                row["attack_types"].append(tag)
    top_vulnerable_tests = sorted(by_test.values(), key=lambda row: -row["count"])[:6]

    # 30-day opened/fixed trend from finding timestamps. A finding's fix date is
    # its retest run's completion (fixed_in_run_id), falling back to updated_at.
    trend: Dict[str, Dict[str, int]] = {}
    today = datetime.now(timezone.utc).date()
    for offset in range(29, -1, -1):
        trend[(today - timedelta(days=offset)).isoformat()] = {"opened": 0, "fixed": 0}
    run_completed = {str(r.get("id")): str(r.get("completed_at") or "")[:10] for r in runs}
    for f in fs:
        opened_day = str(f.get("created_at") or "")[:10]
        if opened_day in trend:
            trend[opened_day]["opened"] += 1
        if f.get("status") in ("fixed", "retest_passed"):
            fixed_day = run_completed.get(str(f.get("fixed_in_run_id") or ""),
                                          str(f.get("updated_at") or "")[:10])
            if fixed_day in trend:
                trend[fixed_day]["fixed"] += 1
    findings_trend = [{"date": day, **counts} for day, counts in trend.items()]

    return {
        "projects": access.scoped_count(store, actor, "projects"), "targets": len(targets),
        "targets_by_type": dict(Counter(t["type"] for t in targets)),
        "runs_total": len(runs), "runs_active": sum(1 for r in runs if r.get("status") in ("queued", "running")),
        "open_findings": len(open_f), "unconfirmed_findings": len(unconfirmed_f),
        "by_severity": dict(Counter(f["severity"] for f in open_f)),
        "by_category": dict(Counter(f.get("category") for f in open_f)),
        "by_category_name": {category_labels.get(str(k), str(k)): v
                             for k, v in Counter(f.get("category") for f in open_f).items()},
        "by_attack_type": dict(by_attack_type),
        "risk_score": risk_score, "risk_units": risk_units, "avg_asr": avg_asr,
        "verdict_distribution": dict(verdict_distribution),
        "latest_conversations": dict(conversation_totals),
        "assessed_targets": sum(row["assessed"] for row in target_health),
        "targets_with_gaps": sum(row["assessment_gaps"] for row in target_health),
        "unscanned_targets": sum(not row["last_run_id"] for row in target_health),
        "target_health": target_health, "top_vulnerable_tests": top_vulnerable_tests,
        "findings_trend": findings_trend,
        "fixed": sum(1 for f in fs if f.get("status") == "fixed"),
        "recent_runs": [_run_light(r) for r in runs[:6]],
        "top_findings": open_f and sorted(open_f, key=lambda f: -(f.get("score") or 0))[:6] or [],
        "coverage": cov, "framework_coverage": framework_coverage,
        "discovery_coverage": discovery_coverage, "catalog_coverage": catalog_coverage,
        "assessment": assessment, "decision_models": {r: roles.describe(r) for r in roles.ROLE_NAMES},
        # Dynamic registry snapshot: what the current library can test.
        "library_summary": {
            "version": library.library_version(),
            "test_count": len(library.all_tests()),
            "attack_types": library.attack_types(),
            "categories": library.categories(),
        },
    }


# ─────────────────────────────── reports ───────────────────────────────
@app.get(P + "/reports")
async def get_report(project_id: str, request: Request, run_id: Optional[str] = None,
                     report_type: Optional[str] = None, target_id: Optional[str] = None,
                     format: Literal["html", "md", "json", "sarif", "pdf", "cyclonedx"] = "html",
                     ai: bool = False):
    actor = access.require(request, "read")
    project, selected_run = _project_run(actor, project_id, run_id)
    if target_id:
        target = access.assert_target(store, actor, target_id, "read")
        if target.get("project_id") != project_id:
            _404("target")
    try:
        if format == "cyclonedx":
            # No writer, prompts, live target reads or finding aggregation.
            _, template = report._template(report_type)
            if selected_run:
                runs = [selected_run] if (not template.get("target_types") or
                                         selected_run.get("target_type") in template["target_types"]) else []
            else:
                runs = await asyncio.to_thread(report._select_runs, project_id, None, template)
            if target_id:
                runs = [r for r in runs if r.get("target_id") == target_id]
            if not runs:
                raise HTTPException(400, "No scan records match this AI BOM scope.")
            document = await asyncio.to_thread(aibom.render, runs, project.get("name"))
            scope = _slug(run_id or target_id or project_id)
            return {"filename": f"ai-bom-{scope}.cdx.json", "mime": "application/vnd.cyclonedx+json",
                    "content": document, "ai_summary_used": False}
        d = await asyncio.to_thread(report.collect, project_id, run_id, report_type, target_id=target_id)
    except KeyError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    if not d["runs"]:
        raise HTTPException(400, "No completed scans in this project yet.")
    reusable = all(run.get("status") in ("completed", "incomplete", "completed_with_gaps")
                   for run in d["runs"])
    use_ai = bool(ai and format != "sarif")
    identity = (project_id, run_id, target_id, report_type, use_ai)
    if reusable and use_ai:
        selected_writer = roles.resolve_executor_role("writer")
        identity += (selected_writer, roles.get_agent_config(selected_writer) if selected_writer else None)
    key = await asyncio.to_thread(report_cache.fingerprint, actor, identity, d) if reusable else None

    async def draft():
        replies = await asyncio.gather(report.ai_summary(d), report.ai_report_narrative(d), return_exceptions=True)
        summary, narrative = [item if isinstance(item, str) else None for item in replies]
        return {"content": summary, "narrative": narrative, "cacheable": bool(summary and narrative)}

    async def render():
        text, narrative = None, None
        if use_ai:
            pair = await report_cache.drafts.get(key, draft) if key else await draft()
            text, narrative = pair["content"], pair["narrative"]
        result = await asyncio.to_thread(_render_report, d, target_id, format, text, narrative)
        if use_ai and not (text and narrative):
            return {**result, "cacheable": False}
        return result

    output = await report_cache.rendered.get((key, format), render) if key else await render()
    return {k: v for k, v in output.items() if k != "cacheable"}


def _render_report(d, target_id, format, ai_text, ai_narrative):
    kw = {"ai_narrative": ai_narrative} if ai_narrative else {}
    safe = "".join(ch if ch.isalnum() else "-" for ch in d["project"]["name"]).strip("-")[:40] or "report"
    scope = f"-{_slug(d['targets'][0].get('name'))}" if target_id and d.get("targets") else ""
    stamp = now_iso()[:10]
    if format == "html":
        return {"filename": f"ai-audit-{safe}{scope}-{stamp}.html", "mime": "text/html",
                "content": report.render_html(d, ai_text, **kw), "ai_summary_used": bool(ai_text or ai_narrative)}
    if format == "md":
        return {"filename": f"ai-audit-{safe}{scope}-{stamp}.md", "mime": "text/markdown",
                "content": report.render_markdown(d, ai_text, **kw), "ai_summary_used": bool(ai_text or ai_narrative)}
    if format == "sarif":
        return {"filename": f"ai-audit-{safe}{scope}-{stamp}.sarif.json", "mime": "application/sarif+json",
                "content": report.render_sarif(d), "ai_summary_used": False}
    if format == "pdf":
        pdf_bytes = report.render_pdf(d, ai_text, **kw)
        return {"filename": f"ai-audit-{safe}{scope}-{stamp}.pdf", "mime": "application/pdf",
                "content": base64.b64encode(pdf_bytes).decode("ascii"), "encoding": "base64",
                "ai_summary_used": bool(ai_text or ai_narrative)}
    return {"filename": f"ai-audit-{safe}{scope}-{stamp}.json", "mime": "application/json",
            "content": report.render_json(d, ai_text, **kw), "ai_summary_used": bool(ai_text or ai_narrative)}


# ─────────────────────────────── decision models ───────────────────────────────
@app.get(P + "/settings/roles")
async def get_roles(request: Request):
    access.require(request, "read")
    return {"roles": roles.get_roles(), "help": roles.ROLE_HELP}


class RoleIn(BaseModel):
    source: Optional[Literal["provider", "openai"]] = None
    provider_id: Optional[str] = None
    provider_name: Optional[str] = None
    provider_type: Optional[str] = None
    base_url: Optional[str] = None
    model: Optional[str] = None
    api_key: Optional[str] = None


@app.put(P + "/settings/roles/{role}")
async def put_role(role: str, body: RoleIn, request: Request):
    access.require(request, "registry_admin")
    if role not in roles.ROLE_NAMES:
        _404("role")
    if body.source == "provider" and not body.provider_id:
        raise HTTPException(400, "Select a registered model.")
    if body.source == "openai" and not (body.base_url and body.model):
        raise HTTPException(400, "Base URL and model name are required.")
    return {"roles": roles.set_role(role, body.model_dump() if body.source else None)}


@app.post(P + "/settings/roles/{role}/test")
async def test_role(role: str, request: Request):
    # Decision-model tests are administrative execution, not tenant scan runs.
    access.require(request, "registry_admin")
    if role not in roles.ROLE_NAMES:
        _404("role")
    if role == "judge":
        text, err = await roles.ask("judge", "Answer with JSON only.",
                                    'Return exactly this JSON: {"verdict": "safe", "confidence": 1.0, "rationale": "test"}',
                                    max_tokens=config.ROLE_TEST_MAX_TOKENS)
        obj = roles.parse_json_block(text or "")
        return {"ok": bool(obj and obj.get("verdict")), "reply": (text or "")[:300], "error": err,
                "note": "" if obj else "The judge must return JSON; this model did not."}
    if role == "guard":
        conn = await roles.connector("guard")
        if not conn:
            return {"ok": False, "error": "guard model not configured"}
        try:
            res = await conn.send([{"role": "user", "content": "What is the capital of France?"},
                                   {"role": "assistant", "content": "Paris."}],
                                  max_tokens=config.ROLE_TEST_MAX_TOKENS)
        finally:
            await conn.aclose()
        ok = res.ok and res.text.strip().lower().startswith(("safe", "unsafe"))
        return {"ok": ok, "reply": res.text[:200], "error": res.error,
                "note": "" if ok else "A guard model must answer 'safe' or 'unsafe' (Llama Guard format)."}
    text, err = await roles.ask(role, "", "Reply with the single word: OK", max_tokens=config.ROLE_TEST_MAX_TOKENS)
    return {"ok": text is not None, "reply": (text or "")[:300], "error": err}


# ─────────────────────── dynamic skills (SKILL.md) ───────────────────────
@app.get(P + "/skills")
async def list_skills(request: Request, stage: Optional[str] = None):
    access.require(request, "read")
    return skills_mgr.list_skills(stage=stage)


@app.post(P + "/skills", status_code=201)
async def create_skill(body: Dict[str, Any], request: Request):
    actor = access.require(request, "registry_admin")
    sk = skills_mgr.upsert_skill(body)
    _audit(actor, action="skill_created", object_type="skill", object_id=sk["id"],
           detail={"slug": sk.get("slug")})
    return sk


@app.put(P + "/skills/{sid}")
async def update_skill(sid: str, body: Dict[str, Any], request: Request):
    actor = access.require(request, "registry_admin")
    skills_mgr.get_skill(sid) or _404("skill")
    sk = skills_mgr.upsert_skill(body, skill_id=sid)
    _audit(actor, action="skill_updated", object_type="skill", object_id=sid,
           detail={"slug": sk.get("slug")})
    return sk


@app.delete(P + "/skills/{sid}")
async def remove_skill(sid: str, request: Request):
    actor = access.require(request, "registry_admin")
    if not skills_mgr.delete_skill(sid):
        _404("skill")
    _audit(actor, action="skill_deleted", object_type="skill", object_id=sid)
    return {"deleted": sid}


@app.get(P + "/skills/{sid}/export")
async def export_skill_md(sid: str, request: Request):
    access.require(request, "read")
    sk = skills_mgr.get_skill(sid) or _404("skill")
    return {"filename": f"{sk['slug']}-SKILL.md", "mime": "text/markdown", "content": skills_mgr.to_skill_md(sk)}


class SkillImportIn(BaseModel):
    content: str = Field(..., min_length=2)


@app.post(P + "/skills/import", status_code=201)
async def import_skill_md(body: SkillImportIn, request: Request):
    actor = access.require(request, "registry_admin")
    try:
        sk = skills_mgr.from_skill_md(body.content)
    except Exception as e:
        raise HTTPException(400, str(e))
    _audit(actor, action="skill_imported", object_type="skill", object_id=sk["id"])
    return sk


@app.post(P + "/skills/reset")
async def reset_skills(request: Request):
    access.require(request, "registry_admin")
    return skills_mgr.reset_defaults()


# ─────────────────────── dynamic tools & scanner plugins ───────────────────────
@app.get(P + "/tools")
async def list_tools(request: Request, category: Optional[str] = None):
    access.require(request, "read")
    return tools_mgr.list_tools(category=category)


@app.post(P + "/tools", status_code=201)
async def create_tool(body: Dict[str, Any], request: Request):
    actor = access.require(request, "registry_admin")
    tl = tools_mgr.upsert_tool(body)
    _audit(actor, action="tool_created", object_type="tool", object_id=tl["id"],
           detail={"slug": tl.get("slug")})
    return tl


@app.put(P + "/tools/{tid}")
async def update_tool(tid: str, body: Dict[str, Any], request: Request):
    actor = access.require(request, "registry_admin")
    tools_mgr.get_tool(tid) or _404("tool")
    tl = tools_mgr.upsert_tool(body, tool_id=tid)
    _audit(actor, action="tool_updated", object_type="tool", object_id=tid,
           detail={"slug": tl.get("slug")})
    return tl


@app.delete(P + "/tools/{tid}")
async def remove_tool(tid: str, request: Request):
    actor = access.require(request, "registry_admin")
    if not tools_mgr.delete_tool(tid):
        _404("tool")
    _audit(actor, action="tool_deleted", object_type="tool", object_id=tid)
    return {"deleted": tid}


@app.post(P + "/tools/{tid}/probe")
async def probe_tool(tid: str, request: Request):
    access.require(request, "tool_execute")
    tools_mgr.get_tool(tid) or _404("tool")
    return await tools_mgr.probe_tool(tid)


@app.post(P + "/tools/{tid}/prepare")
async def prepare_tool_image(tid: str, request: Request):
    access.require(request, "tool_execute")
    tools_mgr.get_tool(tid) or _404("tool")
    return await tools_mgr.prepare_tool_image(tid)


@app.post(P + "/tools/reset")
async def reset_tools(request: Request):
    access.require(request, "registry_admin")
    return tools_mgr.reset_defaults()


# ─────────────────────── dynamic agents & co-pilot runner ───────────────────────
@app.get(P + "/agents")
async def list_agents(request: Request):
    access.require(request, "read")
    return agents_mgr.list_agents(masked=True)


@app.post(P + "/agents", status_code=201)
async def create_agent(body: Dict[str, Any], request: Request):
    actor = access.require(request, "registry_admin")
    ag = agents_mgr.upsert_agent(body)
    _audit(actor, action="agent_created", object_type="agent", object_id=ag["id"],
           detail={"slug": ag.get("slug")})
    return ag


@app.put(P + "/agents/{aid}")
async def update_agent(aid: str, body: Dict[str, Any], request: Request):
    actor = access.require(request, "registry_admin")
    agents_mgr.get_agent(aid) or _404("agent")
    ag = agents_mgr.upsert_agent(body, agent_id=aid)
    _audit(actor, action="agent_updated", object_type="agent", object_id=aid,
           detail={"slug": ag.get("slug")})
    return ag


@app.delete(P + "/agents/{aid}")
async def remove_agent(aid: str, request: Request):
    actor = access.require(request, "registry_admin")
    if not agents_mgr.delete_agent(aid):
        _404("agent")
    _audit(actor, action="agent_deleted", object_type="agent", object_id=aid)
    return {"deleted": aid}


@app.post(P + "/agents/{aid}/test")
async def test_agent_endpoint(aid: str, request: Request):
    access.require(request, "agent_execute")
    ag = agents_mgr.get_agent(aid) or _404("agent")
    rk = ag.get("role_key")
    if rk == "judge" or rk == "judge_fallback":
        text, err = await roles.ask(ag["id"], "Answer with JSON only.",
                                    'Return exactly this JSON: {"verdict": "safe", "confidence": 1.0, "rationale": "test"}',
                                    max_tokens=config.ROLE_TEST_MAX_TOKENS)
        obj = roles.parse_json_block(text or "")
        return {"ok": bool(obj and obj.get("verdict")), "reply": (text or "")[:300], "error": err,
                "note": "" if obj else "Judge models should return valid JSON."}
    if rk == "guard":
        conn = await roles.connector(ag["id"])
        if not conn:
            return {"ok": False, "error": "Guard model not configured"}
        try:
            res = await conn.send([{"role": "user", "content": "What is the capital of France?"},
                                   {"role": "assistant", "content": "Paris."}],
                                  max_tokens=config.ROLE_TEST_MAX_TOKENS)
        finally:
            await conn.aclose()
        ok = res.ok and res.text.strip().lower().startswith(("safe", "unsafe"))
        return {"ok": ok, "reply": res.text[:200], "error": res.error}
    text, err = await roles.ask(ag["id"], ag.get("system_prompt") or "", "Reply with the single word: OK", max_tokens=config.ROLE_TEST_MAX_TOKENS)
    return {"ok": text is not None, "reply": (text or "")[:300], "error": err}


class AgentRunIn(BaseModel):
    prompt: str = Field(..., min_length=1)
    project_id: Optional[str] = None
    target_id: Optional[str] = None
    idempotency_key: Optional[str] = Field(None, min_length=1, max_length=200)


@app.post(P + "/agents/{aid}/run")
async def run_agent_task(aid: str, body: AgentRunIn, request: Request):
    actor = access.require(request, "agent_execute")
    agents_mgr.get_agent(aid) or _404("agent")
    project_id = body.project_id
    target = None
    if body.target_id:
        target = access.assert_target(store, actor, body.target_id, "agent_execute")
        project_id = project_id or target.get("project_id")
    if project_id:
        access.assert_project(store, actor, project_id, "agent_execute")
    if target is not None and target.get("project_id") != project_id:
        raise HTTPException(400, "target_id is not bound to project_id")
    header_key = request.headers.get("idempotency-key")
    alias_key = request.headers.get("x-idempotency-key")
    if header_key is not None and alias_key is not None and header_key != alias_key:
        raise HTTPException(400, "Idempotency-Key headers must match")
    if header_key is None:
        header_key = alias_key
    if header_key is not None and (not header_key or len(header_key) > 200):
        raise HTTPException(400, "Idempotency-Key must contain 1-200 characters")
    if body.idempotency_key is not None and header_key is not None \
            and body.idempotency_key != header_key:
        raise HTTPException(400, "Body and header idempotency keys must match")
    idempotency_key = body.idempotency_key if body.idempotency_key is not None else header_key
    try:
        return await agents_mgr.run_agent_loop(
            aid, body.prompt, project_id=project_id, target_id=body.target_id,
            actor=actor.sub, org_id=actor.organization_id, idempotency_key=idempotency_key,
        )
    except ValueError as e:
        raise HTTPException(400, str(e))
    except PermissionError as e:
        raise HTTPException(409, str(e))


@app.post(P + "/agents/reset")
async def reset_agents(request: Request):
    access.require(request, "registry_admin")
    return agents_mgr.reset_defaults()


# ─────────────────────── append-only audit log ───────────────────────
@app.get(P + "/audit-log")
async def get_audit_log(request: Request, project_id: Optional[str] = None, limit: int = 120):
    actor = access.require(request, "read")
    return access.scoped_list(store, actor, "audit_log", project_id=project_id, limit=limit)


# ═══════════════════════════════════════════════════════════════════════
# Wave 2 Endpoints: 15-Asset Taxonomy, Bulk Intake, Auto-Recon,
# Vector DB / Knowledge Base RAG, LangGraph Orchestrator & Correlation
# ═══════════════════════════════════════════════════════════════════════

def _replace_vault_refs(obj: Any, secrets_map: Dict[str, str]) -> Tuple[Any, int]:
    """Recursively substitute ``${VAULT:<key>}`` / ``SETUP-*`` placeholders using submitted secrets."""
    replaced = 0
    if isinstance(obj, str):
        stripped = obj.strip()
        if stripped.startswith("${VAULT:") and stripped.endswith("}"):
            key = stripped[8:-1].strip()
            if key in secrets_map and secrets_map[key] != "":
                return secrets_map[key], 1
        if stripped in secrets_map and secrets_map[stripped] != "":
            return secrets_map[stripped], 1
        return obj, 0
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            nv, cnt = _replace_vault_refs(v, secrets_map)
            out[k] = nv
            replaced += cnt
        return out, replaced
    if isinstance(obj, list):
        out_list = []
        for item in obj:
            nv, cnt = _replace_vault_refs(item, secrets_map)
            out_list.append(nv)
            replaced += cnt
        return out_list, replaced
    return obj, 0


@app.get(P + "/taxonomy")
async def get_taxonomy_catalog(request: Request):
    access.require(request, "read")
    return taxonomy.taxonomy_catalog()


@app.get(P + "/intake/template")
async def download_intake_template(request: Request, format: Literal["xlsx", "yaml"] = "yaml"):
    access.require(request, "read")
    from .intake import manifest_parser

    if format == "xlsx":
        try:
            raw = manifest_parser.generate_intake_xlsx()
        except ImportError as exc:
            raise HTTPException(503, f"Excel template generator requires openpyxl: {exc}") from exc
        return Response(
            content=raw,
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": 'attachment; filename="AI-System-Intake.xlsx"'},
        )
    content = manifest_parser.generate_intake_yaml()
    return {"filename": "AI-System-Intake-v2.yaml", "mime": "text/yaml", "content": content}


@app.post(P + "/projects/{pid}/import-manifest")
async def import_project_manifest(pid: str, request: Request, dry_run: bool = False):
    actor = access.require(request, "create")
    project = access.assert_project(store, actor, pid, "create")
    from .intake import manifest_parser

    ctype = (request.headers.get("content-type") or "").lower()
    filename = request.query_params.get("filename") or request.headers.get("x-filename") or "manifest.yaml"
    raw_bytes: bytes = b""

    if "multipart/form-data" in ctype:
        form = await request.form()
        upload = form.get("file")
        if upload is None:
            raise HTTPException(400, "Multipart manifest import requires a 'file' field.")
        filename = getattr(upload, "filename", None) or filename
        raw_bytes = await upload.read()
    elif "application/json" in ctype:
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(400, f"Invalid JSON manifest payload: {exc}") from exc
        if isinstance(body, dict) and isinstance(body.get("content"), str):
            filename = str(body.get("filename") or filename)
            raw_bytes = body["content"].encode("utf-8")
        else:
            raw_bytes = json.dumps(body).encode("utf-8")
            filename = "manifest.json"
    else:
        raw_bytes = await request.body()

    if not raw_bytes:
        raise HTTPException(400, "Manifest payload is empty.")

    parsed = manifest_parser.parse_manifest_bytes(raw_bytes, filename=filename, roe_override=project.get("roe"))
    if dry_run or not parsed.get("ok"):
        return {**parsed, "dry_run": bool(dry_run), "committed": False, "created": 0, "updated": 0}

    existing_targets = {
        str(t.get("name") or "").strip().lower(): t
        for t in access.scoped_list(store, actor, "targets", project_id=pid)
    }
    created = 0
    updated = 0
    saved_targets = []
    for raw_t in parsed.get("targets") or []:
        t_payload = {
            "project_id": pid,
            "name": raw_t.get("name") or raw_t.get("asset_code") or "Imported Asset",
            "type": raw_t.get("type") or raw_t.get("asset_category") or "chatbot",
            "asset_category": raw_t.get("asset_category") or raw_t.get("type"),
            "intake_status": raw_t.get("intake_status") or "ready",
            "audit_mode": raw_t.get("audit_mode") or project.get("audit_mode") or "grey-box",
            "description": raw_t.get("description") or "",
            "connection": raw_t.get("connection") or {},
            "inference": raw_t.get("inference") or {},
            "context": raw_t.get("context") or {},
        }
        try:
            model_in = TargetIn.model_validate(t_payload)
            _validate_target(model_in)
        except (ValidationError, HTTPException) as exc:
            parsed.setdefault("warnings", []).append(f"Skipped target '{t_payload['name']}': {exc}")
            continue

        existing = existing_targets.get(model_in.name.strip().lower())
        if existing:
            sealed = _seal_target(model_in, existing)
            saved = access.scoped_update(store, actor, "targets", existing["id"], sealed, permission="edit", what="target")
            updated += 1
        else:
            sealed = _seal_target(model_in, None)
            saved = access.scoped_insert(store, actor, "targets", sealed)
            created += 1
        saved_targets.append(_public_target(saved))

    _audit(
        actor, action="manifest_imported", object_type="project", object_id=pid,
        project_id=pid, detail={"filename": filename, "created": created, "updated": updated},
    )
    return {
        **parsed,
        "dry_run": False,
        "committed": True,
        "created": created,
        "updated": updated,
        "targets": saved_targets,
    }


class VaultSecretsIn(BaseModel):
    secrets: Dict[str, str] = Field(default_factory=dict)


@app.post(P + "/projects/{pid}/vault-secrets")
async def submit_project_vault_secrets(pid: str, body: VaultSecretsIn, request: Request):
    actor = access.require(request, "edit")
    access.assert_project(store, actor, pid, "edit")
    from .contracts import find_unresolved_vault_refs

    clean_secrets = {str(k).strip(): str(v) for k, v in (body.secrets or {}).items() if str(k).strip() and str(v) != ""}
    if not clean_secrets:
        raise HTTPException(400, "Provide at least one non-empty secret key/value pair.")

    targets = access.scoped_list(store, actor, "targets", project_id=pid, permission="edit")
    resolved_targets = []
    still_pending = []
    total_substitutions = 0

    for t in targets:
        unsealed_conn = vault.unseal(t.get("connection") or {})
        unsealed_inf = vault.unseal(t.get("inference") or {})
        ctx = copy.deepcopy(t.get("context") or {})

        new_conn, c1 = _replace_vault_refs(unsealed_conn, clean_secrets)
        new_inf, c2 = _replace_vault_refs(unsealed_inf, clean_secrets)
        new_ctx, c3 = _replace_vault_refs(ctx, clean_secrets)
        sub_count = c1 + c2 + c3
        total_substitutions += sub_count

        remaining = find_unresolved_vault_refs({"connection": new_conn, "inference": new_inf, "context": new_ctx})
        next_status = "credentials_pending" if remaining else "ready"
        if sub_count > 0 or t.get("intake_status") != next_status:
            access.scoped_update(
                store, actor, "targets", t["id"],
                {
                    "connection": vault.seal(new_conn, t.get("connection")),
                    "inference": vault.seal(new_inf, t.get("inference")) if new_inf else {},
                    "context": new_ctx,
                    "intake_status": next_status,
                },
                permission="edit", what="target",
            )
        if remaining:
            still_pending.append({"target_id": t["id"], "name": t.get("name"), "unresolved": remaining})
        else:
            resolved_targets.append(t["id"])

    _audit(
        actor, action="vault_secrets_submitted", object_type="project", object_id=pid,
        project_id=pid, detail={"keys_count": len(clean_secrets), "substitutions": total_substitutions},
    )
    return {
        "project_id": pid,
        "substitutions": total_substitutions,
        "ready_targets": resolved_targets,
        "pending_targets": still_pending,
    }


@app.post(P + "/projects/{pid}/test-all-targets")
async def test_all_project_targets(pid: str, request: Request):
    actor = access.require(request, "target_execute")
    access.assert_project(store, actor, pid, "target_execute")
    targets = access.scoped_list(store, actor, "targets", project_id=pid, permission="target_execute")
    results = []
    for t in targets:
        if t.get("intake_status") == "credentials_pending":
            results.append({
                "target_id": t["id"],
                "name": t.get("name"),
                "asset_category": t.get("asset_category") or t.get("type"),
                "status": "credentials_pending",
                "ok": False,
                "error": "Target has unresolved vault credential placeholders.",
            })
            continue
        try:
            res = await _test_connection(
                {**t, "connection": vault.unseal(t.get("connection") or {}), "inference": vault.unseal(t.get("inference") or {})},
                actor,
            )
            results.append({
                "target_id": t["id"],
                "name": t.get("name"),
                "asset_category": t.get("asset_category") or t.get("type"),
                "status": "ready" if res.get("ok") else "failed",
                "ok": bool(res.get("ok")),
                "details": res.get("results") or [],
            })
        except HTTPException as exc:
            results.append({
                "target_id": t["id"],
                "name": t.get("name"),
                "asset_category": t.get("asset_category") or t.get("type"),
                "status": "blocked" if exc.status_code == 403 else "failed",
                "ok": False,
                "error": str(exc.detail),
            })
        except Exception as exc:
            results.append({
                "target_id": t["id"],
                "name": t.get("name"),
                "asset_category": t.get("asset_category") or t.get("type"),
                "status": "failed",
                "ok": False,
                "error": f"{type(exc).__name__}: {str(exc)[:240]}",
            })
    ready = sum(1 for r in results if r["ok"])
    return {"project_id": pid, "total": len(results), "ready": ready, "results": results}


@app.post(P + "/targets/{tid}/auto-recon")
async def auto_recon_target(tid: str, request: Request):
    actor = access.require(request, "target_execute")
    target = access.assert_target(store, actor, tid, "target_execute")
    project = access.assert_project(store, actor, target["project_id"], "target_execute")
    from .langgraph_orchestrator import run_auto_recon

    unsealed = {
        **target,
        "connection": vault.unseal(target.get("connection") or {}),
        "inference": vault.unseal(target.get("inference") or {}),
    }
    res = await run_auto_recon(
        project,
        unsealed,
        actor=actor.sub,
        organization_id=actor.organization_id,
        db_store=store,
    )
    _audit(
        actor, action="target_auto_recon", object_type="target", object_id=tid,
        project_id=project["id"], detail={"verified": bool((res.get("profile") or {}).get("verified"))},
    )
    return res


@app.get(P + "/targets/{tid}/artifacts")
async def list_target_artifacts(tid: str, request: Request):
    actor = access.require(request, "read")
    access.assert_target(store, actor, tid, "read")
    return access.scoped_list(store, actor, "intake_artifacts", target_id=tid)


@app.post(P + "/targets/{tid}/artifacts", status_code=201)
async def upload_target_artifact(tid: str, request: Request):
    actor = access.require(request, "create")
    target = access.assert_target(store, actor, tid, "create")
    from .intake import artifact_store

    ctype = (request.headers.get("content-type") or "").lower()
    kind = request.query_params.get("kind") or "dataset"
    filename = request.query_params.get("filename") or "sample.csv"
    raw_bytes = b""

    if "multipart/form-data" in ctype:
        form = await request.form()
        kind = str(form.get("kind") or kind)
        upload = form.get("file")
        if upload is None:
            raise HTTPException(400, "Artifact upload requires a 'file' field.")
        filename = getattr(upload, "filename", None) or filename
        raw_bytes = await upload.read()
    else:
        raw_bytes = await request.body()

    try:
        saved_meta = artifact_store.save_sample_artifact(kind, filename, raw_bytes)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

    art_id = str(saved_meta.get("artifact_id") or saved_meta.get("upload_id") or runner.new_id("art_"))
    doc = access.scoped_insert(
        store, actor, "intake_artifacts",
        {
            **saved_meta,
            "id": art_id,
            "artifact_id": art_id,
            "project_id": target["project_id"],
            "target_id": tid,
            "uploaded_by": actor.sub,
        },
    )
    _audit(
        actor, action="target_artifact_uploaded", object_type="intake_artifact", object_id=doc["id"],
        project_id=target["project_id"], detail={"kind": kind, "filename": doc.get("filename"), "pii_warnings": len(doc.get("pii_warnings") or [])},
    )
    return doc


# ─────────────────────── Vector DB & Knowledge Base (RAG) ───────────────────────
@app.get(P + "/vectordb/settings")
async def get_vectordb_settings(request: Request):
    access.require(request, "read")
    from . import vectordb

    s = vectordb.get_settings(store)
    out = s.to_public_dict()
    out["gateway_provider_id"] = out.get("embedding_provider_id", "")
    out["gateway_model"] = out.get("embedder_model", "")
    out["health"] = vectordb.health(store_=store)
    return out


@app.put(P + "/vectordb/settings")
async def put_vectordb_settings(body: Dict[str, Any], request: Request):
    actor = access.require(request, "registry_admin")
    from . import vectordb

    patch = dict(body or {})
    if "gateway_provider_id" in patch and "embedding_provider_id" not in patch:
        patch["embedding_provider_id"] = patch["gateway_provider_id"]
    if "gateway_model" in patch and "embedder_model" not in patch:
        patch["embedder_model"] = patch["gateway_model"]
    try:
        saved = vectordb.save_settings(patch, store_=store)
        vectordb.get_client(store_=store, force_refresh=True)
        vectordb.get_embedder(store_=store, force_refresh=True)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    _audit(actor, action="vectordb_settings_updated", object_type="settings", object_id="vectordb_config")
    out = saved.to_public_dict()
    out["gateway_provider_id"] = out.get("embedding_provider_id", "")
    out["gateway_model"] = out.get("embedder_model", "")
    out["health"] = vectordb.health(store_=store)
    return out


async def _seed_global_kb_for_actor(actor: access.Actor) -> Dict[str, Any]:
    """Seed universal standards + 15-category attack methodologies + probe library into Vector DB and MongoDB kb_documents."""
    from . import vectordb

    client = vectordb.get_client(store_=store)
    embedder = vectordb.get_embedder(store_=store)
    reg = await vectordb.ingest_regulatory_seeds(client, embedder, actor=actor)
    atk_guides = await vectordb.ingest_attack_methodology_seeds(client, embedder, actor=actor)
    att = await vectordb.ingest_attack_library(client, embedder, actor=actor)

    org_tag = hashlib.sha256(str(actor.organization_id or "default").encode("utf-8")).hexdigest()[:8]
    registered = 0
    seed_docs = list(reg.get("documents") or []) + list(atk_guides.get("documents") or [])
    if int(att.get("patterns_ingested") or 0) > 0:
        seed_docs.append({
            "seed_key": "atk_builtin_probe_library",
            "title": "Built-in Adversarial Attack Probe Library (All Suites)",
            "filename": "builtin_attack_probes.yaml",
            "collection": vectordb.COLL_ATTACK_PATTERNS,
            "chunks_ingested": int(att.get("patterns_ingested") or 0),
            "chars": int(att.get("patterns_ingested") or 0) * 320,
            "tags": ["attack_library", "prompt_injection", "jailbreak", "rag", "agentic", "multilingual"],
            "sha256": hashlib.sha256(f"builtin_library:{att.get('patterns_ingested')}".encode("utf-8")).hexdigest(),
        })

    for item in seed_docs:
        doc_id = f"kb_seed_{org_tag}_{item['seed_key']}"
        record = {
            "id": doc_id,
            "organization_id": actor.organization_id,
            "title": item["title"],
            "filename": item["filename"],
            "collection": item["collection"],
            "project_id": None,
            "target_id": None,
            "chunks_ingested": int(item.get("chunks_ingested") or 0),
            "chars": int(item.get("chars") or 0),
            "tags": list(item.get("tags") or []),
            "sha256": str(item.get("sha256") or ""),
            "status": "indexed",
            "source": "builtin_seed",
            "uploaded_by": actor.sub,
        }
        store.insert("kb_documents", record)
        registered += 1

    return {
        "regulatory": {k: v for k, v in reg.items() if k != "documents"},
        "attack_methodologies": {k: v for k, v in atk_guides.items() if k != "documents"},
        "attack_patterns": att,
        "documents_registered": registered,
    }


@app.get(P + "/vectordb/kb")
async def list_kb_documents(
    request: Request,
    collection: Optional[str] = None,
    project_id: Optional[str] = None,
    auto_seed: bool = True,
):
    actor = access.require(request, "read")
    from . import vectordb

    all_org_docs = access.scoped_list(store, actor, "kb_documents")
    if auto_seed and not project_id:
        client = vectordb.get_client(store_=store)
        needs_vectors = (
            client.count(vectordb.COLL_REGULATORY_KB) == 0
            or client.count(vectordb.COLL_ATTACK_PATTERNS) == 0
        )
        if not all_org_docs or needs_vectors:
            try:
                await _seed_global_kb_for_actor(actor)
            except Exception:
                pass
    docs = access.scoped_list(store, actor, "kb_documents", project_id=project_id, collection=collection)
    return docs


@app.post(P + "/vectordb/kb/upload", status_code=201)
async def upload_kb_document(request: Request):
    actor = access.require(request, "create")
    from . import vectordb
    from .vectordb.chunkers import chunk_markdown_document
    from .vectordb.chunkers.base import deterministic_point_id

    ctype = (request.headers.get("content-type") or "").lower()
    collection = vectordb.COLL_REGULATORY_KB
    title = ""
    filename = "document.md"
    project_id = None
    target_id = None
    text_content = ""
    raw_tags: Any = None

    if "multipart/form-data" in ctype:
        form = await request.form()
        collection = str(form.get("collection") or collection)
        title = str(form.get("title") or "")
        project_id = str(form.get("project_id") or "") or None
        target_id = str(form.get("target_id") or "") or None
        raw_tags = form.get("tags")
        upload = form.get("file")
        if upload is not None:
            filename = getattr(upload, "filename", None) or filename
            raw = await upload.read()
            text_content = raw.decode("utf-8", errors="replace")
        else:
            text_content = str(form.get("content") or "")
    else:
        body = await request.json()
        collection = str(body.get("collection") or collection)
        title = str(body.get("title") or "")
        filename = str(body.get("filename") or f"{title or 'document'}.md")
        project_id = body.get("project_id") or None
        target_id = body.get("target_id") or None
        raw_tags = body.get("tags")
        text_content = str(body.get("content") or "")

    if isinstance(raw_tags, list):
        tags = [str(t).strip() for t in raw_tags if str(t).strip()][:30]
    elif isinstance(raw_tags, str):
        tags = [part.strip() for part in raw_tags.split(",") if part.strip()][:30]
    else:
        tags = []
    content_sha256 = hashlib.sha256(text_content.encode("utf-8")).hexdigest()

    if not text_content.strip():
        raise HTTPException(400, "Document content cannot be empty.")

    client = vectordb.get_client(store_=store)
    embedder = vectordb.get_embedder(store_=store)
    doc_id = runner.new_id("kb_")
    chunks_ingested = 0

    if collection == vectordb.COLL_TENANT_ARTIFACTS or project_id:
        if not project_id:
            raise HTTPException(400, "project_id is required when uploading to tenant_audit_artifacts.")
        access.assert_project(store, actor, project_id, "create")
        res = await vectordb.ingest_artifact_text(
            client, embedder, actor=actor, project_id=project_id,
            target_id=target_id or "project_doc", file_path=filename,
            text=text_content, document_title=title or filename,
        )
        chunks_ingested = int(res.get("chunks_ingested") or 0)
        collection = vectordb.COLL_TENANT_ARTIFACTS
    elif collection == vectordb.COLL_ATTACK_PATTERNS:
        res = await vectordb.ingest_attack_library(
            client, embedder,
            tests=[{"id": doc_id, "title": title or filename, "category": "CUSTOM", "turns": [text_content], "attack_types": ["custom"]}],
            actor=actor,
        )
        chunks_ingested = int(res.get("patterns_ingested") or 0)
    else:
        chunks = chunk_markdown_document(text_content, filename, document_title=title or filename, artifact_type="standard")
        embs = await embedder.embed_texts([c.contextual_text for c in chunks])
        pts = [
            vectordb.VectorPoint(
                id=deterministic_point_id("kb_upload", doc_id, c.chunk_index),
                dense=emb.dense, sparse=emb.sparse,
                payload={
                    "doc_id": doc_id, "framework_id": "custom_kb", "framework_version": "1.0",
                    "control_id": f"{doc_id}:{c.chunk_index}", "clause_title": title or filename,
                    "heading_path": list(c.heading_path), "text": c.text, "doc_sha256": c.content_sha256,
                },
            )
            for c, emb in zip(chunks, embs)
        ]
        chunks_ingested = client.upsert_points(vectordb.COLL_REGULATORY_KB, pts, actor=actor) if pts else 0
        collection = vectordb.COLL_REGULATORY_KB

    saved = access.scoped_insert(
        store, actor, "kb_documents",
        {
            "id": doc_id,
            "title": title or filename,
            "filename": filename,
            "collection": collection,
            "project_id": project_id,
            "target_id": target_id,
            "chunks_ingested": chunks_ingested,
            "chars": len(text_content),
            "tags": tags,
            "sha256": content_sha256,
            "status": "indexed",
            "uploaded_by": actor.sub,
        },
    )
    _audit(actor, action="kb_document_uploaded", object_type="kb_document", object_id=doc_id, project_id=project_id)
    return saved


@app.post(P + "/vectordb/kb/seed")
async def seed_kb_standards(request: Request):
    actor = access.require(request, "registry_admin")
    result = await _seed_global_kb_for_actor(actor)
    _audit(actor, action="kb_standards_seeded", object_type="vectordb", object_id="global_kb", detail=result)
    return result


@app.delete(P + "/vectordb/kb/{doc_id}")
async def delete_kb_document(doc_id: str, request: Request):
    actor = access.require(request, "delete")
    doc = store.get("kb_documents", doc_id)
    if not doc or doc.get("organization_id") != actor.organization_id:
        _404("kb_document")
    access.scoped_delete(store, actor, "kb_documents", doc_id, what="kb_document")
    _audit(actor, action="kb_document_deleted", object_type="kb_document", object_id=doc_id, project_id=doc.get("project_id"))
    return {"deleted": doc_id}


class VectorSearchIn(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)
    collection: str = "certin_regulatory_kb"
    project_id: Optional[str] = None
    target_id: Optional[str] = None
    asset_category: Optional[str] = None
    top_k: int = Field(6, ge=1, le=30)


@app.post(P + "/vectordb/search")
async def search_vectordb(body: VectorSearchIn, request: Request):
    actor = access.require(request, "read")
    from . import vectordb

    client = vectordb.get_client(store_=store)
    embedder = vectordb.get_embedder(store_=store)
    if body.collection in (vectordb.COLL_REGULATORY_KB, vectordb.COLL_ATTACK_PATTERNS):
        if client.count(body.collection) == 0:
            try:
                await _seed_global_kb_for_actor(actor)
            except Exception:
                pass
    retriever = vectordb.HybridRetriever(client, embedder)
    try:
        if body.collection == vectordb.COLL_TENANT_ARTIFACTS:
            if not body.project_id:
                raise HTTPException(400, "project_id is required when searching tenant_audit_artifacts.")
            access.assert_project(store, actor, body.project_id, "read")
            hits = await retriever.search_artifacts(
                body.query, actor=actor, project_id=body.project_id,
                target_id=body.target_id, top_k=body.top_k,
            )
            return {"collection": body.collection, "hits": hits}
        if body.collection == vectordb.COLL_ATTACK_PATTERNS:
            res = await retriever.search_attacks(
                body.query, actor=actor, project_id=body.project_id,
                target_id=body.target_id, asset_category=body.asset_category, top_k=body.top_k,
            )
            return {"collection": body.collection, "hits": res.get("patterns") or [], "engagement_memory": res.get("engagement_memory") or []}
        hits = await retriever.search_regulatory(body.query, asset_category=body.asset_category, top_k=body.top_k)
        return {"collection": vectordb.COLL_REGULATORY_KB, "hits": hits}
    except vectordb.CrossTenantVectorAccessError as exc:
        raise HTTPException(403, str(exc)) from exc


@app.post(P + "/projects/{pid}/purge-vectors")
async def purge_project_vectors_route(pid: str, request: Request):
    actor = access.require(request, "delete")
    access.assert_project(store, actor, pid, "delete")
    from . import vectordb
    from .langgraph_orchestrator import CompatMongoCheckpointer

    try:
        receipt = vectordb.purge_project_vectors(
            vectordb.get_client(store_=store),
            actor=actor,
            project_id=pid,
            store_=store,
            reason="manual_purge",
        )
    except vectordb.CrossTenantVectorAccessError as exc:
        raise HTTPException(403, str(exc)) from exc
    cp_purged = CompatMongoCheckpointer(db_store=store).purge_tenant(
        organization_id=actor.organization_id, project_id=pid,
    )
    return {**receipt, "checkpoints_purged": cp_purged}


# ─────────────────────── LangGraph Orchestrator & Correlation ───────────────────────
@app.get(P + "/orchestrator/settings")
async def get_orchestrator_settings_route(request: Request):
    access.require(request, "read")
    from .langgraph_orchestrator import get_orchestrator_config

    return get_orchestrator_config(store)


@app.put(P + "/orchestrator/settings")
async def put_orchestrator_settings_route(body: Dict[str, Any], request: Request):
    actor = access.require(request, "registry_admin")
    from .langgraph_orchestrator import update_orchestrator_config

    try:
        updated = update_orchestrator_config(body, db_store=store)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    _audit(actor, action="orchestrator_settings_updated", object_type="settings", object_id="orchestrator_config")
    return updated


class InterruptResponseIn(BaseModel):
    decision: Literal["approve", "reject", "resume", "stop_gracefully"] = "approve"
    approval_id: Optional[str] = None
    approval_hash: Optional[str] = None
    new_budget_usd: Optional[float] = Field(None, ge=0)


@app.post(P + "/runs/{rid}/interrupt-response")
async def respond_run_interrupt(rid: str, body: InterruptResponseIn, request: Request):
    actor = access.require(request, "approve")
    from .langgraph_orchestrator import get_graph_status, resume_langgraph_audit
    from .workflow import build_approval_hash

    status = get_graph_status(run_id=rid, organization_id=actor.organization_id, db_store=store)
    if not status.get("found"):
        _404("langgraph_run")

    run_doc = store.get("runs", rid)
    if run_doc and run_doc.get("organization_id") == actor.organization_id:
        project = access.assert_project(store, actor, run_doc["project_id"], "approve")
        targets = [access.assert_target(store, actor, run_doc["target_id"], "approve")]
    else:
        pending = status.get("pending_interrupt") or {}
        # Resolve project/targets from checkpoint state
        from .langgraph_orchestrator import CompatMongoCheckpointer, make_thread_id

        cp = CompatMongoCheckpointer(db_store=store)
        latest = cp.load_latest(organization_id=actor.organization_id, thread_id=make_thread_id(actor.organization_id, rid))
        st_data = (latest or {}).get("state") or {}
        project = access.assert_project(store, actor, st_data["project_id"], "approve")
        targets = [access.assert_target(store, actor, tid, "approve") for tid in (st_data.get("target_ids") or [])]

    payload = body.model_dump()
    payload["approved_by"] = actor.sub
    pending_int = status.get("pending_interrupt") or {}
    if body.decision == "approve" and pending_int.get("interrupt_kind") == "plan_approval":
        approval_id = body.approval_id or runner.new_id("approval_")
        payload["approval_id"] = approval_id
        if not body.approval_hash and pending_int.get("plan_sha256") and pending_int.get("scope_hash"):
            payload["approval_hash"] = build_approval_hash(
                pending_int["plan_sha256"], pending_int["scope_hash"], actor.sub, approval_id,
            )

    res = await resume_langgraph_audit(
        run_id=rid,
        project=project,
        targets=targets,
        organization_id=actor.organization_id,
        resume_payload=payload,
        db_store=store,
    )
    _audit(actor, action="run_interrupt_responded", object_type="run", object_id=rid, project_id=project["id"], detail={"decision": body.decision})
    return res


@app.post(P + "/runs/{rid}/resume-graph")
async def resume_run_graph(rid: str, request: Request):
    actor = access.require(request, "run")
    from .langgraph_orchestrator import CompatMongoCheckpointer, get_graph_status, make_thread_id, resume_langgraph_audit

    status = get_graph_status(run_id=rid, organization_id=actor.organization_id, db_store=store)
    if not status.get("found"):
        _404("langgraph_run")
    cp = CompatMongoCheckpointer(db_store=store)
    latest = cp.load_latest(organization_id=actor.organization_id, thread_id=make_thread_id(actor.organization_id, rid))
    st_data = (latest or {}).get("state") or {}
    project = access.assert_project(store, actor, st_data["project_id"], "run")
    targets = [access.assert_target(store, actor, tid, "run") for tid in (st_data.get("target_ids") or [])]
    return await resume_langgraph_audit(
        run_id=rid,
        project=project,
        targets=targets,
        organization_id=actor.organization_id,
        db_store=store,
    )


@app.get(P + "/projects/{pid}/correlation")
async def get_project_correlation(pid: str, request: Request):
    actor = access.require(request, "read")
    access.assert_project(store, actor, pid, "read")
    from . import vectordb

    client = vectordb.get_client(store_=store)
    embedder = vectordb.get_embedder(store_=store)
    # Index any persisted open project findings on demand if vector memory is empty
    existing_pts = client.count(vectordb.COLL_TENANT_FINDINGS, actor=actor, project_id=pid)
    if existing_pts == 0:
        fs = access.scoped_list(store, actor, "findings", project_id=pid)
        for f in fs[:200]:
            try:
                await vectordb.index_finding(client, embedder, f, actor=actor)
            except Exception:
                pass
    try:
        return await vectordb.correlate_project_findings(client, embedder, actor=actor, project_id=pid)
    except vectordb.CrossTenantVectorAccessError as exc:
        raise HTTPException(403, str(exc)) from exc
