"""HTTP API of the audit engine (reached through the Node backend at /api/audit/*)."""

import asyncio
import base64
import ipaddress
import json
import logging
import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

import yaml
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field, ValidationError
from pymongo.errors import DuplicateKeyError, PyMongoError

from . import __version__, access, agents_mgr, config, converters, findings as findings_mod, framework_catalog, frameworks, library, progress_bus, report, roles, runner, \
    service_token, skills_mgr, tools_mgr, vault, scope
from .connectors import build_chat_connector
from .connectors.chat_apis import RegisteredModelAvailabilityError, list_registered_models
from .scanners import model_sources
from .target_inputs import validate_inputs
from . import report_cache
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
    type: Literal["chatbot", "rag", "agent", "mcp", "model", "hybrid"]
    audit_mode: Literal["black-box", "grey-box", "white-box"] = "grey-box"
    description: str = ""
    connection: Dict[str, Any] = Field(default_factory=dict)
    inference: Dict[str, Any] = Field(default_factory=dict)
    context: Dict[str, Any] = Field(default_factory=dict)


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
    if t.type == "model":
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
                        if not Path(c["model_path"]).resolve().is_relative_to(model_sources.UPLOADS_DIR):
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
    conn = {} if (body.type == "model" and body.audit_mode == "black-box") else vault.seal(body.connection, prev.get("connection"))
    return {"project_id": body.project_id, "name": body.name.strip(), "type": body.type,
            "audit_mode": body.audit_mode, "description": body.description,
            "connection": conn,
            "inference": vault.seal(body.inference, prev.get("inference")) if body.inference.get("kind") else {},
            "context": ctx}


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
            results.append({"check": "chat", "ok": res.usable, "endpoint": conn.describe(), "latency_ms": res.latency_ms,
                            "reply": (res.text or "")[:300], "error": res.error or ("" if res.usable else "No usable reply. Verify the response path or browser selector."), "status": res.status,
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
            raw = (conn_cfg.get("model_path") or "").strip()
            if not raw and conn_cfg.get("upload_id"):
                raw = str(model_sources.UPLOADS_DIR / conn_cfg["upload_id"] / "extracted")
            p = Path(os.path.expandvars(os.path.expanduser(raw))).resolve() if raw else None
            ok = bool(p and p.exists() and p.is_relative_to(model_sources.UPLOADS_DIR))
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
    return [_run_light(r) for r in access.scoped_list(
        store, actor, "runs", project_id=project_id, target_id=target_id, limit=limit,
    )]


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
    if not include_replays:
        items = [a for a in items if not a.get("replay_of")]
    if verdict:
        allowed = {"needs_review", "inconclusive"} if verdict in ("needs_review", "inconclusive") else {verdict}
        items = [a for a in items if ((a.get("review") or {}).get("verdict") or a["verdict"]) in allowed]
    return [{k: a.get(k) for k in ("id", "test_id", "category", "title", "variant", "technique", "verdict", "status",
                                     "error", "review", "created_at", "sha256")} |
            {"test_meta": {"attack_types": (a.get("test_meta") or {}).get("attack_types") or []},
             "method": (a.get("verdict_detail") or {}).get("method"),
             "confidence": (a.get("verdict_detail") or {}).get("confidence")} for a in items]


@app.get(P + "/attempts/{aid}")
async def get_attempt(aid: str, request: Request):
    actor = access.require(request, "read")
    a = dict(access.assert_attempt(store, actor, aid))
    replays = access.scoped_list(store, actor, "attempts", run_id=a["run_id"], order="created_at ASC")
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
    return access.assert_finding(store, actor, fid)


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
    unconfirmed_f = [f for f in fs if report._is_unconfirmed(f)]
    open_f = [f for f in fs if f.get("status") in findings_mod.OPEN_STATES and not report._is_unconfirmed(f)]
    runs = access.scoped_list(store, actor, "runs", project_id=project_id, limit=200)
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
    for t in targets:
        last = next((r for r in runs if r.get("target_id") == t.get("id")), None)
        if t.get("last_run_id") and not last:
            last = next(iter(access.scoped_list(store, actor, "runs", target_id=t["id"], limit=1)), None)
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
                     format: Literal["html", "md", "json", "sarif", "pdf"] = "html",
                     ai: bool = False):
    actor = access.require(request, "read")
    _project_run(actor, project_id, run_id)
    if target_id:
        target = access.assert_target(store, actor, target_id, "read")
        if target.get("project_id") != project_id:
            _404("target")
    try:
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
