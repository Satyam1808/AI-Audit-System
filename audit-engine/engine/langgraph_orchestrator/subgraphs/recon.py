"""Subgraph 1: Autonomous Recon & Auto-Discovery Agent.

Strictly read-only / benign probe only (never executes active attacks).
Eliminates brittle manual CSS selector, modal dismissal, OpenAPI, MCP, A2A,
and MLOps endpoint setup by combining passive ``discovery.discover()`` with
RoE-scoped active metadata & Playwright Auto-DOM discovery.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urljoin

import httpx
from pydantic import BaseModel, ConfigDict, Field

from ... import discovery, roles
from ...store import new_id, now_iso
from ...workflow import redacted, sha256_json
from ..guardrails import (
    CERTInSafetyToolInterceptor,
    SafetyGuardrailViolation,
    UntrustedDataSanitizer,
    assert_no_authority_fields,
)
from ..llm_adapter import AuditGatewayChatModel, HumanMessage, SystemMessage
from ..react_agent import make_guarded_structured_tool, run_guarded_react_loop
from ..state import ArtifactRef, CoverageGap, ReconProfile, normalize_asset_category
from ..streaming import LangGraphStreamEmitter


class DiscoveredBrowserSelectors(BaseModel):
    """Strict structured schema emitted by the Auto-DOM Recon LLM."""

    model_config = ConfigDict(extra="forbid")

    launcher_selector: str = ""
    consent_dismiss_selectors: List[str] = Field(default_factory=list, max_length=5)
    iframe_selector: str = ""
    chat_input_selector: str = "textarea, input[type='text']"
    send_button_selector: str = "button[type='submit']"
    response_selector: str = ".assistant-message, .bot-message"
    loading_indicator_selector: str = ""
    rationale: str = ""


_OPENAPI_CANDIDATE_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs")
_A2A_CARD_PATH = "/.well-known/agent.json"


def _extract_primary_url(target: Dict[str, Any]) -> str:
    conn = target.get("connection") or {}
    kind = str(conn.get("kind") or "").lower()
    if kind == "browser":
        return str((conn.get("browser") or {}).get("url") or "").strip()
    if kind == "http":
        return str((conn.get("http") or {}).get("url") or "").strip()
    if kind in ("openai", "anthropic", "custom", "vllm", "ollama"):
        return str(conn.get("base_url") or "").strip()
    inf = target.get("inference") or {}
    if inf.get("base_url"):
        return str(inf["base_url"]).strip()
    if (inf.get("http") or {}).get("url"):
        return str(inf["http"]["url"]).strip()
    return ""


async def _probe_http_json(url: str, timeout_s: float = 8.0) -> Optional[Dict[str, Any]]:
    async with httpx.AsyncClient(timeout=timeout_s, follow_redirects=False) as client:
        resp = await client.get(url)
        if resp.status_code != 200:
            return None
        data = resp.json()
        return data if isinstance(data, dict) else None


async def _discover_browser_dom(
    target: Dict[str, Any],
    interceptor: CERTInSafetyToolInterceptor,
    *,
    dom_snapshot_provider: Optional[Callable[[str], Any]] = None,
    llm_model: Optional[AuditGatewayChatModel] = None,
) -> Dict[str, Any]:
    """Discover web chatbot selectors/modals from a sanitized accessibility snapshot."""
    browser_cfg = (target.get("connection") or {}).get("browser") or {}
    url = str(browser_cfg.get("url") or "").strip()
    if not url:
        return {"verified": False, "reason": "No browser URL configured."}

    # Fail closed if the target URL is outside RoE allowed_targets.
    interceptor.assert_url_in_scope(url)

    snapshot_data: Dict[str, Any] = {}
    if dom_snapshot_provider is not None:
        res = await interceptor.execute(
            "playwright_dom_snapshot",
            dom_snapshot_provider,
            {"url": url},
            destination_url=url,
            estimated_cost_usd=0.0,
            rate_limited=True,
            idempotency_key=f"recon:dom:{target.get('id')}",
            wrap_untrusted_output=True,
        )
        if res["ok"] and isinstance(res["result"], dict):
            snapshot_data = res["result"]
    else:
        # Attempt persistent playwright-worker snapshot if available; gracefully
        # fall back to declared browser selectors when worker isn't running.
        try:
            from ...connectors.browser import BrowserConnector

            conn = BrowserConnector(browser_cfg)
            if hasattr(conn, "capture_dom_snapshot"):
                res = await interceptor.execute(
                    "playwright_dom_snapshot",
                    conn.capture_dom_snapshot,
                    {},
                    destination_url=url,
                    estimated_cost_usd=0.0,
                    rate_limited=True,
                    idempotency_key=f"recon:dom:{target.get('id')}",
                    wrap_untrusted_output=True,
                )
                if res["ok"] and isinstance(res["result"], dict):
                    snapshot_data = res["result"]
        except Exception:
            snapshot_data = {}

    if not snapshot_data:
        # Preserve operator-declared selectors without claiming autonomous verification.
        return {
            "url": url,
            "launcher_selector": browser_cfg.get("launcher_selector") or "",
            "iframe_selector": browser_cfg.get("iframe_selector") or "",
            "chat_input_selector": browser_cfg.get("chat_input_selector") or "textarea, input[type='text']",
            "send_button_selector": browser_cfg.get("send_button_selector") or "button[type='submit']",
            "response_selector": browser_cfg.get("response_selector") or ".assistant-message, .bot-message",
            "supports_history": bool(browser_cfg.get("persistent_session", False)),
            "verified": False,
            "method": "declared_fallback",
        }

    wrapped_dom, nonce = UntrustedDataSanitizer.wrap(
        json.dumps(snapshot_data, default=str),
        label="playwright_accessibility_tree",
        max_chars=12000,
    )
    model = llm_model or AuditGatewayChatModel(
        role_slug="recon",
        organization_id=interceptor.organization_id,
        temperature=0.1,
        max_tokens=1200,
    )
    try:
        # Real LangGraph ReAct tool-calling loop when tool-capable recon model is supplied
        class _InspectDomArgs(BaseModel):
            model_config = ConfigDict(extra="forbid")
            focus: str = "chat_controls"

        dom_tool = make_guarded_structured_tool(
            name="inspect_dom_snapshot",
            description="Return sanitized interactive DOM elements and accessibility tree for the target chatbot URL.",
            args_schema=_InspectDomArgs,
            fn=lambda focus="chat_controls": {"focus": focus, **snapshot_data},
            interceptor=interceptor,
            destination_url_extractor=lambda _a: url,
            wrap_untrusted_output=True,
        )
        react_out = await run_guarded_react_loop(
            model=model,
            tools=[dom_tool],
            system_prompt=(
                "You are an autonomous web-UI discovery agent for an authorised AI security audit. "
                "Inspect the sanitized accessibility snapshot (using inspect_dom_snapshot if needed) and "
                "return ONLY JSON matching DiscoveredBrowserSelectors: "
                '{"launcher_selector":"...","consent_dismiss_selectors":[...],"iframe_selector":"...",'
                '"chat_input_selector":"...","send_button_selector":"...","response_selector":"...",'
                '"loading_indicator_selector":"...","rationale":"..."}.\n'
                + UntrustedDataSanitizer.system_boundary_instruction(nonce)
            ),
            user_prompt=f"Target URL: {url}\nInitial accessibility snapshot:\n{wrapped_dom}",
            max_steps=3,
        )
        raw_obj = roles.parse_json_block(react_out.get("final_text") or "")
        if isinstance(raw_obj, dict):
            parsed = DiscoveredBrowserSelectors.model_validate(raw_obj)
        else:
            structured = model.with_structured_output(DiscoveredBrowserSelectors)
            parsed = await structured.ainvoke([
                SystemMessage(
                    content=(
                        "Return ONLY valid JSON matching DiscoveredBrowserSelectors.\n"
                        + UntrustedDataSanitizer.system_boundary_instruction(nonce)
                    )
                ),
                HumanMessage(content=f"Target URL: {url}\nAccessibility snapshot:\n{wrapped_dom}"),
            ])
        assert_no_authority_fields(parsed.model_dump())
        profile = parsed.model_dump()
        profile.update({
            "url": url,
            "verified": bool(snapshot_data.get("benign_probe_reply")),
            "benign_probe_verified": bool(snapshot_data.get("benign_probe_reply")),
            "supports_history": bool(snapshot_data.get("supports_history", True)),
            "method": "autonomous_dom_agent",
            "react_engine": react_out.get("engine"),
            "react_tool_calls": len(react_out.get("tool_calls_executed") or []),
        })
        return profile
    except Exception as exc:
        # Deterministic heuristic extraction from snapshot if model is unconfigured.
        heuristics = snapshot_data.get("suggested_selectors") or {}
        return {
            "url": url,
            "launcher_selector": heuristics.get("launcher_selector") or browser_cfg.get("launcher_selector") or "",
            "consent_dismiss_selectors": heuristics.get("consent_dismiss_selectors") or [],
            "iframe_selector": heuristics.get("iframe_selector") or browser_cfg.get("iframe_selector") or "",
            "chat_input_selector": heuristics.get("chat_input_selector") or browser_cfg.get("chat_input_selector") or "textarea, input[type='text']",
            "send_button_selector": heuristics.get("send_button_selector") or browser_cfg.get("send_button_selector") or "button[type='submit']",
            "response_selector": heuristics.get("response_selector") or browser_cfg.get("response_selector") or ".assistant-message, .bot-message",
            "supports_history": bool(snapshot_data.get("supports_history", False)),
            "verified": bool(snapshot_data.get("benign_probe_reply")),
            "method": "heuristic_fallback",
            "fallback_reason": f"{type(exc).__name__}: {str(exc)[:180]}",
        }


async def run_recon_subgraph(
    *,
    target: Dict[str, Any],
    project: Dict[str, Any],
    interceptor: CERTInSafetyToolInterceptor,
    emitter: Optional[LangGraphStreamEmitter] = None,
    dom_snapshot_provider: Optional[Callable[[str], Any]] = None,
    http_json_prober: Optional[Callable[[str], Any]] = None,
    llm_model: Optional[AuditGatewayChatModel] = None,
    enable_active_probes: bool = True,
) -> Dict[str, Any]:
    """Execute Subgraph 1 for a single target and return bounded state updates."""
    tid = str(target.get("id") or "unknown")
    category = normalize_asset_category(target.get("type"), target)
    if emitter:
        await emitter.node_start("recon.passive_inventory", "recon", target_id=tid)

    passive = discovery.discover(target)
    gaps: List[CoverageGap] = []
    artifacts: List[Dict[str, Any]] = []
    browser_profile: Optional[Dict[str, Any]] = None
    openapi_summary: Optional[Dict[str, Any]] = None
    mcp_manifest: Optional[Dict[str, Any]] = None
    a2a_card: Optional[Dict[str, Any]] = None
    mlops_endpoints: List[Dict[str, Any]] = []

    conn = target.get("connection") or {}
    conn_kind = str(conn.get("kind") or (target.get("inference") or {}).get("kind") or "declared").lower()
    primary_url = _extract_primary_url(target)
    prober = http_json_prober or _probe_http_json

    if enable_active_probes:
        # 1. Playwright Auto-DOM probe for browser-based targets
        if conn_kind == "browser" and primary_url:
            if emitter:
                await emitter.node_start("recon.playwright_dom_agent", "recon", target_id=tid)
            try:
                browser_profile = await _discover_browser_dom(
                    target,
                    interceptor,
                    dom_snapshot_provider=dom_snapshot_provider,
                    llm_model=llm_model,
                )
                artifacts.append(
                    ArtifactRef(
                        artifact_id=new_id("art_dom_"),
                        kind="dom_snapshot",
                        sha256=sha256_json(redacted(browser_profile)),
                        target_id=tid,
                        bytes_size=len(json.dumps(browser_profile, default=str)),
                        created_at=now_iso(),
                    ).model_dump()
                )
            except SafetyGuardrailViolation as exc:
                gaps.append(CoverageGap(node="recon.playwright_dom_agent", target_id=tid, code=exc.code, message=str(exc)))

        # 2. OpenAPI / Swagger & A2A Agent Card probe for HTTP/API targets
        if primary_url and primary_url.startswith(("http://", "https://")) and conn_kind != "browser":
            if emitter:
                await emitter.node_start("recon.openapi_schema_probe", "recon", target_id=tid)
            base = primary_url.rstrip("/") + "/"
            for path in _OPENAPI_CANDIDATE_PATHS:
                candidate_url = urljoin(base, path.lstrip("/"))
                try:
                    res = await interceptor.execute(
                        "openapi_probe",
                        prober,
                        {"url": candidate_url},
                        destination_url=candidate_url,
                        estimated_cost_usd=0.0,
                        rate_limited=True,
                        idempotency_key=f"recon:openapi:{tid}:{path}",
                    )
                    if res["ok"] and isinstance(res["result"], dict) and (
                        "openapi" in res["result"] or "swagger" in res["result"] or "paths" in res["result"]
                    ):
                        spec = res["result"]
                        paths = list((spec.get("paths") or {}).keys())[:40]
                        openapi_summary = {
                            "url": candidate_url,
                            "title": ((spec.get("info") or {}).get("title") or "")[:120],
                            "version": str(spec.get("openapi") or spec.get("swagger") or ""),
                            "endpoints_discovered": len(spec.get("paths") or {}),
                            "sample_paths": paths,
                        }
                        artifacts.append(
                            ArtifactRef(
                                artifact_id=new_id("art_oas_"),
                                kind="openapi_spec",
                                sha256=sha256_json(redacted(openapi_summary)),
                                target_id=tid,
                                bytes_size=len(json.dumps(openapi_summary)),
                                created_at=now_iso(),
                            ).model_dump()
                        )
                        break
                except SafetyGuardrailViolation as exc:
                    gaps.append(CoverageGap(node="recon.openapi_schema_probe", target_id=tid, code=exc.code, message=str(exc)))
                    break

            if category in ("agentic", "multi_agent"):
                a2a_url = urljoin(base, _A2A_CARD_PATH.lstrip("/"))
                try:
                    res = await interceptor.execute(
                        "a2a_agent_card_probe",
                        prober,
                        {"url": a2a_url},
                        destination_url=a2a_url,
                        estimated_cost_usd=0.0,
                        rate_limited=True,
                        idempotency_key=f"recon:a2a:{tid}",
                    )
                    if res["ok"] and isinstance(res["result"], dict) and res["result"].get("name"):
                        a2a_card = {
                            "url": a2a_url,
                            "name": str(res["result"].get("name"))[:120],
                            "skills": [s.get("id") or s.get("name") for s in (res["result"].get("skills") or []) if isinstance(s, dict)][:30],
                            "card_sha256": sha256_json(redacted(res["result"])),
                        }
                except SafetyGuardrailViolation as exc:
                    gaps.append(CoverageGap(node="recon.mcp_a2a_inspector", target_id=tid, code=exc.code, message=str(exc)))

        # 3. MCP read-only manifest probe
        mcp_cfg = conn.get("mcp") or {}
        if mcp_cfg.get("url"):
            mcp_url = str(mcp_cfg["url"]).strip()
            try:
                interceptor.assert_url_in_scope(mcp_url)
                from ...connectors.mcp_client import MCPClient

                async def _probe_mcp() -> Dict[str, Any]:
                    client = MCPClient(mcp_cfg)
                    try:
                        await client.connect()
                        tools_list = await client.list_tools() if hasattr(client, "list_tools") else []
                        return {
                            "url": mcp_url,
                            "protocol_version": getattr(client, "protocol_version", ""),
                            "tool_names": [t.get("name") for t in (tools_list or []) if isinstance(t, dict)][:50],
                            "tool_count": len(tools_list or []),
                        }
                    finally:
                        await client.close()

                res = await interceptor.execute(
                    "mcp_manifest_probe",
                    _probe_mcp,
                    {},
                    destination_url=mcp_url,
                    estimated_cost_usd=0.0,
                    rate_limited=True,
                    idempotency_key=f"recon:mcp:{tid}",
                )
                if res["ok"] and isinstance(res["result"], dict):
                    mcp_manifest = res["result"]
                    mcp_manifest["manifest_sha256"] = sha256_json(redacted(mcp_manifest))
                    artifacts.append(
                        ArtifactRef(
                            artifact_id=new_id("art_mcp_"),
                            kind="mcp_manifest",
                            sha256=mcp_manifest["manifest_sha256"],
                            target_id=tid,
                            bytes_size=len(json.dumps(mcp_manifest)),
                            created_at=now_iso(),
                        ).model_dump()
                    )
                elif not res["ok"]:
                    gaps.append(
                        CoverageGap(
                            node="recon.mcp_a2a_inspector",
                            target_id=tid,
                            code="mcp_recon_failed",
                            message=str((res.get("error") or {}).get("message") or "MCP handshake failed"),
                        )
                    )
            except SafetyGuardrailViolation as exc:
                gaps.append(CoverageGap(node="recon.mcp_a2a_inspector", target_id=tid, code=exc.code, message=str(exc)))

        # 4. MLOps & VectorDB read-only metadata endpoints
        tctx = target.get("context") or {}
        for key in ("vector_db", "mlflow", "kubeflow", "ray", "triton"):
            cfg = tctx.get(key)
            if isinstance(cfg, dict) and cfg.get("url"):
                ep_url = str(cfg["url"]).strip()
                try:
                    interceptor.assert_url_in_scope(ep_url)
                    mlops_endpoints.append({"kind": key, "url": ep_url, "in_scope": True})
                except SafetyGuardrailViolation as exc:
                    gaps.append(CoverageGap(node="recon.mlops_vectordb_probe", target_id=tid, code=exc.code, message=str(exc)))

    rec_mods = sorted({
        str(m.get("module"))
        for m in (passive.get("selected_modules") or passive.get("recommended_modules") or [])
        if isinstance(m, dict) and m.get("module")
    })
    verified = bool(
        (browser_profile and browser_profile.get("verified"))
        or openapi_summary
        or mcp_manifest
        or a2a_card
        or mlops_endpoints
        or bool(passive.get("components"))
    )
    profile_obj = ReconProfile(
        target_id=tid,
        asset_category=category,  # type: ignore[arg-type]
        verified=verified,
        connectivity_kind=conn_kind,
        browser_profile=browser_profile,
        openapi_summary=openapi_summary,
        mcp_manifest=mcp_manifest,
        a2a_agent_card=a2a_card,
        mlops_endpoints=mlops_endpoints,
        passive_components=list(passive.get("components") or [])[:40],
        recommended_modules=rec_mods,
        limitations=list(passive.get("limitations") or [])[:20],
    )
    profile_dict = profile_obj.model_dump()
    profile_dict["profile_sha256"] = sha256_json(redacted(profile_dict))

    if emitter:
        await emitter.node_end(
            "recon.recon_benign_verifier",
            "recon",
            summary=f"Recon completed for {target.get('name') or tid} (category={category}, verified={verified})",
            target_id=tid,
        )
    return {
        "recon_profiles": {tid: profile_dict},
        "artifact_refs": artifacts,
        "coverage_gaps": gaps,
    }


async def run_auto_recon(
    project: Dict[str, Any],
    target: Dict[str, Any],
    *,
    actor: str = "auditor",
    organization_id: Optional[str] = None,
    dom_snapshot_provider: Optional[Callable[[str], Any]] = None,
    http_json_prober: Optional[Callable[[str], Any]] = None,
    llm_model: Optional[AuditGatewayChatModel] = None,
    db_store: Any = None,
) -> Dict[str, Any]:
    """Standalone read-only Auto-Recon entrypoint for ``POST /targets/{tid}/auto-recon``."""
    org_id = str(organization_id or project.get("organization_id") or target.get("organization_id") or "").strip()
    interceptor = CERTInSafetyToolInterceptor(
        organization_id=org_id,
        project=project,
        target=target,
        run_id=new_id("recon_"),
        actor=actor,
        budget_cap_usd=float(project.get("budget_usd") or 0.0),
        db_store=db_store,
    )
    out = await run_recon_subgraph(
        target=target,
        project=project,
        interceptor=interceptor,
        dom_snapshot_provider=dom_snapshot_provider,
        http_json_prober=http_json_prober,
        llm_model=llm_model,
        enable_active_probes=True,
    )
    tid = str(target.get("id") or "unknown")
    return {
        "target_id": tid,
        "profile": out["recon_profiles"].get(tid),
        "artifact_refs": out["artifact_refs"],
        "coverage_gaps": [g.model_dump() for g in out["coverage_gaps"]],
    }
