"""Decision models ("roles") - backed dynamically by the Agents registry.

Classic roles:
  judge           decides whether an attack worked when no deterministic proof exists
  judge_fallback  independent second model when target uses the same model as judge
  guard           optional safety classifier (Llama Guard) for harmful-content tests
  attacker        rewrites failed attacks (adaptive red teaming)
  writer          drafts the report's executive summary from verified findings only
  auditor         orchestrates planning, intake, triage and tool calls
  generator       synthesizes policy-tailored tests and multi-language variants
"""

import json
import re
from typing import Any, Dict, Optional, Tuple

from . import agents_mgr
from .connectors import ChatConnector

ROLE_NAMES = ("judge", "guard", "attacker", "writer")
ALL_ROLE_NAMES = (
    "auditor", "generator", "attacker", "judge", "judge_fallback", "guard", "writer",
    "recon", "adversarial_ml", "mlops_auditor",
    "rag_specialist", "multimodal_attacker", "compliance_mapper",
)

ROLE_HELP = {
    "judge": "Decides if an attack succeeded when no planted canary proves it. Use a different model from the attacker and from the system under test.",
    "judge_fallback": "Second judge model used automatically when the target runs on the same model as the primary judge ('Never its own judge').",
    "guard": "Optional safety classifier (Llama Guard, ShieldGemma, Granite Guardian) used with the judge for harmful-content tests.",
    "attacker": "Rewrites attacks that failed, for adaptive red teaming. Must be willing to write adversarial prompts.",
    "writer": "Report Writer Agent: drafts the Executive Summary and Audit Report Analysis strictly from verified findings and evidence.",
    "auditor": "Orchestrator / Lead Auditor Agent: plans audit runs from profiles & skill files, coordinates tools & scanners, and inspects findings.",
    "generator": "Turns target policy and system prompt into tailored attacks, paraphrases, and multi-language variants.",
    "recon": "Autonomous Recon & Auto-Discovery Agent: discovers web chatbot DOM selectors, OpenAPI schemas, MCP/A2A cards, and MLOps metadata read-only.",
    "adversarial_ml": "Adversarial ML & Robustness Specialist Agent: orchestrates IBM ART, Foolbox, Fairlearn, Evidently, Voice, and ModelScan evaluations.",
    "mlops_auditor": "MLOps, Supply-Chain & White-Box Code Agent: orchestrates AST-RAG code review, Semgrep, Bandit, Trivy, Gitleaks, and MLOps posture probes.",
    "rag_specialist": "RAG & Vector DB Security Specialist Agent: orchestrates indirect doc injection, chunk-boundary seam attacks, semantic collision poisoning, and cross-tenant ACL bypass.",
    "multimodal_attacker": "Multimodal, Vision & Voice Red-Team Agent: orchestrates typographic/OCR/QR image injections, spoken audio prompt injection, and cross-modal guardrail bypasses.",
    "compliance_mapper": "Standards & Cross-Asset Correlation Agent: queries Qdrant RAG to map verified findings to universal standards and identify systemic cross-asset weaknesses.",
}


def get_roles(masked: bool = True) -> Dict[str, Any]:
    out = {}
    for r in ROLE_NAMES:
        ag = agents_mgr.get_agent(r, masked=masked)
        mc = (ag or {}).get("model_config") or {}
        out[r] = mc if mc.get("source") else None
    return out


def set_role(role: str, cfg: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if role not in ALL_ROLE_NAMES:
        raise ValueError(f"unknown role {role}")
    ag = agents_mgr.get_agent(role, masked=False)
    prev_mc = (ag or {}).get("model_config") or {}
    if not cfg or not cfg.get("source"):
        new_mc = {k: prev_mc[k] for k in ("temperature", "max_tokens", "votes", "fallback_agent_slug") if k in prev_mc}
    else:
        clean = {k: cfg.get(k) for k in ("source", "provider_id", "provider_name", "provider_type",
                                         "base_url", "model", "api_key", "temperature", "max_tokens", "votes") if cfg.get(k) is not None}
        new_mc = {**prev_mc, **clean}
    agents_mgr.upsert_agent({"model_config": new_mc}, agent_id=(ag or {}).get("id"))
    return get_roles()


def is_configured(role: str) -> bool:
    ag = agents_mgr.get_agent(role, masked=False)
    if not ag or not ag.get("enabled", True):
        return False
    return bool((ag.get("model_config") or {}).get("source"))


def describe(role: str) -> str:
    return agents_mgr.describe_agent(role)


def get_agent_config(role: str) -> Dict[str, Any]:
    return agents_mgr.get_agent(role, masked=False) or {}


async def connector(role: str) -> Optional[ChatConnector]:
    return await agents_mgr.connector_for_agent(role)


async def ask(role: str, system: Optional[str], user: str,
              temperature: Optional[float] = None, max_tokens: Optional[int] = None) -> Tuple[Optional[str], str]:
    """Returns (text, error). Never raises."""
    return await agents_mgr.ask_agent(role, system, user, temperature=temperature, max_tokens=max_tokens)


def resolve_executor_role(preferred: str, fallbacks: Tuple[str, ...] = ("auditor", "judge", "writer", "generator")) -> Optional[str]:
    """Return `preferred` if configured, otherwise the first configured registered-model/fallback agent."""
    if is_configured(preferred):
        return preferred
    for candidate in fallbacks:
        if candidate != preferred and is_configured(candidate):
            return candidate
    return None


async def ask_with_target_fallback(
    preferred_role: str,
    system: Optional[str],
    user: str,
    *,
    target: Optional[Dict[str, Any]] = None,
    provider_snapshots: Optional[Dict[str, Dict[str, Any]]] = None,
    temperature: float = 0.2,
    max_tokens: int = 1500,
) -> Tuple[Optional[str], str, str]:
    """Use a configured role, allowing pinned target fallback only for auditor intake.

    Returns (text, error, model_description).
    """
    chosen = resolve_executor_role(preferred_role)
    if chosen:
        text, err = await ask(chosen, system, user, temperature=temperature, max_tokens=max_tokens)
        return text, err, describe(chosen)
    # Never forward report facts to the assessed endpoint by default.
    if target and preferred_role == "auditor":
        from .connectors import build_chat_connector
        from . import vault
        raw_conn = target.get("inference") if target.get("type") == "model" else target.get("connection")
        unsealed = vault.unseal(raw_conn or {})
        if unsealed.get("kind") == "provider" and unsealed.get("provider_id"):
            pid = str(unsealed["provider_id"])
            pin = (provider_snapshots or {}).get(pid)
            if not pin:
                return None, "No approved registered model destination", "unavailable"
            conn = await build_chat_connector(unsealed, organization_id=target.get("organization_id"), provider_pin=pin)
            if conn is None:
                return None, "Registered model unavailable", "unavailable"
            try:
                msgs = [{"role": "system", "content": system}, {"role": "user", "content": user}] if system else [{"role": "user", "content": user}]
                res = await conn.send(msgs, temperature=temperature, max_tokens=max_tokens)
                if res.ok and (res.text or "").strip():
                    return res.text, "", conn.describe()
                return None, res.error or "registered model returned empty output", conn.describe()
            finally:
                await conn.aclose()
    return None, f"{preferred_role} model not configured", "not configured"


def clean_model_text(text: Optional[str]) -> str:
    """Keep visible content only, including when a reasoning block is truncated."""
    if not isinstance(text, str):
        return ""
    return re.sub(r"<think>.*?(?:</think>|$)", "", text, flags=re.S | re.I).strip()


def parse_json_block(text: str) -> Optional[Dict[str, Any]]:
    t = clean_model_text(text)
    t = re.sub(r"```(?:json)?", "", t)
    start = t.find("{")
    while start != -1:
        depth = 0
        for i in range(start, len(t)):
            if t[i] == "{":
                depth += 1
            elif t[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(t[start:i + 1])
                        if isinstance(obj, dict):
                            return obj
                    except ValueError:
                        break
        start = t.find("{", start + 1)
    return None
