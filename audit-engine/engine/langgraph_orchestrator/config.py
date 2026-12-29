"""Runtime configuration for the LangGraph Multi-Agent Orchestrator.

Reads live configuration from MongoDB ``settings`` (editable from the Frontend UI
without restarting the engine), falling back to environment variables and safe
defaults. Sensitive keys (``langfuse_secret_key``) are sealed via ``vault.encrypt``
and never returned in plaintext.
"""

from __future__ import annotations

import os
from typing import Any, Dict, Literal, Optional

from .. import vault
from ..store import store

OrchestratorMode = Literal["legacy", "hybrid", "langgraph"]
VALID_MODES = frozenset(("legacy", "hybrid", "langgraph"))
SETTINGS_KEY = "orchestrator_config"
_SECRET_FIELD_ENC = "langfuse_secret_key_enc"


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int, *, minimum: int = 1, maximum: int = 500) -> int:
    try:
        val = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        val = default
    return max(minimum, min(maximum, val))


def default_orchestrator_config() -> Dict[str, Any]:
    raw_mode = os.getenv("AUDIT_ORCHESTRATOR_MODE", "hybrid").strip().lower()
    mode: OrchestratorMode = raw_mode if raw_mode in VALID_MODES else "hybrid"  # type: ignore[assignment]
    return {
        "orchestrator_mode": mode,
        "recursion_limit": _env_int("LANGGRAPH_RECURSION_LIMIT", 60, minimum=10, maximum=250),
        "max_recon_steps": _env_int("LANGGRAPH_MAX_RECON_STEPS", 8, minimum=2, maximum=20),
        "max_redteam_turns": _env_int("LANGGRAPH_MAX_REDTEAM_TURNS", 6, minimum=1, maximum=20),
        "max_ml_iterations": _env_int("LANGGRAPH_MAX_ML_ITERATIONS", 4, minimum=1, maximum=12),
        "max_parallel_targets": _env_int("LANGGRAPH_MAX_PARALLEL_TARGETS", 4, minimum=1, maximum=16),
        "enable_auto_recon": _env_bool("LANGGRAPH_ENABLE_AUTO_RECON", True),
        "enable_rag_planning": _env_bool("LANGGRAPH_ENABLE_RAG_PLANNING", True),
        "enable_cross_asset_correlation": _env_bool("LANGGRAPH_ENABLE_CORRELATION", True),
        "langfuse_enabled": _env_bool("LANGFUSE_ENABLED", False),
        "langfuse_host": os.getenv("LANGFUSE_HOST", "").strip(),
        "langfuse_public_key": os.getenv("LANGFUSE_PUBLIC_KEY", "").strip(),
        "checkpoint_ttl_days": _env_int("LANGGRAPH_CHECKPOINT_TTL_DAYS", 90, minimum=1, maximum=3650),
    }


def _public_view(raw: Dict[str, Any]) -> Dict[str, Any]:
    base = default_orchestrator_config()
    out = {k: raw.get(k, base[k]) for k in base}
    if out.get("orchestrator_mode") not in VALID_MODES:
        out["orchestrator_mode"] = base["orchestrator_mode"]
    env_secret = bool(os.getenv("LANGFUSE_SECRET_KEY", "").strip())
    out["langfuse_secret_key_configured"] = bool(raw.get(_SECRET_FIELD_ENC) or env_secret)
    return out


def get_orchestrator_config(db_store: Any = None) -> Dict[str, Any]:
    """Return sanitized effective runtime config (never exposes plaintext secrets)."""
    base = default_orchestrator_config()
    active_store = db_store or store
    try:
        persisted = active_store.get_setting(SETTINGS_KEY, None)
    except Exception:
        persisted = None
    if isinstance(persisted, dict):
        merged = {**base, **{k: v for k, v in persisted.items() if (k in base or k == _SECRET_FIELD_ENC) and v is not None}}
        return _public_view(merged)
    return _public_view(base)


def update_orchestrator_config(patch: Dict[str, Any], db_store: Any = None) -> Dict[str, Any]:
    """Persist Frontend-edited orchestrator settings into MongoDB ``settings``."""
    active_store = db_store or store
    base = default_orchestrator_config()
    try:
        persisted = active_store.get_setting(SETTINGS_KEY, None)
    except Exception:
        persisted = None
    current_raw: Dict[str, Any] = {**base, **(persisted if isinstance(persisted, dict) else {})}
    # Never carry forward accidental plaintext secret keys
    current_raw.pop("langfuse_secret_key", None)

    allowed = set(base.keys())
    clean: Dict[str, Any] = {}
    for key, value in (patch or {}).items():
        if key == "langfuse_secret_key":
            raw_secret = str(value or "").strip()
            if raw_secret and raw_secret != vault.MASK:
                clean[_SECRET_FIELD_ENC] = vault.encrypt(raw_secret)
            elif raw_secret == "":
                clean[_SECRET_FIELD_ENC] = ""
            continue
        if key not in allowed:
            continue
        if key == "orchestrator_mode":
            mode = str(value).strip().lower()
            if mode not in VALID_MODES:
                raise ValueError(f"orchestrator_mode must be one of {sorted(VALID_MODES)}")
            clean[key] = mode
        elif key in ("recursion_limit", "max_recon_steps", "max_redteam_turns",
                     "max_ml_iterations", "max_parallel_targets", "checkpoint_ttl_days"):
            clean[key] = max(1, int(value))
        elif key in ("enable_auto_recon", "enable_rag_planning",
                     "enable_cross_asset_correlation", "langfuse_enabled"):
            clean[key] = bool(value)
        else:
            clean[key] = str(value or "").strip()

    updated_raw = {**current_raw, **clean}
    updated_raw.pop("langfuse_secret_key", None)
    active_store.set_setting(SETTINGS_KEY, updated_raw)
    return _public_view(updated_raw)


def resolve_mode(requested: Optional[str] = None, db_store: Any = None) -> OrchestratorMode:
    """Resolve effective mode given an optional per-plan/run override."""
    if requested and requested != "auto":
        req = str(requested).strip().lower()
        if req in VALID_MODES:
            return req  # type: ignore[return-value]
    return get_orchestrator_config(db_store)["orchestrator_mode"]  # type: ignore[return-value]
