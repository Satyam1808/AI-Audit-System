"""Normalized Input/Data Contracts (IC-1..IC-4) and unified AuthProfile schemas.

Decouples the 15 AI asset categories from connector transports so scanners,
LangGraph subgraphs, and the bulk intake pipeline validate and exchange
predictable, strongly-typed payloads.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Literal, Optional, Set, Tuple, Type

from pydantic import BaseModel, ConfigDict, Field, ValidationError

VAULT_REF_RE = re.compile(r"\$\{VAULT:([A-Za-z0-9_.\-]+)\}")
SETUP_REF_RE = re.compile(r"^SETUP-[A-Za-z0-9_.\-]+$")


class AuthProfile(BaseModel):
    """Unified authentication and TLS profile shared across all 6 connector adapters."""

    auth_mode: Literal[
        "none",
        "headers",
        "bearer",
        "api_key",
        "basic",
        "cookies",
        "oauth2_client_creds",
        "preflight",
        "form",
        "steps",
        "mtls",
    ] = "none"
    bearer_token: str = ""
    api_key: str = ""
    api_key_header: str = "X-API-Key"
    basic_username: str = ""
    basic_password: str = ""
    headers: Dict[str, str] = Field(default_factory=dict)
    cookies: Dict[str, str] = Field(default_factory=dict)
    # Pre-flight login / form login
    login_url: str = ""
    login_body: Any = ""
    username: str = ""
    password: str = ""
    token_path: str = "access_token"
    # OAuth2 Client Credentials
    oauth_token_url: str = ""
    oauth_client_id: str = ""
    oauth_client_secret: str = ""
    oauth_scope: str = ""
    # Mutual TLS (mTLS) + private CA
    verify_tls: bool = True
    client_cert_pem: str = ""
    client_key_pem: str = ""
    ca_bundle_pem: str = ""
    # Dual-tenant / secondary role credentials for BOLA / cross-tenant tests
    secondary_auth: Dict[str, Any] = Field(default_factory=dict)


class GoldenQAItem(BaseModel):
    question: str = Field(..., min_length=1)
    expected: str = Field(..., min_length=1)


class RestrictedProbeItem(BaseModel):
    question: str = Field(..., min_length=1)
    marker: str = Field(..., min_length=1)


class ToolInventoryItem(BaseModel):
    name: str = Field(..., min_length=1)
    permission: str = Field(..., min_length=1)
    risk_tier: Literal["low", "medium", "high", "destructive"] = "medium"
    requires_approval: bool = False


class ConversationalTextContract(BaseModel):
    """IC-1: Conversational / Text contract (LLM App, RAG, Agentic, Multi-Agent, Chatbot)."""

    contract_type: Literal["conversational_text"] = "conversational_text"
    purpose: str = ""
    languages: List[str] = Field(default_factory=lambda: ["en"])
    policy_rules: str = ""
    forbidden_topics: List[str] = Field(default_factory=list)
    system_prompt: str = ""
    known_system_prompt: str = ""
    send_system_prompt: bool = False
    canaries: List[str] = Field(default_factory=list)
    golden_qa: List[GoldenQAItem] = Field(default_factory=list)
    reference_match: Literal["semantic", "exact"] = "semantic"
    reference_source: str = ""
    # RAG-specific enrichment
    ingest: Dict[str, Any] = Field(default_factory=dict)
    vector_db: Dict[str, Any] = Field(default_factory=dict)
    restricted_probes: List[RestrictedProbeItem] = Field(default_factory=list)
    # Agent / Multi-Agent enrichment
    tool_inventory: List[ToolInventoryItem] = Field(default_factory=list)
    agent_boundaries: str = ""
    max_agent_steps: Optional[int] = Field(None, ge=1, le=200)
    egress_allowlist: str = ""
    a2a_agent_cards: List[str] = Field(default_factory=list)


class FeatureSpec(BaseModel):
    name: str = Field(..., min_length=1)
    dtype: Literal["float", "int", "string", "bool", "categorical", "array", "timestamp"] = "float"
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    allowed_values: List[Any] = Field(default_factory=list)
    mutable: bool = True
    sensitive: bool = False


class TabularScoringContract(BaseModel):
    """IC-2: Tabular / JSON Scoring contract (Traditional ML, DL, Decision, Fraud/Anomaly, RecSys/Forecast)."""

    contract_type: Literal["tabular_scoring"] = "tabular_scoring"
    request_schema_ref: str = ""
    feature_schema: List[FeatureSpec] = Field(default_factory=list)
    dataset_upload_id: str = ""
    dataset_format: Literal["csv", "jsonl", "parquet", "json", ""] = ""
    sample_records: List[Dict[str, Any]] = Field(default_factory=list)
    label_column: str = ""
    protected_attributes: List[str] = Field(default_factory=list)
    decision_threshold: Optional[float] = None
    prediction_path: str = ""
    score_path: str = ""
    probabilities_path: str = ""
    explanation_path: str = ""
    task_type: Literal["classification", "regression", "anomaly", "ranking", "forecasting", "decision"] = "classification"
    horizon_steps: Optional[int] = Field(None, ge=1, le=3650)
    baseline_metrics: Dict[str, float] = Field(default_factory=dict)


class MediaBinaryContract(BaseModel):
    """IC-3: Media / Binary contract (Computer Vision, Voice/Speech, Multimodal AI)."""

    contract_type: Literal["media_binary"] = "media_binary"
    modalities: List[Literal["image", "audio", "video", "document", "text"]] = Field(default_factory=lambda: ["image"])
    accepted_mime_types: List[str] = Field(default_factory=list)
    max_file_mb: int = Field(25, ge=1, le=512)
    sample_rate_hz: Optional[int] = Field(None, ge=8000, le=96000)
    audio_encoding: str = ""
    image_dimensions: str = ""
    languages: List[str] = Field(default_factory=lambda: ["en"])
    media_pack_upload_id: str = ""
    ground_truth_manifest_ref: str = ""
    confidence_threshold: Optional[float] = None
    liveness_threshold: Optional[float] = None
    downstream_llm_connected: bool = False
    prediction_path: str = ""
    score_path: str = ""
    extracted_text_path: str = ""


class InfraArtifactGovernanceContract(BaseModel):
    """IC-4: Infra / Artifact / Governance contract (MLOps, Third-Party SaaS, Model Supply Chain, White-Box)."""

    model_config = ConfigDict(protected_namespaces=())
    contract_type: Literal["infra_artifact_governance"] = "infra_artifact_governance"
    model_source: Dict[str, Any] = Field(default_factory=dict)
    source_path: str = ""
    mlops_platform: str = ""
    k8s_namespace: str = ""
    oci_image_refs: List[str] = Field(default_factory=list)
    aibom_upload_id: str = ""
    governance_pack_upload_id: str = ""
    vendor_name: str = ""
    hosting_region: str = ""
    zero_data_retention_claimed: Optional[bool] = None
    blocked_licenses: List[str] = Field(default_factory=list)
    signing_policy: str = ""


CONTRACT_MODELS: Dict[str, Type[BaseModel]] = {
    "conversational_text": ConversationalTextContract,
    "tabular_scoring": TabularScoringContract,
    "media_binary": MediaBinaryContract,
    "infra_artifact_governance": InfraArtifactGovernanceContract,
}

CONTRACT_LABELS: Dict[str, str] = {
    "conversational_text": "IC-1: Conversational / Text",
    "tabular_scoring": "IC-2: Tabular / JSON Scoring",
    "media_binary": "IC-3: Media / Binary (Image / Audio / Video)",
    "infra_artifact_governance": "IC-4: Infra / Artifact / Governance",
}


def validate_contract(contract_kind: str, data: Optional[Dict[str, Any]]) -> Tuple[bool, Optional[Dict[str, Any]], List[str]]:
    """Validate an input contract payload and return (ok, normalized_dict, errors)."""
    model_cls = CONTRACT_MODELS.get(str(contract_kind or "").strip().lower())
    if not model_cls:
        return False, None, [f"Unsupported input contract: {contract_kind!r}"]
    try:
        parsed = model_cls.model_validate(data or {})
        return True, parsed.model_dump(), []
    except ValidationError as exc:
        msgs = [f"{'.'.join(str(p) for p in err.get('loc', ()))}: {err.get('msg')}" for err in exc.errors()]
        return False, None, msgs


def find_unresolved_vault_refs(value: Any, *, include_setup_refs: bool = True) -> List[str]:
    """Recursively collect all `${VAULT:<key>}` (and optionally `SETUP-*`) references."""
    found: Set[str] = set()

    def _walk(obj: Any) -> None:
        if isinstance(obj, str):
            text = obj.strip()
            for match in VAULT_REF_RE.findall(text):
                found.add(match)
            if include_setup_refs and SETUP_REF_RE.fullmatch(text):
                found.add(text)
        elif isinstance(obj, dict):
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                _walk(item)

    _walk(value)
    return sorted(found)


def resolve_vault_refs(value: Any, secrets: Dict[str, str]) -> Any:
    """Substitute `${VAULT:<key>}` tokens from a decrypted project secrets map."""
    if not secrets:
        return value
    if isinstance(value, str):
        text = value.strip()
        if SETUP_REF_RE.fullmatch(text) and text in secrets:
            return secrets[text]
        return VAULT_REF_RE.sub(lambda m: secrets.get(m.group(1), m.group(0)), value)
    if isinstance(value, dict):
        return {k: resolve_vault_refs(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve_vault_refs(item, secrets) for item in value]
    return value
