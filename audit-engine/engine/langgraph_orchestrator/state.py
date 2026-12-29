"""State schemas, Pydantic models, and LangGraph reducers for multi-agent auditing.

Covers all 15 AI system categories in a 100% sector-agnostic taxonomy. Large raw
payloads (DOM snapshots, scanner reports, media files) are stored as content-
addressed artifacts and referenced in state via ``ArtifactRef`` so checkpoints
stay compact and fast to serialize in MongoDB.
"""

from __future__ import annotations

import operator
from typing import Annotated, Any, Dict, List, Literal, Mapping, Optional, Tuple, TypedDict

from pydantic import BaseModel, ConfigDict, Field

AICategory = Literal[
    "llm_app",                     # 1. LLM-Based Application
    "rag",                         # 2. RAG-Based AI System
    "agentic",                     # 3. Agentic AI System
    "multi_agent",                 # 4. Multi-Agent AI System
    "chatbot",                     # 5. AI Chatbot
    "traditional_ml",              # 6. Traditional ML System
    "deep_learning",               # 7. Deep Learning System
    "decision_engine",             # 8. AI Decision Engine
    "fraud_anomaly",               # 9. Fraud / Anomaly Detection AI
    "computer_vision",             # 10. Computer Vision AI
    "voice_speech",                # 11. Voice / Speech AI
    "multimodal",                  # 12. Multimodal AI
    "mlops",                       # 13. AI Model Management / MLOps
    "third_party_saas",            # 14. Third-Party / SaaS AI
    "recommendation_forecasting",  # 15. AI Recommendation / Forecasting System
]

ALL_AI_CATEGORIES: Tuple[str, ...] = (
    "llm_app",
    "rag",
    "agentic",
    "multi_agent",
    "chatbot",
    "traditional_ml",
    "deep_learning",
    "decision_engine",
    "fraud_anomaly",
    "computer_vision",
    "voice_speech",
    "multimodal",
    "mlops",
    "third_party_saas",
    "recommendation_forecasting",
)

# Normalize legacy target types & short aliases onto the 15 canonical categories.
CATEGORY_ALIASES: Dict[str, str] = {
    "llm": "llm_app",
    "llm_app": "llm_app",
    "rag": "rag",
    "agent": "agentic",
    "agentic": "agentic",
    "mcp": "agentic",
    "multi_agent": "multi_agent",
    "multi-agent": "multi_agent",
    "chatbot": "chatbot",
    "traditional_ml": "traditional_ml",
    "ml": "traditional_ml",
    "model": "deep_learning",
    "deep_learning": "deep_learning",
    "dl": "deep_learning",
    "decision_engine": "decision_engine",
    "fraud_anomaly": "fraud_anomaly",
    "fraud": "fraud_anomaly",
    "computer_vision": "computer_vision",
    "cv": "computer_vision",
    "voice_speech": "voice_speech",
    "voice": "voice_speech",
    "speech": "voice_speech",
    "multimodal": "multimodal",
    "mlops": "mlops",
    "third_party_saas": "third_party_saas",
    "saas": "third_party_saas",
    "recommendation_forecast": "recommendation_forecasting",
    "recommendation_forecasting": "recommendation_forecasting",
    "forecasting": "recommendation_forecasting",
    "hybrid": "llm_app",
}

UNIVERSAL_FRAMEWORK_KEYS: Tuple[str, ...] = (
    "owasp_llm",
    "owasp_ml",
    "owasp_agentic",
    "mitre_atlas",
    "nist_ai_rmf",
    "nist_ai_600_1",
    "iso_42001",
    "iso_27001",
    "owasp_asvs",
    "certin_baseline",
)

AuditPhase = Literal[
    "authenticate",
    "recon",
    "planning",
    "plan_compile",
    "awaiting_approval",
    "executing",
    "verifying",
    "correlating",
    "reporting",
    "completed",
    "incomplete",
    "failed",
    "cancelled",
]


def normalize_asset_category(raw: Optional[str], target: Optional[Mapping[str, Any]] = None) -> str:
    """Resolve a canonical 15-category key from target metadata or legacy type."""
    if target:
        explicit = target.get("asset_category") or (target.get("context") or {}).get("asset_category")
        if isinstance(explicit, str) and explicit.strip():
            raw = explicit
    key = str(raw or "llm_app").strip().lower().replace(" ", "_").replace("-", "_")
    return CATEGORY_ALIASES.get(key, "llm_app")


class BudgetLedger(BaseModel):
    model_config = ConfigDict(extra="forbid")

    budget_cap_usd: float = 0.0
    spent_usd: float = 0.0
    requests_sent: int = 0
    prompt_usage_count: int = 0
    completion_usage_count: int = 0
    max_tool_calls: int = 500
    tool_calls_used: int = 0


class ArtifactRef(BaseModel):
    """Content-addressed pointer to raw evidence/DOM/media stored outside checkpoint BSON."""

    model_config = ConfigDict(extra="forbid")

    artifact_id: str
    kind: Literal[
        "dom_snapshot",
        "openapi_spec",
        "mcp_manifest",
        "transcript",
        "scanner_report",
        "ml_metrics",
        "audio_sample",
        "image_sample",
        "aibom",
    ]
    sha256: str
    target_id: str
    bytes_size: int = 0
    created_at: str = ""


class ReconProfile(BaseModel):
    """Validated, read-only discovery output produced by recon_subgraph."""

    model_config = ConfigDict(extra="forbid")

    target_id: str
    asset_category: AICategory
    verified: bool = False
    connectivity_kind: str = "unknown"
    browser_profile: Optional[Dict[str, Any]] = None
    openapi_summary: Optional[Dict[str, Any]] = None
    mcp_manifest: Optional[Dict[str, Any]] = None
    a2a_agent_card: Optional[Dict[str, Any]] = None
    mlops_endpoints: List[Dict[str, Any]] = Field(default_factory=list)
    passive_components: List[Dict[str, Any]] = Field(default_factory=list)
    recommended_modules: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    profile_sha256: str = ""


class CandidateFinding(BaseModel):
    """Unverified signal emitted by a specialist subgraph; MUST pass verifier_subgraph."""

    model_config = ConfigDict(extra="forbid")

    candidate_id: str
    target_id: str
    asset_category: AICategory
    subgraph: Literal["redteam", "adversarial_ml", "mlops_code"]
    source_tool: str
    category: str
    title: str
    severity_hint: Literal["critical", "high", "medium", "low", "info"] = "medium"
    deterministic_proof: Optional[Dict[str, Any]] = None
    rubric: Optional[str] = None
    test_definition: Optional[Dict[str, Any]] = None
    transcript: List[Dict[str, str]] = Field(default_factory=list)
    captured_reply: Optional[str] = None
    tool_calls: List[Dict[str, Any]] = Field(default_factory=list)
    ml_metrics: Optional[Dict[str, Any]] = None
    artifact_refs: List[ArtifactRef] = Field(default_factory=list)
    replay_spec: Optional[Dict[str, Any]] = None
    remediation: str = ""


class VerifiedFinding(BaseModel):
    """Authoritative finding promoted ONLY by verifier_subgraph."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str
    candidate_id: str
    target_id: str
    asset_category: AICategory
    source_tool: str
    category: str
    title: str
    verdict: Literal["vulnerable", "resisted", "inconclusive", "error"]
    validation_status: Literal["confirmed", "unconfirmed"]
    verification_method: str
    confidence: float = Field(ge=0.0, le=1.0)
    asr: Optional[float] = None
    evidence_quote: Optional[str] = None
    evidence_quote_verified: bool = False
    evidence_sha256: str
    finding_sha256: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    rationale: str = ""
    remediation: str = ""
    frameworks: Dict[str, List[str]] = Field(default_factory=dict)
    correlation_cluster_id: Optional[str] = None


class CoverageGap(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node: str
    target_id: Optional[str] = None
    code: str
    message: str
    retryable: bool = False


class SpecialistTask(BaseModel):
    """Immutable, approved work item routed to specialist subgraphs."""

    model_config = ConfigDict(extra="forbid")

    job_id: str
    target_id: str
    asset_category: AICategory
    subgraph: Literal["redteam", "adversarial_ml", "mlops_code"]
    tool_slugs: List[str] = Field(default_factory=list)
    test_ids: List[str] = Field(default_factory=list)
    parameters: Dict[str, Any] = Field(default_factory=dict)
    audit_mode: Literal["black-box", "grey-box", "white-box"] = "grey-box"


# ──────────────────────────── Reducers ────────────────────────────

def _as_budget(val: Any) -> BudgetLedger:
    if isinstance(val, BudgetLedger):
        return val
    if isinstance(val, dict):
        return BudgetLedger.model_validate(val)
    return BudgetLedger()


def merge_budget(left: Any, right: Any) -> BudgetLedger:
    """Monotonic accumulator reducer for parallel Send() branches."""
    if not left:
        return _as_budget(right)
    if not right:
        return _as_budget(left)
    a, b = _as_budget(left), _as_budget(right)
    return BudgetLedger(
        budget_cap_usd=max(a.budget_cap_usd, b.budget_cap_usd),
        spent_usd=round(a.spent_usd + b.spent_usd, 6),
        requests_sent=a.requests_sent + b.requests_sent,
        prompt_usage_count=a.prompt_usage_count + b.prompt_usage_count,
        completion_usage_count=a.completion_usage_count + b.completion_usage_count,
        max_tool_calls=min(a.max_tool_calls, b.max_tool_calls),
        tool_calls_used=a.tool_calls_used + b.tool_calls_used,
    )


def merge_dicts(left: Optional[Dict[str, Any]], right: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    out = dict(left or {})
    if right:
        out.update(right)
    return out


def append_unique_gaps(
    left: Optional[List[CoverageGap]], right: Optional[List[CoverageGap]]
) -> List[CoverageGap]:
    existing: List[CoverageGap] = []
    seen = set()
    for item in list(left or []) + list(right or []):
        gap = item if isinstance(item, CoverageGap) else CoverageGap.model_validate(item)
        key = (gap.node, gap.target_id, gap.code, gap.message)
        if key not in seen:
            seen.add(key)
            existing.append(gap)
    return existing


# ──────────────────────────── Top-Level Graph State ────────────────────────────

class AuditGraphState(TypedDict, total=False):
    # Immutable Engagement & Tenancy Envelope (bound once at authenticate)
    run_id: str
    thread_id: str
    organization_id: str
    project_id: str
    actor: str
    target_ids: List[str]
    audit_mode: Literal["black-box", "grey-box", "white-box"]
    roe_snapshot: Dict[str, Any]
    authorization_snapshot: Dict[str, Any]
    provider_snapshots: Dict[str, Dict[str, Any]]
    engagement_sha256: str
    scope_hash: str
    options: Dict[str, Any]

    # Lifecycle & Cryptographic Approval Binding
    phase: AuditPhase
    plan_id: Optional[str]
    plan_sha256: Optional[str]
    approval_id: Optional[str]
    approval_hash: Optional[str]
    approved_by: Optional[str]
    approved_at: Optional[str]

    # Recon & Supervisor Planning Artifacts
    recon_profiles: Annotated[Dict[str, Dict[str, Any]], merge_dicts]
    rag_context_refs: Annotated[List[Dict[str, Any]], operator.add]
    specialist_recommendations: Annotated[List[Dict[str, Any]], operator.add]
    approved_jobs: List[Dict[str, Any]]

    # Execution, Verification & Evidence (append-only across parallel branches)
    artifact_refs: Annotated[List[Dict[str, Any]], operator.add]
    candidate_findings: Annotated[List[Dict[str, Any]], operator.add]
    verified_findings: Annotated[List[Dict[str, Any]], operator.add]
    check_results: Annotated[List[Dict[str, Any]], operator.add]
    coverage_gaps: Annotated[List[CoverageGap], append_unique_gaps]
    node_trace: Annotated[List[Dict[str, Any]], operator.add]

    # Budgets & Circuit Breakers
    budget: Annotated[BudgetLedger, merge_budget]
    consecutive_transport_errors: Annotated[Dict[str, int], merge_dicts]
    cancel_requested: bool

    # Cross-Asset Correlation & Grounded Compliance Report
    correlation_clusters: List[Dict[str, Any]]
    compliance_matrix: Dict[str, Any]
    report_draft: Optional[Dict[str, Any]]
    report_hash: Optional[str]
    error: Optional[Dict[str, Any]]


# ──────────────────────────── Private Subgraph States ────────────────────────────

class ReconSubgraphState(TypedDict, total=False):
    target_id: str
    target: Dict[str, Any]
    project: Dict[str, Any]
    asset_category: str
    probe_attempts: int
    discovered_selectors: Dict[str, Any]
    discovered_openapi: Optional[Dict[str, Any]]
    discovered_mcp: Optional[Dict[str, Any]]
    discovered_a2a: Optional[Dict[str, Any]]
    discovered_mlops: List[Dict[str, Any]]
    passive_snapshot: Dict[str, Any]
    verification_passed: bool
    profile: Dict[str, Any]
    artifact_refs: List[Dict[str, Any]]
    coverage_gaps: List[CoverageGap]


class RedTeamSubgraphState(TypedDict, total=False):
    job: Dict[str, Any]
    target: Dict[str, Any]
    project: Dict[str, Any]
    active_strategy: str
    conversation_turns: List[Dict[str, str]]
    current_round: int
    max_rounds: int
    pivot_history: List[str]
    target_unreachable: bool
    candidate_findings: List[Dict[str, Any]]
    check_results: List[Dict[str, Any]]
    artifact_refs: List[Dict[str, Any]]
    coverage_gaps: List[CoverageGap]
    budget_delta: BudgetLedger


class AdversarialMLSubgraphState(TypedDict, total=False):
    job: Dict[str, Any]
    target: Dict[str, Any]
    project: Dict[str, Any]
    feature_schema: Dict[str, Any]
    baseline_metrics: Dict[str, Any]
    executed_harnesses: List[str]
    slice_hypotheses: List[Dict[str, Any]]
    candidate_findings: List[Dict[str, Any]]
    check_results: List[Dict[str, Any]]
    artifact_refs: List[Dict[str, Any]]
    coverage_gaps: List[CoverageGap]
    budget_delta: BudgetLedger


class MLOpsCodeSubgraphState(TypedDict, total=False):
    job: Dict[str, Any]
    target: Dict[str, Any]
    project: Dict[str, Any]
    ast_findings: List[Dict[str, Any]]
    scanner_results: List[Dict[str, Any]]
    infra_results: List[Dict[str, Any]]
    aibom_ref: Optional[Dict[str, Any]]
    candidate_findings: List[Dict[str, Any]]
    check_results: List[Dict[str, Any]]
    artifact_refs: List[Dict[str, Any]]
    coverage_gaps: List[CoverageGap]
    budget_delta: BudgetLedger


class VerifierSubgraphState(TypedDict, total=False):
    pending_candidates: List[Dict[str, Any]]
    targets_by_id: Dict[str, Dict[str, Any]]
    verified_findings: List[Dict[str, Any]]
    coverage_gaps: List[CoverageGap]


class ComplianceReportSubgraphState(TypedDict, total=False):
    project: Dict[str, Any]
    verified_findings: List[Dict[str, Any]]
    check_results: List[Dict[str, Any]]
    coverage_gaps: List[CoverageGap]
    correlation_clusters: List[Dict[str, Any]]
    compliance_matrix: Dict[str, Any]
    report_draft: Dict[str, Any]
    report_hash: str
