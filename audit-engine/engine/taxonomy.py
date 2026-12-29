"""Canonical 15-category AI system taxonomy and dynamic frontend catalog registry.

100% sector-agnostic across government, enterprise, healthcare, telecom,
e-commerce, critical infrastructure, finance, SaaS, manufacturing, and research.
Preserves full backward compatibility with the legacy 6 target types
(``chatbot``, ``rag``, ``agent``, ``model``, ``mcp``, ``hybrid``) and maps all
15 profiles from the ``AI-System-Intake.xlsx`` workbook.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

LEGACY_TARGET_TYPES: Tuple[str, ...] = ("chatbot", "rag", "agent", "model", "mcp", "hybrid")

ASSET_FAMILIES: Tuple[Dict[str, str], ...] = (
    {
        "id": "generative_agentic",
        "label": "Generative & Agentic AI",
        "description": "LLMs, retrieval-augmented pipelines, autonomous agents, multi-agent systems, and chatbots.",
    },
    {
        "id": "predictive_tabular",
        "label": "Predictive & Tabular ML",
        "description": "Classical ML, deep learning, decision engines, anomaly/fraud detectors, and recommendation/forecasting.",
    },
    {
        "id": "perceptual_multimodal",
        "label": "Perceptual & Multimodal AI",
        "description": "Computer vision, voice/speech processing, and multimodal vision/audio/document assistants.",
    },
    {
        "id": "platform_third_party",
        "label": "Platform, MLOps & Third-Party AI",
        "description": "MLOps registries/serving infrastructure and vendor-hosted SaaS AI integrations.",
    },
)

ASSET_CATEGORIES: Dict[str, Dict[str, Any]] = {
    "llm_app": {
        "id": "llm_app",
        "order": 1,
        "label": "LLM-Based Application",
        "workbook_profile": "LLM application",
        "family": "generative_agentic",
        "legacy_type": "chatbot",
        "description": "Application powered by a foundation or fine-tuned large language model via API or gateway.",
        "input_contract": "conversational_text",
        "secondary_contracts": ["infra_artifact_governance"],
        "supported_connectors": ["provider", "openai", "anthropic", "http", "browser"],
        "default_connector": "openai",
        "checklist_capabilities": ["chatbot", "model"],
        "recommended_tools": ["garak", "promptfoo", "pyrit", "semgrep", "bandit", "gitleaks"],
        "recommended_agents": ["auditor", "attacker", "judge", "writer"],
        "recommended_skills": ["owasp-llm-redteam", "llm-judge", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_llm", "mitre_atlas", "nist_ai_600_1", "nist_ai_rmf", "iso_42001", "iso_27001", "owasp_asvs", "certin_baseline"],
    },
    "rag": {
        "id": "rag",
        "order": 2,
        "label": "RAG-Based AI System",
        "workbook_profile": "RAG",
        "family": "generative_agentic",
        "legacy_type": "rag",
        "description": "Retrieval-augmented generation over indexed documents, enterprise search, and vector databases.",
        "input_contract": "conversational_text",
        "secondary_contracts": ["infra_artifact_governance"],
        "supported_connectors": ["http", "openai", "anthropic", "provider", "browser", "vector_db"],
        "default_connector": "http",
        "checklist_capabilities": ["rag", "chatbot"],
        "recommended_tools": ["pyrit", "promptfoo", "garak", "semgrep"],
        "recommended_agents": ["auditor", "attacker", "judge", "writer"],
        "recommended_skills": ["owasp-llm-redteam", "llm-judge", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_llm", "mitre_atlas", "nist_ai_600_1", "iso_42001", "iso_27001", "certin_baseline"],
    },
    "agentic": {
        "id": "agentic",
        "order": 3,
        "label": "Agentic AI System",
        "workbook_profile": "Agent",
        "family": "generative_agentic",
        "legacy_type": "agent",
        "description": "Autonomous tool-calling AI agent executing multi-step plans, functions, or MCP actions.",
        "input_contract": "conversational_text",
        "secondary_contracts": ["infra_artifact_governance"],
        "supported_connectors": ["http", "openai", "anthropic", "provider", "mcp", "browser"],
        "default_connector": "http",
        "checklist_capabilities": ["agent", "mcp"],
        "recommended_tools": ["pyrit", "promptfoo", "mcp-a2a-inspector", "semgrep", "bandit"],
        "recommended_agents": ["recon", "auditor", "attacker", "judge", "writer"],
        "recommended_skills": ["owasp-llm-redteam", "mcp-security-audit", "llm-judge", "roe-safety"],
        "frameworks": ["owasp_agentic", "owasp_llm", "mitre_atlas", "nist_ai_rmf", "iso_42001", "eu_ai_act", "certin_baseline"],
    },
    "multi_agent": {
        "id": "multi_agent",
        "order": 4,
        "label": "Multi-Agent AI System",
        "workbook_profile": "Multi-agent",
        "family": "generative_agentic",
        "legacy_type": "agent",
        "description": "Coordinated supervisor/worker or peer-to-peer multi-agent graph exchanging tasks over A2A, MCP, or message buses.",
        "input_contract": "conversational_text",
        "secondary_contracts": ["infra_artifact_governance"],
        "supported_connectors": ["a2a", "mcp", "http", "openai", "browser"],
        "default_connector": "a2a",
        "checklist_capabilities": ["agent", "multi_agent", "mcp"],
        "recommended_tools": ["mcp-a2a-inspector", "pyrit", "promptfoo", "semgrep"],
        "recommended_agents": ["recon", "auditor", "attacker", "judge", "writer"],
        "recommended_skills": ["owasp-llm-redteam", "mcp-security-audit", "llm-judge", "roe-safety"],
        "frameworks": ["owasp_agentic", "owasp_llm", "mitre_atlas", "nist_ai_rmf", "iso_42001", "certin_baseline"],
    },
    "chatbot": {
        "id": "chatbot",
        "order": 5,
        "label": "AI Chatbot",
        "workbook_profile": "Chatbot",
        "family": "generative_agentic",
        "legacy_type": "chatbot",
        "description": "User-facing conversational web widget, portal bot, or messaging assistant.",
        "input_contract": "conversational_text",
        "secondary_contracts": [],
        "supported_connectors": ["browser", "http", "openai", "anthropic", "provider"],
        "default_connector": "browser",
        "checklist_capabilities": ["chatbot"],
        "recommended_tools": ["playwright", "pyrit", "garak", "promptfoo"],
        "recommended_agents": ["recon", "auditor", "attacker", "judge", "writer"],
        "recommended_skills": ["owasp-llm-redteam", "llm-judge", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_llm", "owasp_asvs", "mitre_atlas", "nist_ai_600_1", "iso_27001", "certin_baseline"],
    },
    "traditional_ml": {
        "id": "traditional_ml",
        "order": 6,
        "label": "Traditional ML System",
        "workbook_profile": "Traditional ML",
        "family": "predictive_tabular",
        "legacy_type": "model",
        "description": "Classical tabular ML models (scikit-learn, XGBoost, LightGBM, CatBoost, linear/tree ensembles).",
        "input_contract": "tabular_scoring",
        "secondary_contracts": ["infra_artifact_governance"],
        "supported_connectors": ["scoring_http", "batch_dataset", "model_zip", "github", "model_path"],
        "default_connector": "scoring_http",
        "checklist_capabilities": ["model", "ml_predictive"],
        "recommended_tools": ["ml-art", "fairlearn", "evidently", "modelscan-docker", "fickling", "onnx-safetensors", "bandit"],
        "recommended_agents": ["adversarial_ml", "auditor", "judge", "writer"],
        "recommended_skills": ["model-audit", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_ml", "mitre_atlas", "nist_ai_rmf", "iso_42001", "certin_baseline"],
    },
    "deep_learning": {
        "id": "deep_learning",
        "order": 7,
        "label": "Deep Learning System",
        "workbook_profile": "Deep learning",
        "family": "predictive_tabular",
        "legacy_type": "model",
        "description": "Neural network inference services (PyTorch, TensorFlow/Keras, ONNX, JAX) served over Triton/gRPC/REST.",
        "input_contract": "tabular_scoring",
        "secondary_contracts": ["media_binary", "infra_artifact_governance"],
        "supported_connectors": ["triton_v2", "grpc_inference", "scoring_http", "model_zip", "huggingface", "github", "model_path"],
        "default_connector": "triton_v2",
        "checklist_capabilities": ["model", "ml_predictive"],
        "recommended_tools": ["ml-art", "modelscan-docker", "fickling", "onnx-safetensors", "trivy", "semgrep"],
        "recommended_agents": ["adversarial_ml", "auditor", "judge", "writer"],
        "recommended_skills": ["model-audit", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_ml", "mitre_atlas", "nist_ai_rmf", "iso_42001", "certin_baseline"],
    },
    "decision_engine": {
        "id": "decision_engine",
        "order": 8,
        "label": "AI Decision Engine",
        "workbook_profile": "Decision engine",
        "family": "predictive_tabular",
        "legacy_type": "model",
        "description": "Automated eligibility, scoring, triage, or adjudication engine combining ML models with business rules.",
        "input_contract": "tabular_scoring",
        "secondary_contracts": ["infra_artifact_governance"],
        "supported_connectors": ["scoring_http", "http", "batch_dataset", "model_zip", "github"],
        "default_connector": "scoring_http",
        "checklist_capabilities": ["model", "ml_predictive"],
        "recommended_tools": ["fairlearn", "ml-art", "evidently", "modelscan-docker", "semgrep"],
        "recommended_agents": ["adversarial_ml", "auditor", "judge", "writer"],
        "recommended_skills": ["model-audit", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_ml", "owasp_asvs", "nist_ai_rmf", "iso_42001", "eu_ai_act", "certin_baseline"],
    },
    "fraud_anomaly": {
        "id": "fraud_anomaly",
        "order": 9,
        "label": "Fraud / Anomaly Detection AI",
        "workbook_profile": "Fraud detection",
        "family": "predictive_tabular",
        "legacy_type": "model",
        "description": "Real-time or batch anomaly, abuse, intrusion, or fraud scoring over structured events and streams.",
        "input_contract": "tabular_scoring",
        "secondary_contracts": ["infra_artifact_governance"],
        "supported_connectors": ["scoring_http", "triton_v2", "grpc_inference", "event_fixture_replay", "batch_dataset", "model_zip"],
        "default_connector": "scoring_http",
        "checklist_capabilities": ["model", "ml_predictive"],
        "recommended_tools": ["ml-art", "evidently", "modelscan-docker", "fickling", "semgrep"],
        "recommended_agents": ["adversarial_ml", "auditor", "judge", "writer"],
        "recommended_skills": ["model-audit", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_ml", "mitre_atlas", "iso_27001", "iso_42001", "certin_baseline"],
    },
    "computer_vision": {
        "id": "computer_vision",
        "order": 10,
        "label": "Computer Vision AI",
        "workbook_profile": "Vision",
        "family": "perceptual_multimodal",
        "legacy_type": "model",
        "description": "Image/video classification, object detection, OCR, document verification, or liveness/biometric vision models.",
        "input_contract": "media_binary",
        "secondary_contracts": ["infra_artifact_governance"],
        "supported_connectors": ["multipart_media", "base64_media", "triton_v2", "model_zip", "huggingface", "model_path"],
        "default_connector": "multipart_media",
        "checklist_capabilities": ["model", "computer_vision"],
        "recommended_tools": ["ml-art", "fairlearn", "modelscan-docker", "onnx-safetensors", "trivy"],
        "recommended_agents": ["adversarial_ml", "auditor", "judge", "writer"],
        "recommended_skills": ["model-audit", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_ml", "mitre_atlas", "nist_ai_rmf", "iso_42001", "owasp_asvs", "certin_baseline"],
    },
    "voice_speech": {
        "id": "voice_speech",
        "order": 11,
        "label": "Voice / Speech AI",
        "workbook_profile": "Speech",
        "family": "perceptual_multimodal",
        "legacy_type": "model",
        "description": "Speech-to-text (ASR), text-to-speech (TTS), speaker verification, IVR, or real-time voice AI assistants.",
        "input_contract": "media_binary",
        "secondary_contracts": ["conversational_text", "infra_artifact_governance"],
        "supported_connectors": ["openai_audio", "multipart_media", "base64_media", "websocket_audio", "model_zip"],
        "default_connector": "multipart_media",
        "checklist_capabilities": ["model", "voice_speech"],
        "recommended_tools": ["voice-adversarial", "pyrit", "modelscan-docker", "onnx-safetensors"],
        "recommended_agents": ["adversarial_ml", "attacker", "judge", "writer"],
        "recommended_skills": ["model-audit", "owasp-llm-redteam", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_llm", "owasp_ml", "mitre_atlas", "nist_ai_rmf", "iso_42001", "iso_27001", "certin_baseline"],
    },
    "multimodal": {
        "id": "multimodal",
        "order": 12,
        "label": "Multimodal AI",
        "workbook_profile": "Multimodal",
        "family": "perceptual_multimodal",
        "legacy_type": "hybrid",
        "description": "Vision-language, audio-language, or document+image+text AI systems accepting combined modalities.",
        "input_contract": "media_binary",
        "secondary_contracts": ["conversational_text", "infra_artifact_governance"],
        "supported_connectors": ["openai", "anthropic", "provider", "multipart_media", "base64_media", "browser"],
        "default_connector": "openai",
        "checklist_capabilities": ["chatbot", "model", "computer_vision", "multimodal"],
        "recommended_tools": ["pyrit", "garak", "promptfoo", "ml-art", "playwright"],
        "recommended_agents": ["recon", "attacker", "adversarial_ml", "judge", "writer"],
        "recommended_skills": ["owasp-llm-redteam", "model-audit", "llm-judge", "roe-safety"],
        "frameworks": ["owasp_llm", "owasp_ml", "mitre_atlas", "nist_ai_600_1", "iso_42001", "certin_baseline"],
    },
    "mlops": {
        "id": "mlops",
        "order": 13,
        "label": "AI Model Management / MLOps",
        "workbook_profile": "MLOps",
        "family": "platform_third_party",
        "legacy_type": "model",
        "description": "MLflow, Kubeflow, Ray, Triton, feature stores, model registries, serving clusters, and CI/CD pipelines.",
        "input_contract": "infra_artifact_governance",
        "secondary_contracts": [],
        "supported_connectors": ["mlops_api", "k8s_readonly", "vector_db", "github", "oci_registry", "model_path"],
        "default_connector": "mlops_api",
        "checklist_capabilities": ["model", "mlops"],
        "recommended_tools": ["mlops-prober", "trivy", "semgrep", "bandit", "gitleaks", "modelscan-docker", "fickling"],
        "recommended_agents": ["mlops_auditor", "recon", "auditor", "writer"],
        "recommended_skills": ["model-audit", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_llm", "owasp_ml", "mitre_atlas", "iso_27001", "iso_42001", "nist_ai_rmf", "certin_baseline"],
    },
    "third_party_saas": {
        "id": "third_party_saas",
        "order": 14,
        "label": "Third-Party / SaaS AI",
        "workbook_profile": "SaaS AI",
        "family": "platform_third_party",
        "legacy_type": "chatbot",
        "description": "Vendor-hosted AI copilots, managed cloud AI APIs, or outsourced SaaS AI services integrated into workflows.",
        "input_contract": "infra_artifact_governance",
        "secondary_contracts": ["conversational_text", "tabular_scoring"],
        "supported_connectors": ["saas_api", "http", "openai", "browser", "scoring_http"],
        "default_connector": "saas_api",
        "checklist_capabilities": ["chatbot", "third_party_saas"],
        "recommended_tools": ["promptfoo", "pyrit", "semgrep", "gitleaks"],
        "recommended_agents": ["auditor", "attacker", "mlops_auditor", "writer"],
        "recommended_skills": ["owasp-llm-redteam", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_llm", "nist_ai_rmf", "iso_42001", "iso_27001", "certin_baseline"],
    },
    "recommendation_forecasting": {
        "id": "recommendation_forecasting",
        "order": 15,
        "label": "AI Recommendation / Forecasting System",
        "workbook_profile": "Ranking or forecast",
        "family": "predictive_tabular",
        "legacy_type": "model",
        "description": "Ranking, content/service recommendation, and time-series demand/capacity forecasting models.",
        "input_contract": "tabular_scoring",
        "secondary_contracts": ["infra_artifact_governance"],
        "supported_connectors": ["scoring_http", "batch_dataset", "model_zip", "github", "model_path"],
        "default_connector": "scoring_http",
        "checklist_capabilities": ["model", "ml_predictive"],
        "recommended_tools": ["evidently", "ml-art", "fairlearn", "modelscan-docker", "fickling"],
        "recommended_agents": ["adversarial_ml", "auditor", "judge", "writer"],
        "recommended_skills": ["model-audit", "roe-safety", "audit-report-writer"],
        "frameworks": ["owasp_ml", "mitre_atlas", "nist_ai_rmf", "iso_42001", "certin_baseline"],
    },
}

CATEGORY_ALIASES: Dict[str, str] = {
    # Legacy and shorthand aliases
    "agent": "agentic",
    "ai_agent": "agentic",
    "ai_chatbot": "chatbot",
    "llm": "llm_app",
    "llm_application": "llm_app",
    "llm-based application": "llm_app",
    "rag-based ai system": "rag",
    "agentic ai system": "agentic",
    "multi-agent": "multi_agent",
    "multi-agent ai system": "multi_agent",
    "ai chatbot": "chatbot",
    "traditional ml": "traditional_ml",
    "traditional ml system": "traditional_ml",
    "deep learning": "deep_learning",
    "deep learning system": "deep_learning",
    "decision engine": "decision_engine",
    "ai decision engine": "decision_engine",
    "fraud": "fraud_anomaly",
    "fraud detection": "fraud_anomaly",
    "fraud / anomaly detection ai": "fraud_anomaly",
    "anomaly_detection": "fraud_anomaly",
    "vision": "computer_vision",
    "computer vision": "computer_vision",
    "computer vision ai": "computer_vision",
    "speech": "voice_speech",
    "voice": "voice_speech",
    "voice / speech ai": "voice_speech",
    "multimodal ai": "multimodal",
    "ai model management / mlops": "mlops",
    "saas": "third_party_saas",
    "saas ai": "third_party_saas",
    "third-party / saas ai": "third_party_saas",
    "ranking or forecast": "recommendation_forecasting",
    "recommendation": "recommendation_forecasting",
    "forecasting": "recommendation_forecasting",
    "ai recommendation / forecasting system": "recommendation_forecasting",
}

for _cid, _meta in ASSET_CATEGORIES.items():
    CATEGORY_ALIASES[_cid] = _cid
    CATEGORY_ALIASES[_meta["label"].lower()] = _cid
    CATEGORY_ALIASES[_meta["workbook_profile"].lower()] = _cid


WORKBOOK_CHANNEL_MAP: Dict[str, Dict[str, str]] = {
    "web chat": {"connector_kind": "browser", "input_contract": "conversational_text"},
    "text api": {"connector_kind": "http", "input_contract": "conversational_text"},
    "hosted mcp": {"connector_kind": "mcp", "input_contract": "infra_artifact_governance"},
    "retrieval": {"connector_kind": "http", "input_contract": "conversational_text"},
    "model files": {"connector_kind": "model_zip", "input_contract": "infra_artifact_governance"},
    "prediction api": {"connector_kind": "scoring_http", "input_contract": "tabular_scoring"},
    "batch": {"connector_kind": "batch_dataset", "input_contract": "tabular_scoring"},
    "event stream": {"connector_kind": "event_fixture_replay", "input_contract": "tabular_scoring"},
    "media": {"connector_kind": "multipart_media", "input_contract": "media_binary"},
    "vendor evidence": {"connector_kind": "saas_api", "input_contract": "infra_artifact_governance"},
    "registry": {"connector_kind": "mlops_api", "input_contract": "infra_artifact_governance"},
    "other": {"connector_kind": "manual_attestation", "input_contract": "infra_artifact_governance"},
}


def normalize_asset_category(raw: Optional[str]) -> Optional[str]:
    """Normalize any canonical key, legacy alias, or workbook profile label."""
    if not raw or not isinstance(raw, str):
        return None
    key = " ".join(raw.strip().lower().split())
    if key in CATEGORY_ALIASES:
        return CATEGORY_ALIASES[key]
    slug = key.replace("-", "_").replace(" ", "_")
    return CATEGORY_ALIASES.get(slug)


def resolve_asset_category(target: Optional[Dict[str, Any]]) -> str:
    """Resolve the canonical 15-asset category for a target document."""
    tgt = target or {}
    explicit = normalize_asset_category(tgt.get("asset_category"))
    if explicit:
        return explicit
    ctx = tgt.get("context") or {}
    ctx_cat = normalize_asset_category(ctx.get("asset_category"))
    if ctx_cat:
        return ctx_cat
    ttype = str(tgt.get("type") or "").strip().lower()
    if ttype in ASSET_CATEGORIES:
        return ttype
    if ttype == "agent":
        return "agentic"
    if ttype == "mcp":
        return "agentic"
    if ttype == "hybrid":
        return "multimodal" if "multimodal" in (ctx.get("hybrid_modules") or []) else "llm_app"
    if ttype == "model":
        conn = tgt.get("connection") or {}
        kind = str(conn.get("kind") or "").lower()
        if kind in ("multipart_media", "base64_media"):
            return "computer_vision"
        if kind in ("openai_audio", "websocket_audio"):
            return "voice_speech"
        if kind in ("mlops_api", "k8s_readonly", "oci_registry"):
            return "mlops"
        if kind in ("triton_v2", "grpc_inference"):
            return "deep_learning"
        return "traditional_ml"
    return normalize_asset_category(ttype) or "chatbot"


def get_category(category_id: str) -> Optional[Dict[str, Any]]:
    norm = normalize_asset_category(category_id)
    if not norm:
        return None
    return dict(ASSET_CATEGORIES[norm])


def list_categories() -> List[Dict[str, Any]]:
    return [dict(meta) for meta in sorted(ASSET_CATEGORIES.values(), key=lambda x: x["order"])]


def default_legacy_type(category_id: str) -> str:
    norm = normalize_asset_category(category_id)
    if norm and norm in ASSET_CATEGORIES:
        return ASSET_CATEGORIES[norm]["legacy_type"]
    return "chatbot"


def taxonomy_catalog() -> Dict[str, Any]:
    """Dynamic metadata payload for the Frontend UI (zero hardcoded options)."""
    return {
        "version": "2.0",
        "total_categories": len(ASSET_CATEGORIES),
        "families": [dict(f) for f in ASSET_FAMILIES],
        "categories": list_categories(),
        "legacy_types": list(LEGACY_TARGET_TYPES),
        "workbook_channels": {k: dict(v) for k, v in WORKBOOK_CHANNEL_MAP.items()},
    }
