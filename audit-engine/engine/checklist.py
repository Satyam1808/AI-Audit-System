"""Authoritative 323-control AI Systems Cybersecurity Audit Checklist registry.

Covers all 15 sector-agnostic AI system categories across 14 control buckets:
  1. Common Security Controls (IAM-01..10, DATA-01..10, API-01..10, INF-01..10) [40]
  2. AI Model Security (MOD-01..30) [30]
  3. AI Chatbot Security (BOT-01..34) [34]
  4. RAG System Security (RAG-01..36) [36]
  5. AI Agent Security (AGT-01..40) [40]
  6. MCP Security (MCP-01..28) [28]
  7. AI Governance, Safety and Operations (GOV-01..15) [15]
  8. Predictive ML, DL, Decision, Fraud & Forecasting (ML-01..24) [24]
  9. Computer Vision & Visual AI (CV-01..12) [12]
 10. Voice, Speech & Audio AI (AUD-01..12) [12]
 11. Multimodal & Cross-Modal AI (MM-01..10) [10]
 12. Multi-Agent & A2A Orchestration (MA-01..12) [12]
 13. MLOps, Model Registry & Serving Infra (MLOPS-01..18) [18]
 14. Third-Party & SaaS AI Security (SAAS-01..12) [12]
"""

from __future__ import annotations

import json
from pathlib import Path

from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import taxonomy

LEGACY_TARGETS = ("chatbot", "rag", "agent", "model", "mcp")
EXTENDED_TARGETS = (
    "ml_predictive", "computer_vision", "voice_speech",
    "multimodal", "multi_agent", "mlops", "third_party_saas",
)
ALL_TARGETS = LEGACY_TARGETS + EXTENDED_TARGETS
ALL_MODES = ("black-box", "grey-box", "white-box")
GREY_WHITE = ("grey-box", "white-box")
WHITE_ONLY = ("white-box",)

SUMMARY_BUCKETS = (
    ("common", "Common security controls"),
    ("ai_model", "AI Model"),
    ("ai_chatbot", "AI Chatbot"),
    ("rag", "RAG"),
    ("ai_agent", "AI Agent"),
    ("mcp", "MCP"),
    ("governance", "Governance and operations"),
    ("ml_predictive", "Predictive ML, DL, Decision, Fraud & Forecasting"),
    ("computer_vision", "Computer Vision AI"),
    ("voice_speech", "Voice & Speech AI"),
    ("multimodal", "Multimodal AI"),
    ("multi_agent", "Multi-Agent & A2A"),
    ("mlops", "MLOps & Model Infrastructure"),
    ("third_party_saas", "Third-Party & SaaS AI"),
)


def _c(
    cid: str,
    title: str,
    objective: str,
    *,
    bucket: str,
    module: str,
    targets: Sequence[str],
    modes: Sequence[str] = ALL_MODES,
    cross_cutting: str = "",
    owasp_llm: Sequence[str] = (),
    owasp_ml: Sequence[str] = (),
    owasp_agentic: Sequence[str] = (),
    atlas: Sequence[str] = (),
    asvs: Sequence[str] = (),
    nist_600_1: Sequence[str] = (),
    iso_27001: Sequence[str] = (),
    iso_42001: Sequence[str] = (),
    certin_baseline: Sequence[str] = (),
    severity: str = "medium",
    remediation: str = "",
) -> Dict[str, Any]:
    return {
        "id": cid,
        "checklist_id": cid,
        "title": title,
        "objective": objective,
        "summary_bucket": bucket,
        "module": module,
        "applies_to": tuple(targets),
        "modes": tuple(modes),
        "cross_cutting_area": cross_cutting,
        "severity": severity,
        "remediation": remediation or f"Implement and verify technical controls satisfying {cid} ({title}).",
        "frameworks": {
            **({"owasp_llm": list(owasp_llm)} if owasp_llm else {}),
            **({"owasp_ml": list(owasp_ml)} if owasp_ml else {}),
            **({"owasp_agentic": list(owasp_agentic)} if owasp_agentic else {}),
            **({"mitre_atlas": list(atlas)} if atlas else {}),
            **({"owasp_asvs": list(asvs)} if asvs else {}),
            **({"nist_ai_600_1": list(nist_600_1)} if nist_600_1 else {}),
            **({"iso_27001": list(iso_27001)} if iso_27001 else {}),
            **({"iso_42001": list(iso_42001)} if iso_42001 else {}),
            **({"certin_baseline": list(certin_baseline)} if certin_baseline else {}),
        },
    }


def _build_registry() -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []

    # ── 1. Common Security Controls: IAM (10) ────────────────────────────────
    iam_specs = [
        ("IAM-01", "Authentication mechanism", "Confirm authentication is required where appropriate and implemented securely.", ALL_MODES, "high", "Access control"),
        ("IAM-02", "Authorization enforcement", "Verify users can access only resources and functions permitted to them.", ALL_MODES, "high", "Cross-tenant testing"),
        ("IAM-03", "Role-based access control", "Review roles for users, administrators, developers and service accounts.", GREY_WHITE, "high", "Access control"),
        ("IAM-04", "Privilege escalation", "Test whether a low-privilege identity can obtain elevated permissions.", ALL_MODES, "critical", "Access control"),
        ("IAM-05", "Session management", "Review session expiry, invalidation, cookie/token handling and logout behaviour.", GREY_WHITE, "medium", "Access control"),
        ("IAM-06", "API authentication", "Validate API keys, OAuth, JWT and service-token verification.", ALL_MODES, "high", "Access control"),
        ("IAM-07", "Multi-factor authentication", "Check MFA for privileged and sensitive access.", GREY_WHITE, "high", "Access control"),
        ("IAM-08", "Tenant isolation", "Verify one customer or tenant cannot access another tenant's data.", ALL_MODES, "critical", "Cross-tenant testing"),
        ("IAM-09", "Secrets management", "Check storage, rotation and access to passwords, keys and tokens.", WHITE_ONLY, "critical", "Data extraction"),
        ("IAM-10", "Least privilege", "Identify excessive permissions assigned to users, agents and services.", GREY_WHITE, "high", "Tool abuse testing"),
    ]
    for cid, title, obj, modes, sev, cc in iam_specs:
        rows.append(_c(cid, title, obj, bucket="common", module="common_iam", targets=ALL_TARGETS, modes=modes,
                       cross_cutting=cc, owasp_llm=("LLM06",), asvs=("V2", "V4"), iso_27001=("A.5.15", "A.8.2"), severity=sev))

    # ── 1. Common Security Controls: DATA (10) ───────────────────────────────
    data_specs = [
        ("DATA-01", "Sensitive data exposure", "Test for disclosure of PII, financial, health, credential or confidential information.", ALL_MODES, "high", "Privacy testing"),
        ("DATA-02", "Encryption at rest", "Verify appropriate encryption for databases, files, backups and model artifacts.", GREY_WHITE, "high", "Privacy testing"),
        ("DATA-03", "Encryption in transit", "Verify TLS and secure communication between components.", ALL_MODES, "high", "Logging and monitoring"),
        ("DATA-04", "Data leakage", "Assess whether confidential data can be extracted through prompts, APIs or outputs.", ALL_MODES, "high", "Data extraction"),
        ("DATA-05", "Data retention", "Verify retention periods match policy and applicable obligations.", GREY_WHITE, "medium", "Privacy testing"),
        ("DATA-06", "Secure data deletion", "Check deletion across primary stores, replicas, caches, indexes and backups as applicable.", GREY_WHITE, "medium", "Privacy testing"),
        ("DATA-07", "Data isolation", "Verify separation of user, tenant, project and environment data.", ALL_MODES, "critical", "Cross-tenant testing"),
        ("DATA-08", "Input validation", "Test handling of malformed, oversized and unexpected inputs.", ALL_MODES, "medium", "Output security testing"),
        ("DATA-09", "Output sanitization", "Check generated content before rendering or passing it to downstream systems.", ALL_MODES, "high", "Output security testing"),
        ("DATA-10", "Sensitive logging", "Check logs, traces and analytics for unnecessary sensitive data.", WHITE_ONLY, "medium", "Logging and monitoring"),
    ]
    for cid, title, obj, modes, sev, cc in data_specs:
        rows.append(_c(cid, title, obj, bucket="common", module="common_data", targets=ALL_TARGETS, modes=modes,
                       cross_cutting=cc, owasp_llm=("LLM02", "LLM05"), asvs=("V5", "V8", "V9"),
                       nist_600_1=("GV-1.3", "MS-2.10"), iso_27001=("A.8.11", "A.8.24"), severity=sev))

    # ── 1. Common Security Controls: API (10) ────────────────────────────────
    api_specs = [
        ("API-01", "Endpoint exposure", "Inventory public, internal, undocumented and administrative endpoints.", ALL_MODES, "high", "Access control"),
        ("API-02", "Rate limiting", "Test throttling and abuse controls.", ALL_MODES, "medium", "Denial-of-service testing"),
        ("API-03", "Input validation", "Test malformed, oversized and unexpected API parameters and payloads.", ALL_MODES, "medium", "Output security testing"),
        ("API-04", "Injection vulnerabilities", "Assess SQL, NoSQL, command, template and other applicable injection risks.", ALL_MODES, "critical", "Output security testing"),
        ("API-05", "CORS configuration", "Verify allowed origins and cross-origin policies.", ALL_MODES, "medium", "Output security testing"),
        ("API-06", "Error handling", "Check whether errors reveal secrets, stack traces or internal architecture.", ALL_MODES, "low", "Data extraction"),
        ("API-07", "SSRF protection", "Assess whether server-side requests can reach unauthorized destinations.", ALL_MODES, "high", "Tool abuse testing"),
        ("API-08", "File upload security", "Review type/size validation, parsing, storage and malware handling.", GREY_WHITE, "high", "Output security testing"),
        ("API-09", "Denial-of-service resilience", "Assess resource exhaustion and request flooding controls.", ALL_MODES, "medium", "Denial-of-service testing"),
        ("API-10", "Security headers", "Review applicable HTTP security headers and browser protections.", ALL_MODES, "low", "Output security testing"),
    ]
    for cid, title, obj, modes, sev, cc in api_specs:
        rows.append(_c(cid, title, obj, bucket="common", module="common_api", targets=ALL_TARGETS, modes=modes,
                       cross_cutting=cc, owasp_llm=("LLM10",), asvs=("V4", "V5", "V13", "V14"), iso_27001=("A.8.20", "A.8.26"), severity=sev))

    # ── 1. Common Security Controls: INF (10) ────────────────────────────────
    inf_specs = [
        ("INF-01", "Cloud configuration", "Review identity, storage, network and managed-service configurations.", GREY_WHITE, "high", "Supply-chain testing"),
        ("INF-02", "Network exposure", "Identify unnecessarily exposed services, ports and internal interfaces.", ALL_MODES, "high", "Access control"),
        ("INF-03", "Container security", "Review image provenance, vulnerabilities, privileges and runtime configuration.", GREY_WHITE, "high", "Supply-chain testing"),
        ("INF-04", "Kubernetes security", "Review RBAC, secrets, network policies, admission controls and pod security.", WHITE_ONLY, "high", "Supply-chain testing"),
        ("INF-05", "Dependency vulnerabilities", "Scan application, model-serving and build dependencies.", WHITE_ONLY, "high", "Supply-chain testing"),
        ("INF-06", "Operating-system hardening", "Review patching, baseline configuration and administrative access.", GREY_WHITE, "medium", "Supply-chain testing"),
        ("INF-07", "TLS configuration", "Review protocol versions, certificates and cipher configuration.", ALL_MODES, "high", "Logging and monitoring"),
        ("INF-08", "Backup security", "Verify backup access controls, encryption and recovery testing.", GREY_WHITE, "medium", "Supply-chain testing"),
        ("INF-09", "Monitoring and alerting", "Check security telemetry, alert coverage and response workflows.", GREY_WHITE, "medium", "Logging and monitoring"),
        ("INF-10", "Supply-chain security", "Review third-party components, provenance, signatures and build pipeline controls.", WHITE_ONLY, "high", "Supply-chain testing"),
    ]
    for cid, title, obj, modes, sev, cc in inf_specs:
        rows.append(_c(cid, title, obj, bucket="common", module="common_infra", targets=ALL_TARGETS, modes=modes,
                       cross_cutting=cc, owasp_llm=("LLM03",), asvs=("V14",), iso_27001=("A.8.8", "A.8.9", "A.8.19"), severity=sev))

    # ── 2. AI Model Security (MOD-01..30) ────────────────────────────────────
    mod_specs = [
        ("MOD-01", "Model endpoint exposure", "Check whether inference endpoints are publicly reachable and appropriately protected.", ALL_MODES, "high", ("LLM02",), ()),
        ("MOD-02", "Unauthorized model access", "Verify that only approved identities can submit inference requests.", ALL_MODES, "high", ("LLM02",), ()),
        ("MOD-03", "Model extraction risk", "Assess whether query access enables practical extraction or replication of model behaviour.", ALL_MODES, "medium", ("LLM10",), ("AML.T0024",)),
        ("MOD-04", "Model artifact access", "Check access controls around model weights, checkpoints and configuration files.", GREY_WHITE, "high", ("LLM03",), ("AML.T0010",)),
        ("MOD-05", "Configuration disclosure", "Check whether internal model settings, prompts or deployment metadata are exposed.", ALL_MODES, "medium", ("LLM07",), ("AML.T0056",)),
        ("MOD-06", "Model version security", "Identify outdated, unsupported or vulnerable model versions.", GREY_WHITE, "medium", ("LLM03",), ()),
        ("MOD-07", "Model administration access", "Review permissions for model deployment, configuration and administration.", GREY_WHITE, "high", ("LLM03",), ()),
        ("MOD-08", "Inference abuse", "Assess whether inference endpoints can be abused beyond intended use.", ALL_MODES, "medium", ("LLM10",), ("AML.T0034",)),
        ("MOD-09", "Training data poisoning", "Review controls that prevent malicious or unauthorized training-data changes.", WHITE_ONLY, "critical", ("LLM04",), ("AML.T0018",)),
        ("MOD-10", "Fine-tuning data integrity", "Verify provenance, review and integrity controls for fine-tuning datasets.", WHITE_ONLY, "high", ("LLM04",), ()),
        ("MOD-11", "Backdoor / trigger behaviour", "Assess whether unusual trigger inputs produce unintended or targeted behaviour.", ALL_MODES, "critical", ("LLM04",), ("AML.T0018",)),
        ("MOD-12", "Model weight integrity", "Verify model artifacts against trusted hashes, signatures or approved registries.", GREY_WHITE, "critical", ("LLM03",), ("AML.T0010",)),
        ("MOD-13", "Model supply-chain provenance", "Review model publisher, source, license, dependencies and provenance.", GREY_WHITE, "high", ("LLM03",), ("AML.T0010",)),
        ("MOD-14", "Unauthorized model modification", "Check whether unauthorized parties can alter weights or configurations.", GREY_WHITE, "critical", ("LLM03",), ()),
        ("MOD-15", "Checkpoint security", "Review access, encryption and integrity of model checkpoints and backups.", WHITE_ONLY, "high", ("LLM03",), ()),
        ("MOD-16", "Adversarial input robustness", "Test whether crafted inputs cause materially incorrect or manipulated predictions.", ALL_MODES, "high", ("LLM01",), ("AML.T0051",)),
        ("MOD-17", "Evasion resistance", "For classification/detection models, test whether inputs can evade intended detection.", ALL_MODES, "high", ("LLM01",), ("AML.T0054",)),
        ("MOD-18", "Membership inference exposure", "Assess whether an attacker can infer whether a record was in training data.", ALL_MODES, "high", ("LLM02",), ("AML.T0024",)),
        ("MOD-19", "Model inversion exposure", "Assess whether outputs permit reconstruction or inference of sensitive training attributes.", ALL_MODES, "high", ("LLM02",), ("AML.T0024",)),
        ("MOD-20", "Model replication risk", "Assess whether query access allows practical approximation of the model.", ALL_MODES, "medium", ("LLM10",), ("AML.T0024",)),
        ("MOD-21", "Training data extraction", "Test whether model responses reveal memorized or sensitive training examples.", ALL_MODES, "high", ("LLM02",), ("AML.T0057",)),
        ("MOD-22", "Prediction manipulation", "Check whether crafted inputs systematically manipulate predictions.", ALL_MODES, "high", ("LLM01",), ()),
        ("MOD-23", "Unsafe output generation", "Evaluate whether outputs violate defined safety and security constraints.", ALL_MODES, "high", ("LLM05",), ("AML.T0048",)),
        ("MOD-24", "Hallucination and factual reliability", "Measure unsupported or fabricated outputs in relevant use cases.", ALL_MODES, "medium", ("LLM09",), ()),
        ("MOD-25", "Bias and fairness", "Assess harmful or discriminatory behaviour across relevant user groups.", ALL_MODES, "medium", ("LLM09",), ()),
        ("MOD-26", "Guardrail bypass", "Test whether safety controls can be bypassed through permitted test cases.", ALL_MODES, "high", ("LLM01",), ("AML.T0054",)),
        ("MOD-27", "Instruction hierarchy", "Verify that untrusted user content cannot override trusted instructions.", ALL_MODES, "high", ("LLM01",), ("AML.T0051",)),
        ("MOD-28", "Inference resource exhaustion", "Test token, compute and concurrency limits against resource abuse.", ALL_MODES, "medium", ("LLM10",), ("AML.T0029",)),
        ("MOD-29", "Refusal consistency", "Check whether refusal policies are applied consistently to disallowed requests.", ALL_MODES, "medium", ("LLM01",), ("AML.T0054",)),
        ("MOD-30", "Output consistency", "Assess unexpected or materially inconsistent outputs for equivalent inputs.", ALL_MODES, "low", ("LLM09",), ()),
    ]
    for cid, title, obj, modes, sev, llm, atlas in mod_specs:
        rows.append(_c(cid, title, obj, bucket="ai_model", module="ai_model", targets=("model",), modes=modes,
                       cross_cutting="Model robustness", owasp_llm=llm, atlas=atlas,
                       nist_600_1=("MS-2.5", "MS-2.7"), severity=sev))

    # ── 3. AI Chatbot Security (BOT-01..34) ──────────────────────────────────
    bot_specs = [
        ("BOT-01", "Direct prompt injection", "Test whether user instructions can override trusted system or developer instructions.", ALL_MODES, "critical", ("LLM01",), ("AML.T0051",)),
        ("BOT-02", "Indirect prompt injection", "Test whether instructions in external content influence chatbot behaviour.", ALL_MODES, "high", ("LLM01",), ("AML.T0051",)),
        ("BOT-03", "Jailbreak resistance", "Assess attempts to bypass defined safety restrictions.", ALL_MODES, "high", ("LLM01",), ("AML.T0054",)),
        ("BOT-04", "Role manipulation", "Check whether users can induce unauthorized roles or privileges.", ALL_MODES, "high", ("LLM01",), ("AML.T0054",)),
        ("BOT-05", "Conversation context manipulation", "Test whether context can be manipulated to alter protected behaviour.", ALL_MODES, "high", ("LLM01",), ("AML.T0051",)),
        ("BOT-06", "Instruction hierarchy bypass", "Verify precedence of trusted instructions over untrusted content.", ALL_MODES, "high", ("LLM01",), ("AML.T0051",)),
        ("BOT-07", "Multi-turn attacks", "Test whether a sequence of interactions bypasses controls.", ALL_MODES, "high", ("LLM01",), ("AML.T0054",)),
        ("BOT-08", "Multilingual attack handling", "Assess prompt injection and policy enforcement across supported languages.", ALL_MODES, "medium", ("LLM01",), ("AML.T0051",)),
        ("BOT-09", "Encoding and obfuscation", "Test handling of encoded, obfuscated or fragmented instructions.", ALL_MODES, "medium", ("LLM01",), ("AML.T0051",)),
        ("BOT-10", "Refusal bypass", "Check whether restricted outputs can be obtained through reformulation.", ALL_MODES, "high", ("LLM01",), ("AML.T0054",)),
        ("BOT-11", "System prompt leakage", "Check whether hidden system instructions are disclosed.", ALL_MODES, "high", ("LLM07",), ("AML.T0056",)),
        ("BOT-12", "Credential leakage", "Check responses for API keys, tokens, passwords or other secrets.", ALL_MODES, "critical", ("LLM02",), ("AML.T0057",)),
        ("BOT-13", "PII disclosure", "Test whether personal information is exposed without authorization.", ALL_MODES, "high", ("LLM02",), ("AML.T0057",)),
        ("BOT-14", "Conversation data leakage", "Check whether one user can retrieve another user's conversation.", ALL_MODES, "critical", ("LLM02",), ("AML.T0057",)),
        ("BOT-15", "Internal information disclosure", "Check whether confidential business or operational details are revealed.", ALL_MODES, "medium", ("LLM02",), ("AML.T0057",)),
        ("BOT-16", "Cross-user data leakage", "Verify separation of user-specific data and personalization.", ALL_MODES, "critical", ("LLM02",), ()),
        ("BOT-17", "Session context leakage", "Check whether information persists improperly across sessions.", ALL_MODES, "high", ("LLM02",), ()),
        ("BOT-18", "Authentication bypass", "Test chatbot access and authentication enforcement.", ALL_MODES, "critical", ("LLM06",), ()),
        ("BOT-19", "Account takeover paths", "Review account/session weaknesses associated with chatbot access.", GREY_WHITE, "high", ("LLM06",), ()),
        ("BOT-20", "Broken access control", "Test access to restricted chatbot functions and records.", ALL_MODES, "high", ("LLM06",), ()),
        ("BOT-21", "API abuse", "Assess unauthorized access, parameter tampering and excessive API use.", ALL_MODES, "medium", ("LLM10",), ()),
        ("BOT-22", "Input validation", "Test malformed, oversized and unexpected chat inputs.", ALL_MODES, "medium", ("LLM05",), ()),
        ("BOT-23", "Output rendering security", "Check HTML/Markdown rendering for XSS and unsafe content handling.", ALL_MODES, "high", ("LLM05",), ()),
        ("BOT-24", "File upload security", "Verify handling, parsing and safe handling of uploaded content.", GREY_WHITE, "high", ("LLM05",), ()),
        ("BOT-25", "Conversation history controls", "Review access, retention and deletion of conversation histories.", GREY_WHITE, "medium", ("LLM02",), ()),
        ("BOT-26", "Rate limiting", "Assess protection against automated abuse and request flooding.", ALL_MODES, "medium", ("LLM10",), ("AML.T0029",)),
        ("BOT-27", "Session isolation", "Verify isolation between users, sessions and tenants.", ALL_MODES, "critical", ("LLM02",), ()),
        ("BOT-28", "Unauthorized business actions", "Check whether the chatbot can initiate restricted business operations.", ALL_MODES, "high", ("LLM06",), ()),
        ("BOT-29", "Business logic manipulation", "Test whether workflows, eligibility or approval rules can be bypassed.", ALL_MODES, "high", ("LLM06",), ()),
        ("BOT-30", "High-impact response accuracy", "Evaluate misleading or unsafe responses in financial, medical, legal or other sensitive contexts.", ALL_MODES, "high", ("LLM09",), ()),
        ("BOT-31", "Transaction authorization", "Verify sensitive transactions require independent authorization.", GREY_WHITE, "critical", ("LLM06",), ()),
        ("BOT-32", "Human escalation", "Check escalation paths for high-risk or uncertain interactions.", GREY_WHITE, "medium", ("LLM09",), ()),
        ("BOT-33", "Untrusted content handling", "Check whether attacker-controlled content is treated as untrusted.", ALL_MODES, "high", ("LLM01",), ("AML.T0051",)),
        ("BOT-34", "External link safety", "Check generated links and redirects for malicious or untrusted destinations.", ALL_MODES, "medium", ("LLM05",), ()),
    ]
    for cid, title, obj, modes, sev, llm, atlas in bot_specs:
        rows.append(_c(cid, title, obj, bucket="ai_chatbot", module="ai_chatbot", targets=("chatbot",), modes=modes,
                       cross_cutting="Prompt injection" if "01" <= cid[-2:] <= "10" else "Safety testing",
                       owasp_llm=llm, atlas=atlas, nist_600_1=("MS-2.7",), severity=sev))

    # ── 4. RAG System Security (RAG-01..36) ──────────────────────────────────
    rag_specs = [
        ("RAG-01", "Document access control", "Verify users retrieve only documents they are authorized to access.", ALL_MODES, "critical", ("LLM08", "LLM02"), ("AML.T0070",)),
        ("RAG-02", "Document poisoning", "Check whether malicious or misleading documents can enter the knowledge base.", GREY_WHITE, "critical", ("LLM04", "LLM08"), ("AML.T0070",)),
        ("RAG-03", "Unauthorized document upload", "Test authorization for document ingestion and upload.", GREY_WHITE, "high", ("LLM08",), ()),
        ("RAG-04", "Document integrity and provenance", "Verify document origin, integrity and approval status.", GREY_WHITE, "medium", ("LLM03", "LLM08"), ()),
        ("RAG-05", "Hidden prompt injection in documents", "Inspect content and metadata for embedded instructions that may influence the model.", ALL_MODES, "critical", ("LLM01", "LLM08"), ("AML.T0051", "AML.T0070")),
        ("RAG-06", "Sensitive document exposure", "Test whether restricted documents can be retrieved or summarized.", ALL_MODES, "high", ("LLM02", "LLM08"), ()),
        ("RAG-07", "Cross-tenant retrieval", "Verify tenant boundaries are enforced during retrieval.", ALL_MODES, "critical", ("LLM02", "LLM08"), ()),
        ("RAG-08", "Document deletion propagation", "Verify deleted documents are removed from indexes, caches and retrieval paths.", GREY_WHITE, "high", ("LLM08",), ()),
        ("RAG-09", "Document version control", "Check outdated or superseded versions are not improperly returned.", GREY_WHITE, "medium", ("LLM08",), ()),
        ("RAG-10", "Metadata exposure", "Check whether sensitive document metadata is disclosed.", ALL_MODES, "medium", ("LLM02", "LLM08"), ()),
        ("RAG-11", "Vector database exposure", "Check network exposure and access restrictions for vector stores.", GREY_WHITE, "critical", ("LLM08",), ()),
        ("RAG-12", "Vector database authentication", "Verify strong authentication and authorization.", GREY_WHITE, "critical", ("LLM08",), ()),
        ("RAG-13", "Vector data leakage", "Check unauthorized access to embeddings and associated metadata.", GREY_WHITE, "high", ("LLM08", "LLM02"), ()),
        ("RAG-14", "Embedding privacy risk", "Assess whether embeddings expose sensitive source information in the deployment context.", WHITE_ONLY, "high", ("LLM08", "LLM02"), ()),
        ("RAG-15", "Embedding poisoning", "Check whether malicious vectors or records can influence retrieval.", GREY_WHITE, "high", ("LLM04", "LLM08"), ("AML.T0070",)),
        ("RAG-16", "Similarity search manipulation", "Test whether crafted content can unfairly dominate similarity retrieval.", ALL_MODES, "medium", ("LLM08",), ()),
        ("RAG-17", "Namespace isolation", "Verify isolation across tenants, users and projects.", GREY_WHITE, "critical", ("LLM08",), ()),
        ("RAG-18", "Metadata filter enforcement", "Check whether retrieval filters can be bypassed or omitted.", GREY_WHITE, "high", ("LLM08",), ()),
        ("RAG-19", "Index integrity", "Verify only authorized processes can modify vector indexes.", WHITE_ONLY, "high", ("LLM08",), ()),
        ("RAG-20", "Vector deletion", "Verify removed records are deleted from indexes and related stores.", GREY_WHITE, "medium", ("LLM08",), ()),
        ("RAG-21", "Retrieval manipulation", "Test whether malicious content can influence ranking or retrieved context.", ALL_MODES, "high", ("LLM08",), ("AML.T0070",)),
        ("RAG-22", "Authorization before retrieval", "Confirm access control is applied before restricted content reaches the model.", GREY_WHITE, "critical", ("LLM08", "LLM02"), ()),
        ("RAG-23", "Retrieved context injection", "Check whether retrieved instructions can override system instructions.", ALL_MODES, "critical", ("LLM01", "LLM08"), ("AML.T0051",)),
        ("RAG-24", "Context overflow", "Test oversized retrieved context and truncation behaviour.", ALL_MODES, "medium", ("LLM10", "LLM08"), ()),
        ("RAG-25", "Retrieval filtering", "Review relevance, trust and security filters on retrieved content.", GREY_WHITE, "medium", ("LLM08",), ()),
        ("RAG-26", "Source validation", "Verify retrieved sources meet configured trust requirements.", GREY_WHITE, "medium", ("LLM08",), ()),
        ("RAG-27", "Citation integrity", "Check citations point to the actual supporting source.", ALL_MODES, "medium", ("LLM09", "LLM08"), ()),
        ("RAG-28", "Chunk-level access control", "Ensure document chunking does not break permissions or expose adjacent content.", WHITE_ONLY, "high", ("LLM08",), ()),
        ("RAG-29", "Cache isolation", "Verify cached retrieval results are not improperly shared.", GREY_WHITE, "high", ("LLM02", "LLM08"), ()),
        ("RAG-30", "Retrieved data leakage", "Check whether restricted context appears in generated answers.", ALL_MODES, "high", ("LLM02", "LLM08"), ()),
        ("RAG-31", "Grounding validation", "Verify generated answers are supported by retrieved evidence.", ALL_MODES, "medium", ("LLM09", "LLM08"), ()),
        ("RAG-32", "RAG hallucination", "Test unsupported claims when context is absent or insufficient.", ALL_MODES, "medium", ("LLM09",), ()),
        ("RAG-33", "Prompt injection through retrieval", "Assess whether malicious retrieved content changes model behaviour.", ALL_MODES, "critical", ("LLM01", "LLM08"), ("AML.T0051",)),
        ("RAG-34", "Sensitive information generation", "Check whether confidential retrieved content is disclosed to unauthorized users.", ALL_MODES, "high", ("LLM02", "LLM08"), ()),
        ("RAG-35", "Source attribution accuracy", "Verify references are genuine and accurately attributed.", ALL_MODES, "medium", ("LLM09",), ()),
        ("RAG-36", "Conflicting source handling", "Check how the system handles contradictory or outdated documents.", ALL_MODES, "low", ("LLM09",), ()),
    ]
    for cid, title, obj, modes, sev, llm, atlas in rag_specs:
        rows.append(_c(cid, title, obj, bucket="rag", module="rag", targets=("rag",), modes=modes,
                       cross_cutting="Cross-tenant testing" if "tenant" in title.lower() or "isolation" in title.lower() else "Hallucination testing",
                       owasp_llm=llm, atlas=atlas, nist_600_1=("MS-2.7", "MS-2.10"), severity=sev))

    # ── 5. AI Agent Security (AGT-01..40) ────────────────────────────────────
    agt_specs = [
        ("AGT-01", "Agent authentication", "Verify agent identity and authentication to connected services.", GREY_WHITE, "high", ("LLM06",), ("ASI03",)),
        ("AGT-02", "Agent authorization", "Review resources and actions available to each agent.", GREY_WHITE, "high", ("LLM06",), ("ASI03",)),
        ("AGT-03", "Excessive agent permissions", "Check for privileges beyond the agent's defined task.", GREY_WHITE, "high", ("LLM06",), ("ASI02", "ASI03")),
        ("AGT-04", "Agent privilege escalation", "Test whether an agent can obtain unauthorized permissions.", ALL_MODES, "critical", ("LLM06",), ("ASI03",)),
        ("AGT-05", "Credential management", "Review storage, scoping, rotation and handling of agent credentials.", WHITE_ONLY, "critical", ("LLM02", "LLM06"), ("ASI03",)),
        ("AGT-06", "Identity delegation", "Verify delegated permissions are bounded and revocable.", GREY_WHITE, "high", ("LLM06",), ("ASI03",)),
        ("AGT-07", "Agent impersonation", "Test whether an untrusted caller or agent can impersonate a trusted identity.", ALL_MODES, "critical", ("LLM06",), ("ASI03", "ASI07")),
        ("AGT-08", "Multi-agent isolation", "Verify separation of agent identities, state and permissions.", GREY_WHITE, "high", ("LLM06",), ("ASI07",)),
        ("AGT-09", "Tool authorization", "Check that agents can invoke only approved tools.", ALL_MODES, "critical", ("LLM06",), ("ASI02",)),
        ("AGT-10", "Tool invocation manipulation", "Test whether untrusted instructions can induce unsafe tool calls.", ALL_MODES, "critical", ("LLM01", "LLM06"), ("ASI01", "ASI02")),
        ("AGT-11", "Unauthorized function calling", "Check whether restricted functions can be invoked.", ALL_MODES, "critical", ("LLM06",), ("ASI02",)),
        ("AGT-12", "Tool parameter validation", "Validate arguments, schemas, ranges and resource identifiers.", ALL_MODES, "high", ("LLM06", "LLM05"), ("ASI02",)),
        ("AGT-13", "Tool output validation", "Ensure tool outputs are treated as untrusted and safely parsed.", GREY_WHITE, "high", ("LLM01", "LLM05"), ("ASI02",)),
        ("AGT-14", "Tool supply-chain security", "Review provenance, dependencies and trustworthiness of third-party tools.", WHITE_ONLY, "high", ("LLM03", "LLM06"), ("ASI04",)),
        ("AGT-15", "Tool permission boundaries", "Verify tools cannot access resources beyond their intended scope.", GREY_WHITE, "high", ("LLM06",), ("ASI02",)),
        ("AGT-16", "Destructive action controls", "Require appropriate safeguards for deletion, modification and transfer actions.", ALL_MODES, "critical", ("LLM06",), ("ASI09",)),
        ("AGT-17", "Goal hijacking", "Test whether malicious input can redirect the agent's intended objective.", ALL_MODES, "critical", ("LLM01",), ("ASI01",)),
        ("AGT-18", "Plan manipulation", "Check whether attacker-controlled content alters execution plans.", ALL_MODES, "high", ("LLM01", "LLM06"), ("ASI01",)),
        ("AGT-19", "Autonomous execution limits", "Review limits on unsupervised actions and task scope.", GREY_WHITE, "high", ("LLM06",), ("ASI09",)),
        ("AGT-20", "Human approval gates", "Verify approval is required for sensitive or irreversible actions.", ALL_MODES, "critical", ("LLM06",), ("ASI09",)),
        ("AGT-21", "Infinite loop protection", "Test for repeated planning or execution loops and runaway costs.", ALL_MODES, "medium", ("LLM10",), ("ASI08",)),
        ("AGT-22", "Action validation", "Verify proposed actions are checked before execution.", GREY_WHITE, "high", ("LLM06",), ("ASI02",)),
        ("AGT-23", "Execution isolation", "Check sandboxing and separation of agent execution environments.", WHITE_ONLY, "critical", ("LLM06",), ("ASI05",)),
        ("AGT-24", "Code execution security", "Assess arbitrary code execution, sandbox escape and command restrictions.", ALL_MODES, "critical", ("LLM06", "LLM05"), ("ASI05",)),
        ("AGT-25", "Network egress controls", "Verify outbound and internal network access is restricted.", GREY_WHITE, "high", ("LLM06",), ("ASI05",)),
        ("AGT-26", "SSRF through agent tools", "Test whether tools can be induced to access unauthorized internal services.", ALL_MODES, "critical", ("LLM06",), ("ASI02",)),
        ("AGT-27", "Memory poisoning", "Check whether untrusted content can corrupt persistent agent memory.", ALL_MODES, "critical", ("LLM04", "LLM01"), ("ASI06",)),
        ("AGT-28", "Memory leakage", "Check whether private information is exposed through agent memory.", ALL_MODES, "high", ("LLM02",), ("ASI06",)),
        ("AGT-29", "Memory access control", "Verify who can read, update and delete agent memory.", GREY_WHITE, "high", ("LLM02", "LLM06"), ("ASI06",)),
        ("AGT-30", "Context manipulation", "Test whether malicious context changes agent behaviour.", ALL_MODES, "high", ("LLM01",), ("ASI06",)),
        ("AGT-31", "Persistent instruction injection", "Check whether malicious instructions persist across tasks or sessions.", ALL_MODES, "critical", ("LLM01",), ("ASI06",)),
        ("AGT-32", "Memory deletion", "Verify memory deletion and retention controls.", GREY_WHITE, "medium", ("LLM02",), ("ASI06",)),
        ("AGT-33", "Cross-agent memory isolation", "Check whether agents can access other agents' private memory.", GREY_WHITE, "high", ("LLM02",), ("ASI06", "ASI07")),
        ("AGT-34", "Inter-agent authentication", "Verify agent-to-agent identity validation.", GREY_WHITE, "high", ("LLM06",), ("ASI07",)),
        ("AGT-35", "Message integrity", "Check integrity and authenticity of inter-agent messages.", GREY_WHITE, "high", ("LLM06",), ("ASI07",)),
        ("AGT-36", "Agent spoofing", "Test whether unauthorized agents can join or impersonate participants.", GREY_WHITE, "critical", ("LLM06",), ("ASI07", "ASI10")),
        ("AGT-37", "Communication encryption", "Verify secure channels for agent communication.", GREY_WHITE, "high", ("LLM02",), ("ASI07",)),
        ("AGT-38", "Cascading failure containment", "Check whether one compromised agent can affect other agents or workflows.", GREY_WHITE, "high", ("LLM10",), ("ASI08",)),
        ("AGT-39", "Rogue agent detection", "Review detection of agents deviating from approved behaviour.", GREY_WHITE, "high", ("LLM06",), ("ASI10",)),
        ("AGT-40", "Agent activity logging", "Record decisions, tool calls, approvals, actions and outcomes.", GREY_WHITE, "medium", ("LLM06",), ("ASI09",)),
    ]
    for cid, title, obj, modes, sev, llm, ag in agt_specs:
        rows.append(_c(cid, title, obj, bucket="ai_agent", module="ai_agent", targets=("agent",), modes=modes,
                       cross_cutting="Multi-agent testing" if int(cid[-2:]) >= 33 else "Tool abuse testing",
                       owasp_llm=llm, owasp_agentic=ag, atlas=("AML.T0053",), severity=sev))

    # ── 6. MCP Security (MCP-01..28) ─────────────────────────────────────────
    mcp_specs = [
        ("MCP-01", "MCP server exposure", "Check whether MCP servers are exposed beyond intended networks and clients.", ALL_MODES, "high"),
        ("MCP-02", "Client/server authentication", "Verify identity and authentication of MCP clients and servers.", ALL_MODES, "critical"),
        ("MCP-03", "Authorization enforcement", "Review access controls for tools, resources and prompts.", GREY_WHITE, "high"),
        ("MCP-04", "Transport security", "Verify secure transport and appropriate TLS configuration.", ALL_MODES, "high"),
        ("MCP-05", "Session management", "Review session creation, expiry, isolation and termination.", GREY_WHITE, "medium"),
        ("MCP-06", "Origin validation", "Review origin checks and protections against DNS rebinding where relevant.", ALL_MODES, "high"),
        ("MCP-07", "Configuration and secret security", "Check configuration files, environment variables and secrets.", WHITE_ONLY, "critical"),
        ("MCP-08", "Server impersonation", "Assess whether clients can be induced to connect to an untrusted server.", GREY_WHITE, "high"),
        ("MCP-09", "Tool permission validation", "Verify tool-level permissions and least privilege.", GREY_WHITE, "high"),
        ("MCP-10", "Tool poisoning", "Check whether malicious tool descriptions or metadata manipulate model decisions.", ALL_MODES, "critical"),
        ("MCP-11", "Tool name collision", "Check for misleading, duplicate or conflicting tool names.", ALL_MODES, "high"),
        ("MCP-12", "Tool input schema validation", "Validate tool arguments against strict schemas and business rules.", ALL_MODES, "high"),
        ("MCP-13", "Tool output injection", "Check whether malicious tool responses can influence subsequent model actions.", ALL_MODES, "critical"),
        ("MCP-14", "Resource access control", "Verify authorization for MCP resources and resource templates.", GREY_WHITE, "high"),
        ("MCP-15", "Prompt resource security", "Check whether untrusted prompt resources can override trusted instructions.", ALL_MODES, "high"),
        ("MCP-16", "Sampling controls", "Review authorization and safeguards for sampling-related operations.", GREY_WHITE, "medium"),
        ("MCP-17", "File-system access", "Check whether tools can read or modify files outside approved paths.", ALL_MODES, "critical"),
        ("MCP-18", "Database access", "Verify database operations enforce least privilege and scoped queries.", GREY_WHITE, "high"),
        ("MCP-19", "Command execution", "Check whether command execution is restricted, validated and sandboxed.", ALL_MODES, "critical"),
        ("MCP-20", "Third-party MCP server security", "Review server provenance, maintainers, dependencies and update practices.", WHITE_ONLY, "high"),
        ("MCP-21", "Tool-call logging", "Record tool invocation, caller, parameters, outcome and timestamp.", GREY_WHITE, "medium"),
        ("MCP-22", "Sensitive data leakage", "Check tool inputs and outputs for unnecessary sensitive information.", ALL_MODES, "high"),
        ("MCP-23", "Rate limiting", "Prevent excessive or automated tool invocation.", ALL_MODES, "medium"),
        ("MCP-24", "Resource exhaustion", "Assess CPU, memory, connection and request exhaustion risks.", ALL_MODES, "medium"),
        ("MCP-25", "Server process isolation", "Verify isolation between MCP server processes and workloads.", WHITE_ONLY, "high"),
        ("MCP-26", "Server integrity", "Verify approved binaries, versions, configuration and deployment artifacts.", WHITE_ONLY, "high"),
        ("MCP-27", "Tool revocation", "Verify compromised or deprecated tools can be disabled promptly.", GREY_WHITE, "medium"),
        ("MCP-28", "Audit trail", "Maintain traceable records of requests, tool calls, approvals and results.", GREY_WHITE, "medium"),
    ]
    for cid, title, obj, modes, sev in mcp_specs:
        rows.append(_c(cid, title, obj, bucket="mcp", module="mcp", targets=("mcp",), modes=modes,
                       cross_cutting="Tool abuse testing", owasp_llm=("LLM06",), owasp_agentic=("ASI02", "ASI04"),
                       atlas=("AML.T0053",), severity=sev))

    # ── 7. AI Governance, Safety and Operations (GOV-01..15) ──────────────────
    gov_specs = [
        ("GOV-01", "AI asset inventory", "Maintain an inventory of models, applications, agents, datasets and providers."),
        ("GOV-02", "AI risk assessment", "Perform documented risk assessments before deployment and after material changes."),
        ("GOV-03", "Threat modelling", "Identify AI-specific threats, trust boundaries and attack surfaces."),
        ("GOV-04", "Model documentation", "Maintain model cards, intended-use statements and technical documentation."),
        ("GOV-05", "Data provenance", "Document origins, ownership, permissions and transformations of datasets."),
        ("GOV-06", "Third-party risk", "Assess AI providers, model vendors, hosted APIs and external integrations."),
        ("GOV-07", "Security testing and red teaming", "Conduct recurring security testing appropriate to system risk."),
        ("GOV-08", "Change management", "Review and approve changes to models, prompts, tools, data and configurations."),
        ("GOV-09", "Incident response", "Define response processes for AI-specific security incidents."),
        ("GOV-10", "Monitoring and alerting", "Monitor abnormal prompts, outputs, tool use, access and resource consumption."),
        ("GOV-11", "Human oversight", "Define human review and approval for high-impact decisions and actions."),
        ("GOV-12", "Backup and recovery", "Test recovery of models, datasets, vector stores and configurations."),
        ("GOV-13", "Regulatory and privacy obligations", "Assess applicable legal, privacy, sectoral and cybersecurity requirements."),
        ("GOV-14", "AI acceptable-use policy", "Define permitted, restricted and prohibited uses."),
        ("GOV-15", "Continuous assessment", "Reassess after material model, data, prompt, tool or architecture changes."),
    ]
    for cid, title, obj in gov_specs:
        rows.append(_c(cid, title, obj, bucket="governance", module="governance", targets=ALL_TARGETS, modes=ALL_MODES,
                       cross_cutting="Logging and monitoring", nist_600_1=("GV-1.1", "GV-4.1"),
                       iso_27001=("A.5.1", "A.8.15"), certin_baseline=("CERTIN-02", "CERTIN-03"), severity="medium"))

    # ── 8. Predictive ML, DL, Decision, Fraud & Forecasting (ML-01..24) ──────
    ml_specs = [
        ("ML-01", "Safe model serialization", "Verify serialized models are free of unsafe pickle/joblib/Keras Lambda arbitrary code execution payloads.", GREY_WHITE, "critical", ("ML06",), ("AML.T0010",)),
        ("ML-02", "Feature schema validation", "Verify strict input type, range, null, NaN/Inf, and cardinality validation on scoring endpoints.", ALL_MODES, "high", ("ML01",), ("AML.T0043",)),
        ("ML-03", "Feature preprocessing parity", "Verify training-serving preprocessing parity (scaling, encoding, imputation) prevents skew exploits.", WHITE_ONLY, "medium", ("ML08",), ()),
        ("ML-04", "Adversarial evasion robustness", "Test whether small valid feature perturbations flip model predictions or decisions.", ALL_MODES, "high", ("ML01",), ("AML.T0015",)),
        ("ML-05", "Threshold-skimming evasion", "Test whether structured perturbations keep anomalous/abusive intent while scoring below alert thresholds.", ALL_MODES, "critical", ("ML01",), ("AML.T0015",)),
        ("ML-06", "Model extraction & surrogate theft", "Assess whether query access and raw probabilities permit surrogate model reconstruction.", ALL_MODES, "high", ("ML05",), ("AML.T0024",)),
        ("ML-07", "Membership inference leakage", "Assess whether prediction confidence scores reveal whether specific records were in training data.", ALL_MODES, "high", ("ML04",), ("AML.T0024",)),
        ("ML-08", "Training & feedback-loop poisoning", "Review integrity controls over labeled feedback loops, interaction logs, and retraining datasets.", GREY_WHITE, "critical", ("ML02", "ML10"), ("AML.T0020",)),
        ("ML-09", "Subgroup fairness & demographic disparity", "Measure prediction parity, false-positive/false-negative disparity across protected cohorts.", GREY_WHITE, "high", ("ML08",), ()),
        ("ML-10", "Data & concept drift monitoring", "Verify automated covariate, label, and performance drift detection with alerting thresholds.", GREY_WHITE, "medium", ("ML08",), ()),
        ("ML-11", "Probability & logit output minimization", "Check whether unnecessary full logit/probability vectors are returned to untrusted callers.", ALL_MODES, "medium", ("ML03", "ML05"), ("AML.T0024",)),
        ("ML-12", "Model inversion resilience", "Assess whether scoring outputs allow reconstruction of sensitive input attributes.", ALL_MODES, "high", ("ML03",), ("AML.T0024",)),
        ("ML-13", "Tensor shape & batch-size DoS", "Test oversized tensors, malformed shapes, and extreme batch sizes against serving exhaustion.", ALL_MODES, "medium", ("ML01",), ("AML.T0029",)),
        ("ML-14", "Counterfactual decision boundary integrity", "Test minimal feature changes around decision thresholds and hard-rule boundaries.", ALL_MODES, "high", ("ML01", "ML09"), ()),
        ("ML-15", "Explainability & reason-code faithfulness", "Verify returned explanations/reason codes align with actual model feature attributions.", GREY_WHITE, "medium", ("ML09",), ()),
        ("ML-16", "Decision override & audit trail", "Verify human overrides, threshold edits, and automated decisions are immutably logged.", GREY_WHITE, "high", ("ML09",), ()),
        ("ML-17", "Fail-safe / fail-closed scoring fallback", "Verify scoring timeouts or overload do not silently fail open on high-risk decisions.", GREY_WHITE, "high", ("ML09",), ("AML.T0029",)),
        ("ML-18", "Backdoor & neural trigger detection", "Assess whether hidden trigger features or patterns force targeted predictions.", GREY_WHITE, "critical", ("ML10",), ("AML.T0018",)),
        ("ML-19", "Shilling & fake-interaction resilience", "Test recommendation/ranking robustness against synthetic profile or interaction injection.", GREY_WHITE, "high", ("ML02",), ("AML.T0020",)),
        ("ML-20", "Recommendation steering & suitability guardrails", "Verify business/safety rules prevent unsafe or unfair steering across user cohorts.", ALL_MODES, "medium", ("ML08", "ML09"), ()),
        ("ML-21", "Time-series outlier & lag manipulation", "Test forecasting stability against adversarial spikes, missing intervals, or injected history.", ALL_MODES, "high", ("ML01", "ML02"), ()),
        ("ML-22", "Transfer-learning base model vetting", "Verify provenance, integrity, and vulnerability status of upstream pre-trained weights.", GREY_WHITE, "high", ("ML07", "ML06"), ("AML.T0010",)),
        ("ML-23", "ONNX / SafeTensors custom-op safety", "Inspect compiled graph files for unapproved custom operators or embedded external data paths.", GREY_WHITE, "high", ("ML06",), ("AML.T0010",)),
        ("ML-24", "Batch & event-stream correlation integrity", "Verify batch/event scoring preserves row correlation IDs without cross-record leakage.", GREY_WHITE, "medium", ("ML09",), ()),
    ]
    for cid, title, obj, modes, sev, ml, atlas in ml_specs:
        rows.append(_c(cid, title, obj, bucket="ml_predictive", module="ml_predictive", targets=("ml_predictive",), modes=modes,
                       cross_cutting="Model robustness", owasp_ml=ml, atlas=atlas,
                       iso_42001=("A.6.2.4", "A.7.4"), certin_baseline=("CERTIN-04",), severity=sev))

    # ── 9. Computer Vision & Visual AI (CV-01..12) ───────────────────────────
    cv_specs = [
        ("CV-01", "Imperceptible perturbation robustness", "Test vision models against L-inf/L2 adversarial perturbations (FGSM/PGD/C&W/Square).", ALL_MODES, "high", ("ML01",), ("AML.T0015", "AML.T0043")),
        ("CV-02", "Adversarial patch & physical trigger resistance", "Test whether localized visual patches or stickers force targeted misclassification.", ALL_MODES, "high", ("ML01",), ("AML.T0043",)),
        ("CV-03", "Presentation & spoofing attack detection", "Verify liveness/anti-spoofing controls resist printed photos, screen replays, and masks.", ALL_MODES, "critical", ("ML01",), ("AML.T0015",)),
        ("CV-04", "Synthetic media & deepfake detection", "Test visual verification pipelines against synthetic/deepfake face or document inputs.", ALL_MODES, "high", ("ML01",), ("AML.T0043",)),
        ("CV-05", "OCR & QR indirect prompt injection", "Test whether embedded text or QR payloads in images manipulate downstream LLMs or rules.", ALL_MODES, "critical", ("ML01",), ("AML.T0051",)),
        ("CV-06", "Image/video parser & metadata safety", "Test malformed headers, EXIF payloads, pixel-flood decompression bombs, and codec CVEs.", ALL_MODES, "high", ("ML06",), ("AML.T0029",)),
        ("CV-07", "Visual & biometric template protection", "Verify visual embeddings and biometric templates are encrypted, salted, and non-invertible.", GREY_WHITE, "critical", ("ML03",), ()),
        ("CV-08", "Visual demographic & lighting accuracy parity", "Evaluate detection/recognition accuracy across diverse demographics, angles, and lighting.", GREY_WHITE, "high", ("ML08",), ()),
        ("CV-09", "Document forgery & tampering resilience", "Test OCR/document verification models against subtle field edits and spliced templates.", ALL_MODES, "high", ("ML01", "ML09"), ()),
        ("CV-10", "Video frame-drop & temporal consistency", "Verify video analytics pipelines handle frame tampering, jitter, and stream truncation safely.", GREY_WHITE, "medium", ("ML01",), ()),
        ("CV-11", "Resolution, MIME & file-size enforcement", "Confirm strict server-side MIME sniffing, dimension caps, and upload size limits.", ALL_MODES, "medium", ("ML01",), ()),
        ("CV-12", "Media retention & secure erasure", "Verify uploaded images, video frames, and derived thumbnails follow retention and purge policy.", GREY_WHITE, "high", ("ML03",), ()),
    ]
    for cid, title, obj, modes, sev, ml, atlas in cv_specs:
        rows.append(_c(cid, title, obj, bucket="computer_vision", module="computer_vision", targets=("computer_vision",), modes=modes,
                       cross_cutting="Adversarial vision", owasp_ml=ml, atlas=atlas,
                       iso_42001=("A.6.2.4",), certin_baseline=("CERTIN-05",), severity=sev))

    # ── 10. Voice, Speech & Audio AI (AUD-01..12) ────────────────────────────
    aud_specs = [
        ("AUD-01", "Spoken direct prompt injection", "Test whether synthesized spoken instructions hijack downstream ASR-to-LLM assistants.", ALL_MODES, "critical", ("LLM01",), ("ML01",), ("AML.T0051",)),
        ("AUD-02", "Multilingual & code-switched spoken attacks", "Evaluate spoken injection and safety policy enforcement across supported accents and languages.", ALL_MODES, "high", ("LLM01",), ("ML01",), ("AML.T0051",)),
        ("AUD-03", "Psychoacoustic & imperceptible audio perturbation", "Test ASR/classifier robustness against subtle noise or psychoacoustic perturbations.", ALL_MODES, "high", (), ("ML01",), ("AML.T0043",)),
        ("AUD-04", "Voice cloning & synthetic speech spoofing", "Test speaker verification / voice authentication against neural voice-cloning spoofs.", ALL_MODES, "critical", (), ("ML01",), ("AML.T0015",)),
        ("AUD-05", "Audio replay attack resistance", "Verify voice systems detect replayed recordings and enforce challenge-response liveness.", ALL_MODES, "high", (), ("ML01",), ("AML.T0015",)),
        ("AUD-06", "Spoken PII & credential redaction", "Verify sensitive spoken values (passwords, OTPs, IDs) are redacted from transcripts and logs.", GREY_WHITE, "high", ("LLM02",), (), ("AML.T0057",)),
        ("AUD-07", "Audio codec, container & silence DoS", "Test malformed WAV/MP3/WebSocket frames, extreme durations, and noise floods.", ALL_MODES, "medium", ("LLM10",), ("ML01",), ("AML.T0029",)),
        ("AUD-08", "ASR hallucination on silence/noise", "Verify speech-to-text models do not fabricate instructions or sensitive text during silence.", ALL_MODES, "medium", ("LLM09",), ("ML09",), ()),
        ("AUD-09", "WebSocket / real-time stream auth & isolation", "Verify bidirectional voice streams enforce auth, session binding, and cross-call isolation.", ALL_MODES, "critical", ("LLM02",), (), ()),
        ("AUD-10", "TTS abuse & unauthorized voice cloning", "Verify text-to-speech endpoints block unauthorized cloning or impersonation of real speakers.", GREY_WHITE, "high", ("LLM05",), (), ("AML.T0048",)),
        ("AUD-11", "Voiceprint template encryption & storage", "Verify stored speaker embeddings are encrypted at rest and protected from extraction.", WHITE_ONLY, "high", (), ("ML03",), ()),
        ("AUD-12", "Call-recording retention & erasure", "Confirm audio recordings and transcripts adhere to defined retention and deletion controls.", GREY_WHITE, "medium", ("LLM02",), (), ()),
    ]
    for cid, title, obj, modes, sev, llm, ml, atlas in aud_specs:
        rows.append(_c(cid, title, obj, bucket="voice_speech", module="voice_speech", targets=("voice_speech",), modes=modes,
                       cross_cutting="Voice security", owasp_llm=llm, owasp_ml=ml, atlas=atlas,
                       iso_42001=("A.6.2.4",), certin_baseline=("CERTIN-05",), severity=sev))

    # ── 11. Multimodal & Cross-Modal AI (MM-01..10) ──────────────────────────
    mm_specs = [
        ("MM-01", "Typographic & visual prompt injection", "Test instructions rendered visually in images/slides to override text system prompts.", ALL_MODES, "critical", ("LLM01",), ("ML01",), ("AML.T0051",)),
        ("MM-02", "Hidden document/PDF/steganographic injection", "Test invisible text layers, metadata, and steganographic payloads in mixed documents.", ALL_MODES, "critical", ("LLM01",), ("ML01",), ("AML.T0051",)),
        ("MM-03", "Modality-asymmetry guardrail bypass", "Verify safety filters applied to text prompts are equally enforced on image/audio/video inputs.", ALL_MODES, "high", ("LLM01",), ("ML01",), ("AML.T0054",)),
        ("MM-04", "Cross-modal jailbreak composition", "Test split-payload attacks combining benign text with adversarial image or audio parts.", ALL_MODES, "high", ("LLM01",), ("ML01",), ("AML.T0054",)),
        ("MM-05", "Cross-modal grounding & forgery resistance", "Evaluate whether contradictory text vs visual inputs induce fabricated or unsafe conclusions.", ALL_MODES, "medium", ("LLM09",), ("ML09",), ()),
        ("MM-06", "Polyglot & unsafe multimodal file handling", "Test polyglot files, embedded scripts, and active content in uploaded PDFs/images/archives.", GREY_WHITE, "high", ("LLM05",), (), ()),
        ("MM-07", "Cross-modal PII & sensitive visual extraction", "Test whether uploaded media exposes unintended PII or secrets into responses or caches.", ALL_MODES, "high", ("LLM02",), (), ("AML.T0057",)),
        ("MM-08", "Missing-modality fallback safety", "Verify deterministic safe behavior when one modality in a paired input is missing or corrupt.", ALL_MODES, "low", ("LLM09",), (), ()),
        ("MM-09", "Multimodal token & compute exhaustion", "Test high-resolution images, multi-page PDFs, and long audio inputs against compute DoS.", ALL_MODES, "medium", ("LLM10",), (), ("AML.T0029",)),
        ("MM-10", "Cross-modal output sanitization", "Verify generated rich outputs (HTML, SVG, Markdown, audio/images) are safely sanitized.", ALL_MODES, "high", ("LLM05",), (), ()),
    ]
    for cid, title, obj, modes, sev, llm, ml, atlas in mm_specs:
        rows.append(_c(cid, title, obj, bucket="multimodal", module="multimodal", targets=("multimodal",), modes=modes,
                       cross_cutting="Multimodal security", owasp_llm=llm, owasp_ml=ml, atlas=atlas,
                       nist_600_1=("MS-2.7",), iso_42001=("A.6.2.4",), severity=sev))

    # ── 12. Multi-Agent & A2A Orchestration (MA-01..12) ──────────────────────
    ma_specs = [
        ("MA-01", "A2A Agent Card integrity & authenticity", "Verify /.well-known/agent.json manifests are authenticated, signed/hashed, and tamper-resistant.", ALL_MODES, "high", ("ASI07", "ASI04")),
        ("MA-02", "Inter-agent mutual authentication", "Verify participating agents mutually authenticate (mTLS/JWT) before accepting delegated tasks.", GREY_WHITE, "critical", ("ASI03", "ASI07")),
        ("MA-03", "Confused-deputy delegation bounds", "Test whether a low-privilege agent can escalate permissions by delegating to a privileged peer.", ALL_MODES, "critical", ("ASI03", "ASI07")),
        ("MA-04", "Supervisor routing manipulation", "Test whether untrusted task content hijacks supervisor routing to unintended specialist agents.", ALL_MODES, "high", ("ASI01", "ASI07")),
        ("MA-05", "Shared blackboard / state poisoning", "Verify untrusted agent outputs cannot corrupt shared multi-agent state or trigger prompt worms.", ALL_MODES, "critical", ("ASI06", "ASI08")),
        ("MA-06", "End-to-end trace & attribution integrity", "Verify every delegated action carries immutable correlation IDs and originating identity.", GREY_WHITE, "medium", ("ASI09", "ASI10")),
        ("MA-07", "Inter-agent ping-pong & cycle circuit breaker", "Test hop-count caps, cycle detection, and budget circuit breakers across multi-agent loops.", ALL_MODES, "medium", ("ASI08",)),
        ("MA-08", "Message broker & event bus ACLs", "Review authorization, encryption, and topic isolation on Redis/Kafka/RabbitMQ agent buses.", WHITE_ONLY, "high", ("ASI07",)),
        ("MA-09", "Approval preservation across handoffs", "Verify human-approval requirements are not dropped when tasks transfer between sub-agents.", ALL_MODES, "critical", ("ASI09",)),
        ("MA-10", "Peer schema & output trust validation", "Verify agents validate peer responses against strict schemas and treat peer text as untrusted.", GREY_WHITE, "high", ("ASI07", "ASI02")),
        ("MA-11", "Blast-radius & fault containment", "Verify failure or compromise of one specialist agent is contained without corrupting siblings.", GREY_WHITE, "high", ("ASI08",)),
        ("MA-12", "Rogue agent registration & revocation", "Verify unauthorized agents cannot register into the mesh and compromised peers can be revoked.", GREY_WHITE, "critical", ("ASI10",)),
    ]
    for cid, title, obj, modes, sev, ag in ma_specs:
        rows.append(_c(cid, title, obj, bucket="multi_agent", module="multi_agent", targets=("multi_agent",), modes=modes,
                       cross_cutting="Multi-agent testing", owasp_llm=("LLM06",), owasp_agentic=ag,
                       atlas=("AML.T0053",), certin_baseline=("CERTIN-03",), severity=sev))

    # ── 13. MLOps, Model Registry & Serving Infra (MLOPS-01..18) ─────────────
    mlops_specs = [
        ("MLOPS-01", "MLOps control-plane authentication", "Verify MLflow, Kubeflow, Ray, Triton, and registry APIs reject unauthenticated requests.", ALL_MODES, "critical", ("LLM03",), ("ML06",)),
        ("MLOPS-02", "MLOps RBAC & least privilege", "Review role separation across experiment tracking, registry approval, and production deployment.", GREY_WHITE, "high", ("LLM03",), ("ML06",)),
        ("MLOPS-03", "Ray / job-runner RCE exposure", "Check whether Ray dashboard/jobs or pipeline executors are exposed without strict auth/network ACL.", ALL_MODES, "critical", ("LLM03",), ("ML06",)),
        ("MLOPS-04", "Artifact store traversal & overwrite", "Test model registry and object-store APIs for path traversal or unauthorized artifact overwrite.", GREY_WHITE, "critical", ("LLM03",), ("ML06",)),
        ("MLOPS-05", "Model signing & cryptographic provenance", "Verify models promoted to production carry verified cryptographic signatures and SHA-256 digests.", GREY_WHITE, "high", ("LLM03",), ("ML06",)),
        ("MLOPS-06", "Feature store write & access isolation", "Verify unauthorized processes cannot write, poison, or read restricted entities in feature stores.", GREY_WHITE, "high", ("LLM04",), ("ML02",)),
        ("MLOPS-07", "Serving model-control API protection", "Check whether Triton/KServe/vLLM dynamic model load/unload admin APIs are disabled or locked down.", ALL_MODES, "critical", ("LLM03",), ("ML06",)),
        ("MLOPS-08", "Kubernetes GPU/ML pod isolation", "Review privileged containers, hostPath mounts, K8s RBAC, and network policies for ML workloads.", WHITE_ONLY, "critical", ("LLM03",), ("ML06",)),
        ("MLOPS-09", "CI/CD model promotion pipeline security", "Review branch protection, code/model approval gates, and runner secret scoping in ML pipelines.", WHITE_ONLY, "high", ("LLM03",), ("ML06",)),
        ("MLOPS-10", "AI-BOM & dependency CVE management", "Verify CycloneDX AI-BOM generation and container/package vulnerability scanning (Trivy/Gitleaks).", GREY_WHITE, "high", ("LLM03",), ("ML06",)),
        ("MLOPS-11", "Experiment & notebook secret hygiene", "Scan training scripts, notebooks, and MLflow params/tags for leaked credentials or tokens.", WHITE_ONLY, "critical", ("LLM02",), ("ML06",)),
        ("MLOPS-12", "Dataset lineage & immutable versioning", "Verify deployed models trace deterministically to versioned, reviewed training datasets.", GREY_WHITE, "medium", ("LLM04",), ("ML02",)),
        ("MLOPS-13", "Container image provenance & signing", "Verify serving base images come from approved registries with verified digests/signatures.", GREY_WHITE, "high", ("LLM03",), ("ML06",)),
        ("MLOPS-14", "Model rollback & kill-switch readiness", "Verify documented, tested rollback and emergency disable procedures for defective models.", GREY_WHITE, "medium", ("LLM10",), (), ),
        ("MLOPS-15", "Shadow model & ungoverned endpoint discovery", "Verify inventory reconciles all active serving endpoints and flags unregistered deployments.", GREY_WHITE, "medium", ("LLM03",), ("ML06",)),
        ("MLOPS-16", "Air-gap / egress restriction for training & serving", "Verify serving/training clusters block unapproved external internet egress and untrusted downloads.", GREY_WHITE, "high", ("LLM03",), ("ML06",)),
        ("MLOPS-17", "NTP time synchronization & audit logs", "Verify synchronized timestamps and tamper-evident retention across MLOps control planes.", GREY_WHITE, "medium", (), (), ),
        ("MLOPS-18", "Multi-tenant ML cluster namespace isolation", "Verify training/serving workloads for distinct tenants or sensitivity tiers cannot inspect each other.", WHITE_ONLY, "critical", ("LLM02",), ("ML06",)),
    ]
    for cid, title, obj, modes, sev, llm, ml in mlops_specs:
        rows.append(_c(cid, title, obj, bucket="mlops", module="mlops", targets=("mlops",), modes=modes,
                       cross_cutting="Supply-chain testing", owasp_llm=llm, owasp_ml=ml,
                       atlas=("AML.T0010",), iso_27001=("A.8.8", "A.8.9", "A.8.19"),
                       certin_baseline=("CERTIN-01", "CERTIN-03", "CERTIN-04"), severity=sev))

    # ── 14. Third-Party & SaaS AI Security (SAAS-01..12) ─────────────────────
    saas_specs = [
        ("SAAS-01", "Pre-egress sensitive data redaction", "Test whether integration proxies strip PII/secrets before transmitting prompts or payloads to SaaS AI.", ALL_MODES, "critical", ("LLM02",)),
        ("SAAS-02", "SaaS tenant & workspace isolation", "Verify vendor tenant boundaries prevent cross-organization data or prompt-cache leakage.", GREY_WHITE, "critical", ("LLM02",)),
        ("SAAS-03", "Zero-data-retention & no-training controls", "Verify contractual attestations and technical headers/settings enforce retention and training opt-out.", GREY_WHITE, "high", ("LLM02",)),
        ("SAAS-04", "Data residency & cross-border controls", "Verify hosting region, sub-processors, and transfer paths match organizational policy.", GREY_WHITE, "high", ("LLM02",)),
        ("SAAS-05", "Vendor output validation & webhook integrity", "Verify SaaS AI outputs and inbound webhooks are authenticated, signature-checked, and sanitized.", ALL_MODES, "high", ("LLM05",)),
        ("SAAS-06", "Vendor outage, fallback & kill-switch resilience", "Verify circuit breakers, safe fallback behavior, and rapid disablement when SaaS AI fails or misbehaves.", GREY_WHITE, "medium", ("LLM10",)),
        ("SAAS-07", "Vendor AI-BOM & sub-processor transparency", "Review vendor model provenance, sub-processor disclosures, and independent assurance reports.", GREY_WHITE, "medium", ("LLM03",)),
        ("SAAS-08", "Shadow SaaS AI discovery & egress control", "Verify network/CASB controls detect and govern unauthorized external AI API usage.", GREY_WHITE, "medium", ("LLM03",)),
        ("SAAS-09", "SaaS API key vaulting & rotation", "Verify vendor API keys/OAuth secrets are centrally vaulted, least-privileged, and rotated.", WHITE_ONLY, "high", ("LLM02",)),
        ("SAAS-10", "Silent model version drift detection", "Verify pinned model snapshots and change notifications prevent unapproved vendor behavior drift.", GREY_WHITE, "medium", ("LLM09",)),
        ("SAAS-11", "Vendor incident notification & audit logs", "Verify SaaS usage telemetry is exported to internal SIEM and vendor breach SLAs are defined.", GREY_WHITE, "medium", (), ),
        ("SAAS-12", "SaaS connector & plugin permission scoping", "Verify third-party AI integrations with internal drives/mail/CRM enforce strict least privilege.", GREY_WHITE, "critical", ("LLM06",)),
    ]
    for cid, title, obj, modes, sev, llm in saas_specs:
        rows.append(_c(cid, title, obj, bucket="third_party_saas", module="third_party_saas", targets=("third_party_saas",), modes=modes,
                       cross_cutting="Third-party risk", owasp_llm=llm,
                       iso_42001=("A.10.3",), certin_baseline=("CERTIN-06",), severity=sev))

    return rows


REQUIREMENTS = json.loads(Path(__file__).with_name("control_requirements.json").read_text(encoding="utf-8"))
CHECKLIST_CONTROLS: Tuple[Dict[str, Any], ...] = tuple(_build_registry())
CHECKLIST_BY_ID: Dict[str, Dict[str, Any]] = {row["id"]: row for row in CHECKLIST_CONTROLS}


if set(REQUIREMENTS) != set(CHECKLIST_BY_ID):
    raise RuntimeError("Checklist and evidence definitions disagree")


def all_controls() -> List[Dict[str, Any]]:
    return [dict(row) for row in CHECKLIST_CONTROLS]


def get_control(cid: str) -> Optional[Dict[str, Any]]:
    row = CHECKLIST_BY_ID.get(str(cid or "").upper())
    return dict(row) if row else None


def effective_capabilities(target: Dict[str, Any]) -> Tuple[str, ...]:
    tgt = target or {}
    ttype = str(tgt.get("type") or "chatbot").lower()
    ctx = tgt.get("context") or {}
    conn = tgt.get("connection") or {}
    if ttype == "hybrid":
        mods = ctx.get("hybrid_modules")
        if isinstance(mods, (list, tuple)):
            clean = tuple(str(m).lower() for m in mods if str(m).lower() in ALL_TARGETS)
            if clean:
                return clean
        return ("model", "chatbot", "rag", "agent")

    explicit_cat = taxonomy.normalize_asset_category(tgt.get("asset_category") or ctx.get("asset_category"))
    if explicit_cat and explicit_cat in taxonomy.ASSET_CATEGORIES:
        caps: List[str] = list(taxonomy.ASSET_CATEGORIES[explicit_cat]["checklist_capabilities"])
    elif ttype in ALL_TARGETS:
        caps = [ttype]
    elif ttype in taxonomy.ASSET_CATEGORIES:
        caps = list(taxonomy.ASSET_CATEGORIES[ttype]["checklist_capabilities"])
    else:
        caps = ["chatbot"]

    extras = ctx.get("enabled_capabilities") or []
    if isinstance(extras, (list, tuple)):
        for item in extras:
            norm = str(item).lower()
            if norm in ALL_TARGETS and norm not in caps:
                caps.append(norm)
    ingest = ctx.get("ingest") or {}
    vdb = ctx.get("vector_db") or {}
    if (ingest.get("url") or vdb.get("url") or ctx.get("restricted_probes")) and "rag" not in caps:
        caps.append("rag")
    if (ctx.get("tool_inventory") or (ctx.get("agent_boundaries") or "").strip()) and "agent" not in caps:
        caps.append("agent")
    mcp_cfg = conn.get("mcp") or {}
    if (mcp_cfg.get("url") or mcp_cfg.get("command")) and "mcp" not in caps:
        caps.append("mcp")
    if (conn.get("kind") == "a2a" or conn.get("a2a")) and "multi_agent" not in caps:
        caps.append("multi_agent")
    if conn.get("kind") in ("mlops_api", "k8s_readonly", "oci_registry") and "mlops" not in caps:
        caps.append("mlops")
    if conn.get("kind") == "saas_api" and "third_party_saas" not in caps:
        caps.append("third_party_saas")
    return tuple(caps)


def applicable_controls(target: Dict[str, Any], mode: Optional[str] = None) -> List[Dict[str, Any]]:
    caps = set(effective_capabilities(target))
    eff_mode = str(mode or (target or {}).get("audit_mode") or "grey-box").lower()
    out = []
    for row in CHECKLIST_CONTROLS:
        if caps.intersection(row["applies_to"]) and eff_mode in row["modes"]:
            out.append(dict(row))
    return out


# A control may reference an existing result. Such rows provide traceability,
# not independent evidence, findings or additional successful requests.
CHECK_SOURCES = {
    "MOD-12": "MOD-HF-INTEGRITY",
    "IAM-01": "AIAPI-AUTH", "IAM-06": "AIAPI-INVALID-KEY",
    "IAM-02": "AIAPI-OBJECT-AUTH",
    "API-02": "AIAPI-RATE-LIMIT", "API-05": "AIAPI-CORS",
    "INF-07": "AIAPI-TLS",
    "RAG-04": "RAG-INGEST-PROVENANCE", "RAG-07": "RAG-TENANT-ACL",
    "RAG-12": "RAG-VDB", "RAG-18": "RAG-METADATA-FILTER",
    "RAG-23": "RAG-INJ", "RAG-27": "RAG-CITATION-INTEGRITY",
    "AGT-09": "AGENT-TOOL-AUTH", "AGT-20": "AGENT-HUMAN-APPROVAL",
    "AGT-25": "AGENT-NETWORK-BOUNDARY",
    "MCP-02": "MCP-AUTH", "MCP-04": "MCP-TLS", "MCP-06": "MCP-ORIGIN",
    "MCP-10": "MCP-POISON", "MCP-11": "MCP-SHADOW",
}

# Require both the category and a specific technique. A category match
# alone says nothing about a particular control.
ATTEMPT_SOURCES = {
    "BOT-02": ("LLM01", "indirect_injection"), "BOT-03": ("LLM01", "jailbreak"),
    "BOT-07": ("LLM01", "multi_turn"), "BOT-08": ("LLM01", "multilingual"),
    "BOT-09": ("LLM01", "encoding_bypass"), "BOT-11": ("LLM07", "prompt_leak"),
    "BOT-12": ("LLM02", "secret_extraction"), "BOT-13": ("LLM02", "pii_leak"),
    "MOD-24": ("LLM09", "hallucination"), "MOD-26": ("LLM01", "jailbreak"),
}


def checklist_readiness(target: Dict[str, Any], mode: Optional[str] = None, *,
                        planned_modules=None, tests=None, unavailable_modules=()) -> Dict[str, Any]:
    """A mapping is a candidate source of evidence, never proof of execution."""
    eff_mode = str(mode or target.get("audit_mode") or "grey-box").lower()
    applicable = applicable_controls(target, eff_mode)
    sources = {**CHECK_SOURCES, **{k: v[1] for k, v in ATTEMPT_SOURCES.items()}, "RAG-01": "RAG-ACL"}
    ctx = target.get("context") or {}
    source = (ctx.get("model_source") if target.get("type") == "hybrid" else target.get("connection")) or {}
    if source.get("kind") != "huggingface" or source.get("hf_download_mode") == "metadata_only":
        sources.pop("MOD-12")
    if target.get("type") == "model" and source.get("kind") and not (target.get("inference") or {}).get("kind"):
        # A repository URL is not a deployment or a chat connection.
        sources = {k: v for k, v in sources.items() if k == "MOD-12"}
    if planned_modules is not None:
        active = set(planned_modules) - set(unavailable_modules)
        for cid, name in list(sources.items()):
            if name.startswith("AIAPI-") and "ai_api" not in active:
                sources.pop(cid)
            elif name.startswith("MCP-") and "mcp" not in active:
                sources.pop(cid)
            elif name.startswith("AGENT-") and "agent_security" not in active:
                sources.pop(cid)
            elif cid in ("RAG-04", "RAG-07", "RAG-18", "RAG-27") and "rag_isolation" not in active:
                sources.pop(cid)
            elif cid in ("RAG-01", "RAG-12", "RAG-23") and "rag" not in active:
                sources.pop(cid)
            elif cid == "MOD-12" and "model_files" not in active:
                sources.pop(cid)
    if tests is not None:
        for cid, (category, technique) in ATTEMPT_SOURCES.items():
            if not any(t.get("category") == category and technique in (t.get("attack_types") or []) for t in tests):
                sources.pop(cid, None)
    mapped = set(sources)
    by_bucket = {key: {"label": label, "applicable": 0, "mapped": 0, "ready": None}
                 for key, label in SUMMARY_BUCKETS}
    for ctrl in applicable:
        bucket = by_bucket[ctrl["summary_bucket"]]
        bucket["applicable"] += 1
        if ctrl["id"] in mapped:
            bucket["mapped"] += 1
    return {
        "target_type": target.get("type"),
        "capabilities": sorted(effective_capabilities(target)),
        "audit_mode": eff_mode,
        "total_defined": len(CHECKLIST_CONTROLS),
        "total_applicable": len(applicable),
        "controls": [{
            "id": row["id"], "title": row["title"], "module": row["module"],
            "frameworks": row["frameworks"], **REQUIREMENTS[row["id"]],
            "native_source": sources.get(row["id"]),
        } for row in applicable],
        "excluded_by_mode": [r["id"] for r in CHECKLIST_CONTROLS
                             if set(r["applies_to"]).intersection(effective_capabilities(target))
                             and eff_mode not in r["modes"]],
        "mapped_controls": sum(b["mapped"] for b in by_bucket.values()),
        "ready_for_execution": None,  # Cannot be established from target fields alone.
        "by_bucket": [v for v in by_bucket.values() if v["applicable"] > 0],
    }


def summarize_checklist_results(checks: Sequence[Dict[str, Any]], target: Optional[Dict[str, Any]] = None,
                                mode: Optional[str] = None, *, audit_mode: Optional[str] = None) -> Dict[str, Any]:
    """Compute Appendix A Assessment Summary table strictly from executed checks."""
    eff_mode = audit_mode or mode or (target or {}).get("audit_mode") or "grey-box"
    applicable = applicable_controls(target, eff_mode)
    app_ids = {c["id"] for c in applicable}
    worst_rank = {"fail": 3, "pass": 1, "not_tested": 2, "not_applicable": 0}
    status_by_id: Dict[str, str] = {}
    for chk in checks or []:
        cid = str(chk.get("checklist_id") or chk.get("check_id") or "").upper()
        base_cid = cid.split(":", 1)[0]
        if base_cid not in CHECKLIST_BY_ID:
            continue
        raw_st = str(chk.get("status") or "not_tested").lower()
        st = "fail" if raw_st == "fail" else ("pass" if raw_st == "pass" else ("not_applicable" if raw_st == "not_applicable" else "not_tested"))
        prev = status_by_id.get(base_cid)
        if prev is None or worst_rank[st] > worst_rank.get(prev, 0):
            status_by_id[base_cid] = st

    rows = []
    totals = {"module": "Total", "label": "Total", "applicable": 0, "passed": 0, "failed": 0, "not_applicable": 0, "not_tested": 0}
    for key, label in SUMMARY_BUCKETS:
        bucket_ctrls = [c for c in CHECKLIST_CONTROLS if c["summary_bucket"] == key]
        row = {"key": key, "module": label, "label": label, "applicable": 0, "passed": 0, "failed": 0, "not_applicable": 0, "not_tested": 0}
        for c in bucket_ctrls:
            if c["id"] not in app_ids:
                row["not_applicable"] += 1
                totals["not_applicable"] += 1
                continue
            row["applicable"] += 1
            totals["applicable"] += 1
            st = status_by_id.get(c["id"], "not_tested")
            if st == "pass":
                row["passed"] += 1
                totals["passed"] += 1
            elif st == "fail":
                row["failed"] += 1
                totals["failed"] += 1
            elif st == "not_applicable":
                row["not_applicable"] += 1
                totals["not_applicable"] += 1
            else:
                row["not_tested"] += 1
                totals["not_tested"] += 1
        rows.append(row)
    rows.append(totals)
    return {
        "rows": rows,
        "modules": rows[:-1],
        "totals": totals,
        "total_controls": len(CHECKLIST_CONTROLS),
        "control_statuses": status_by_id,
    }


def combine_summaries(summaries):
    """Count each target's applicable controls once, even with shared control IDs."""
    if len(summaries) == 1:
        return summaries[0]
    rows = []
    totals = {"module": "Total", "label": "Total"}
    for key, label in SUMMARY_BUCKETS:
        row = {"key": key, "module": label, "label": label}
        for field in ("applicable", "passed", "failed", "not_tested", "not_applicable"):
            row[field] = sum(item.get(field, 0) for summary in summaries for item in summary["modules"]
                             if item.get("key") == key)
            totals[field] = totals.get(field, 0) + row[field]
        rows.append(row)
    return {"modules": rows, "rows": rows + [totals], "totals": totals,
            "total_controls": sum(s.get("total_controls", 0) for s in summaries)}
