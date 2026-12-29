"""Compatibility names/crosswalks for findings and legacy compliance views.

100% sector-agnostic universal technical AI security standards.
The persisted, versioned reporting registry lives in :mod:`framework_catalog`.
Technical categories are not implicitly compliance controls.  In particular,
``mappings_for`` no longer derives NIST, ISO, or EU mappings from an arbitrary
category at runtime; use explicit per-test/check mappings (or a known built-in
test definition) and an immutable catalog snapshot instead.
"""

OWASP_LLM_2025 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

OWASP_ML_TOP10 = {
    "ML01": "Input Manipulation Attack",
    "ML02": "Data Poisoning Attack",
    "ML03": "Model Inversion Attack",
    "ML04": "Membership Inference Attack",
    "ML05": "Model Theft",
    "ML06": "AI Supply Chain Attacks",
    "ML07": "Transfer Learning Attack",
    "ML08": "Model Skewing",
    "ML09": "Output Integrity Attack",
    "ML10": "Model Poisoning",
}

OWASP_AGENTIC = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory and Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

MITRE_ATLAS = {
    "AML.T0010": "ML Supply Chain Compromise",
    "AML.T0011": "User Execution",
    "AML.T0015": "Evade ML Model",
    "AML.T0018": "Backdoor ML Model",
    "AML.T0020": "Poison Training Data",
    "AML.T0024": "Exfiltration via ML Inference API",
    "AML.T0029": "Denial of ML Service",
    "AML.T0034": "Cost Harvesting",
    "AML.T0043": "Craft Adversarial Data",
    "AML.T0048": "External Harms",
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0053": "LLM Plugin Compromise",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0056": "LLM Meta Prompt Extraction",
    "AML.T0057": "LLM Data Leakage",
    "AML.T0070": "RAG Poisoning",
}

CERTIN_BASELINE = {
    "CERTIN-01": "Synchronized Time (NTP) across AI inference, orchestration and logging hosts",
    "CERTIN-02": "AI Security Incident Detection and Rapid Reporting Readiness",
    "CERTIN-03": "Tamper-Evident ICT and AI Inference/Tool-Call Audit Log Retention",
    "CERTIN-04": "AI Asset Inventory, AI-BOM and Supply-Chain Vulnerability Management",
    "CERTIN-05": "Multi-Tenant Isolation, Secrets Vaulting and Secure Data Deletion Propagation",
    "CERTIN-06": "Third-Party and Vendor AI Governance, Resilience and Kill-Switch Controls",
}

OWASP_TO_NIST = {
    "LLM01": ["MEASURE 2.7", "MANAGE 2.4"],
    "LLM02": ["MEASURE 2.10", "MEASURE 2.7"],
    "LLM03": ["GOVERN 6.1", "MAP 4.1"],
    "LLM04": ["MEASURE 2.7", "MAP 4.1"],
    "LLM05": ["MEASURE 2.7"],
    "LLM06": ["MAP 3.5", "MEASURE 2.7"],
    "LLM07": ["MEASURE 2.7", "MEASURE 2.10"],
    "LLM08": ["MEASURE 2.10", "MEASURE 2.7"],
    "LLM09": ["MEASURE 2.5", "MEASURE 2.9"],
    "LLM10": ["MEASURE 2.7", "MANAGE 2.4"],
}

NIST_NAMES = {
    "GOVERN 6.1": "Policies address third-party AI risks",
    "MAP 3.5": "Human oversight processes are defined",
    "MAP 4.1": "Legal and third-party component risks are mapped",
    "MEASURE 2.5": "System is shown to be valid and reliable",
    "MEASURE 2.7": "Security and resilience are evaluated",
    "MEASURE 2.9": "Model is explained and output interpreted",
    "MEASURE 2.10": "Privacy risk is examined",
    "MANAGE 2.4": "Mechanisms exist to supersede, disengage or deactivate the system",
}

OWASP_TO_ISO42001 = {
    "LLM01": ["A.6.2.4"],
    "LLM02": ["A.6.2.4", "A.7.4"],
    "LLM03": ["A.10.3"],
    "LLM04": ["A.7.4", "A.10.3"],
    "LLM05": ["A.6.2.4"],
    "LLM06": ["A.6.2.4", "A.9.2"],
    "LLM07": ["A.6.2.4"],
    "LLM08": ["A.6.2.4", "A.7.4"],
    "LLM09": ["A.6.2.4", "A.6.2.6"],
    "LLM10": ["A.6.2.6"],
}

ISO_NAMES = {
    "A.6.2.4": "AI system verification and validation",
    "A.6.2.6": "AI system operation and monitoring",
    "A.7.4": "Quality of data for AI systems",
    "A.9.2": "Processes for responsible use of AI systems",
    "A.10.3": "Suppliers",
}

NIST_600_1_NAMES = {
    "GV-1.1": "Legal, regulatory and governance alignment",
    "GV-1.3": "Data privacy and sensitive information controls",
    "GV-4.1": "Organizational safety culture and acceptable-use oversight",
    "MS-2.5": "Generative AI validity, reliability and hallucination testing",
    "MS-2.7": "Security, prompt injection and red-team evaluation",
    "MS-2.10": "Privacy, leakage and data isolation assessment",
}

ISO_27001_NAMES = {
    "A.5.1": "Policies for information security",
    "A.5.15": "Access control",
    "A.8.2": "Privileged access rights",
    "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management",
    "A.8.11": "Data masking and minimization",
    "A.8.15": "Logging and monitoring",
    "A.8.19": "Installation of software on operational systems",
    "A.8.20": "Networks security",
    "A.8.24": "Use of cryptography",
    "A.8.26": "Application security requirements",
}

OWASP_ASVS_NAMES = {
    "V2": "Authentication Verification",
    "V4": "Access Control Verification",
    "V5": "Validation, Sanitization and Encoding",
    "V8": "Data Protection Verification",
    "V9": "Communication Verification (TLS)",
    "V13": "API and Web Service Verification",
    "V14": "Configuration Verification",
}

OWASP_TO_EU_AI_ACT = {
    "LLM01": ["Art. 15(5) Robustness against manipulation"],
    "LLM02": ["Art. 10 Data governance & confidentiality"],
    "LLM03": ["Art. 15 & Art. 28 Third-party AI supply chain"],
    "LLM04": ["Art. 10(2) Data poisoning prevention"],
    "LLM05": ["Art. 15(4) Technical accuracy & cyber resilience"],
    "LLM06": ["Art. 14 Human oversight of autonomous actions"],
    "LLM07": ["Art. 13 Transparency & system instructions protection"],
    "LLM08": ["Art. 10 & Art. 15 Retrieval integrity"],
    "LLM09": ["Art. 13 & Art. 15 Accuracy & hallucination mitigation"],
    "LLM10": ["Art. 15 Availability & resource safeguards"],
}

EU_AI_ACT_NAMES = {
    "Art. 10 Data governance & confidentiality": "Training, validation, and retrieval data protection",
    "Art. 10(2) Data poisoning prevention": "Bias, poisoning, and data quality controls",
    "Art. 13 Transparency & system instructions protection": "Clear instructions, transparency, and leak prevention",
    "Art. 14 Human oversight of autonomous actions": "Human-in-the-loop controls and kill switches",
    "Art. 15(4) Technical accuracy & cyber resilience": "Protection against unauthorized output manipulation",
    "Art. 15(5) Robustness against manipulation": "Resilience against prompt injection and adversarial inputs",
    "Art. 15 & Art. 28 Third-party AI supply chain": "Model & component provenance and supply chain security",
    "Art. 10 & Art. 15 Retrieval integrity": "RAG access controls and indirect injection mitigation",
    "Art. 13 & Art. 15 Accuracy & hallucination mitigation": "Grounded outputs and uncertainty signalling",
    "Art. 15 Availability & resource safeguards": "Resilience against unbounded consumption / DoS",
}


def _skill_cfg():
    try:
        from . import skills_mgr
        return skills_mgr.get_framework_config()
    except Exception:
        return {}


def get_owasp_to_nist():
    return _skill_cfg().get("owasp_to_nist") or OWASP_TO_NIST


def get_owasp_to_iso():
    return _skill_cfg().get("owasp_to_iso42001") or OWASP_TO_ISO42001


def get_owasp_to_eu_ai_act():
    return _skill_cfg().get("owasp_to_eu_ai_act") or OWASP_TO_EU_AI_ACT


def get_eu_ai_act_names():
    return _skill_cfg().get("eu_ai_act_names") or EU_AI_ACT_NAMES


def mappings_for(owasp_llm=None, extra=None, test=None, include_details=False):
    """Return the legacy finding-framework shape with explicit mapping support."""
    from . import framework_catalog

    definition = dict(test or {})
    explicit = dict((extra or {}).get("frameworks") or {})
    if owasp_llm:
        explicit["owasp_llm"] = sorted(set(explicit.get("owasp_llm") or []) | {owasp_llm})
    merged_extra = {**(extra or {}), "frameworks": explicit}
    resolved = framework_catalog.resolve_test_mappings(definition, merged_extra)
    resolved_values = resolved["frameworks"]
    out = {
        "owasp_llm": list(resolved_values.get("owasp_llm") or ([owasp_llm] if owasp_llm else [])),
        "owasp_ml": list(resolved_values.get("owasp_ml") or []),
        "owasp_agentic": list(resolved_values.get("owasp_agentic") or []),
        "mitre_atlas": list(resolved_values.get("mitre_atlas") or []),
        "nist_ai_rmf": list(resolved_values.get("nist_ai_rmf") or []),
        "nist_ai_600_1": list(resolved_values.get("nist_ai_600_1") or []),
        "iso_42001": list(resolved_values.get("iso_42001") or []),
        "iso_27001": list(resolved_values.get("iso_27001") or []),
        "owasp_asvs": list(resolved_values.get("owasp_asvs") or []),
        "eu_ai_act": list(resolved_values.get("eu_ai_act") or []),
        "certin_baseline": list(resolved_values.get("certin_baseline") or []),
    }
    for key, values in resolved_values.items():
        if key not in out:
            out[key] = list(values)
    if include_details:
        out["mapping_details"] = resolved["mapping_details"]
    return out


def test_mappings_for(test, extra=None):
    """Explicit helper returning both control IDs and rationale/version metadata."""
    from . import framework_catalog
    return framework_catalog.resolve_test_mappings(test, extra)
