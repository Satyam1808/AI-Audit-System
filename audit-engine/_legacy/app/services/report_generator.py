import json
from datetime import datetime, timezone
from typing import Dict, List, Any

class AuditReportGenerator:
    """
    Generates professional AI System Audit reports:
    - Executive Summary with risk heatmap & maturity score
    - Detailed Technical Vulnerabilities with PoC reproduction steps
    - Compliance Gap Matrix (NIST AI RMF, OWASP LLM 2025, MITRE ATLAS)
    - 30 / 60 / 90 Day Prioritized Remediation Roadmap
    """

    @staticmethod
    def generate_executive_summary_markdown(
        engagement: Dict[str, Any],
        findings: List[Dict[str, Any]],
        compliance_summary: Dict[str, Any]
    ) -> str:
        total_findings = len(findings)
        critical_count = len([f for f in findings if f.get("severity") == "Critical"])
        high_count = len([f for f in findings if f.get("severity") == "High"])
        medium_count = len([f for f in findings if f.get("severity") == "Medium"])
        low_count = len([f for f in findings if f.get("severity") == "Low"])

        overall_posture = "CRITICAL RISK" if critical_count > 0 else "ELEVATED RISK" if high_count > 0 else "MODERATE"

        md = f"""# 🛡️ AI Systems Audit — Executive Summary Report

**Client Organization:** {engagement.get('client_name', 'Client Organization')}  
**Engagement Type:** {engagement.get('engagement_type', 'Full Scope AI Security Audit')}  
**Audit Date:** {datetime.now(timezone.utc).strftime('%B %d, %Y')}  
**Overall Risk Posture:** **{overall_posture}**  

---

## 1. Executive Overview & Risk Heatmap

During this comprehensive audit, our automated scanner workers and red-team modules evaluated the client's deployed AI models, inference endpoints, RAG pipelines, data stores, and MLOps infrastructure.

### Findings Breakdown by Severity

| Severity Level | Count | Assessment |
|:---|:---:|:---|
| 🔴 **Critical** | **{critical_count}** | Immediate threat to data integrity, RCE, or full system override |
| 🟠 **High** | **{high_count}** | Significant prompt injection, sensitive data leakage, or missing guardrails |
| 🟡 **Medium** | **{medium_count}** | Hardening gaps, system prompt disclosure, or unvalidated RAG sources |
| 🔵 **Low / Info** | **{low_count}** | Best practice recommendations & minor documentation omissions |
| **Total Findings** | **{total_findings}** | |

---

## 2. Security Framework Gap Summary

- **NIST AI RMF 1.0**: Score: **{compliance_summary.get('nist_ai_rmf', {}).get('score_percentage', 0)}%** ({compliance_summary.get('nist_ai_rmf', {}).get('status', 'Under Review')})
- **ISO/IEC 42001:2023**: Score: **{compliance_summary.get('iso_42001', {}).get('score_percentage', 0)}%** ({compliance_summary.get('iso_42001', {}).get('status', 'Under Review')})
- **MITRE ATLAS**: Score: **{compliance_summary.get('mitre_atlas', {}).get('score_percentage', 0)}%** ({compliance_summary.get('mitre_atlas', {}).get('status', 'Techniques Triggered')})
- **OWASP LLM Top 10 (2025)**: Score: **{compliance_summary.get('owasp_llm_top10', {}).get('score_percentage', 0)}%** ({compliance_summary.get('owasp_llm_top10', {}).get('status', 'Vulnerabilities Found')})
- **EU AI Act Readiness**: **{compliance_summary.get('eu_ai_act', {}).get('readiness', 'Not Evaluated')}**

---

## 3. Top Critical & High Risk Findings

"""
        for i, f in enumerate([x for x in findings if x.get("severity") in ["Critical", "High"]][:5], 1):
            md += f"""### {i}. [{f.get('severity')}] {f.get('title')}
- **Asset Affected:** `{f.get('asset_name')}`
- **Standard Mapping:** OWASP `{f.get('owasp_id', 'N/A')}` | MITRE `{f.get('atlas_id', 'N/A')}`
- **Risk Score:** `{f.get('risk_score')}` / 25.0
- **Summary:** {f.get('description')}
- **Immediate Recommendation:** {f.get('remediation_guidance')}

"""

        md += """
---

## 4. Prioritized 30 / 60 / 90 Day Remediation Roadmap

### 🚨 Days 1 – 30 (Immediate Hardening)
1. Neutralize critical direct prompt injection and output execution vulnerabilities.
2. Ensure all PyTorch / Pickle model weights are scanned and converted to safe SafeTensors format.
3. Terminate public or unauthenticated exposure on model inference endpoints (vLLM, Ollama, Triton).

### ⚠️ Days 31 – 60 (Systemic Defenses & Guardrails)
1. Deploy dual-LLM or input-output runtime guardrails (e.g., NeMo Guardrails, Llama Guard).
2. Enforce strict namespace tenant isolation in vector databases (Pinecone, Qdrant, Chroma).
3. Implement token quotas and hard timeouts to prevent unbounded resource consumption (LLM10).

### 📋 Days 61 – 90 (Governance & Continuous Assurance)
1. Complete formal AI Bill of Materials (AI-BOM) for all production models and fine-tuning datasets.
2. Align risk management policies to NIST AI RMF 1.0 and track adversary techniques via MITRE ATLAS.
3. Schedule automated continuous red-team regression runs (Garak / PyRIT / Promptfoo suites).
"""
        return md

    @staticmethod
    def generate_technical_report_markdown(engagement: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
        md = f"""# 🛡️ AI Systems Audit — Technical Assessment Report

**Engagement Target:** {engagement.get('client_name')}  
**Generated On:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}  
**Total Vulnerabilities Identified:** {len(findings)}  

---

## Detailed Vulnerability Catalog

"""
        for idx, f in enumerate(findings, 1):
            md += f"""### Finding {idx}: {f.get('title')}
- **Severity:** `{f.get('severity')}` (Risk Score: `{f.get('risk_score')}`)
- **Scanner Source:** `{f.get('scanner_type')}`
- **Target Asset:** `{f.get('asset_name')}`
- **OWASP LLM 2025 ID:** `{f.get('owasp_id', 'N/A')}`
- **MITRE ATLAS ID:** `{f.get('atlas_id', 'N/A')}`

#### Description
{f.get('description')}

#### Impact Analysis
{f.get('impact_analysis')}

#### Proof of Concept / Reproduction Steps
```
{f.get('poc_reproduction_steps')}
```

#### Remediation Guidance
{f.get('remediation_guidance')}

---
"""
        return md

