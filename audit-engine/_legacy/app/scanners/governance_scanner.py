"""
AI Governance & Policy Review Engine (NIST AI RMF mapping, live checks).

Checks governance documentation inside the target repository/path:
  - Model cards / datasheets (model_card.md, README model documentation)
  - AI acceptable use / risk policy documents
  - Incident response playbooks
  - Risk register artifacts

Findings are evidence-based: the engine reports only documents actually
missing from the scanned tree, and maps each gap to NIST AI RMF functions
(GOVERN / MAP / MEASURE / MANAGE).
"""

import os
from typing import Any, Dict, List, Tuple

from app.scanners.base import BaseScanner, build_finding

DOC_SIGNATURES: List[Tuple[str, Tuple[str, ...], str, str]] = [
    ("Model Card", ("model_card.md", "modelcard.md", "model-card.md", "model_card.yaml"),
     "MAP 1.1", "No standardized model card documenting architecture, evaluation bounds, and intended/prohibited use."),
    ("Dataset Datasheet", ("datasheet.md", "dataset_datasheet.md", "datasheet.yaml"),
     "MAP 1.1", "No datasheet for training/fine-tuning data (provenance, consent, known biases)."),
    ("AI Acceptable Use Policy", ("ai_policy.md", "acceptable_use.md", "ai-usage-policy.md", "AI_POLICY.md"),
     "GOVERN 1.1", "No formal AI acceptable-use policy governing model and data handling."),
    ("AI Risk Register", ("risk_register.md", "risk-register.yaml", "ai_risks.md"),
     "MANAGE 1.1", "No maintained AI risk register linking identified risks to owners and mitigations."),
    ("Incident Response Playbook", ("incident_response.md", "incident-playbook.md", "ai_incident_response.md"),
     "MANAGE 3.1", "No AI-specific incident response playbook (kill switch, rollback, disclosure duty)."),
]

IGNORED_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".cache", ".idea", ".vscode"}


def _mk(asset: Dict[str, Any], title: str, likelihood: int, impact: int, multiplier: float, owasp_id: str, atlas_id: str, description: str, impact_analysis: str, poc_steps: str, remediation: str, evidence_raw: str, severity_hint: str = None) -> Dict[str, Any]:
    return build_finding(
        asset, title, likelihood, impact, multiplier, owasp_id, atlas_id,
        description, impact_analysis, poc_steps, remediation, evidence_raw,
        scanner_type="governance",
        default_asset_name="AI Governance Policies",
        default_severity="Medium",
        evidence_type="config_line",
        framework_mappings={"NIST_AI_RMF": []},
        severity_hint=severity_hint,
    )


class GovernanceScanner(BaseScanner):
    """Audits governance artifacts against NIST AI RMF categories."""

    def __init__(self):
        super().__init__(name="AI Governance & Policy Auditor (live doc checks)", category="governance")

    async def scan(self, asset: Dict[str, Any], config: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        target_name = asset.get("name", "AI Governance Policies")
        root = (config.get("source_path") or asset.get("location_or_url") or "").replace("file://", "").strip()

        if not root or not os.path.isdir(root):
            # Coverage note (scores as Info) - not a vulnerability.
            findings.append(_mk(
                asset,
                title="Governance: Documentation Repository Not Provided",
                likelihood=1, impact=1, multiplier=0.8,
                owasp_id="LLM09", atlas_id=None,
                description=(
                    f"Governance review for '{target_name}' needs a documentation path "
                    "(repository root containing model cards, policies, risk registers). "
                    f"Resolved path '{root or 'none'}' is not a readable directory."
                ),
                impact_analysis="Unknown governance posture - accountability, traceability and oversight cannot be assessed (NIST GOVERN / MAP).",
                poc_steps="N/A - configuration gap.",
                remediation="Attach the governance/repository path to the asset and re-run the review.",
                evidence_raw=f"resolved path: {root or '(empty)'}",
            ))
            return findings

        # Inventory all files once
        present_files = set()
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS and not d.startswith(".")]
            for fn in filenames:
                present_files.add(fn.lower())

        missing: List[str] = []
        found: List[str] = []
        for doc_type, sig_names, nist_ctrl, gap_text in DOC_SIGNATURES:
            matched = [n for n in sig_names if n.lower() in present_files]
            if matched:
                found.append(f"{doc_type} ({matched[0]})")
                continue
            missing.append(doc_type)
            f = _mk(
                asset,
                title=f"Governance: Missing {doc_type}",
                likelihood=4, impact=3, multiplier=1.0,
                owasp_id="LLM09", atlas_id=None,
                description=f"{gap_text} Repository scanned: {root}.",
                impact_analysis=f"Maps to NIST AI RMF {nist_ctrl}. Undermines accountability and audit traceability for '{target_name}'.",
                poc_steps=f"Searched for {sig_names} under {root} - not found.",
                remediation=f"Author and maintain a {doc_type} artifact; track it in the AI-BOM inventory.",
                evidence_raw=f"missing: {sig_names}; scanned files: {len(present_files)}",
            )
            f["framework_mappings"]["NIST_AI_RMF"].append(nist_ctrl)
            findings.append(f)

        if not missing:
            findings.append(_mk(
                asset,
                title="Governance: All Required Artifacts Present",
                likelihood=1, impact=1, multiplier=0.8,
                owasp_id="LLM09", atlas_id=None,
                description=(
                    f"All {len(DOC_SIGNATURES)} governance artifacts were located in '{root}': " + ", ".join(found)
                ),
                impact_analysis="Positive governance signal across NIST AI RMF GOVERN/MAP/MANAGE documentation controls.",
                poc_steps="N/A",
                remediation="Keep artifacts current with each model release.",
                evidence_raw="found: " + ", ".join(found),
                severity_hint="Info",
            ))
            findings[-1]["status"] = "Closed"

        return findings
