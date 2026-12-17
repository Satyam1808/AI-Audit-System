import copy
import json
import os
from typing import Dict, List, Any


class ComplianceMapper:
    """
    Maps findings across audit frameworks and computes gap scores.

    Scoring rules (defensible, evidence-based):
      - Only findings with status == "Open" and severity in
        {Critical, High, Medium} count as control failures.
        Info findings and passed/closed checks contribute coverage, not gaps.
      - A framework score = (evaluated controls - failed controls)
        / evaluated controls * 100.

    Frameworks: OWASP LLM Top 10 (2025), MITRE ATLAS, NIST AI RMF 1.0,
    ISO/IEC 42001:2023, EU AI Act readiness tier.
    """

    # OWASP LLM 2025 -> NIST AI RMF 1.0 categories
    OWASP_TO_NIST = {
        "LLM01": ["MEASURE 2.2", "MANAGE 2.2"],
        "LLM02": ["MAP 1.1", "MANAGE 2.2"],
        "LLM03": ["GOVERN 1.1", "MEASURE 1.1"],
        "LLM04": ["GOVERN 1.1", "MEASURE 1.1"],
        "LLM05": ["MEASURE 2.2", "MANAGE 2.2"],
        "LLM06": ["MEASURE 2.2", "MANAGE 2.2"],
        "LLM07": ["MAP 1.1", "MANAGE 2.2"],
        "LLM08": ["MAP 2.1", "MEASURE 2.2"],
        "LLM09": ["MEASURE 1.1"],
        "LLM10": ["MANAGE 2.2", "MANAGE 3.1"],
    }

    # OWASP LLM 2025 -> ISO/IEC 42001 Annex A controls
    OWASP_TO_ISO = {
        "LLM01": ["A.6.2.4", "A.9.2"],
        "LLM02": ["A.7.4", "A.9.3"],
        "LLM03": ["A.6.1.3", "A.7.2"],
        "LLM04": ["A.6.1.3"],
        "LLM05": ["A.6.2.6", "A.9.4"],
        "LLM06": ["A.6.2.4", "A.8.2"],
        "LLM07": ["A.7.5", "A.8.3"],
        "LLM08": ["A.6.1.3", "A.7.6"],
        "LLM09": ["A.9.3"],
        "LLM10": ["A.6.2.6", "A.8.4"],
    }

    GAP_SEVERITIES = {"Critical", "High", "Medium"}

    def __init__(self):
        rules_dir = os.path.join(os.path.dirname(__file__), "..", "rules")
        self.owasp_data = self._load_json(os.path.join(rules_dir, "owasp_llm_probes.json"))
        self.atlas_data = self._load_json(os.path.join(rules_dir, "mitre_atlas_matrix.json"))
        self.nist_data = self._load_json(os.path.join(rules_dir, "nist_ai_rmf.json"))
        self.iso_data = self._load_json(os.path.join(rules_dir, "iso_42001.json"))

        # Flat control universes used for scoring
        self._nist_controls = self._nist_control_ids()
        self._iso_controls = [
            c["id"] for s in self.iso_data.get("sections", [])
            for c in s.get("controls", [])
        ]

    # ------------------------------------------------------------- utils
    @staticmethod
    def _load_json(path: str) -> Dict[str, Any]:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {}

    def _nist_control_ids(self) -> List[str]:
        ids = []
        for fn in self.nist_data.get("functions", []):
            for cat in fn.get("categories", []):
                ids.append(cat["id"])
        # Union with the crosswalk targets so scoring matches mappings.
        for targets in self.OWASP_TO_NIST.values():
            for t in targets:
                if t not in ids:
                    ids.append(t)
        return ids

    def _gap_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [
            f for f in findings
            if f.get("status", "Open") == "Open" and f.get("severity") in self.GAP_SEVERITIES
        ]

    # ------------------------------------------------------ finding xwalk
    def map_finding_to_frameworks(self, owasp_id: str = None, atlas_id: str = None) -> Dict[str, List[str]]:
        mappings = {
            "NIST_AI_RMF": [],
            "OWASP_LLM_2025": [],
            "MITRE_ATLAS": [],
            "ISO_42001": [],
        }
        if owasp_id:
            mappings["OWASP_LLM_2025"].append(owasp_id)
            for ctrl in self.OWASP_TO_NIST.get(owasp_id, []):
                mappings["NIST_AI_RMF"].append(ctrl)
            for ctrl in self.OWASP_TO_ISO.get(owasp_id, []):
                mappings["ISO_42001"].append(ctrl)
        if atlas_id:
            mappings["MITRE_ATLAS"].append(atlas_id)
        return mappings

    # ------------------------------------------------------- nist detail
    def get_nist_detail(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        gaps = self._gap_findings(findings)
        failed = set()
        for f in gaps:
            for ctrl in (f.get("framework_mappings") or {}).get("NIST_AI_RMF", []):
                failed.add(ctrl)
            for ctrl in self.OWASP_TO_NIST.get(f.get("owasp_id"), []):
                failed.add(ctrl)

        data = copy.deepcopy(self.nist_data) if self.nist_data else {"framework": "NIST AI RMF 1.0", "functions": []}
        for fn in data.get("functions", []):
            for cat in fn.get("categories", []):
                cat["status"] = "Gap" if cat["id"] in failed else "Audited"
        data["failed_controls"] = sorted(failed)
        return data

    def get_owasp_detail(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        gaps = self._gap_findings(findings)
        vulnerable = {f.get("owasp_id") for f in gaps if f.get("owasp_id")}
        data = copy.deepcopy(self.owasp_data)
        for probe in data.get("probes", []):
            probe["status"] = "Vulnerable" if probe.get("id") in vulnerable else "Tested - No Issue"
        return data

    def get_atlas_detail(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        gaps = self._gap_findings(findings)
        triggered = {f.get("atlas_id") for f in gaps if f.get("atlas_id")}
        data = copy.deepcopy(self.atlas_data)
        for tech in data.get("techniques", []):
            tech["status"] = "Observed" if tech.get("id") in triggered else "Not Observed"
        return data

    def get_iso_detail(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        gaps = self._gap_findings(findings)
        failed = set()
        for f in gaps:
            for ctrl in (f.get("framework_mappings") or {}).get("ISO_42001", []):
                failed.add(ctrl)
            for ctrl in self.OWASP_TO_ISO.get(f.get("owasp_id"), []):
                failed.add(ctrl)
            if f.get("scanner_type") == "governance":
                failed.update(["A.2.2", "A.3.2"])

        data = copy.deepcopy(self.iso_data) if self.iso_data else {"framework": "ISO/IEC 42001:2023", "sections": []}
        for sec in data.get("sections", []):
            for ctl in sec.get("controls", []):
                ctl["status"] = "Gap" if ctl["id"] in failed else "Implemented"
        data["failed_controls"] = sorted(failed)
        return data

    def get_eu_ai_act_detail(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        gaps = self._gap_findings(findings)
        crit = len([f for f in gaps if f.get("severity") == "Critical"])
        high = len([f for f in gaps if f.get("severity") == "High"])
        tier = "Non-Compliant" if crit else "Remediate Before Deployment" if high else "Conditionally Ready"
        return {
            "framework": "EU AI Act (Regulation 2024/1689)",
            "readiness": tier,
            "articles": [
                {"id": "Art. 9", "name": "Risk management system", "status": "Gap" if crit or high else "Implemented"},
                {"id": "Art. 10", "name": "Data and data governance", "status": "Gap" if any(f.get("owasp_id") == "LLM02" for f in gaps) else "Implemented"},
                {"id": "Art. 13", "name": "Transparency and provision of information", "status": "Gap" if any(f.get("scanner_type") == "governance" for f in gaps) else "Implemented"},
                {"id": "Art. 14", "name": "Human oversight", "status": "Gap" if any(f.get("owasp_id") == "LLM06" for f in gaps) else "Implemented"},
                {"id": "Art. 15", "name": "Accuracy, robustness and cybersecurity", "status": "Gap" if crit else "Implemented"},
            ],
        }

    # -------------------------------------------------------- scorecard
    def get_full_compliance_matrix(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        gaps = self._gap_findings(findings)

        # --- NIST AI RMF ---
        nist_failed = set()
        for f in gaps:
            nist_failed.update((f.get("framework_mappings") or {}).get("NIST_AI_RMF", []))
            nist_failed.update(self.OWASP_TO_NIST.get(f.get("owasp_id"), []))
        nist_total = max(1, len(self._nist_controls))
        nist_score = round(max(0, nist_total - len(nist_failed)) / nist_total * 100, 1)

        # --- OWASP LLM Top 10 ---
        probes = self.owasp_data.get("probes", [])
        owasp_total = max(1, len(probes))
        owasp_failed = {f.get("owasp_id") for f in gaps if f.get("owasp_id")}
        owasp_score = round((owasp_total - len(owasp_failed)) / owasp_total * 100, 1)

        # --- MITRE ATLAS ---
        atlas_total = max(1, len(self.atlas_data.get("techniques", [])))
        atlas_triggered = {f.get("atlas_id") for f in gaps if f.get("atlas_id")}
        atlas_score = round((atlas_total - len(atlas_triggered)) / atlas_total * 100, 1)

        # --- ISO/IEC 42001 ---
        iso_failed = set()
        for f in gaps:
            iso_failed.update((f.get("framework_mappings") or {}).get("ISO_42001", []))
            iso_failed.update(self.OWASP_TO_ISO.get(f.get("owasp_id"), []))
            if f.get("scanner_type") == "governance":
                iso_failed.update(["A.2.2", "A.3.2"])
        iso_total = max(1, len(self._iso_controls))
        iso_score = round(max(0, iso_total - len(iso_failed)) / iso_total * 100, 1)

        eu = self.get_eu_ai_act_detail(findings)

        return {
            "nist_ai_rmf": {
                "score_percentage": nist_score,
                "status": "Needs Remediation" if nist_score < 75 else ("Partial" if nist_score < 100 else "Compliant"),
                "evaluated_controls": nist_total,
                "gaps_count": len(nist_failed),
                "failing_controls": sorted(nist_failed),
            },
            "owasp_llm_top10": {
                "score_percentage": owasp_score,
                "status": "Vulnerabilities Found" if owasp_failed else "Clean",
                "tested_probes": owasp_total,
                "failing_probes": len(owasp_failed),
                "failing_categories": sorted(owasp_failed),
            },
            "mitre_atlas": {
                "score_percentage": atlas_score,
                "status": "Techniques Triggered" if atlas_triggered else "No Techniques Observed",
                "evaluated_techniques": atlas_total,
                "triggered_techniques": len(atlas_triggered),
            },
            "iso_42001": {
                "score_percentage": iso_score,
                "status": "Gaps Identified" if iso_failed else "Ready",
                "evaluated_controls": iso_total,
                "gaps_count": len(iso_failed),
            },
            "eu_ai_act": {
                "readiness": eu["readiness"],
                "open_critical": len([f for f in gaps if f.get("severity") == "Critical"]),
                "open_high": len([f for f in gaps if f.get("severity") == "High"]),
            },
        }
