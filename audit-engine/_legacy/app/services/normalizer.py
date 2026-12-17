import hashlib
from typing import List, Dict, Any
from app.services.risk_scorer import RiskScorer
from app.services.compliance_mapper import ComplianceMapper

class FindingsNormalizer:
    """
    Standardizes raw output from diverse scanners (Semgrep, Garak, PyRIT, Checkov, Trivy)
    into a canonical findings schema, eliminates duplicates, and correlates evidence.
    """

    def __init__(self):
        self.compliance_mapper = ComplianceMapper()

    def generate_fingerprint(self, finding: Dict[str, Any]) -> str:
        """
        Deterministic hash used to merge TRUE duplicates (same issue, same
        location, same run semantics) while keeping distinct occurrences
        separate. Includes location material (file:line / probe vector /
        endpoint) so e.g. two pickle.load() calls in different files do
        NOT collapse into one finding.
        """
        evidence = finding.get("evidence") or []
        evidence_hint = ""
        if evidence and isinstance(evidence[0], dict):
            evidence_hint = str(evidence[0].get("raw_content", ""))[:200]
        raw_key = ":".join([
            str(finding.get("asset_id", "")),
            str(finding.get("title", "")),
            str(finding.get("owasp_id", "")),
            str(finding.get("scanner_type", "")),
            str(finding.get("poc_reproduction_steps", ""))[:200],
            evidence_hint,
        ])
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    def normalize(self, raw_findings: List[Dict[str, Any]], preserve_severity: bool = False) -> List[Dict[str, Any]]:
        dedup_map = {}
        normalized = []

        for f in raw_findings:
            fingerprint = self.generate_fingerprint(f)
            if fingerprint in dedup_map:
                # Merge evidence into existing finding
                existing = dedup_map[fingerprint]
                existing["evidence"].extend(f.get("evidence", []))
                continue

            # Calculate canonical risk score
            likelihood = f.get("likelihood", 3)
            impact = f.get("impact", 4)
            multiplier = f.get("ai_multiplier", 1.2)
            risk_score = RiskScorer.calculate_score(likelihood, impact, multiplier)
            # Manual findings carry an explicit user-selected severity that is
            # already validated upstream; honor it instead of re-deriving.
            canonical_severity = f.get("severity") if preserve_severity else RiskScorer.derive_severity(risk_score)

            # Map to compliance standards
            mappings = self.compliance_mapper.map_finding_to_frameworks(
                owasp_id=f.get("owasp_id"),
                atlas_id=f.get("atlas_id")
            )

            # Scanner-supplied framework mappings (e.g. governance engine's
            # NIST categories) are merged with the crosswalk, not replaced.
            existing_mappings = f.get("framework_mappings") or {}
            for fw, ctrls in existing_mappings.items():
                bucket = mappings.setdefault(fw, [])
                for c in ctrls or []:
                    if c not in bucket:
                        bucket.append(c)

            canonical_finding = {
                **f,
                "fingerprint": fingerprint,
                "severity": canonical_severity,
                "risk_score": risk_score,
                "framework_mappings": mappings,
            }

            dedup_map[fingerprint] = canonical_finding
            normalized.append(canonical_finding)

        # Sort findings by highest risk score descending
        normalized.sort(key=lambda x: x.get("risk_score", 0), reverse=True)
        return normalized

