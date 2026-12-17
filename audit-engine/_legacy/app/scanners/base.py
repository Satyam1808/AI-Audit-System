from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import uuid


class BaseScanner(ABC):
    """
    Abstract base class for all sandboxed audit scanner workers.
    """

    def __init__(self, name: str, category: str):
        self.name = name
        self.category = category

    @abstractmethod
    async def scan(self, asset: Dict[str, Any], config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Executes the scan against the target asset and returns a list of raw findings.
        """
        pass


def build_finding(
    asset: Dict[str, Any],
    title: str,
    likelihood: int,
    impact: int,
    multiplier: float,
    owasp_id: Optional[str],
    atlas_id: Optional[str],
    description: str,
    impact_analysis: str,
    poc_steps: str,
    remediation: str,
    evidence_raw: str,
    scanner_type: str,
    default_asset_name: str = "AI System",
    default_severity: str = "High",
    evidence_type: str = "config_line",
    framework_mappings: Optional[Dict[str, List[str]]] = None,
    status: str = "Open",
    severity_hint: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Shared finding builder for all scanners. Produces a canonical raw finding
    dict consumed by the FindingsNormalizer.

    Previously duplicated as ``_mk`` / ``_mk_finding`` across
    sast_scanner, supply_chain, infra_scanner and governance_scanner.
    """
    finding: Dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "title": title,
        "severity": severity_hint or default_severity,
        "likelihood": likelihood,
        "impact": impact,
        "ai_multiplier": multiplier,
        "scanner_type": scanner_type,
        "asset_id": asset.get("id", str(uuid.uuid4())),
        "asset_name": asset.get("name", default_asset_name),
        "owasp_id": owasp_id,
        "atlas_id": atlas_id,
        "description": description,
        "impact_analysis": impact_analysis,
        "poc_reproduction_steps": poc_steps,
        "remediation_guidance": remediation,
        "status": status,
        "evidence": [
            {
                "id": str(uuid.uuid4()),
                "type": evidence_type,
                "description": title,
                "raw_content": evidence_raw[:4000],
                "captured_at": datetime.now(timezone.utc).isoformat(),
            }
        ],
    }
    if framework_mappings:
        finding["framework_mappings"] = framework_mappings
    return finding

