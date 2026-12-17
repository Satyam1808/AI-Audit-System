from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any

class ComplianceGap(BaseModel):
    framework: str # NIST AI RMF, OWASP LLM 2025, MITRE ATLAS
    control_id: str
    control_title: str
    status: str # Compliant, Partial, Non-Compliant, Not Applicable
    gap_description: str
    compensating_controls: Optional[str] = None
    associated_finding_ids: List[str] = Field(default_factory=list)
    remediation_priority: str = "High" # Critical, High, Medium, Low

