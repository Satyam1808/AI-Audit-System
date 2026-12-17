from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime

class EvidenceItem(BaseModel):
    id: str
    type: str # prompt_response, code_snippet, http_request, screenshot_hash, config_line
    description: str
    raw_content: str
    hash_sha256: Optional[str] = None
    captured_at: datetime = Field(default_factory=datetime.utcnow)

class FindingCreate(BaseModel):
    title: str
    severity: str # Critical, High, Medium, Low, Info
    likelihood: int = Field(ge=1, le=5, default=3)
    impact: int = Field(ge=1, le=5, default=4)
    ai_multiplier: float = Field(default=1.2)
    scanner_type: str # llm_redteam, sast, supply_chain, infra, governance
    asset_id: str
    asset_name: str
    owasp_id: Optional[str] = None # e.g. LLM01, LLM02
    atlas_id: Optional[str] = None # e.g. AML.T0051
    cve_id: Optional[str] = None
    description: str
    impact_analysis: str
    poc_reproduction_steps: str
    remediation_guidance: str
    status: str = "Open" # Open, Under Review, Remediated, Accepted
    evidence: List[EvidenceItem] = Field(default_factory=list)

class Finding(FindingCreate):
    id: str
    engagement_id: str
    risk_score: float = 0.0 # Likelihood * Impact * Multiplier
    framework_mappings: Dict[str, List[str]] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime

