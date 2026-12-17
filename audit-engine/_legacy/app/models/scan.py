from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime

class ScanJobCreate(BaseModel):
    # Optional: when omitted the engine scans the default (first) engagement's assets.
    engagement_id: Optional[str] = None
    scanner_type: str # all, llm_redteam, sast, supply_chain, infra, governance
    target_asset_ids: List[str] = Field(default_factory=list)
    llm_provider_id: Optional[str] = None # Connects to configured LLM Provider from the Node backend
    custom_probes: List[str] = Field(default_factory=list)
    depth: str = "Standard" # Quick, Standard, Comprehensive
    source_path: Optional[str] = None # Optional local path override for filesystem scanners

class ScanJob(ScanJobCreate):
    id: str
    status: str = "Queued" # Queued, Running, Completed, Failed
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    findings_count: int = 0
    logs: List[str] = Field(default_factory=list)
    results_summary: Dict[str, Any] = Field(default_factory=dict)
