from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime, date

class RulesOfEngagement(BaseModel):
    allowed_targets: List[str] = Field(default_factory=list)
    excluded_targets: List[str] = Field(default_factory=list)
    time_windows: str = "24x7 or authorized testing windows"
    max_requests_per_second: int = 10
    allow_active_jailbreaks: bool = True
    allow_dos_testing: bool = False
    emergency_contact_email: str = "security-contact@client.com"
    emergency_kill_switch_enabled: bool = True

class EngagementCreate(BaseModel):
    client_name: str
    engagement_type: str = "Full-Scope AI Security & Governance Audit"
    status: str = "In Progress"
    start_date: Optional[date] = None
    target_environment: str = "Staging / Pre-Production"
    rules_of_engagement: Optional[RulesOfEngagement] = None
    notes: Optional[str] = ""

class EngagementUpdate(BaseModel):
    """Partial update - every field optional, only provided fields change."""
    client_name: Optional[str] = None
    engagement_type: Optional[str] = None
    status: Optional[str] = None
    start_date: Optional[date] = None
    target_environment: Optional[str] = None
    rules_of_engagement: Optional[RulesOfEngagement] = None
    notes: Optional[str] = None

class Engagement(EngagementCreate):
    id: str
    created_at: datetime
    updated_at: datetime
    total_assets: int = 0
    total_findings: int = 0
    risk_score: float = 0.0

