from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime

class AIAssetCreate(BaseModel):
    name: str
    asset_type: str = "llm_app" # llm_app, model_file, vector_db, inference_api, data_pipeline, agent
    location_or_url: str
    version_or_tag: str = "v1.0"
    framework_or_base: str = "PyTorch / Transformers"
    risk_tier: str = "High" # Critical, High, Medium, Low
    data_classification: str = "Confidential / PII"
    owner: str = "MLOps Team"
    tags: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)

class AIAsset(AIAssetCreate):
    id: str
    engagement_id: str
    discovered_at: datetime
    last_scanned: Optional[datetime] = None
    vulnerabilities_count: int = 0
    ai_bom: Optional[Dict[str, Any]] = None

