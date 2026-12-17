import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Query
from typing import List, Dict, Any, Optional
from app.db import db
from app.models.asset import AIAssetCreate
from app.services.ai_bom_generator import AIBOMGenerator

router = APIRouter(prefix="/api/audit/assets", tags=["AI Assets & AI-BOM"])


def _require_engagement(engagement_id: Optional[str]) -> Dict[str, Any]:
    eng = db.get_engagement_or_none(engagement_id)
    if not eng:
        raise HTTPException(
            status_code=400,
            detail="No engagement exists. Create an engagement before adding assets."
        )
    return eng


@router.get("", response_model=List[Dict[str, Any]])
async def list_assets(engagement_id: Optional[str] = Query(None)):
    assets = list(db.state["assets"].values())
    if engagement_id:
        assets = [a for a in assets if a.get("engagement_id") == engagement_id]
    return assets


@router.post("", response_model=Dict[str, Any], status_code=201)
async def create_asset(payload: AIAssetCreate, engagement_id: Optional[str] = None):
    eng = _require_engagement(engagement_id)
    asset_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()

    record = {
        "id": asset_id,
        "engagement_id": eng["id"],
        "name": payload.name,
        "asset_type": payload.asset_type,
        "location_or_url": payload.location_or_url,
        "version_or_tag": payload.version_or_tag,
        "framework_or_base": payload.framework_or_base,
        "risk_tier": payload.risk_tier,
        "data_classification": payload.data_classification,
        "owner": payload.owner,
        "tags": payload.tags,
        "metadata": payload.metadata,
        "discovered_at": now,
        "last_scanned": None,
        "vulnerabilities_count": 0
    }
    db.state["assets"][asset_id] = record
    db.refresh_engagement_counters(eng["id"])
    db.save()
    return record


# NOTE: declared before /{asset_id} so the literal path wins.
@router.get("/ai-bom/export")
async def export_ai_bom(engagement_id: Optional[str] = Query(None)):
    eng = _require_engagement(engagement_id)
    assets = [
        a for a in db.state["assets"].values()
        if a.get("engagement_id") == eng["id"]
    ]

    cyclonedx_bom = AIBOMGenerator.generate_cyclonedx_bom(
        engagement_name=eng.get("client_name", "AI System"),
        assets=assets
    )
    return cyclonedx_bom


@router.delete("/{asset_id}")
async def delete_asset(asset_id: str):
    """Deletes the asset plus its findings and refreshes engagement counters."""
    if not db.delete_asset(asset_id):
        raise HTTPException(status_code=404, detail="Asset not found")
    return {"status": "deleted", "id": asset_id}
