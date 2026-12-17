import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException
from typing import List, Dict, Any
from app.db import db
from app.models.engagement import EngagementCreate, EngagementUpdate

router = APIRouter(prefix="/api/audit/engagements", tags=["Engagements"])

UPDATABLE_FIELDS = {
    "client_name", "engagement_type", "status", "start_date",
    "target_environment", "rules_of_engagement", "notes",
}


@router.get("", response_model=List[Dict[str, Any]])
async def list_engagements():
    return list(db.state["engagements"].values())


@router.get("/{engagement_id}")
async def get_engagement(engagement_id: str):
    eng = db.state["engagements"].get(engagement_id)
    if not eng:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return eng


@router.post("", response_model=Dict[str, Any], status_code=201)
async def create_engagement(payload: EngagementCreate):
    eng_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    record = {
        "id": eng_id,
        "client_name": payload.client_name,
        "engagement_type": payload.engagement_type,
        "status": payload.status,
        "start_date": str(payload.start_date) if payload.start_date else None,
        "target_environment": payload.target_environment,
        "rules_of_engagement": payload.rules_of_engagement.model_dump() if payload.rules_of_engagement else {},
        "notes": payload.notes,
        "created_at": now,
        "updated_at": now,
        "total_assets": 0,
        "total_findings": 0,
        "risk_score": 0.0
    }
    db.state["engagements"][eng_id] = record
    db.save()
    return record


@router.put("/{engagement_id}", response_model=Dict[str, Any])
async def update_engagement(engagement_id: str, payload: EngagementUpdate):
    eng = db.state["engagements"].get(engagement_id)
    if not eng:
        raise HTTPException(status_code=404, detail="Engagement not found")

    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        if field not in UPDATABLE_FIELDS:
            continue
        if field == "start_date" and value is not None:
            value = str(value)
        eng[field] = value

    eng["updated_at"] = datetime.now(timezone.utc).isoformat()
    db.save()
    return eng


@router.delete("/{engagement_id}")
async def delete_engagement(engagement_id: str):
    """Deletes the engagement AND cascades to its assets, scans, findings."""
    if not db.delete_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="Engagement not found")
    return {"status": "deleted", "id": engagement_id}
