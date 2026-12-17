import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Query
from typing import List, Dict, Any, Optional
from app.db import db
from app.models.finding import FindingCreate
from app.services.normalizer import FindingsNormalizer

router = APIRouter(prefix="/api/audit/findings", tags=["Findings & Evidence"])
normalizer = FindingsNormalizer()

VALID_STATUSES = {"Open", "Under Review", "Remediated", "Accepted", "Closed"}
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low", "Info"}


@router.get("", response_model=List[Dict[str, Any]])
async def list_findings(
    engagement_id: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    scanner_type: Optional[str] = Query(None)
):
    findings = list(db.state["findings"].values())
    if engagement_id:
        findings = [f for f in findings if f.get("engagement_id") == engagement_id]
    if severity:
        findings = [f for f in findings if f.get("severity", "").lower() == severity.lower()]
    if status:
        findings = [f for f in findings if f.get("status", "").lower() == status.lower()]
    if scanner_type:
        findings = [f for f in findings if f.get("scanner_type") == scanner_type]

    findings.sort(key=lambda x: x.get("risk_score", 0), reverse=True)
    return findings


@router.get("/{finding_id}")
async def get_finding(finding_id: str):
    finding = db.state["findings"].get(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.post("", response_model=Dict[str, Any], status_code=201)
async def create_manual_finding(payload: FindingCreate, engagement_id: Optional[str] = Query(None)):
    """Record a manually-discovered finding (auditor notes, manual tests).

    Routed through the normalizer so risk scoring, severity derivation and
    framework crosswalks are identical to scanner-produced findings.
    """
    eng = db.get_engagement_or_none(engagement_id)
    if not eng:
        raise HTTPException(status_code=400, detail="No engagement exists. Create one first.")

    if payload.asset_id and payload.asset_id not in db.state["assets"]:
        raise HTTPException(status_code=400, detail="asset_id does not reference a registered asset")
    if payload.severity not in VALID_SEVERITIES:
        raise HTTPException(status_code=400, detail=f"severity must be one of {sorted(VALID_SEVERITIES)}")

    raw = payload.model_dump()
    raw["id"] = str(uuid.uuid4())
    raw["scanner_type"] = raw.get("scanner_type") or "manual"
    # Serialise evidence items (pydantic models) to plain dicts
    raw["evidence"] = [e.model_dump() if hasattr(e, "model_dump") else e for e in raw.get("evidence", [])]

    # preserve_severity=True: a manual finding's explicit, validated severity
    # is respected rather than re-derived from likelihood/impact.
    normalized = normalizer.normalize([raw], preserve_severity=True)
    item = normalized[0]
    item["engagement_id"] = eng["id"]
    item["created_at"] = datetime.now(timezone.utc).isoformat()
    item["updated_at"] = datetime.now(timezone.utc).isoformat()

    db.state["findings"][item["id"]] = item
    if payload.asset_id in db.state["assets"]:
        db.state["assets"][payload.asset_id]["vulnerabilities_count"] = len([
            f for f in db.state["findings"].values()
            if f.get("asset_id") == payload.asset_id
        ])
    db.refresh_engagement_counters(eng["id"])
    db.save()
    return item


@router.patch("/{finding_id}/status")
async def update_finding_status(finding_id: str, payload: Dict[str, str]):
    finding = db.state["findings"].get(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    new_status = payload.get("status")
    if new_status not in VALID_STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUSES)}")

    finding["status"] = new_status
    finding["updated_at"] = datetime.now(timezone.utc).isoformat()
    db.refresh_engagement_counters(finding.get("engagement_id"))
    db.save()
    return finding


@router.delete("/{finding_id}")
async def delete_finding(finding_id: str):
    if not db.delete_finding(finding_id):
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"status": "deleted", "id": finding_id}
