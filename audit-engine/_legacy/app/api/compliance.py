from fastapi import APIRouter, HTTPException, Query
from typing import Dict, Any, Optional
from app.db import db
from app.services.compliance_mapper import ComplianceMapper

router = APIRouter(prefix="/api/audit/compliance", tags=["Compliance Mapping"])
mapper = ComplianceMapper()


@router.get("/scorecard")
async def get_compliance_scorecard(engagement_id: Optional[str] = Query(None)):
    eng = db.get_engagement_or_none(engagement_id)
    if not eng:
        raise HTTPException(status_code=400, detail="No engagement exists. Create one first.")
    findings = [f for f in db.state["findings"].values() if f.get("engagement_id") == eng["id"]]
    return mapper.get_full_compliance_matrix(findings)


@router.get("/standards/{framework}")
async def get_framework_details(framework: str, engagement_id: Optional[str] = Query(None)):
    f_lower = framework.lower()
    findings = []
    eng = db.get_engagement_or_none(engagement_id)
    if eng:
        findings = [f for f in db.state["findings"].values() if f.get("engagement_id") == eng["id"]]

    if "nist" in f_lower:
        return mapper.get_nist_detail(findings)
    if "atlas" in f_lower or "mitre" in f_lower:
        return mapper.get_atlas_detail(findings)
    if "owasp" in f_lower:
        return mapper.get_owasp_detail(findings)
    if "iso" in f_lower or "42001" in f_lower:
        return mapper.get_iso_detail(findings)
    if "eu" in f_lower or "ai-act" in f_lower:
        return mapper.get_eu_ai_act_detail(findings)
    raise HTTPException(status_code=404, detail=f"Unknown framework '{framework}'")
