from fastapi import APIRouter, HTTPException, Query
from typing import Dict, Any, Optional
from app.db import db
from app.services.report_generator import AuditReportGenerator
from app.services.compliance_mapper import ComplianceMapper

router = APIRouter(prefix="/api/audit/reports", tags=["Reports & Deliverables"])
mapper = ComplianceMapper()


@router.get("/executive")
async def get_executive_report(engagement_id: Optional[str] = Query(None)):
    eng = db.get_engagement_or_none(engagement_id)
    if not eng:
        raise HTTPException(status_code=400, detail="No engagement exists. Create one first.")

    findings = [f for f in db.state["findings"].values() if f.get("engagement_id") == eng["id"]]
    compliance = mapper.get_full_compliance_matrix(findings)

    markdown_report = AuditReportGenerator.generate_executive_summary_markdown(eng, findings, compliance)
    return {
        "engagement_id": eng["id"],
        "format": "markdown",
        "report_content": markdown_report,
        "summary_metrics": compliance
    }


@router.get("/technical")
async def get_technical_report(engagement_id: Optional[str] = Query(None)):
    eng = db.get_engagement_or_none(engagement_id)
    if not eng:
        raise HTTPException(status_code=400, detail="No engagement exists. Create one first.")

    findings = [f for f in db.state["findings"].values() if f.get("engagement_id") == eng["id"]]
    markdown_report = AuditReportGenerator.generate_technical_report_markdown(eng, findings)
    return {
        "engagement_id": eng["id"],
        "format": "markdown",
        "report_content": markdown_report,
        "findings_count": len(findings)
    }
