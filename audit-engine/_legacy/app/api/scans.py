import fnmatch
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, BackgroundTasks
from typing import List, Dict, Any, Optional
from app.db import db
from app.models.scan import ScanJobCreate
from app.scanners.llm_redteam import LLMRedTeamScanner
from app.scanners.sast_scanner import SASTScanner
from app.scanners.supply_chain import SupplyChainScanner
from app.scanners.infra_scanner import InfraScanner
from app.scanners.governance_scanner import GovernanceScanner
from app.services.normalizer import FindingsNormalizer

router = APIRouter(prefix="/api/audit/scans", tags=["Scans & Red Teaming"])
normalizer = FindingsNormalizer()

SCANNERS = {
    "llm_redteam": LLMRedTeamScanner(),
    "sast": SASTScanner(),
    "supply_chain": SupplyChainScanner(),
    "infra": InfraScanner(),
    "governance": GovernanceScanner(),
}


def _matches_any(patterns: List[str], *values: str) -> bool:
    """Glob or substring match of any value against any pattern."""
    for pattern in patterns:
        p = (pattern or "").strip()
        if not p:
            continue
        for value in values:
            v = value or ""
            if fnmatch.fnmatch(v, p) or p.lower() in v.lower():
                return True
    return False


def _target_allowed(asset: Dict[str, Any], roe: Dict[str, Any]) -> bool:
    """Enforce the engagement Rules of Engagement targeting scope."""
    loc = asset.get("location_or_url", "") or ""
    name = asset.get("name", "") or ""
    allowed = roe.get("allowed_targets") or ["*"]
    excluded = roe.get("excluded_targets") or []
    if not _matches_any(allowed, loc, name):
        return False
    if excluded and _matches_any(excluded, loc, name):
        return False
    return True


async def execute_scan_task(scan_id: str, scan_type: str, eng_id: str, target_assets: List[Dict[str, Any]], config: Dict[str, Any]):
    scan_record = db.state["scans"].get(scan_id)
    if not scan_record:
        return

    scan_record["status"] = "Running"
    scan_record["started_at"] = datetime.now(timezone.utc).isoformat()
    scan_record["logs"].append(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] Initializing scanner: {scan_type}")

    raw_findings = []
    scanners_to_run = list(SCANNERS.keys()) if scan_type == "all" else [scan_type]

    for s_name in scanners_to_run:
        scanner = SCANNERS.get(s_name)
        if not scanner:
            scan_record["logs"].append(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] Unknown scanner '{s_name}' - skipped.")
            continue
        scan_record["logs"].append(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] Executing worker: {scanner.name}...")

        for asset in target_assets:
            try:
                results = await scanner.scan(asset, config)
                raw_findings.extend(results)
                scan_record["logs"].append(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {scanner.name} audited '{asset.get('name')}' -> {len(results)} potential items.")
            except Exception as e:
                scan_record["logs"].append(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] Error in {scanner.name}: {str(e)}")

    # Normalize, deduplicate & score
    scan_record["logs"].append(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] Normalizing & scoring {len(raw_findings)} raw findings...")
    normalized = normalizer.normalize(raw_findings)

    # Save to database
    for item in normalized:
        f_id = item.get("id", str(uuid.uuid4()))
        item["engagement_id"] = eng_id
        item["created_at"] = datetime.now(timezone.utc).isoformat()
        item["updated_at"] = datetime.now(timezone.utc).isoformat()
        db.state["findings"][f_id] = item

    # Update asset counts
    for asset in target_assets:
        aid = asset.get("id")
        count = len([f for f in db.state["findings"].values() if f.get("asset_id") == aid])
        if aid in db.state["assets"]:
            db.state["assets"][aid]["vulnerabilities_count"] = count
            db.state["assets"][aid]["last_scanned"] = datetime.now(timezone.utc).isoformat()

    # Update scan status
    scan_record["status"] = "Completed"
    scan_record["completed_at"] = datetime.now(timezone.utc).isoformat()
    scan_record["findings_count"] = len(normalized)
    scan_record["results_summary"] = {
        "critical": len([f for f in normalized if f.get("severity") == "Critical"]),
        "high": len([f for f in normalized if f.get("severity") == "High"]),
        "medium": len([f for f in normalized if f.get("severity") == "Medium"]),
        "low": len([f for f in normalized if f.get("severity") == "Low"]),
        "info": len([f for f in normalized if f.get("severity") == "Info"]),
    }
    scan_record["logs"].append(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] Scan execution complete. {len(normalized)} normalized findings recorded.")

    db.refresh_engagement_counters(eng_id)
    db.save()


@router.get("", response_model=List[Dict[str, Any]])
async def list_scans():
    scans = list(db.state["scans"].values())
    scans.sort(key=lambda x: x.get("started_at") or "", reverse=True)
    return scans


@router.post("/run", response_model=Dict[str, Any], status_code=201)
async def run_scan(payload: ScanJobCreate, background_tasks: BackgroundTasks):
    if payload.scanner_type != "all" and payload.scanner_type not in SCANNERS:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown scanner_type '{payload.scanner_type}'. Valid: all, {', '.join(SCANNERS)}"
        )

    eng = db.get_engagement_or_none(payload.engagement_id)
    if not eng:
        raise HTTPException(status_code=400, detail="No engagement exists. Create one before scanning.")
    eng_id = eng["id"]

    all_assets = [a for a in db.state["assets"].values() if a.get("engagement_id") == eng_id]
    target_assets = (
        [a for a in all_assets if a.get("id") in payload.target_asset_ids]
        if payload.target_asset_ids
        else all_assets
    )

    # Enforce Rules of Engagement scope (allowed/excluded target patterns).
    roe = eng.get("rules_of_engagement", {}) or {}
    in_scope = [a for a in target_assets if _target_allowed(a, roe)]
    out_of_scope = [a for a in target_assets if a not in in_scope]

    if not in_scope:
        raise HTTPException(
            status_code=400,
            detail="All target assets are excluded by the engagement Rules of Engagement "
                   "(allowed_targets / excluded_targets). Adjust the ROE or the asset scope."
        )

    scan_id = str(uuid.uuid4())
    queued_log = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] Scan queued for {len(in_scope)} asset(s)."
    logs = [queued_log]
    for a in out_of_scope:
        logs.append(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] ROE exclusion: '{a.get('name')}' skipped (outside engagement scope).")

    scan_record = {
        "id": scan_id,
        "engagement_id": eng_id,
        "scanner_type": payload.scanner_type,
        "target_asset_ids": [a["id"] for a in in_scope],
        "llm_provider_id": payload.llm_provider_id,
        "depth": payload.depth,
        "status": "Queued",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "completed_at": None,
        "findings_count": 0,
        "logs": logs,
        "results_summary": {}
    }
    db.state["scans"][scan_id] = scan_record
    db.save()

    # Launch scan asynchronously in background
    background_tasks.add_task(
        execute_scan_task,
        scan_id=scan_id,
        scan_type=payload.scanner_type,
        eng_id=eng_id,
        target_assets=in_scope,
        config={
            "llm_provider_id": payload.llm_provider_id,
            "depth": payload.depth,
            "custom_probes": payload.custom_probes,
            "source_path": payload.source_path,
            "max_requests_per_second": roe.get("max_requests_per_second", 10),
            "allow_active_jailbreaks": roe.get("allow_active_jailbreaks", True),
            "allow_dos_testing": roe.get("allow_dos_testing", False),
        }
    )

    return scan_record


@router.get("/{scan_id}")
async def get_scan(scan_id: str):
    scan = db.state["scans"].get(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan job not found")
    return scan
