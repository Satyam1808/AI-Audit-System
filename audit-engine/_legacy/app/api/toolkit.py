from fastapi import APIRouter, HTTPException
from typing import Dict, Any
from app.services.toolkit import detect_toolkit, TOOL_REGISTRY
from app.services import docker_tools

router = APIRouter(prefix="/api/audit/toolkit", tags=["Open-Source Audit Toolkit"])


@router.get("", response_model=Dict[str, Any])
async def get_toolkit_status():
    """
    Availability matrix for the containerized audit toolkit. Every tool
    runs inside Docker (never installed on the host); `installed` means
    the tool's image is present locally.
    """
    return detect_toolkit()


@router.post("/pull/{tool_id}")
async def pull_tool(tool_id: str):
    """
    Starts a background docker pull (community images) or docker build
    (the ai-audit-toolbox image that bundles the pip-based SAST tools).
    Poll GET /api/audit/toolkit to watch `pull_jobs`.
    """
    known_ids = {t["id"] for t in TOOL_REGISTRY} | {"toolbox"}
    if tool_id not in known_ids:
        raise HTTPException(status_code=404, detail=f"Unknown tool '{tool_id}'")
    job = docker_tools.start_pull(tool_id)
    if job.get("status") == "error" and job.get("error"):
        raise HTTPException(status_code=503, detail=job["error"])
    return {"status": job["status"], "tool": tool_id}


@router.post("/pull-all")
async def pull_all_tools():
    """Builds the toolbox image and pulls all community images."""
    job = docker_tools.start_pull("toolbox")
    if job.get("status") == "error" and job.get("error"):
        raise HTTPException(status_code=503, detail=job["error"])
    for tool_id in docker_tools.COMMUNITY_IMAGES:
        docker_tools.start_pull(tool_id)
    return {"status": "started", "jobs": docker_tools.get_pull_jobs()}


@router.post("/refresh")
async def refresh_docker_detection():
    """Re-runs the Docker daemon availability check (e.g. after starting Docker Desktop)."""
    docker_tools.reset_docker_check()
    return detect_toolkit()
