import os
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from app.api.engagements import router as engagements_router
from app.api.assets import router as assets_router
from app.api.scans import router as scans_router
from app.api.findings import router as findings_router
from app.api.compliance import router as compliance_router
from app.api.reports import router as reports_router
from app.api.toolkit import router as toolkit_router

app = FastAPI(
    title="AI System Audit Engine Core API",
    version="2.1.0",
    description="Core backend engine for AI Systems Auditing: SAST, LLM Red Teaming, Supply Chain, Infrastructure, Governance, Compliance Mapping, and Reporting."
)

# NOTE: `allow_origins=["*"]` combined with `allow_credentials=True` is
# rejected by browsers (CORS spec). Pin the explicit dashboard origins.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5000",
        "http://127.0.0.1:5000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ],
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:[0-9]+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Optional API-key gate. When AUDIT_API_KEY is set, every /api/* call must
# carry the matching `x-api-key` header. /health and /docs stay open.
AUDIT_API_KEY = os.getenv("AUDIT_API_KEY", "").strip()


@app.middleware("http")
async def api_key_gate(request: Request, call_next):
    if (
        AUDIT_API_KEY
        and request.url.path.startswith("/api/")
        and request.headers.get("x-api-key") != AUDIT_API_KEY
    ):
        return JSONResponse(status_code=401, content={"detail": "Unauthorized - missing or invalid x-api-key"})
    return await call_next(request)


app.include_router(engagements_router)
app.include_router(assets_router)
app.include_router(scans_router)
app.include_router(findings_router)
app.include_router(compliance_router)
app.include_router(reports_router)
app.include_router(toolkit_router)


@app.get("/")
async def root():
    return {
        "service": "AI System Audit Engine",
        "version": "2.1.0",
        "docs": "/docs",
        "health": "/health",
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "AI System Audit Engine",
        "version": "2.1.0",
        "auth_enabled": bool(AUDIT_API_KEY),
    }
