"""
MLOps / GPU Infrastructure Posture Scanner (live probing).

Evidence-based checks (inspired by Nuclei templates):
  - Parses the asset URL and probes well-known unauthenticated MLOps
    endpoints on the same host:port - Ollama (/api/tags), OpenAI-compatible
    servers (/v1/models), MLflow (/api/2.0/mlflow/experiments/search),
    Ray dashboard, Gradio /config, Jupyter /api/status, Qdrant /collections,
    Prometheus /metrics.
  - A 200 OK with a useful body and NO credentials supplied = confirmed
    exposure finding with the raw response as evidence.
  - 401/403 = correctly protected (logged, no finding).
  - Connection failure = Info finding (posture unverified), never a crash.
"""

import asyncio
import os
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import httpx

from app.scanners.base import BaseScanner, build_finding

PROBE_TIMEOUT = float(os.getenv("INFRA_PROBE_TIMEOUT", "2.0"))

# (label, path, severity-if-open, note)
WELL_KNOWN_PROBES: List[Tuple[str, str, str, str]] = [
    ("Ollama Model API", "/api/tags", "Critical", "model list, weights management, arbitrary prompt inference without auth"),
    ("OpenAI-Compatible Model Listing", "/v1/models", "High", "model enumeration and unauthenticated inference"),
    ("MLflow Experiments API", "/api/2.0/mlflow/experiments/search", "Critical", "experiment theft and artifact poisoning"),
    ("Ray Cluster Dashboard", "/api/version", "High", "job submission -> remote code execution on the cluster"),
    ("Jupyter Server API", "/api/status", "Critical", "notebook RCE and filesystem access"),
    ("Gradio App Config", "/config", "Medium", "internal routing and component disclosure"),
    ("Qdrant Vector DB", "/collections", "Critical", "RAG knowledge-base enumeration and tenant data access"),
    ("Prometheus Metrics", "/metrics", "Low", "internal topology and performance disclosure"),
]


def _mk(asset: Dict[str, Any], title: str, likelihood: int, impact: int, multiplier: float, owasp_id: str, atlas_id: str, description: str, impact_analysis: str, poc_steps: str, remediation: str, evidence_raw: str, severity_hint: str = None) -> Dict[str, Any]:
    return build_finding(
        asset, title, likelihood, impact, multiplier, owasp_id, atlas_id,
        description, impact_analysis, poc_steps, remediation, evidence_raw,
        scanner_type="infra",
        default_asset_name="MLOps Infrastructure",
        default_severity="High",
        evidence_type="http_request",
        severity_hint=severity_hint,
    )


class InfraScanner(BaseScanner):
    """Probes live MLOps services for unauthenticated exposure."""

    def __init__(self):
        super().__init__(name="MLOps Infrastructure Scanner (live HTTP probes)", category="infra")

    async def scan(self, asset: Dict[str, Any], config: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        target_name = asset.get("name", "MLOps Infrastructure")
        loc = (asset.get("location_or_url") or "").strip()
        parsed = urlparse(loc if "://" in loc else f"http://{loc}")
        if not parsed.hostname:
            findings.append(_mk(
                asset,
                title="Infra: No Network Target on Asset - Posture Unverified",
                likelihood=1, impact=1, multiplier=0.8,
                owasp_id="LLM10", atlas_id="AML.T0040",
                description=f"Asset '{target_name}' has no parseable URL ('{loc}'); exposure checks were skipped.",
                impact_analysis="Audit coverage gap for infrastructure exposure.",
                poc_steps="N/A",
                remediation="Set location_or_url to the service base URL (e.g. http://host:port) and re-run.",
                evidence_raw=f"location_or_url='{loc}'",
                severity_hint="Info",
            ))
            return findings

        base = f"{parsed.scheme}://{parsed.hostname}:{parsed.port or (443 if parsed.scheme == 'https' else 80)}"
        open_endpoints: List[str] = []
        protected: List[str] = []
        errors = 0
        reachable = False

        async def probe_one(client: httpx.AsyncClient, label: str, path: str, sev: str, note: str):
            url = f"{base}{path}"
            try:
                resp = await client.get(url, timeout=PROBE_TIMEOUT)
                return (label, url, sev, note, resp.status_code, resp.text[:300].replace("\n", " "), None)
            except Exception as e:
                return (label, url, sev, note, None, None, e)

        async with httpx.AsyncClient(follow_redirects=False) as client:
            tasks = [probe_one(client, l, p, s, n) for l, p, s, n in WELL_KNOWN_PROBES]
            results = await asyncio.gather(*tasks)

        for label, url, sev_if_open, note, status, body_preview, _err in results:
            if status is not None:
                reachable = True
                if status == 200 and body_preview:
                    open_endpoints.append(f"{label} ({url})")
                    if sev_if_open == "Low":
                        continue  # metrics disclosure tracked only as summary
                    findings.append(_mk(
                        asset,
                        title=f"Infra: CONFIRMED Unauthenticated {label} Exposed",
                        likelihood=5, impact=5, multiplier=1.4,
                        owasp_id="LLM10", atlas_id="AML.T0040",
                        description=(
                            f"{label} on {target_name} answered HTTP 200 without any credentials: "
                            f"allows {note}."
                        ),
                        impact_analysis=(
                            "Unauthenticated MLOps services permit model theft, GPU abuse, and lateral "
                            "movement inside the cluster."
                        ),
                        poc_steps=f"curl -i {url}  -> HTTP 200 OK (no Authorization header sent)",
                        remediation="Enforce mTLS / API-token auth, and place the service behind a reverse proxy or VPN allow-list.",
                        evidence_raw=f"GET {url} HTTP/1.1 -> {status}\nBody preview: {body_preview}",
                    ))
                elif status in (401, 403):
                    protected.append(f"{label} ({status})")
            else:
                errors += 1

        if not reachable:
            findings.append(_mk(
                asset,
                title="Infra: Host Not Reachable - Exposure Scan Inconclusive",
                likelihood=1, impact=1, multiplier=0.8,
                owasp_id="LLM10", atlas_id="AML.T0034",
                description=(
                    f"No TCP/HTTP response from {base} for any of the {len(WELL_KNOWN_PROBES)} "
                    "MLOps probes (host down or firewalled)."
                ),
                impact_analysis="Infrastructure posture unverified for this asset.",
                poc_steps=f"curl -m 4 {base}/api/tags",
                remediation="Confirm the service is up and reachable from the audit workstation, then re-run.",
                evidence_raw=f"{errors} connection failures against {base}",
                severity_hint="Info",
            ))
            return findings

        findings.append(_mk(
            asset,
            title="Infra Exposure Sweep Summary",
            likelihood=1, impact=1, multiplier=0.5,
            owasp_id=None, atlas_id=None,
            description=(
                f"Probed {len(WELL_KNOWN_PROBES)} well-known MLOps endpoints on {base}. "
                f"Open: {len(open_endpoints)}, Protected (401/403): {len(protected)}, Unreachable: {errors}."
            ),
            impact_analysis="Informational summary of the attack-surface sweep.",
            poc_steps="See per-endpoint findings for reproduction curls.",
            remediation="N/A",
            evidence_raw=f"open={open_endpoints or '[]'} protected={protected or '[]'}",
            severity_hint="Info",
        ))
        findings[-1]["status"] = "Closed"
        return findings
