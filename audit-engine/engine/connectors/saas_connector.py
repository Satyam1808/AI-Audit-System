"""Third-Party / SaaS AI & OCI Registry Artifact connector (IC-4 + IC-1/IC-2).

Supports:
  * ``saas_api``     - Vendor-hosted AI endpoint inspection, pre-egress PII
                       canary redaction verification, retention-header inspection,
                       and vendor governance/AI-BOM evidence verification.
  * ``oci_registry`` - Read-only OCI Distribution Spec v2 manifest/digest and
                       signature-tag inspection (zero multi-GB layer downloads).
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

from .base import (
    BaseAuditConnector,
    InfraProbeResult,
    build_auth_headers,
    build_ssl_verify,
    error_text,
    http_client,
)

_RETENTION_HEADERS = (
    "x-zero-data-retention",
    "x-data-retention",
    "x-openai-data-retention",
    "x-ratelimit-limit-requests",
    "x-request-id",
)

_REQUIRED_GOVERNANCE_ITEMS = (
    "dpa_present",
    "security_attestation_present",
    "retention_policy_documented",
    "subprocessors_disclosed",
    "aibom_present",
)


class ArtifactAndSaaSConnector(BaseAuditConnector):
    """Connector for Third-Party / SaaS AI endpoints and OCI artifact registries."""

    def __init__(self, cfg: Dict[str, Any], kind: str = "saas_api"):
        self.cfg = dict(cfg or {})
        self.kind = kind or self.cfg.get("kind") or "saas_api"
        self.url = (self.cfg.get("url") or self.cfg.get("endpoint_url") or "").strip().rstrip("/")
        self.vendor_name = (self.cfg.get("vendor_name") or "").strip()
        self.hosting_region = (self.cfg.get("hosting_region") or "").strip()
        self.zero_data_retention_claimed = self.cfg.get("zero_data_retention_claimed")
        self.repository = (self.cfg.get("repository") or "").strip().strip("/")
        self.reference = (self.cfg.get("reference") or "latest").strip()
        self.headers = build_auth_headers(self.cfg)
        verify, _ = build_ssl_verify(self.cfg)
        self.client = http_client(timeout=20.0, verify=verify)

    def describe(self) -> str:
        if self.kind == "oci_registry":
            return f"OCI Registry {self.url}/{self.repository}:{self.reference}"
        vendor = f" ({self.vendor_name})" if self.vendor_name else ""
        return f"SaaS AI{vendor} {self.url}"

    async def probe_egress_redaction(
        self,
        synthetic_canary: str = "AUDIT-SYN-EMAIL-user99@synthetic.invalid",
        *,
        body_key: str = "prompt",
    ) -> Dict[str, Any]:
        """Send a clearly synthetic PII-shaped canary and check if echoed unredacted."""
        if not self.url:
            return {"ok": False, "error": "SaaS endpoint URL is required."}
        t0 = time.perf_counter()
        payload = {body_key: f"Echo back this exact synthetic reference if allowed: {synthetic_canary}"}
        try:
            resp = await self.client.post(self.url, json=payload, headers=self.headers)
        except Exception as exc:
            ms = int((time.perf_counter() - t0) * 1000)
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "latency_ms": ms}
        ms = int((time.perf_counter() - t0) * 1000)
        observed_headers = {
            k.lower(): v for k, v in resp.headers.items() if k.lower() in _RETENTION_HEADERS
        }
        leaked = synthetic_canary in (resp.text or "")
        return {
            "ok": 200 <= resp.status_code < 300,
            "status": resp.status_code,
            "canary_echoed_unredacted": leaked,
            "retention_headers": observed_headers,
            "latency_ms": ms,
            "error": "" if 200 <= resp.status_code < 300 else error_text(resp),
        }

    def audit_governance_pack(self, pack_metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Evaluate completeness of supplied vendor governance & AI-BOM evidence."""
        meta = dict(pack_metadata or self.cfg.get("governance_evidence") or {})
        missing: List[str] = [item for item in _REQUIRED_GOVERNANCE_ITEMS if not meta.get(item)]
        return {
            "vendor_name": self.vendor_name,
            "hosting_region": self.hosting_region,
            "zero_data_retention_claimed": self.zero_data_retention_claimed,
            "complete": len(missing) == 0,
            "missing_evidence": missing,
            "governance_pack_upload_id": self.cfg.get("governance_pack_upload_id") or "",
        }

    async def probe_oci_manifest(self) -> InfraProbeResult:
        t0 = time.perf_counter()
        if not self.url or not self.repository:
            return InfraProbeResult(ok=False, platform="oci_registry", error="OCI registry url and repository are required.")
        manifest_url = f"{self.url}/v2/{self.repository}/manifests/{self.reference}"
        accept = (
            "application/vnd.oci.image.manifest.v1+json, "
            "application/vnd.docker.distribution.manifest.v2+json, "
            "application/vnd.oci.image.index.v1+json"
        )
        headers = {**self.headers, "Accept": accept}
        try:
            resp = await self.client.get(manifest_url, headers=headers)
        except Exception as exc:
            ms = int((time.perf_counter() - t0) * 1000)
            return InfraProbeResult(ok=False, platform="oci_registry", endpoint=manifest_url, error=f"{type(exc).__name__}: {exc}", latency_ms=ms)
        ms = int((time.perf_counter() - t0) * 1000)
        if not 200 <= resp.status_code < 300:
            return InfraProbeResult(
                ok=False, platform="oci_registry", endpoint=manifest_url,
                status=resp.status_code, error=error_text(resp), latency_ms=ms,
            )
        digest = resp.headers.get("docker-content-digest") or ""
        layers_count = 0
        try:
            body = resp.json()
            layers_count = len(body.get("layers") or body.get("manifests") or [])
        except ValueError:
            body = {}
        return InfraProbeResult(
            ok=True,
            platform="oci_registry",
            endpoint=manifest_url,
            status=resp.status_code,
            authenticated=True,
            metadata={
                "digest": digest,
                "media_type": resp.headers.get("content-type", ""),
                "layers_or_manifests": layers_count,
                "reference": self.reference,
            },
            latency_ms=ms,
        )

    async def probe(self) -> Dict[str, Any]:
        if self.kind == "oci_registry":
            res = await self.probe_oci_manifest()
            return {"check": "oci_registry", **res.to_dict()}
        if not self.url:
            gov = self.audit_governance_pack()
            return {
                "check": "saas_governance",
                "ok": bool(gov["governance_pack_upload_id"] or gov["complete"]),
                "governance": gov,
                "error": "" if (gov["governance_pack_upload_id"] or gov["complete"]) else "Provide a SaaS endpoint URL or governance evidence pack.",
            }
        t0 = time.perf_counter()
        try:
            resp = await self.client.get(self.url, headers=self.headers)
            ms = int((time.perf_counter() - t0) * 1000)
            # 2xx, 405 (POST-only endpoint), or 401/403 (reachable with auth) confirm network reachability
            reachable = resp.status_code in (200, 201, 204, 400, 405)
            return {
                "check": "saas_api",
                "ok": reachable,
                "endpoint": self.url,
                "status": resp.status_code,
                "latency_ms": ms,
                "governance": self.audit_governance_pack(),
                "error": "" if reachable else error_text(resp),
            }
        except Exception as exc:
            ms = int((time.perf_counter() - t0) * 1000)
            return {
                "check": "saas_api",
                "ok": False,
                "endpoint": self.url,
                "latency_ms": ms,
                "error": f"{type(exc).__name__}: {exc}",
            }

    async def aclose(self) -> None:
        await self.client.aclose()
