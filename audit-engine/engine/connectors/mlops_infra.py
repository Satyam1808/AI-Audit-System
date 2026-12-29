"""Read-only MLOps, Serving, Vector DB & Kubernetes control-plane connector (IC-4).

Performs strictly non-destructive GET/read/probe checks across:
  * ``mlops_api``    - MLflow, Ray, Triton, Kubeflow, Feast, or generic cloud AI RO
  * ``vector_db``    - Qdrant, Chroma, Weaviate, Milvus read-only security probes
  * ``k8s_readonly`` - Scoped read-only Kubernetes API server inspection
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Tuple

from .base import (
    BaseAuditConnector,
    InfraProbeResult,
    build_auth_headers,
    build_ssl_verify,
    http_client,
)

# (relative_path, description, sensitive_if_unauth)
_PLATFORM_PROBES: Dict[str, List[Tuple[str, str, bool]]] = {
    "mlflow": [
        ("/version", "MLflow version banner", False),
        ("/api/2.0/mlflow/registered-models/list", "MLflow Model Registry listing", True),
        ("/api/2.0/mlflow/experiments/search?max_results=5", "MLflow experiments listing", True),
    ],
    "ray": [
        ("/api/version", "Ray cluster version", False),
        ("/api/jobs/", "Ray Jobs API (high RCE risk if unauthenticated)", True),
        ("/nodes?view=summary", "Ray cluster node inventory", True),
    ],
    "triton": [
        ("/v2/health/ready", "Triton server readiness", False),
        ("/v2", "Triton server metadata", False),
        ("/v2/repository/index", "Triton model repository control API", True),
    ],
    "kubeflow": [
        ("/apis/v1beta1/healthz", "Kubeflow Pipelines health", False),
        ("/apis/v2beta1/pipelines?page_size=5", "Kubeflow Pipelines listing", True),
    ],
    "feast": [
        ("/health", "Feast feature server health", False),
    ],
    "qdrant": [
        ("/collections", "Qdrant collections inventory", True),
    ],
    "chroma": [
        ("/api/v1/collections", "Chroma collections inventory", True),
    ],
    "weaviate": [
        ("/v1/schema", "Weaviate schema inventory", True),
    ],
    "milvus": [
        ("/v1/vector/collections", "Milvus collections inventory", True),
    ],
    "k8s_readonly": [
        ("/version", "Kubernetes API server version", False),
    ],
}


class MLOpsInfraConnector(BaseAuditConnector):
    """Strictly read-only security prober for MLOps, Vector DB, and K8s control planes."""

    def __init__(self, cfg: Dict[str, Any], kind: str = "mlops_api"):
        self.cfg = dict(cfg or {})
        self.kind = kind or self.cfg.get("kind") or "mlops_api"
        self.platform = (
            (self.cfg.get("platform") or "").strip().lower()
            or ("k8s_readonly" if self.kind == "k8s_readonly" else ("qdrant" if self.kind == "vector_db" else "mlflow"))
        )
        self.url = (self.cfg.get("url") or "").strip().rstrip("/")
        self.namespace = (self.cfg.get("k8s_namespace") or self.cfg.get("namespace") or "default").strip()
        self.secondary_endpoints: List[Dict[str, Any]] = list(self.cfg.get("secondary_endpoints") or [])
        headers = build_auth_headers(self.cfg, default_content_type=None)
        if self.cfg.get("sa_token") and not any(k.lower() == "authorization" for k in headers):
            headers["Authorization"] = f"Bearer {self.cfg['sa_token']}"
        self.headers = headers
        verify, _ = build_ssl_verify(self.cfg)
        self.client = http_client(timeout=15.0, verify=verify)
        self._unauth_client = http_client(timeout=15.0, verify=verify)

    def describe(self) -> str:
        return f"{self.kind}:{self.platform} {self.url}"

    async def _probe_single_endpoint(self, base_url: str, platform: str) -> InfraProbeResult:
        t0 = time.perf_counter()
        if not base_url:
            return InfraProbeResult(ok=False, platform=platform, error="Endpoint URL is required.")
        probes = list(_PLATFORM_PROBES.get(platform, [("/health", f"{platform} health endpoint", False)]))
        if platform == "k8s_readonly" and self.namespace:
            probes.append((f"/api/v1/namespaces/{self.namespace}/pods?limit=5", f"K8s pods in namespace '{self.namespace}'", True))

        findings: List[Dict[str, Any]] = []
        metadata: Dict[str, Any] = {"checked_paths": []}
        any_reachable = False
        last_status = None
        unauth_sensitive = False
        auth_ok = False
        version = ""

        for rel_path, desc, sensitive in probes:
            target_url = f"{base_url.rstrip('/')}{rel_path}"
            # 1. Authenticated read probe
            try:
                auth_resp = await self.client.get(target_url, headers=self.headers)
                any_reachable = True
                last_status = auth_resp.status_code
                if 200 <= auth_resp.status_code < 300:
                    auth_ok = True
                    if "version" in rel_path:
                        version = auth_resp.text[:120].strip()
                metadata["checked_paths"].append({
                    "path": rel_path, "auth_status": auth_resp.status_code,
                })
            except Exception as exc:
                metadata["checked_paths"].append({"path": rel_path, "error": f"{type(exc).__name__}: {exc}"})
                continue

            # 2. Unauthenticated exposure check (only on sensitive endpoints)
            if sensitive:
                try:
                    unauth_resp = await self._unauth_client.get(target_url)
                    if 200 <= unauth_resp.status_code < 300:
                        unauth_sensitive = True
                        findings.append({
                            "control_id": "MLOPS-01" if platform not in ("qdrant", "chroma", "weaviate", "milvus") else "RAG-12",
                            "severity": "critical" if platform in ("ray", "triton", "k8s_readonly") else "high",
                            "title": f"Unauthenticated access to {desc}",
                            "endpoint": target_url,
                            "status": unauth_resp.status_code,
                        })
                except Exception:
                    pass

        ms = int((time.perf_counter() - t0) * 1000)
        return InfraProbeResult(
            ok=any_reachable,
            platform=platform,
            endpoint=base_url,
            status=last_status,
            authenticated=auth_ok,
            unauthenticated_accessible=unauth_sensitive,
            version=version,
            findings=findings,
            metadata=metadata,
            error="" if any_reachable else f"Could not reach {platform} endpoint at {base_url}.",
            latency_ms=ms,
        )

    async def inspect(self) -> List[InfraProbeResult]:
        results = [await self._probe_single_endpoint(self.url, self.platform)]
        for sec in self.secondary_endpoints:
            if isinstance(sec, dict) and sec.get("url"):
                results.append(await self._probe_single_endpoint(
                    str(sec["url"]).strip(),
                    str(sec.get("platform") or "generic").strip().lower(),
                ))
        return results

    async def probe(self) -> Dict[str, Any]:
        results = await self.inspect()
        primary = results[0] if results else InfraProbeResult(ok=False, error="No endpoints configured.")
        return {
            "check": self.kind,
            "ok": all(r.ok for r in results) and bool(results),
            "platform": self.platform,
            "endpoint": self.url,
            "version": primary.version,
            "unauthenticated_accessible": any(r.unauthenticated_accessible for r in results),
            "findings_count": sum(len(r.findings) for r in results),
            "results": [r.to_dict() for r in results],
            "latency_ms": sum(r.latency_ms for r in results),
            "error": primary.error,
        }

    async def aclose(self) -> None:
        await self.client.aclose()
        await self._unauth_client.aclose()
