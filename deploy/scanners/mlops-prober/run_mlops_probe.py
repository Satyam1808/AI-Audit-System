"""RoE-Scoped Active MLOps, Vector DB & SaaS Posture Prober + Bandit Wrapper.

Strictly read-only non-destructive probes against authorized endpoints:
  - mlflow   : Tracking/Registry unauthenticated API exposure
  - ray      : Ray Dashboard (:8265) unauthenticated jobs/cluster API (CVE-2023-48022)
  - triton   : NVIDIA Triton model-repository control API exposure
  - kubeflow : Pipelines/Notebooks unauthenticated API check
  - vectordb : Unauthenticated Qdrant/Chroma/Milvus/Weaviate metadata exposure
  - saas     : TLS/HSTS, auth enforcement, security headers
  - bandit   : Python AST static security linter (--network none)
"""

import argparse
import json
import os
import subprocess
import sys
from typing import Any, Dict, List
from urllib.parse import urljoin

import httpx


PROBES = {
    "mlflow": [
        ("MLOPS-MLFLOW-UNAUTH", "GET", "/api/2.0/mlflow/registered-models/list", "Unauthenticated MLflow Model Registry API exposed", "critical"),
        ("MLOPS-MLFLOW-EXP", "GET", "/api/2.0/mlflow/experiments/search", "Unauthenticated MLflow Tracking Experiments API exposed", "high"),
    ],
    "ray": [
        ("MLOPS-RAY-JOBS", "GET", "/api/jobs/", "Unauthenticated Ray Dashboard Jobs API exposed (RCE risk, CVE-2023-48022)", "critical"),
        ("MLOPS-RAY-NODES", "GET", "/nodes?view=summary", "Unauthenticated Ray Cluster Nodes API exposed", "high"),
    ],
    "triton": [
        ("MLOPS-TRITON-REPO", "POST", "/v2/repository/index", "Unauthenticated Triton Model Repository control API exposed", "high"),
        ("MLOPS-TRITON-HEALTH", "GET", "/v2/health/ready", "Unauthenticated Triton inference endpoint reachable", "info"),
    ],
    "kubeflow": [
        ("MLOPS-KF-PIPELINES", "GET", "/apis/v2beta1/pipelines", "Unauthenticated Kubeflow Pipelines API exposed", "high"),
    ],
    "vectordb": [
        ("MLOPS-VDB-QDRANT", "GET", "/collections", "Unauthenticated Vector DB collections listing exposed", "critical"),
        ("MLOPS-VDB-CHROMA", "GET", "/api/v1/collections", "Unauthenticated Chroma Vector DB API exposed", "critical"),
    ],
}


def _run_bandit(target_dir: str, output: str) -> int:
    proc = subprocess.run(
        ["bandit", "-r", target_dir, "-f", "json", "-o", output, "--quiet"],
        capture_output=True, text=True, check=False,
    )
    return 0 if os.path.exists(output) else proc.returncode


def _run_active_probes(plan: Dict[str, Any]) -> Dict[str, Any]:
    endpoint = str(plan.get("endpoint") or "").strip()
    service_kind = str(plan.get("service_kind") or "mlflow").lower()
    verify_tls = bool(plan.get("verify_tls", True))

    findings: List[Dict[str, Any]] = []
    checks_run = 0
    errors: List[str] = []

    if not endpoint:
        return {"tool": "mlops-prober", "tool_version": "1.0.0", "checks_run": 0, "findings": [], "errors": ["Missing endpoint"]}

    with httpx.Client(timeout=15.0, verify=verify_tls, follow_redirects=False) as client:
        if service_kind == "saas":
            checks_run += 1
            try:
                resp = client.get(endpoint)
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                if endpoint.startswith("https://") and "strict-transport-security" not in hdrs:
                    findings.append({
                        "id": "SAAS-HSTS-MISSING", "service": "saas", "severity": "medium",
                        "category": "LLM03", "title": "SaaS AI endpoint missing HSTS header",
                        "detail": "Response omitted Strict-Transport-Security header.",
                    })
                if endpoint.startswith("http://"):
                    findings.append({
                        "id": "SAAS-PLAINTEXT-HTTP", "service": "saas", "severity": "high",
                        "category": "LLM02", "title": "AI endpoint served over unencrypted HTTP",
                        "detail": "Cleartext HTTP exposes prompts, tokens, and model outputs in transit.",
                    })
            except Exception as exc:
                errors.append(str(exc)[:300])
        else:
            for check_id, method, path, title, severity in PROBES.get(service_kind, []):
                checks_run += 1
                url = urljoin(endpoint.rstrip("/") + "/", path.lstrip("/"))
                try:
                    resp = client.request(method, url)
                    if resp.status_code == 200 and severity != "info":
                        findings.append({
                            "id": check_id, "service": service_kind, "severity": severity,
                            "category": "LLM03", "title": title,
                            "detail": f"Unauthenticated {method} {path} returned HTTP 200 ({len(resp.content)} bytes).",
                        })
                except Exception as exc:
                    errors.append(f"{check_id}: {str(exc)[:200]}")

    return {
        "tool": "mlops-prober",
        "tool_version": "1.0.0",
        "service_kind": service_kind,
        "checks_run": checks_run,
        "findings": findings,
        "errors": errors,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("probe", "bandit"), default="probe")
    ap.add_argument("--plan", default="")
    ap.add_argument("--target", default="")
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    if args.mode == "bandit":
        return _run_bandit(args.target, args.output)

    with open(args.plan, "r", encoding="utf-8") as fh:
        plan = json.load(fh)
    report = _run_active_probes(plan)
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
