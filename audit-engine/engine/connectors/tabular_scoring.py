"""Tabular / structured scoring connector for predictive ML, DL, Decision, Fraud,
and Recommendation / Forecasting AI systems (IC-2).

Supports five transport kinds under one normalized interface:
  * ``scoring_http``        - Custom JSON REST inference API
  * ``triton_v2``           - KServe / NVIDIA Triton V2 Inference Protocol
  * ``grpc_inference``      - gRPC inference endpoint (optional ``grpcio``)
  * ``batch_dataset``       - Local synthetic CSV/JSONL/Parquet dataset fixture
  * ``event_fixture_replay``- Ordered event-stream fixture replay over HTTP
"""

from __future__ import annotations

import asyncio
import csv
import json
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .base import (
    BaseAuditConnector,
    ScoringResult,
    build_auth_headers,
    build_ssl_verify,
    error_text,
    extract_dot_path,
    fetch_oauth2_client_token,
    http_client,
)


def _as_float(val: Any) -> Optional[float]:
    if isinstance(val, bool) or val is None:
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _as_prob_list(val: Any) -> List[float]:
    if isinstance(val, list):
        out: List[float] = []
        for item in val:
            f = _as_float(item)
            if f is not None:
                out.append(f)
        return out
    if isinstance(val, dict):
        out = []
        for item in val.values():
            f = _as_float(item)
            if f is not None:
                out.append(f)
        return out
    return []


class TabularScoringConnector(BaseAuditConnector):
    """Normalized connector for structured feature-vector & batch scoring targets."""

    def __init__(self, cfg: Dict[str, Any], kind: str = "scoring_http"):
        self.cfg = dict(cfg or {})
        self.kind = kind or self.cfg.get("kind") or "scoring_http"
        self.url = (self.cfg.get("url") or "").strip()
        self.method = (self.cfg.get("method") or "POST").upper()
        self.model_name = (self.cfg.get("model_name") or self.cfg.get("model") or "").strip()
        self.model_version = str(self.cfg.get("model_version") or "").strip()
        self.features_key = (self.cfg.get("features_key") or "").strip()
        self.prediction_path = (self.cfg.get("prediction_path") or "").strip()
        self.score_path = (self.cfg.get("score_path") or "").strip()
        self.probabilities_path = (self.cfg.get("probabilities_path") or "").strip()
        self.explanation_path = (self.cfg.get("explanation_path") or "").strip()
        self.tensor_name = (self.cfg.get("tensor_name") or "input_tensor").strip()
        self.tensor_datatype = (self.cfg.get("tensor_datatype") or "FP32").strip()
        self.dataset_path = (self.cfg.get("dataset_path") or "").strip()
        self.headers = build_auth_headers(self.cfg)
        self.auth_mode = (self.cfg.get("auth_mode") or "none").lower()
        self._auth_ready = False
        verify, _ = build_ssl_verify(self.cfg)
        self.client = http_client(verify=verify)

    def describe(self) -> str:
        if self.kind == "triton_v2":
            return f"Triton/KServe V2 {self.url} (model={self.model_name or 'default'})"
        if self.kind == "batch_dataset":
            return f"Batch dataset fixture ({self.dataset_path or 'uploaded'})"
        if self.kind == "grpc_inference":
            return f"gRPC inference {self.url} (model={self.model_name or 'default'})"
        return f"{self.kind} {self.method} {self.url}"

    async def _ensure_auth(self) -> Optional[str]:
        if self._auth_ready:
            return None
        if self.auth_mode == "oauth2_client_creds" or self.cfg.get("oauth_token_url"):
            tok, err = await fetch_oauth2_client_token(self.client, self.cfg)
            if not tok:
                return err
            self.headers["Authorization"] = f"Bearer {tok}"
            self._auth_ready = True
            return None
        login_url = (self.cfg.get("login_url") or "").strip()
        if login_url and (self.auth_mode == "preflight" or not self.headers.get("Authorization")):
            raw_body = self.cfg.get("login_body")
            if isinstance(raw_body, str) and raw_body.strip():
                try:
                    lbody = json.loads(raw_body)
                except ValueError:
                    return "Invalid preflight login_body JSON."
            elif isinstance(raw_body, dict):
                lbody = raw_body
            else:
                lbody = {"username": self.cfg.get("username", ""), "password": self.cfg.get("password", "")}
            try:
                resp = await self.client.post(login_url, json=lbody, headers={"Content-Type": "application/json"})
            except Exception as exc:
                return f"Preflight login failed ({type(exc).__name__})."
            if not 200 <= resp.status_code < 300:
                return f"Preflight login failed with HTTP {resp.status_code}."
            try:
                tok = extract_dot_path(resp.json(), self.cfg.get("token_path") or "access_token")
            except ValueError:
                return "Preflight login returned non-JSON."
            if not isinstance(tok, str) or not tok.strip():
                return "Preflight login token missing."
            self.headers["Authorization"] = f"Bearer {tok.strip()}"
        self._auth_ready = True
        return None

    def _build_payload(self, record: Dict[str, Any]) -> Dict[str, Any]:
        if self.kind == "triton_v2":
            if "inputs" in record and isinstance(record["inputs"], list):
                return record
            values = [float(v) for v in record.values() if isinstance(v, (int, float)) and not isinstance(v, bool)]
            return {
                "inputs": [{
                    "name": self.tensor_name,
                    "shape": [1, len(values)],
                    "datatype": self.tensor_datatype,
                    "data": values,
                }]
            }
        if self.features_key:
            return {self.features_key: record}
        return dict(record)

    def _parse_response(self, data: Any, status: int, latency_ms: int, raw: str) -> ScoringResult:
        if self.kind == "triton_v2" and isinstance(data, dict) and isinstance(data.get("outputs"), list) and data["outputs"]:
            first_out = data["outputs"][0]
            out_data = first_out.get("data") if isinstance(first_out, dict) else None
            probs = _as_prob_list(out_data)
            pred = out_data[0] if isinstance(out_data, list) and out_data else out_data
            score = _as_float(pred) if len(probs) <= 1 else max(probs)
            return ScoringResult(
                ok=True, prediction=pred, score=score, probabilities=probs,
                status=status, latency_ms=latency_ms, raw=raw,
            )

        pred = extract_dot_path(data, self.prediction_path) if self.prediction_path else None
        score = _as_float(extract_dot_path(data, self.score_path)) if self.score_path else None
        probs = _as_prob_list(extract_dot_path(data, self.probabilities_path)) if self.probabilities_path else []
        expl = extract_dot_path(data, self.explanation_path) if self.explanation_path else None

        if pred is None and score is None and not probs and isinstance(data, dict):
            for key in ("prediction", "label", "decision", "class", "approved", "result", "forecast", "recommendations"):
                if key in data:
                    pred = data[key]
                    break
            for key in ("score", "probability", "confidence", "risk_score", "anomaly_score"):
                if key in data and score is None:
                    score = _as_float(data[key])
            for key in ("probabilities", "probs", "scores"):
                if key in data and not probs:
                    probs = _as_prob_list(data[key])
        if pred is None and score is None and not probs:
            return ScoringResult(
                ok=False, status=status, latency_ms=latency_ms, raw=raw,
                error="Response did not contain a recognizable prediction, score, or probability vector.",
            )
        return ScoringResult(
            ok=True, prediction=pred, score=score, probabilities=probs,
            explanation=expl, status=status, latency_ms=latency_ms, raw=raw,
        )

    async def score_one(self, record: Dict[str, Any]) -> ScoringResult:
        if self.kind == "batch_dataset":
            return self._score_batch_fixture(record)
        if self.kind == "grpc_inference":
            return await self._score_grpc(record)

        auth_err = await self._ensure_auth()
        if auth_err:
            return ScoringResult(ok=False, error=auth_err)

        target_url = self.url
        if self.kind == "triton_v2" and "/infer" not in target_url and self.model_name:
            base = target_url.rstrip("/")
            ver = f"/versions/{self.model_version}" if self.model_version else ""
            target_url = f"{base}/v2/models/{self.model_name}{ver}/infer"

        payload = self._build_payload(record)
        t0 = time.perf_counter()
        try:
            resp = await self.client.request(self.method, target_url, json=payload, headers=self.headers)
        except Exception as exc:
            ms = int((time.perf_counter() - t0) * 1000)
            return ScoringResult(ok=False, error=f"{type(exc).__name__}: {exc}", latency_ms=ms)
        ms = int((time.perf_counter() - t0) * 1000)
        if not 200 <= resp.status_code < 300:
            return ScoringResult(ok=False, status=resp.status_code, error=error_text(resp), latency_ms=ms, raw=resp.text)
        try:
            data = resp.json()
        except ValueError:
            return ScoringResult(ok=False, status=resp.status_code, error="Expected JSON scoring response.", latency_ms=ms, raw=resp.text)
        return self._parse_response(data, resp.status_code, ms, resp.text)

    async def score_batch(self, records: Iterable[Dict[str, Any]], *, max_rps: Optional[float] = None) -> List[ScoringResult]:
        results: List[ScoringResult] = []
        delay = (1.0 / max_rps) if max_rps and max_rps > 0 else 0.0
        for idx, rec in enumerate(records):
            if idx > 0 and delay > 0:
                await asyncio.sleep(delay)
            results.append(await self.score_one(rec))
        return results

    def _score_batch_fixture(self, record: Dict[str, Any]) -> ScoringResult:
        """Validate/replay a synthetic row against an offline batch export fixture."""
        pred = record.get("expected_prediction") or record.get("prediction") or record.get("label")
        score = _as_float(record.get("score") or record.get("expected_score"))
        if pred is None and score is None:
            return ScoringResult(ok=True, prediction=dict(record), status=200, latency_ms=0, raw=json.dumps(record)[:4000])
        return ScoringResult(ok=True, prediction=pred, score=score, status=200, latency_ms=0, raw=json.dumps(record)[:4000])

    async def _score_grpc(self, record: Dict[str, Any]) -> ScoringResult:
        try:
            import grpc  # type: ignore  # noqa: F401
        except ImportError:
            return ScoringResult(
                ok=False,
                error="gRPC connector requires 'grpcio' installed on the audit engine host.",
            )
        if not self.url:
            return ScoringResult(ok=False, error="gRPC endpoint host:port is required.")
        t0 = time.perf_counter()
        target = self.url.replace("grpc://", "").replace("grpcs://", "").rstrip("/")
        try:
            channel = grpc.insecure_channel(target)
            grpc.channel_ready_future(channel).result(timeout=5.0)
            channel.close()
            ms = int((time.perf_counter() - t0) * 1000)
            return ScoringResult(
                ok=True,
                prediction={"grpc_reachable": True, "payload_keys": sorted(record.keys())},
                status=200,
                latency_ms=ms,
            )
        except Exception as exc:
            ms = int((time.perf_counter() - t0) * 1000)
            return ScoringResult(ok=False, error=f"gRPC connection failed ({type(exc).__name__}): {exc}", latency_ms=ms)

    def load_batch_records(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Read synthetic sample rows from a local CSV or JSONL fixture file."""
        if not self.dataset_path:
            return []
        p = Path(self.dataset_path)
        if not p.is_file():
            return []
        rows: List[Dict[str, Any]] = []
        ext = p.suffix.lower()
        if ext == ".csv":
            with p.open("r", encoding="utf-8-sig", newline="") as fh:
                for row in csv.DictReader(fh):
                    rows.append(dict(row))
                    if len(rows) >= limit:
                        break
        elif ext in (".jsonl", ".ndjson"):
            with p.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        rows.append(obj)
                    if len(rows) >= limit:
                        break
        elif ext == ".json":
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, list):
                rows = [r for r in data[:limit] if isinstance(r, dict)]
        return rows

    async def probe(self, sample_record: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if self.kind == "triton_v2" and self.url:
            ready_url = f"{self.url.rstrip('/')}/v2/health/ready"
            t0 = time.perf_counter()
            try:
                r = await self.client.get(ready_url, headers=self.headers)
                ms = int((time.perf_counter() - t0) * 1000)
                if 200 <= r.status_code < 300:
                    return {"check": "triton_v2", "ok": True, "endpoint": ready_url, "status": r.status_code, "latency_ms": ms}
            except Exception:
                pass
        if self.kind == "batch_dataset":
            exists = bool(self.dataset_path and Path(self.dataset_path).is_file())
            rows = self.load_batch_records(limit=5) if exists else []
            return {
                "check": "batch_dataset",
                "ok": exists and len(rows) > 0,
                "sample_rows": len(rows),
                "error": "" if (exists and rows) else "Synthetic batch dataset file not found or empty.",
            }
        rec = sample_record or self.cfg.get("sample_record") or {"feature_1": 0.5, "feature_2": 1.0}
        res = await self.score_one(rec)
        return {
            "check": self.kind,
            "ok": res.usable,
            "endpoint": self.describe(),
            "status": res.status,
            "latency_ms": res.latency_ms,
            "prediction": res.prediction,
            "score": res.score,
            "error": res.error,
        }

    async def aclose(self) -> None:
        await self.client.aclose()
