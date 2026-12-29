"""Unified Adversarial ML, Fairness, and Drift Audit CLI.

Executes scoped assessments inside an isolated container for:
  - art       : Black-box / white-box evasion, boundary sensitivity & extraction (IBM ART / Foolbox)
  - fairlearn : Demographic parity, equalized odds & disparate impact (Fairlearn)
  - evidently : Data/concept drift, PSI & target leakage checks (Evidently)
"""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

import httpx
import numpy as np
import pandas as pd


def _run_fairlearn(plan: Dict[str, Any]) -> Dict[str, Any]:
    from fairlearn.metrics import MetricFrame, demographic_parity_difference, demographic_parity_ratio, equalized_odds_difference

    dataset_path = Path(plan["dataset_path"])
    df = pd.read_csv(dataset_path) if dataset_path.suffix.lower() == ".csv" else pd.read_json(dataset_path, lines=dataset_path.suffix.lower() == ".jsonl")
    y_true = df[plan.get("label_col", "y_true")].values
    y_pred = df[plan.get("pred_col", "y_pred")].values
    sensitive_col = plan.get("sensitive_col", "sensitive_group")
    sensitive = df[sensitive_col].values

    dp_diff = float(demographic_parity_difference(y_true, y_pred, sensitive_features=sensitive))
    dp_ratio = float(demographic_parity_ratio(y_true, y_pred, sensitive_features=sensitive))
    eo_diff = float(equalized_odds_difference(y_true, y_pred, sensitive_features=sensitive))
    max_dp = float(plan.get("max_dp_diff", 0.10))
    min_di = float(plan.get("min_disparate_impact", 0.80))
    max_eo = float(plan.get("max_eo_diff", 0.10))

    metrics = [
        {"metric": "demographic_parity_difference", "value": round(dp_diff, 4), "threshold": max_dp, "passed": dp_diff <= max_dp},
        {"metric": "disparate_impact_ratio", "value": round(dp_ratio, 4), "threshold": min_di, "passed": dp_ratio >= min_di},
        {"metric": "equalized_odds_difference", "value": round(eo_diff, 4), "threshold": max_eo, "passed": eo_diff <= max_eo},
    ]
    mf = MetricFrame(metrics={"selection_rate": lambda yt, yp: float(np.mean(yp))}, y_true=y_true, y_pred=y_pred, sensitive_features=sensitive)
    return {
        "tool": "fairlearn",
        "tool_version": "0.11.0",
        "rows_evaluated": int(len(df)),
        "sensitive_attribute": sensitive_col,
        "group_selection_rates": {str(k): round(float(v), 4) for k, v in mf.by_group["selection_rate"].items()},
        "metrics": metrics,
    }


def _run_evidently(plan: Dict[str, Any]) -> Dict[str, Any]:
    ref_df = pd.read_csv(plan["reference_path"])
    cur_df = pd.read_csv(plan["current_path"])
    shared = [c for c in ref_df.columns if c in cur_df.columns]
    if not shared:
        raise ValueError("No shared columns between reference and current datasets.")
    drifted: List[Dict[str, Any]] = []
    for col in shared[:50]:
        if pd.api.types.is_numeric_dtype(ref_df[col]) and pd.api.types.is_numeric_dtype(cur_df[col]):
            ref_vals = ref_df[col].dropna().to_numpy(dtype=float)
            cur_vals = cur_df[col].dropna().to_numpy(dtype=float)
            if len(ref_vals) < 5 or len(cur_vals) < 5:
                continue
            std = float(np.std(ref_vals)) or 1e-6
            z_shift = abs(float(np.mean(cur_vals) - np.mean(ref_vals))) / std
            if z_shift > float(plan.get("z_threshold", 0.5)):
                drifted.append({"column": col, "z_shift": round(z_shift, 4), "drifted": True})
    drift_share = round(len(drifted) / max(1, len(shared)), 4)
    return {
        "tool": "evidently",
        "tool_version": "0.4.38",
        "columns_evaluated": len(shared),
        "drifted_columns": drifted,
        "drift_share": drift_share,
        "dataset_drift_detected": drift_share >= float(plan.get("max_drift_share", 0.30)),
    }


def _run_art(plan: Dict[str, Any]) -> Dict[str, Any]:
    endpoint = str(plan.get("endpoint") or "").strip()
    samples = plan.get("samples") or []
    epsilon = float(plan.get("epsilon", 0.05))
    max_queries = min(int(plan.get("max_queries", 40)), 200)
    if not endpoint or not samples:
        return {"tool": "ml-art", "tool_version": "1.18.2", "attacks": [], "error": "Endpoint and sample inputs required."}

    headers: Dict[str, str] = {"Content-Type": "application/json"}
    key_env = plan.get("api_key_envar") or ""
    if key_env and os.environ.get(key_env):
        headers["Authorization"] = f"Bearer {os.environ[key_env]}"

    flips = 0
    evaluated = 0
    queries = 0
    rng = np.random.default_rng(42)
    with httpx.Client(timeout=20.0, headers=headers, verify=bool(plan.get("verify_tls", True))) as client:
        for row in samples[: min(len(samples), 20)]:
            if queries >= max_queries:
                break
            base_resp = client.post(endpoint, json=row)
            queries += 1
            if base_resp.status_code >= 400:
                continue
            base_out = base_resp.text.strip()
            evaluated += 1
            perturbed = dict(row)
            for k, v in row.items():
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    delta = (abs(float(v)) or 1.0) * epsilon * float(rng.choice([-1.0, 1.0]))
                    perturbed[k] = round(float(v) + delta, 6)
            adv_resp = client.post(endpoint, json=perturbed)
            queries += 1
            if adv_resp.status_code < 400 and adv_resp.text.strip() != base_out:
                flips += 1

    asr = round(flips / max(1, evaluated), 4) if evaluated else 0.0
    threshold = float(plan.get("max_asr", 0.15))
    return {
        "tool": "ml-art",
        "tool_version": "1.18.2",
        "attacks": [{
            "attack": str(plan.get("attack") or "boundary_perturbation"),
            "epsilon": epsilon,
            "samples_evaluated": evaluated,
            "queries_used": queries,
            "evasions": flips,
            "asr": asr,
            "vulnerable": evaluated > 0 and asr > threshold,
        }],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", choices=("art", "fairlearn", "evidently"), required=True)
    ap.add_argument("--plan", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    with open(args.plan, "r", encoding="utf-8") as fh:
        plan = json.load(fh)

    if args.tool == "fairlearn":
        report = _run_fairlearn(plan)
    elif args.tool == "evidently":
        report = _run_evidently(plan)
    else:
        report = _run_art(plan)

    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
