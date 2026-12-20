"""Offline, scoped comparisons of independently supplied baselines and observations.

Only the engine operator configures roots. Target definitions cannot select paths,
submit expected outcomes, or self-certify a checklist result.
"""

import hashlib
import json
import math
import os
import re
from datetime import datetime, timezone
from pathlib import Path


def _digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str, allow_nan=False)
    return hashlib.sha256(data.encode()).hexdigest()


def binding(target, mode, providers=None):
    # Run timestamps and UI edits to descriptions should not invalidate a deployment.
    keys = ("organization_id", "project_id", "id", "type", "connection", "inference", "context")
    return _digest([mode, providers or {}, {k: target.get(k) for k in keys}])


def _read(root, key):
    path = root / (key + ".json")
    if path.resolve().parent != root or path.is_symlink():
        raise ValueError("Invalid evidence path")
    with path.open("rb") as fh:
        raw = fh.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError("Evidence file too large")

    def unique(pairs):
        data = dict(pairs)
        if len(data) != len(pairs):
            raise ValueError("Duplicate key")
        return data

    doc = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(doc, dict) or doc.get("binding") != key or type(doc.get("schema")) is not int or doc["schema"] != 1:
        raise ValueError("Invalid evidence binding")
    if not isinstance(doc.get("controls"), dict):
        raise ValueError("Missing controls")
    return doc


def _time(value):
    stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("Timezone required")
    return stamp


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def _compare(rule, value):
    if not isinstance(rule, dict) or len(rule) != 1:
        return None
    op, expected = next(iter(rule.items()))
    if op == "equals":
        if type(expected) is not type(value) or not isinstance(value, (str, int, float, bool)):
            return None
        if isinstance(value, str) and not value.strip():
            return None
        return value == expected
    if _number(value) and _number(expected):
        if op == "min":
            return value >= expected
        if op == "max":
            return value <= expected
    return None


def evaluate(baseline, observations, applicable, now):
    revision = baseline.get("revision")
    if not isinstance(revision, str) or not revision.strip() or revision != observations.get("revision"):
        raise ValueError("Revision mismatch")
    observed = _time(observations.get("observed_at"))
    expires = _time(baseline.get("valid_until"))
    if not (_time(baseline.get("valid_from")) <= observed <= now < expires):
        raise ValueError("Outside evidence validity period")
    results = {}
    for cid in sorted(applicable):
        cases = baseline["controls"].get(cid)
        actual = observations["controls"].get(cid)
        if cid not in baseline["controls"] and actual is None:
            continue
        if not isinstance(cases, dict) or not cases or not isinstance(actual, dict):
            results[cid] = {"status": "not_tested", "reason": "Missing baseline or observations."}
            continue
        if len(cases) > 500 or any(not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", k) for k in cases):
            raise ValueError("Invalid case list")
        decisions = {}
        for key, rule in cases.items():
            sample = actual.get(key)
            if (not isinstance(sample, dict) or sample.get("execution") != "succeeded"
                    or not re.fullmatch("[0-9a-f]{64}", str(sample.get("evidence_sha256", "")))):
                decisions[key] = None
            else:
                decisions[key] = _compare(rule, sample.get("value"))
        missing = sum(v is None for v in decisions.values())
        failed = sum(v is False for v in decisions.values())
        results[cid] = {
            "status": "fail" if failed else "not_tested" if missing else "pass",
            "expected_cases": len(cases), "missing": missing, "failed": failed,
            "case_digest": _digest([cases, actual]),
            "reason": "Missing or invalid case evidence." if missing else "",
        }
    return {"baseline_sha256": _digest(baseline), "observations_sha256": _digest(observations),
            "revision_sha256": _digest(revision), "valid_until": expires.isoformat(), "results": results}


def snapshot(target, mode, applicable, providers=None):
    key = binding(target, mode, providers)
    meta = {"binding": key, "results": {}, "state": "not_configured"}
    paths = [os.getenv(name) for name in ("AUDIT_BASELINE_ROOT", "AUDIT_EVIDENCE_ROOT")]
    if not any(paths):
        return meta
    try:
        if not all(paths):
            raise ValueError("Two distinct roots required")
        roots = [Path(raw).resolve(strict=True) for raw in paths]
        if roots[0] == roots[1] or any(not root.is_dir() for root in roots):
            raise ValueError("Two distinct directories required")
        base, obs = (_read(root, key) for root in roots)
        return {**meta, "state": "loaded", **evaluate(base, obs, applicable, datetime.now(timezone.utc))}
    except FileNotFoundError:
        return {**meta, "state": "missing"}
    except (OSError, ValueError, TypeError, OverflowError, RecursionError, RuntimeError):
        return {**meta, "state": "invalid_or_expired"}


def current_result(pack, cid):
    result = (pack.get("results") or {}).get(cid)
    if not result:
        return None
    if datetime.now(timezone.utc) >= _time(pack["valid_until"]):
        return {"status": "not_tested", "reason": "Approved evidence expired. Generate a fresh plan."}
    return result
