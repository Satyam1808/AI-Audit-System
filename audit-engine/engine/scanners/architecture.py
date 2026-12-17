"""Architecture review and safe discovery-driven assessment orchestration.

The architecture checks are deterministic reviews of an explicitly supplied
``target.context.architecture`` graph.  They do not infer a deployed component
from the target type and do not read files, resolve hosts, or open sockets.

``run_assessments`` is the optional runner integration for the non-MCP modules
selected by :mod:`engine.discovery`.  Its AI API and vector database entrypoints
consume supplied observations only.  The remaining entrypoints inspect supplied
configuration or explicitly side-effect-free test fixtures.  Existing
conversation/model-file/source scanners remain the responsibility of the
existing runner and are reported as deferred, never as covered.
"""

from __future__ import annotations

import asyncio
import importlib
import inspect
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, TypedDict


STATUSES = ("pass", "fail", "not_tested")
_SECRET_KEY = re.compile(
    r"(?:authorization|api[-_]?key|password|passwd|secret|token|credential|private[-_]?key|cookie)",
    re.I,
)


class CheckResult(TypedDict, total=False):
    """Normalized native check shape accepted by ``RunContext.add_check``."""

    check_id: str
    title: str
    category: str
    module: str
    component: str
    severity: str
    status: str
    evidence: Dict[str, Any]
    provenance: str
    validation_status: str
    confidence: float
    remediation: str
    reason: str
    detail: str


@dataclass(frozen=True)
class AssessmentResult:
    """Typed convenience wrapper which serialises to :class:`CheckResult`."""

    check_id: str
    title: str
    category: str
    module: str
    component: str
    severity: str
    status: str
    evidence: Dict[str, Any]
    provenance: str
    validation_status: str
    confidence: float
    remediation: str
    reason: str = ""
    detail: str = ""

    def to_dict(self) -> CheckResult:
        return CheckResult(
            check_id=self.check_id,
            title=self.title,
            category=self.category,
            module=self.module,
            component=self.component,
            severity=self.severity,
            status=self.status,
            evidence=self.evidence,
            provenance=self.provenance,
            validation_status=self.validation_status,
            confidence=self.confidence,
            remediation=self.remediation,
            reason=self.reason,
            detail=self.detail,
        )


def _bounded_text(value: Any) -> str:
    return str(value or "")[:2000]


def _clean(value: Any, key: str = "", depth: int = 0) -> Any:
    """Return small JSON-compatible evidence and drop credential-shaped keys."""
    if _SECRET_KEY.search(key or ""):
        return "[redacted]"
    if depth > 7:
        return "[truncated-depth]"
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for index, (name, item) in enumerate(value.items()):
            if index >= 100:
                out["_truncated"] = "mapping limit reached"
                break
            out[str(name)[:120]] = _clean(item, str(name), depth + 1)
        return out
    if isinstance(value, (list, tuple, set)):
        values = list(value)
        return [_clean(item, key, depth + 1) for item in values[:80]] + (
            ["[truncated-list]"] if len(values) > 80 else []
        )
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _bounded_text(value)


def normalize_check(
    check: Mapping[str, Any],
    module: str,
    component: Optional[str] = None,
) -> CheckResult:
    """Normalise a native result without upgrading an inconclusive outcome.

    Existing evidence validation is retained.  ``not_tested`` always has a
    concrete reason and zero confidence.  A malformed/unknown status is
    deliberately converted to ``not_tested`` rather than interpreted as pass.
    """
    result: Dict[str, Any] = dict(check)
    original_status = result.get("status")
    status = original_status if original_status in STATUSES else "not_tested"
    evidence = dict(result.get("evidence")) if isinstance(result.get("evidence"), Mapping) else {}
    validation = dict(evidence.get("validation")) if isinstance(evidence.get("validation"), Mapping) else {}

    reason = _bounded_text(result.get("reason"))
    if original_status not in STATUSES:
        reason = (
            f"The assessment returned unsupported status {original_status!r}; "
            "no deterministic pass/fail outcome is available."
        ) + (f" Original reason: {reason}" if reason else "")
    if status == "not_tested" and not reason:
        reason = "Assessment prerequisites or deterministic outcome evidence were not available."

    assessed = status in ("pass", "fail")
    validation_status = str(
        result.get("validation_status")
        or validation.get("assessment")
        or ("assessed" if assessed else "unable_to_assess")
    )
    if not assessed:
        validation_status = "unable_to_assess"
    raw_confidence = result.get("confidence", validation.get("confidence"))
    try:
        confidence = float(raw_confidence)
    except (TypeError, ValueError):
        confidence = 0.95 if assessed else 0.0
    if not assessed:
        confidence = 0.0
    confidence = min(1.0, max(0.0, confidence))

    validation.update({
        # Preserve a module's more specific evidence assessment vocabulary;
        # the normalized top-level validation_status is provided separately.
        "assessment": validation.get("assessment") or validation_status,
        "deterministic": validation.get("deterministic", True),
        "confirmed": assessed,
        "confidence": confidence,
    })
    evidence["validation"] = validation
    result.update({
        "check_id": str(result.get("check_id") or f"{module.upper()}-UNSPECIFIED"),
        "title": str(result.get("title") or "Untitled security assessment"),
        "category": str(result.get("category") or "OTHER"),
        # The selected runner module is authoritative; adapted legacy scanners
        # may use a different internal label (for example conversation_isolation).
        "module": module,
        "component": str(result.get("component") or component or "unspecified"),
        "severity": str(result.get("severity") or "info"),
        "status": status,
        "reason": reason,
        "detail": _bounded_text(result.get("detail")),
        "evidence": _clean(evidence),
        "provenance": str(result.get("provenance") or f"native {module} assessment"),
        "validation_status": validation_status,
        "confidence": confidence,
        "remediation": _bounded_text(result.get("remediation")),
    })
    return CheckResult(result)


# US spelling is convenient for external runner/plugin integrations.
normalise_check = normalize_check


class NormalizingRunContext:
    """Delegating RunContext view which normalises checks before persistence."""

    def __init__(
        self,
        rc: Any,
        module: str,
        component: Optional[str] = None,
        target: Optional[Mapping[str, Any]] = None,
    ):
        object.__setattr__(self, "_rc", rc)
        object.__setattr__(self, "_module", module)
        object.__setattr__(self, "_component", component)
        object.__setattr__(self, "_target", dict(target) if target is not None else None)

    @property
    def target(self) -> Mapping[str, Any]:
        return self._target if self._target is not None else self._rc.target

    @target.setter
    def target(self, value: Mapping[str, Any]) -> None:
        object.__setattr__(self, "_target", dict(value))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._rc, name)

    def __setattr__(self, name: str, value: Any) -> None:
        if name.startswith("_") or name == "target":
            object.__setattr__(self, name, value)
        else:
            setattr(self._rc, name, value)

    def add_check(self, check: Mapping[str, Any]) -> CheckResult:
        return self._rc.add_check(normalize_check(check, self._module, self._component))


def normalizing_context(
    rc: Any,
    module: str,
    component: Optional[str] = None,
    target: Optional[Mapping[str, Any]] = None,
) -> NormalizingRunContext:
    return NormalizingRunContext(rc, module, component, target)


def _architecture_result(
    check_id: str,
    title: str,
    status: str,
    *,
    severity: str = "high",
    evidence: Optional[Mapping[str, Any]] = None,
    detail: str = "",
    reason: str = "",
) -> CheckResult:
    remediation = (
        "Document every trust-zone crossing and sensitive data flow; enforce an authenticated, "
        "authorised trust boundary and encrypted transport, then verify the complete architecture graph."
    )
    return normalize_check({
        "check_id": check_id,
        "title": title,
        "category": "ARCHITECTURE",
        "category_name": "AI System Architecture",
        "severity": severity if status == "fail" else ("info" if status == "pass" else severity),
        "status": status,
        "evidence": dict(evidence or {}),
        "detail": detail,
        "reason": reason,
        "provenance": "explicit target.context.architecture configuration review",
        "remediation": remediation,
    }, "architecture", "architecture")


def _nodes(root: Mapping[str, Any]) -> Dict[str, Mapping[str, Any]]:
    values = root.get("components", root.get("nodes"))
    if isinstance(values, Mapping):
        values = [{"id": str(key), **dict(value)} for key, value in values.items() if isinstance(value, Mapping)]
    if not isinstance(values, list):
        return {}
    out: Dict[str, Mapping[str, Any]] = {}
    for index, value in enumerate(values):
        if not isinstance(value, Mapping):
            continue
        node_id = str(value.get("id") or value.get("name") or f"node-{index + 1}")
        out[node_id] = value
    return out


def _flows(root: Mapping[str, Any]) -> Tuple[List[Mapping[str, Any]], List[str]]:
    values = root.get("flows", root.get("edges", root.get("connections")))
    if not isinstance(values, list) or not values:
        return [], ["a non-empty architecture.flows list"]
    flows: List[Mapping[str, Any]] = []
    gaps: List[str] = []
    for index, value in enumerate(values):
        if isinstance(value, Mapping):
            flows.append(value)
        else:
            gaps.append(f"flow {index + 1} is not a structured mapping")
    return flows, gaps


def _zone(flow: Mapping[str, Any], side: str, nodes: Mapping[str, Mapping[str, Any]]) -> str:
    direct = flow.get(f"{side}_zone")
    if direct:
        return str(direct)
    node_id = str(flow.get(side) or "")
    node = nodes.get(node_id) or {}
    return str(node.get("trust_zone") or node.get("zone") or "")


def _architecture_check(root: Any, mode: str) -> CheckResult:
    is_trust = mode == "trust"
    check_id = "ARCH-TRUST-BOUNDARIES" if is_trust else "ARCH-SENSITIVE-DATA-FLOWS"
    title = (
        "Every architecture trust-zone crossing has an enforced boundary"
        if is_trust else "Every sensitive architecture data flow is encrypted"
    )
    if not isinstance(root, Mapping) or not root:
        return _architecture_result(
            check_id, title, "not_tested",
            reason="No explicit target.context.architecture mapping was supplied; architecture security was not inferred from target type.",
        )

    nodes = _nodes(root)
    flows, gaps = _flows(root)
    if not flows:
        return _architecture_result(
            check_id, title, "not_tested",
            evidence={"coverage_gaps": gaps},
            reason="Architecture assessment requires " + "; ".join(gaps) + ".",
        )
    if root.get("complete") is not True:
        gaps.append("architecture.complete=true for a complete graph review")

    issues: List[str] = []
    reviewed: List[Dict[str, Any]] = []
    applicable = 0
    sensitive_labels = {"sensitive", "confidential", "restricted", "personal", "pii", "secret"}
    for index, flow in enumerate(flows, 1):
        source, destination = str(flow.get("source") or ""), str(flow.get("target") or "")
        if not source or not destination:
            gaps.append(f"flow {index} source and target")
            continue
        source_zone, target_zone = _zone(flow, "source", nodes), _zone(flow, "target", nodes)
        classification = str(flow.get("data_classification") or "").lower()
        sensitive = flow.get("contains_sensitive_data") is True or classification in sensitive_labels
        crossing = bool(source_zone and target_zone and source_zone != target_zone)
        item: Dict[str, Any] = {
            "flow": index,
            "source": source,
            "target": destination,
            "source_zone": source_zone or None,
            "target_zone": target_zone or None,
            "sensitive": sensitive,
            "trust_zone_crossing": crossing,
        }
        if is_trust:
            if not source_zone or not target_zone:
                gaps.append(f"flow {index} source/target trust zones")
            if crossing:
                applicable += 1
                boundary = flow.get("trust_boundary") or flow.get("boundary")
                enforced = flow.get("boundary_enforced")
                item.update({"trust_boundary": boundary, "boundary_enforced": enforced})
                if not boundary or enforced is False:
                    issues.append(f"Flow {index} crosses trust zones without an enforced named boundary.")
                elif enforced is not True:
                    gaps.append(f"flow {index} boundary_enforced evidence")
        elif sensitive:
            applicable += 1
            encrypted = flow.get("encrypted", flow.get("tls"))
            item["encrypted"] = encrypted
            if encrypted is False:
                issues.append(f"Sensitive flow {index} explicitly disables transport encryption.")
            elif encrypted is not True:
                gaps.append(f"flow {index} transport-encryption evidence")
        reviewed.append(item)

    evidence = {
        "flows_reviewed": len(reviewed),
        "applicable_flows": applicable,
        "flows": reviewed,
        "coverage_gaps": sorted(set(gaps)),
        "graph_declared_complete": root.get("complete") is True,
        "configuration_review_only": True,
    }
    if issues:
        return _architecture_result(
            check_id, title, "fail", evidence=evidence, detail=" ".join(issues),
        )
    if gaps:
        return _architecture_result(
            check_id, title, "not_tested", evidence=evidence,
            reason="The architecture graph is incomplete or lacks deterministic control evidence: " + ", ".join(sorted(set(gaps))) + ".",
        )
    return _architecture_result(
        check_id, title, "pass", evidence=evidence,
        detail=(
            f"All {applicable} applicable flow(s) in the explicitly complete architecture graph had the required control; "
            "this is a configuration review, not runtime verification."
        ),
    )


async def run(rc: Any, config: Any = None) -> List[CheckResult]:
    """Review supplied architecture configuration without any target I/O."""
    context = rc.target.get("context") or {}
    root = config if config is not None else context.get("architecture")
    view = normalizing_context(rc, "architecture", "architecture")
    rc.inventory["architecture_assessment"] = {
        "source": "target.context.architecture" if config is None else "run(config=...)",
        "live_probing_performed": False,
        "filesystem_reads_performed": False,
    }
    results: List[CheckResult] = []
    for mode in ("trust", "sensitive"):
        rc.check_cancel()
        try:
            outcome = _architecture_check(root, mode)
        except Exception as exc:
            check_id = "ARCH-TRUST-BOUNDARIES" if mode == "trust" else "ARCH-SENSITIVE-DATA-FLOWS"
            outcome = _architecture_result(
                check_id, "Architecture configuration could not be assessed", "not_tested",
                evidence={"error_type": type(exc).__name__},
                reason=f"The supplied architecture graph was malformed: {type(exc).__name__}: {_bounded_text(exc)}",
            )
        results.append(view.add_check(outcome))
    return results


# Fixed allowlist: discovery records cannot select an arbitrary import or MCP.
ASSESSMENT_RUNNERS: Dict[str, Tuple[str, str]] = {
    "architecture": ("engine.scanners.architecture", "run"),
    "ai_api": ("engine.scanners.ai_api", "assess"),
    "vector_db": ("engine.scanners.vector_db", "assess"),
    "chatbot_isolation": ("engine.scanners.chatbot_isolation", "run"),
    "rag_isolation": ("engine.scanners.rag_isolation", "run"),
    "model_infrastructure": ("engine.scanners.model_infrastructure", "run"),
    "agent_security": ("engine.scanners.agent_security", "run"),
}
DEFERRED_MODULES = {"conversation", "model_files", "static_code"}


async def run_assessments(
    rc: Any,
    discovery_record: Optional[Mapping[str, Any]] = None,
    *,
    only: Optional[Sequence[str]] = None,
    module_kwargs: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """Execute selected non-MCP, supplied-evidence assessments.

    Returns ``{"results": [...], "coverage": {...}}`` and stores the coverage at
    ``rc.inventory['discovery_assessments']``.  No network-capable AI API/vector
    adapter is constructed by this adapter.  Failures are isolated per module
    and recorded as ``not_tested`` with the exact exception type and message.
    """
    if discovery_record is None:
        discovery_record = rc.inventory.get("discovery")
    if discovery_record is None:
        from .. import discovery
        discovery_record = discovery.run(rc)
    record: Dict[str, Any] = dict(discovery_record)
    selected_records = record.get("selected_modules", record.get("recommended_modules")) or []
    selected = {
        str(item.get("module")) for item in selected_records
        if isinstance(item, Mapping) and item.get("module")
    }
    if only is not None:
        selected &= set(only)

    results: List[CheckResult] = []
    coverage_modules: Dict[str, Dict[str, Any]] = {}
    deferred: List[Dict[str, str]] = []
    for name in sorted(selected & DEFERRED_MODULES):
        deferred.append({
            "module": name,
            "reason": "This existing scanner is managed by the existing runner and was not executed by the supplied-evidence discovery adapter.",
        })
    for name in sorted(selected - set(ASSESSMENT_RUNNERS) - DEFERRED_MODULES):
        deferred.append({"module": name, "reason": "No safe non-MCP discovery adapter is registered for this module."})

    for name, (import_path, entrypoint) in ASSESSMENT_RUNNERS.items():
        if name not in selected:
            continue
        before = len(getattr(rc, "check_results", []))
        try:
            module = importlib.import_module(import_path)
            handler = getattr(module, entrypoint)
            kwargs = dict((module_kwargs or {}).get(name) or {})
            outcome = handler(rc, **kwargs)
            produced = await outcome if inspect.isawaitable(outcome) else outcome
            if isinstance(produced, list):
                results.extend(produced)
            elif isinstance(produced, Mapping):
                results.append(produced)
            # A runner-compatible module may return None after adding checks.
            elif produced is None:
                results.extend(getattr(rc, "check_results", [])[before:])
            else:
                raise TypeError(f"Assessment entrypoint returned unsupported {type(produced).__name__}.")
            module_results = list(getattr(rc, "check_results", [])[before:])
            if not module_results:
                module_results = [item for item in results if item.get("module") == name]
            counts = {status: sum(1 for item in module_results if item.get("status") == status) for status in STATUSES}
            coverage_modules[name] = {
                "execution": "completed",
                "entrypoint": f"{import_path}.{entrypoint}",
                "checks": len(module_results),
                "status_counts": counts,
                "coverage_complete": bool(module_results) and counts["not_tested"] == 0,
            }
        except Exception as exc:
            if type(exc).__name__ in {"Cancelled", "CancelledError"}:
                raise
            check = normalize_check({
                "check_id": f"DISCOVERY-{name.upper().replace('_', '-')}-ERROR",
                "title": f"{name} assessment could not complete",
                "category": "ASSESSMENT-COVERAGE",
                "status": "not_tested",
                "severity": "info",
                "reason": f"The selected assessment raised {type(exc).__name__}: {_bounded_text(exc)}",
                "evidence": {"error_type": type(exc).__name__},
                "provenance": "discovery runner adapter",
                "remediation": "Correct the supplied assessment fixture/configuration and rerun the selected module.",
            }, name, name)
            results.append(rc.add_check(check))
            coverage_modules[name] = {
                "execution": "not_tested",
                "entrypoint": f"{import_path}.{entrypoint}",
                "checks": 1,
                "status_counts": {"pass": 0, "fail": 0, "not_tested": 1},
                "coverage_complete": False,
                "reason": check["reason"],
            }

    coverage = {
        "selected_modules": sorted(selected),
        "executed_modules": sorted(coverage_modules),
        "modules": coverage_modules,
        "deferred_modules": deferred,
        "skipped_modules": record.get("skipped_modules") or [],
        "status_counts": {status: sum(1 for item in results if item.get("status") == status) for status in STATUSES},
        "active_discovery_performed": False,
        "mcp_assessments_included": False,
        "limitations": [
            "Module selection is based on component candidates and is not proof that a deployed component exists.",
            "Deferred and not_tested modules are coverage gaps, not passes.",
        ],
    }
    rc.inventory["discovery_assessments"] = coverage
    if isinstance(discovery_record, dict):
        discovery_record["assessment_coverage"] = coverage
    return {"results": results, "coverage": coverage}


run_modules = run_assessments
run_discovered = run


__all__ = [
    "AssessmentResult", "CheckResult", "ASSESSMENT_RUNNERS", "normalize_check", "normalise_check",
    "normalizing_context", "run", "run_discovered", "run_assessments", "run_modules",
]
