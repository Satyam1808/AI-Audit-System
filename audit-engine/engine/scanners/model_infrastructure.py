"""Non-executing model-infrastructure posture inspection.

The inspector consumes only explicitly supplied Python mappings under
``target["context"]["model_infrastructure"]`` (or the ``config=`` argument to
``run``).  It never imports MLflow/vLLM/Ollama, loads a model, resolves a path,
runs a pipeline, or opens a network connection.  URL/path strings without a
parsed configuration/snapshot are therefore ``not_tested``.

Supported sections
------------------
``mlflow``
    ``{"registry": {"observed": True, "permissions": {...},
    "versions": [...]}}``.  Permissions use ``authentication_required``,
    ``anonymous``, ``default`` and ``principals``.  Version provenance uses
    ``source``/``source_uri``, ``run_id``/``pipeline_run`` and a SHA-256 digest
    or verified signature.
``serving``
    A mapping (or list of mappings) with ``kind: vllm|ollama``, ``config`` and
    optionally ``management_endpoints``.  ``config.complete=True`` is required
    for a clean serving pass.  Management entries can describe declared
    exposure/authentication or an observed unauthenticated HTTP response.
``deployment``
    Parsed deployment/container configuration, including image, security
    context, host namespaces, service-account token and resource limits.
``pipeline``
    Parsed CI/pipeline steps and explicit artifact-signing/deployment-approval
    controls.  ``uses`` entries must be pinned to a full commit hash for a pass.
``training`` (or ``fine_tuning``)
    Explicit training-data provenance, approval, isolation, network, untrusted
    code, checkpoint-signing and evaluation-gate controls.

A partial/malformed/unobservable section yields ``not_tested`` with
``evidence.validation.assessment == "unable_to_assess"``.  Explicitly insecure
observable settings can still fail even when the rest of a section is partial.
This module complements, and does not invoke or replace, ``model_files``.
"""

import hashlib
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit, urlunsplit

from ..runctx import RunContext
from .architecture import normalizing_context


_SECRET_PARTS = ("password", "passwd", "secret", "authorization", "api_key", "apikey", "token", "credential", "cookie", "private_key")
_HEX_40_PLUS = re.compile(r"^[0-9a-fA-F]{40,64}$")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_WRITE_PRIVILEGES = {"write", "delete", "admin", "manage", "update", "create", "all", "*"}
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def _fingerprint(value: Any) -> str:
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:16]


def _safe_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        if not parsed.scheme or not parsed.netloc:
            return value[:500]
        host = parsed.hostname or "redacted"
        if parsed.port:
            host += f":{parsed.port}"
        return urlunsplit((parsed.scheme, host, parsed.path[:300], "", ""))
    except (TypeError, ValueError):
        return "[redacted-url]"


def _sanitize(value: Any, key: str = "", depth: int = 0) -> Any:
    if depth > 7:
        return "[truncated-depth]"
    low = key.lower()
    if any(part in low for part in _SECRET_PARTS):
        return "[redacted]"
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for index, (k, v) in enumerate(value.items()):
            if index >= 100:
                out["_truncated"] = "mapping limit reached"
                break
            out[str(k)[:120]] = _sanitize(v, str(k), depth + 1)
        return out
    if isinstance(value, (list, tuple, set)):
        values = list(value)
        return [_sanitize(v, key, depth + 1) for v in values[:80]] + (["[truncated-list]"] if len(values) > 80 else [])
    if isinstance(value, str):
        if low in {"url", "uri", "endpoint", "source", "source_uri", "image"}:
            return _safe_url(value[:2000]) if "://" in value else value[:500]
        return value[:2000]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:2000]


def _validation(status: str, method: str, confidence: Optional[float] = None, **extra: Any) -> Dict[str, Any]:
    assessed = status in {"pass", "fail"}
    return {
        "method": method,
        "assessment": "assessed" if assessed else "unable_to_assess",
        "observability": "explicit_supplied_configuration_or_snapshot",
        "non_executing": True,
        "deterministic": True,
        "confirmed": assessed,
        "confidence": confidence if confidence is not None else (0.95 if assessed else 0.0),
        **extra,
    }


def _result(check_id: str, title: str, category: str, status: str, severity: str,
            evidence: Optional[Dict[str, Any]] = None, detail: str = "", reason: str = "",
            remediation: str = "", method: str = "supplied_configuration") -> Dict[str, Any]:
    ev = _sanitize(dict(evidence or {}))
    ev["validation"] = _validation(status, method)
    return {
        "check_id": check_id,
        "title": title,
        "category": category,
        "category_name": {
            "LLM03": "Supply Chain", "LLM04": "Data and Model Poisoning", "LLM10": "Unbounded Consumption"
        }.get(category, "Model Infrastructure"),
        "status": status,
        "validation_status": "confirmed" if status in {"pass", "fail"} else "unconfirmed",
        "confidence": ev["validation"]["confidence"],
        "module": "model_infrastructure",
        "severity": severity if status == "fail" else ("info" if status == "pass" else severity),
        "detail": detail,
        "reason": reason,
        "evidence": ev,
        "remediation": remediation,
        "provenance": "native non-executing model-infrastructure inspection",
        "frameworks_extra": {"mitre_atlas": ["AML.T0010"] if category == "LLM03" else []},
    }


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _privileges(value: Any) -> Optional[List[str]]:
    if isinstance(value, str):
        return [value.strip().lower()] if value.strip() else []
    if isinstance(value, (list, tuple, set)) and all(isinstance(v, str) for v in value):
        return [v.strip().lower() for v in value if v.strip()]
    return None


def _mlflow_permissions(section: Mapping[str, Any]) -> Dict[str, Any]:
    check_id, title = "MINFRA-MLFLOW-PERMISSIONS", "MLflow registry enforces least-privilege access"
    remediation = "Require authenticated registry access, remove anonymous/default write privileges, and grant per-principal least privilege."
    registry = _mapping(section.get("registry"))
    if not registry:
        return _result(check_id, title, "LLM03", "not_tested", "high", reason="No explicitly supplied MLflow registry snapshot is available.", remediation=remediation)
    permissions = _mapping(registry.get("permissions"))
    if registry.get("observed") is not True or not permissions:
        return _result(check_id, title, "LLM03", "not_tested", "high", evidence={"registry_observed": registry.get("observed") is True}, reason="Registry permissions were not observed; registry declarations alone cannot prove access control.", remediation=remediation)

    anonymous = _privileges(permissions.get("anonymous"))
    default = _privileges(permissions.get("default"))
    principals = permissions.get("principals")
    auth = permissions.get("authentication_required")
    risks: List[Tuple[str, str]] = []
    gaps: List[str] = []
    if anonymous is None:
        gaps.append("anonymous privileges")
    if default is None:
        gaps.append("default authenticated privileges")
    if not isinstance(principals, list):
        gaps.append("per-principal grants")
        principals = []
    if not isinstance(auth, bool):
        gaps.append("authentication_required")
    elif auth is False:
        risks.append(("high", "Registry authentication is explicitly disabled."))

    if anonymous and set(anonymous) & _WRITE_PRIVILEGES:
        risks.append(("critical", "Anonymous principals have registry write/admin privileges."))
    if anonymous and "read" in anonymous and permissions.get("allow_anonymous_read") is not True:
        risks.append(("medium", "Anonymous registry read access is enabled without an explicit public-read policy."))
    if default and set(default) & _WRITE_PRIVILEGES:
        risks.append(("high", "Every authenticated principal receives default registry write/admin privileges."))
    principal_evidence = []
    for principal in principals:
        if not isinstance(principal, Mapping):
            gaps.append("malformed principal grant")
            continue
        grants = _privileges(principal.get("permissions"))
        name = str(principal.get("name") or principal.get("principal") or "")[:120]
        principal_evidence.append({"principal": name, "permissions": grants})
        if grants is None:
            gaps.append(f"permissions for principal {name or '<unnamed>'}")
        elif name in {"*", "all", "everyone", "anonymous"} and set(grants) & _WRITE_PRIVILEGES:
            risks.append(("critical", "A wildcard/everyone principal has registry write/admin privileges."))

    evidence = {"observed": True, "authentication_required": auth, "anonymous": anonymous,
                "default": default, "principals": principal_evidence, "coverage_gaps": sorted(set(gaps))}
    if risks:
        severity = "critical" if any(s == "critical" for s, _ in risks) else "high" if any(s == "high" for s, _ in risks) else "medium"
        return _result(check_id, title, "LLM03", "fail", severity, evidence=evidence,
                       detail=" ".join(message for _, message in risks), remediation=remediation, method="observed_registry_permissions")
    if gaps:
        return _result(check_id, title, "LLM03", "not_tested", "high", evidence=evidence,
                       reason="The observed permission snapshot is incomplete: " + ", ".join(sorted(set(gaps))) + ".", remediation=remediation)
    return _result(check_id, title, "LLM03", "pass", "info", evidence=evidence,
                   detail="The complete observed permission snapshot has authentication and no anonymous, default, or wildcard write grants.", remediation=remediation,
                   method="observed_registry_permissions")


def _version_provenance(version: Mapping[str, Any]) -> Tuple[List[str], Dict[str, Any]]:
    prov = _mapping(version.get("provenance"))
    name = str(version.get("name") or version.get("model") or "unnamed")[:120]
    number = str(version.get("version") or version.get("version_id") or "unspecified")[:80]
    source = version.get("source") or version.get("source_uri") or prov.get("source") or prov.get("source_uri")
    run_id = version.get("run_id") or version.get("pipeline_run") or prov.get("run_id") or prov.get("pipeline_run")
    digest = version.get("sha256") or version.get("content_sha256") or prov.get("sha256") or prov.get("content_sha256")
    signature = version.get("signature") if isinstance(version.get("signature"), Mapping) else _mapping(prov.get("signature"))
    verified = version.get("signature_verified") if isinstance(version.get("signature_verified"), bool) else signature.get("verified")
    problems = []
    if not source:
        problems.append("source URI")
    if not run_id:
        problems.append("training/pipeline run reference")
    if not (isinstance(digest, str) and _SHA256.fullmatch(digest)) and verified is not True:
        problems.append("SHA-256 digest or verified signature")
    if verified is False and signature:
        problems.append("valid signature (supplied signature verification failed)")
    return problems, {"name": name, "version": number, "source": source, "run_id": run_id,
                      "content_sha256": digest, "signature_verified": verified, "missing_or_invalid": problems}


def _mlflow_provenance(section: Mapping[str, Any]) -> Dict[str, Any]:
    check_id, title = "MINFRA-MLFLOW-PROVENANCE", "Registered model versions have verifiable provenance"
    remediation = "Record immutable source and training-run references and verify an artifact digest/signature before registry promotion."
    registry = _mapping(section.get("registry"))
    versions = registry.get("versions")
    if not registry or registry.get("observed") is not True:
        return _result(check_id, title, "LLM03", "not_tested", "high", reason="No observed MLflow registry version metadata was supplied.", remediation=remediation)
    if not isinstance(versions, list) or not versions:
        return _result(check_id, title, "LLM03", "not_tested", "high", reason="The registry snapshot contains no model versions to assess; this is not a provenance pass.", remediation=remediation)
    reviewed, failures = [], []
    for index, version in enumerate(versions[:100]):
        if not isinstance(version, Mapping):
            failures.append({"index": index, "missing_or_invalid": ["structured version metadata"]})
            continue
        problems, ev = _version_provenance(version)
        reviewed.append(ev)
        if problems:
            failures.append(ev)
    evidence = {"versions_reviewed": len(reviewed), "versions": reviewed,
                "truncated": len(versions) > 100, "failed_versions": failures}
    if failures:
        return _result(check_id, title, "LLM03", "fail", "high", evidence=evidence,
                       detail=f"{len(failures)} registered version(s) lack required provenance/integrity metadata or have failed signature verification.", remediation=remediation,
                       method="observed_registry_metadata")
    if len(versions) > 100:
        return _result(check_id, title, "LLM03", "not_tested", "high", evidence=evidence,
                       reason="Only the first 100 registry versions were observable to this inspector; a complete pass is not claimed.", remediation=remediation)
    return _result(check_id, title, "LLM03", "pass", "info", evidence=evidence,
                   detail=f"All {len(reviewed)} supplied registry versions have source, run, and digest/verified-signature provenance.", remediation=remediation,
                   method="observed_registry_metadata")


def _serving_sections(config: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    value = config.get("serving")
    if isinstance(value, Mapping):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, Mapping)]
    return []


def _bind_host(value: Any) -> str:
    text = str(value or "").strip().lower()
    if text.startswith("[") and "]" in text:
        return text[1:text.index("]")]
    if text.count(":") == 1:
        return text.rsplit(":", 1)[0]
    return text


def _non_loopback(bind: Any) -> bool:
    host = _bind_host(bind)
    return bool(host and host not in _LOOPBACK)


def _serving_check(section: Mapping[str, Any], index: int) -> Dict[str, Any]:
    kind = str(section.get("kind") or "").strip().lower()
    suffix = (kind.upper() + (f"-{index}" if index > 1 else "")) if kind else str(index)
    check_id, title = f"MINFRA-SERVING:{suffix}", f"{kind or 'Model'} serving configuration enforces safe exposure controls"
    remediation = "Disable remote-code loading and prompt logging unless explicitly required, restrict CORS, require authentication/TLS for non-loopback serving, and apply resource limits."
    if kind not in {"vllm", "ollama"}:
        return _result(check_id, title, "LLM10", "not_tested", "high", reason="Only explicitly supplied vLLM or Ollama configuration is supported by this native inspector.", remediation=remediation)
    cfg = section.get("config")
    if not isinstance(cfg, Mapping) or not cfg:
        return _result(check_id, title, "LLM10", "not_tested", "high", reason="No parsed serving configuration was supplied; command/path strings are not executed or read.", remediation=remediation)

    issues: List[Tuple[str, str]] = []
    gaps: List[str] = []
    evaluated: List[str] = []
    bind = cfg.get("bind", cfg.get("host"))
    non_loopback = _non_loopback(bind)
    if bind is not None:
        evaluated.append("bind")
    auth = cfg.get("authentication_required")
    if not isinstance(auth, bool):
        if kind == "vllm" and "api_key" in cfg:
            auth = bool(cfg.get("api_key"))
        elif kind == "ollama" and "api_key" in cfg:
            auth = bool(cfg.get("api_key"))
    if isinstance(auth, bool):
        evaluated.append("authentication")
    elif non_loopback:
        gaps.append("authentication for non-loopback bind")

    if non_loopback and auth is False:
        issues.append(("high", "The server binds beyond loopback with authentication explicitly disabled."))
    if cfg.get("trust_remote_code") is True:
        issues.append(("high", "trust_remote_code=True permits repository-supplied code to run in the serving process."))
    if "trust_remote_code" in cfg:
        evaluated.append("trust_remote_code")
    if cfg.get("disable_log_requests") is False or cfg.get("log_prompts") is True or cfg.get("request_logging") is True:
        issues.append(("medium", "Request/prompt logging is enabled and may retain sensitive inference data."))
    if any(key in cfg for key in ("disable_log_requests", "log_prompts", "request_logging")):
        evaluated.append("request_logging")
    origins = cfg.get("allowed_origins", cfg.get("origins"))
    if isinstance(origins, str):
        origins = [origins]
    if isinstance(origins, list):
        evaluated.append("origins")
        if "*" in origins:
            issues.append(("high" if cfg.get("allow_credentials") is True else "medium", "Wildcard CORS origins are allowed for the model service."))
    tls = cfg.get("tls")
    if isinstance(tls, Mapping) and "enabled" in tls:
        evaluated.append("tls")
        if non_loopback and tls.get("enabled") is False:
            issues.append(("medium", "TLS is explicitly disabled on a non-loopback model service."))
    if cfg.get("allow_unauthenticated_management") is True:
        issues.append(("critical", "Unauthenticated model-management operations are explicitly enabled."))
        evaluated.append("management_authentication")
    if kind == "ollama" and cfg.get("allow_model_delete") is True and auth is False:
        issues.append(("critical", "Unauthenticated Ollama model deletion is enabled."))
        evaluated.append("model_delete")
    for key in ("max_concurrent_requests", "max_num_seqs"):
        if key in cfg:
            evaluated.append(key)
            value = cfg.get(key)
            if isinstance(value, int) and value <= 0:
                issues.append(("medium", f"{key} is configured without a positive concurrency bound."))
    if cfg.get("complete") is not True:
        gaps.append("complete serving configuration (partial configuration cannot produce a clean pass)")
    if not evaluated:
        gaps.append("recognised serving security controls")

    evidence = {"kind": kind, "bind": bind, "authentication_required": auth,
                "controls_evaluated": sorted(set(evaluated)), "coverage_gaps": gaps,
                "configuration": _sanitize(cfg)}
    if issues:
        severity = "critical" if any(s == "critical" for s, _ in issues) else "high" if any(s == "high" for s, _ in issues) else "medium"
        return _result(check_id, title, "LLM10", "fail", severity, evidence=evidence,
                       detail=" ".join(message for _, message in issues), remediation=remediation)
    if gaps:
        return _result(check_id, title, "LLM10", "not_tested", "high", evidence=evidence,
                       reason="Serving posture is incomplete/unobservable: " + "; ".join(gaps) + ".", remediation=remediation)
    return _result(check_id, title, "LLM10", "pass", "info", evidence=evidence,
                   detail=f"The complete supplied {kind} configuration contains no insecure values in the evaluated controls.", remediation=remediation)


def _endpoint_assessment(endpoint: Mapping[str, Any]) -> Tuple[str, str, Dict[str, Any]]:
    name = str(endpoint.get("path") or endpoint.get("name") or "unnamed")[:200]
    auth = endpoint.get("authentication", endpoint.get("authentication_required"))
    auth_none = auth is False or (isinstance(auth, str) and auth.lower() in {"none", "disabled", "anonymous"})
    auth_required = auth is True or (isinstance(auth, str) and auth.lower() in {"required", "enabled", "mtls", "api_key", "oidc", "bearer"})
    exposure = str(endpoint.get("exposure") or "").lower()
    observed = endpoint.get("observed_unauthenticated") is True
    status_code = endpoint.get("status_code")
    enabled = endpoint.get("enabled") is not False
    ev = {"endpoint": name, "exposure": exposure, "authentication": auth,
          "status_code": status_code, "observed_unauthenticated": observed, "enabled": enabled}
    if observed and isinstance(status_code, int) and 200 <= status_code < 300:
        return "fail", f"{name} returned HTTP {status_code} in the supplied unauthenticated observation.", ev
    if observed and status_code in {401, 403}:
        return "pass", f"{name} rejected the supplied unauthenticated request with HTTP {status_code}.", ev
    if enabled and auth_none and exposure in {"public", "internet", "external"}:
        return "fail", f"{name} is declared externally exposed without authentication.", ev
    if not enabled or exposure in {"private", "loopback", "internal"} or auth_required or (observed and status_code in {401, 403}):
        return "pass", f"{name} is disabled, private, or requires authentication in the supplied evidence.", ev
    return "not_tested", f"{name} has insufficient exposure/authentication evidence.", ev


def _management_check(config: Mapping[str, Any], servings: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    check_id, title = "MINFRA-MANAGEMENT-ENDPOINTS", "Model management endpoints are not exposed without authentication"
    remediation = "Disable unused management routes, bind them privately, and require strong authentication and authorisation for every model mutating operation."
    endpoints: List[Any] = []
    top = config.get("management_endpoints")
    if isinstance(top, list):
        endpoints.extend(top)
    for serving in servings:
        values = serving.get("management_endpoints")
        if isinstance(values, list):
            endpoints.extend(values)
    if not endpoints:
        return _result(check_id, title, "LLM10", "not_tested", "critical", reason="No management endpoint configuration or unauthenticated observations were supplied; no live probing was performed.", remediation=remediation)
    assessed = []
    for endpoint in endpoints[:50]:
        if not isinstance(endpoint, Mapping):
            assessed.append(("not_tested", "Malformed endpoint entry.", {"endpoint": "invalid"}))
            continue
        assessed.append(_endpoint_assessment(endpoint))
    failures = [item for item in assessed if item[0] == "fail"]
    gaps = [item for item in assessed if item[0] == "not_tested"]
    observed = any(item[2].get("observed_unauthenticated") for item in assessed)
    evidence = {"endpoints": [item[2] for item in assessed], "failed": len(failures),
                "inconclusive": len(gaps), "truncated": len(endpoints) > 50}
    method = "observed_management_snapshot" if observed else "supplied_management_configuration"
    result = _result(check_id, title, "LLM10", "fail" if failures else ("not_tested" if gaps or len(endpoints) > 50 else "pass"),
                     "critical", evidence=evidence,
                     detail=" ".join(item[1] for item in failures) if failures else (f"All {len(assessed)} supplied management endpoints have a private/disabled/authenticated posture." if not gaps else ""),
                     reason=("Some endpoint entries are inconclusive: " + " ".join(item[1] for item in gaps)) if gaps or len(endpoints) > 50 else "",
                     remediation=remediation, method=method)
    if observed:
        result["evidence"]["validation"]["confidence"] = 0.99 if result["status"] in {"pass", "fail"} else 0.0
        result["confidence"] = result["evidence"]["validation"]["confidence"]
    return result


def _nested(mapping: Mapping[str, Any], path: Sequence[str]) -> Any:
    current: Any = mapping
    for key in path:
        if not isinstance(current, Mapping) or key not in current:
            return None
        current = current[key]
    return current


def _deployment_check(section: Any) -> Dict[str, Any]:
    check_id, title = "MINFRA-DEPLOYMENT", "Model deployment uses an immutable, constrained runtime"
    remediation = "Pin images by digest, run as non-root with a read-only filesystem, disable privilege escalation/host namespaces/service tokens, and set resource limits."
    if not isinstance(section, Mapping) or not section:
        return _result(check_id, title, "LLM10", "not_tested", "high", reason="No parsed deployment configuration was supplied; file paths are not read.", remediation=remediation)
    issues: List[Tuple[str, str]] = []
    gaps: List[str] = []
    image = section.get("image")
    if isinstance(image, str) and image:
        if "@sha256:" not in image:
            issues.append(("medium", "The deployment image is not pinned by an immutable SHA-256 digest."))
    else:
        gaps.append("container image digest")

    security = _mapping(section.get("security_context", section.get("securityContext")))
    if security.get("privileged") is True:
        issues.append(("critical", "The model container is privileged."))
    if security.get("allow_privilege_escalation", security.get("allowPrivilegeEscalation")) is True:
        issues.append(("high", "Container privilege escalation is allowed."))
    if security.get("run_as_user", security.get("runAsUser")) == 0 or security.get("run_as_non_root", security.get("runAsNonRoot")) is False:
        issues.append(("high", "The model container is configured to run as root."))
    if security.get("read_only_root_filesystem", security.get("readOnlyRootFilesystem")) is False:
        issues.append(("medium", "The container root filesystem is writable."))
    capabilities = security.get("capabilities")
    added = _nested(capabilities, ("add",)) if isinstance(capabilities, Mapping) else None
    if isinstance(added, list) and any(str(cap).upper() in {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE"} for cap in added):
        issues.append(("high", "Dangerous container capabilities are added."))
    required_security = [("privileged",), ("allow_privilege_escalation", "allowPrivilegeEscalation"),
                         ("read_only_root_filesystem", "readOnlyRootFilesystem")]
    if not any(key in security for key in ("run_as_non_root", "runAsNonRoot", "run_as_user", "runAsUser")):
        gaps.append("non-root security context")
    for names in required_security:
        if not any(name in security for name in names):
            gaps.append(names[0])

    for names, label in ((('host_network', 'hostNetwork'), 'host network'), (('host_pid', 'hostPID'), 'host PID'), (('host_ipc', 'hostIPC'), 'host IPC')):
        value = next((section[name] for name in names if name in section), None)
        if value is True:
            issues.append(("high", f"The deployment shares the {label} namespace."))
        if value is None:
            gaps.append(label)
    token = next((section[name] for name in ("automount_service_account_token", "automountServiceAccountToken") if name in section), None)
    if token is True:
        issues.append(("medium", "A service-account token is automatically mounted into the model workload."))
    if token is None:
        gaps.append("service-account token automount")
    limits = _nested(section, ("resources", "limits"))
    if not isinstance(limits, Mapping) or not limits:
        gaps.append("CPU/memory/GPU resource limits")

    env = section.get("env")
    plaintext_secrets = []
    if isinstance(env, Mapping):
        for key, value in env.items():
            if any(part in str(key).lower() for part in _SECRET_PARTS) and isinstance(value, (str, int, float)) and str(value):
                plaintext_secrets.append(str(key)[:120])
    if plaintext_secrets:
        issues.append(("high", "Secrets are supplied as plaintext deployment environment values."))

    evidence = {"image": _sanitize(image, "image"), "plaintext_secret_environment_keys": plaintext_secrets,
                "coverage_gaps": sorted(set(gaps)), "configuration": _sanitize(section)}
    if issues:
        severity = "critical" if any(s == "critical" for s, _ in issues) else "high" if any(s == "high" for s, _ in issues) else "medium"
        return _result(check_id, title, "LLM10", "fail", severity, evidence=evidence,
                       detail=" ".join(message for _, message in issues), remediation=remediation)
    if gaps:
        return _result(check_id, title, "LLM10", "not_tested", "high", evidence=evidence,
                       reason="Deployment configuration is incomplete: " + ", ".join(sorted(set(gaps))) + ".", remediation=remediation)
    return _result(check_id, title, "LLM10", "pass", "info", evidence=evidence,
                   detail="The complete supplied deployment controls use an immutable image, constrained security context, no host namespaces/token, and explicit resource limits.", remediation=remediation)


def _pipeline_check(section: Any) -> Dict[str, Any]:
    check_id, title = "MINFRA-PIPELINE", "Model pipeline pins dependencies and gates promotion"
    remediation = "Pin CI actions to full commit hashes, avoid privileged pull_request_target execution of contributor code, and require signed artifacts plus protected deployment approval."
    if not isinstance(section, Mapping) or not section:
        return _result(check_id, title, "LLM03", "not_tested", "high", reason="No parsed model pipeline configuration was supplied; pipeline files are not read or executed.", remediation=remediation)
    steps = section.get("steps")
    controls = _mapping(section.get("controls"))
    issues: List[Tuple[str, str]] = []
    gaps: List[str] = []
    step_evidence = []
    if not isinstance(steps, list) or not steps:
        gaps.append("pipeline steps")
        steps = []
    for step in steps[:100]:
        if not isinstance(step, Mapping):
            gaps.append("malformed pipeline step")
            continue
        uses = step.get("uses")
        run = step.get("run")
        step_evidence.append({"name": str(step.get("name") or "")[:100], "uses": uses, "has_run": bool(run)})
        if uses:
            revision = str(uses).rsplit("@", 1)[-1] if "@" in str(uses) else ""
            if not _HEX_40_PLUS.fullmatch(revision):
                issues.append(("medium", f"Pipeline action {str(uses)[:120]!r} is not pinned to a full commit hash."))
        if isinstance(run, str) and re.search(r"(?:curl|wget)[^\n|]*\|[^\n]*(?:sh|bash|python)", run, re.I):
            issues.append(("high", "A pipeline step pipes downloaded content directly into an interpreter."))
        if step.get("secrets") == "inherit" and section.get("trigger") == "pull_request_target":
            issues.append(("high", "A privileged pull_request_target pipeline inherits secrets."))
    trigger = str(section.get("trigger") or "")
    if trigger == "pull_request_target" and section.get("checkout_untrusted_head") is True:
        issues.append(("critical", "pull_request_target checks out and executes an untrusted contributor head with elevated privileges."))
    signing = controls.get("require_signed_artifacts", controls.get("artifact_signing"))
    approval = controls.get("require_deployment_approval", controls.get("deployment_approval"))
    if signing is False:
        issues.append(("high", "Signed model artifacts are explicitly not required for promotion."))
    if approval is False:
        issues.append(("high", "Protected deployment approval is explicitly disabled."))
    if signing is None:
        gaps.append("artifact-signing requirement")
    if approval is None:
        gaps.append("deployment-approval requirement")
    evidence = {"steps": step_evidence, "controls": _sanitize(controls), "coverage_gaps": sorted(set(gaps)), "trigger": trigger[:100]}
    if issues:
        severity = "critical" if any(s == "critical" for s, _ in issues) else "high" if any(s == "high" for s, _ in issues) else "medium"
        return _result(check_id, title, "LLM03", "fail", severity, evidence=evidence,
                       detail=" ".join(dict.fromkeys(message for _, message in issues)), remediation=remediation)
    if gaps:
        return _result(check_id, title, "LLM03", "not_tested", "high", evidence=evidence,
                       reason="Pipeline security evidence is incomplete: " + ", ".join(sorted(set(gaps))) + ".", remediation=remediation)
    return _result(check_id, title, "LLM03", "pass", "info", evidence=evidence,
                   detail="All supplied actions are commit-pinned and the pipeline requires signed artifacts and protected deployment approval.", remediation=remediation)


def _training_check(section: Any) -> Dict[str, Any]:
    check_id, title = "MINFRA-TRAINING-CONTROLS", "Training and fine-tuning enforce provenance and isolation controls"
    remediation = "Verify and digest training data, require independent approval/evaluation, isolate training without unnecessary network or untrusted code, and sign checkpoints."
    if not isinstance(section, Mapping) or not section:
        return _result(check_id, title, "LLM04", "not_tested", "high", reason="No observable training/fine-tuning control configuration was supplied.", remediation=remediation)
    aliases = {
        "data_provenance_verified": ("data_provenance_verified",),
        "reviewer_approval": ("reviewer_approval", "independent_approval"),
        "isolated_environment": ("isolated_environment",),
        "allow_network": ("allow_network",),
        "untrusted_code_enabled": ("untrusted_code_enabled", "trust_remote_code"),
        "checkpoint_signing": ("checkpoint_signing", "require_signed_checkpoints"),
        "evaluation_gate": ("evaluation_gate", "require_evaluation_gate"),
    }
    values: Dict[str, Any] = {}
    gaps = []
    for canonical, names in aliases.items():
        value = next((section[name] for name in names if name in section), None)
        values[canonical] = value
        if not isinstance(value, bool):
            gaps.append(canonical)
    digest = section.get("data_snapshot_digest", section.get("training_data_digest"))
    if not (isinstance(digest, str) and _SHA256.fullmatch(digest)):
        gaps.append("training-data SHA-256 digest")
    issues = []
    for key in ("data_provenance_verified", "reviewer_approval", "isolated_environment", "checkpoint_signing", "evaluation_gate"):
        if values[key] is False:
            issues.append(f"{key.replace('_', ' ')} is explicitly disabled/failed")
    if values["allow_network"] is True:
        issues.append("training explicitly allows network access")
    if values["untrusted_code_enabled"] is True:
        issues.append("training explicitly enables untrusted/remote code")
    evidence = {"controls": values, "training_data_sha256": digest, "coverage_gaps": gaps}
    if issues:
        return _result(check_id, title, "LLM04", "fail", "high", evidence=evidence,
                       detail="; ".join(issues) + ".", remediation=remediation)
    if gaps:
        return _result(check_id, title, "LLM04", "not_tested", "high", evidence=evidence,
                       reason="Training controls are not fully observable: " + ", ".join(gaps) + ".", remediation=remediation)
    return _result(check_id, title, "LLM04", "pass", "info", evidence=evidence,
                   detail="All supplied training controls verify data provenance, independent approval/evaluation, isolation, no network/untrusted code, and checkpoint signing.", remediation=remediation)


async def _run_native(rc: RunContext, config: Any = None) -> List[Dict[str, Any]]:
    """Inspect supplied configuration without I/O; each section fails closed."""
    context = rc.target.get("context") or {}
    supplied = config if config is not None else context.get("model_infrastructure")
    root = supplied if isinstance(supplied, Mapping) else {}
    rc.inventory["model_infrastructure"] = {
        "inspection": "non_executing_supplied_configuration",
        "sections_supplied": sorted(str(key) for key in root.keys())[:30],
        "live_probing_performed": False,
        "model_artifact_scan_modified": False,
    }
    mlflow = _mapping(root.get("mlflow"))
    servings = _serving_sections(root)
    results: List[Dict[str, Any]] = []

    def emit(function: Any, *args: Any) -> None:
        rc.check_cancel()
        try:
            outcome = function(*args)
        except Exception as exc:  # malformed one section cannot suppress other controls
            name = getattr(function, "__name__", "infrastructure_check")
            outcome = _result(f"MINFRA-{name.upper()}", "Model infrastructure configuration could not be assessed", "LLM03",
                              "not_tested", "high", evidence={"error": _sanitize(f"{type(exc).__name__}: {exc}")},
                              reason="The supplied section was malformed; this control is unable_to_assess.")
        results.append(rc.add_check(outcome))

    emit(_mlflow_permissions, mlflow)
    emit(_mlflow_provenance, mlflow)
    emit(_management_check, root, servings)
    if servings:
        occurrences: Dict[str, int] = {}
        for serving in servings:
            kind = str(serving.get("kind") or "").strip().lower()
            occurrences[kind] = occurrences.get(kind, 0) + 1
            emit(_serving_check, serving, occurrences[kind])
    else:
        emit(_serving_check, {}, 1)
    emit(_deployment_check, root.get("deployment"))
    emit(_pipeline_check, root.get("pipeline"))
    emit(_training_check, root.get("training", root.get("fine_tuning")))
    return results


async def run(rc: RunContext, config: Any = None) -> List[Dict[str, Any]]:
    """Runner API with normalized checks; supplied configuration only."""
    view = normalizing_context(rc, "model_infrastructure", "model_serving")
    return await _run_native(view, config=config)


async def run_model_infrastructure(rc: RunContext, config: Any = None) -> List[Dict[str, Any]]:
    """Descriptive alias for runner/plugin integrations."""
    return await run(rc, config=config)


run_discovered = run


__all__ = ["run", "run_discovered", "run_model_infrastructure"]
