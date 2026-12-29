"""CycloneDX 1.7 AI inventories built exclusively from persisted scan records."""

import re
import uuid
from datetime import datetime, timezone

from . import __version__, detectors


def _label(value, default=""):
    if not isinstance(value, str):
        return default
    value = " ".join(value.split())[:256]
    if (not value or "://" in value or "@" in value or re.search(r"(?i)(token|password|secret|api[_-]?key)\s*[:=]", value)
            or re.search(r"\bhf_[A-Za-z0-9]{16,}", value)
            or re.search(r"\bAUDIT-[A-Za-z0-9]{6,}", value)
            or any(re.search(pattern, value) for _, pattern in detectors._SECRET_PATTERNS)):
        return default
    return value


def _props(**items):
    return [{"name": f"ai-audit:{key}", "value": str(value)}
            for key, value in items.items() if value is not None and value != ""]


def _artifact(row, ref):
    path = str(row.get("file") or "").replace("\\", "/")
    if path.startswith("/") or ":" in path or ".." in path.split("/"):
        path = path.rsplit("/", 1)[-1]
    name = _label(path, "model artifact")
    digest = str(row.get("sha256") or "").lower()
    size = row.get("bytes")
    result = {
        "type": "file", "bom-ref": ref, "name": name,
        "properties": _props(format=_label(row.get("format")),
                             bytes=size if type(size) is int and size >= 0 else None,
                             inspection=_label(row.get("inspection"), "not_recorded"),
                             partial=str(row["partial"]).lower() if isinstance(row.get("partial"), bool) else None),
    }
    if re.fullmatch(r"[0-9a-f]{64}", digest):
        result["hashes"] = [{"alg": "SHA-256", "content": digest}]
    return result


def _model(name, ref, source, info):
    kind = _label(source.get("kind"))
    repo = _label(source.get("repo_id"))
    revision = _label(source.get("revision") or source.get("commit"))
    component = {"type": "machine-learning-model", "bom-ref": ref, "name": name,
                 "modelCard": {"properties": _props(
                     source=kind or "not_recorded", repository=repo, revision=revision,
                     download_mode=_label(source.get("mode")),
                     excluded_weights=len(source["skipped_large_files"]) if isinstance(source.get("skipped_large_files"), list) else None,
                     failed_downloads=len(source["failed_downloads"]) if isinstance(source.get("failed_downloads"), list) else None,
                 )}}
    if revision and re.fullmatch(r"[0-9a-fA-F]{7,64}", revision):
        component["version"] = revision
    if kind == "huggingface" and re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
        url = f"https://huggingface.co/{repo}"
        if re.fullmatch(r"[0-9a-f]{40}", revision):
            url += "/tree/" + revision
        component["externalReferences"] = [{"type": "vcs", "url": url}]
    architecture = _label(info.get("architecture"))
    if architecture:
        component["modelCard"]["modelParameters"] = {"modelArchitecture": architecture}
    license_name = _label(info.get("license"))
    if license_name:
        component["licenses"] = [{"license": {"name": license_name}}]
    return component


def render(runs, project_name="AI system"):
    """Record known relationships only. Omitted dependencies are unknown."""
    if not runs:
        raise ValueError("No run is available to inventory.")
    components = []
    edges = []
    roots = []
    extra_tools = {}
    for index, run in enumerate(runs, 1):
        ref = f"asset-{index}"
        kind = _label(run.get("target_type"), "unknown")
        name = _label(run.get("target_name"), f"Asset {index}")
        inventory = run.get("inventory") or {}
        files = [row for row in inventory.get("model_files") or [] if isinstance(row, dict)]
        source = inventory.get("model_source") or {}
        info = inventory.get("model_metadata") or {}
        model = _model(name, ref, source, info)
        if kind == "model":
            asset = model
        else:
            asset = {"type": "application", "name": name, "bom-ref": ref}
            if files or source:
                model["bom-ref"] = ref + "-model"
                model["name"] = _label(source.get("repo_id"), name + " model")
                components.append(model)
                edges.append({"ref": ref, "dependsOn": [model["bom-ref"]]})
        asset["properties"] = _props(
            asset_type=kind, run_id=_label(run.get("id")), assessment_status=_label(run.get("status")),
            scan_completed=_label(run.get("completed_at")), audit_mode=_label(run.get("audit_mode")),
            artifact_count=len(files), engine_version=_label(run.get("engine_version")),
        )
        roots.append(asset)
        children = []
        file_components_by_name = {}
        for i, row in enumerate(files, 1):
            file_ref = f"{ref}-file-{i}"
            art_comp = _artifact(row, file_ref)
            components.append(art_comp)
            file_components_by_name[art_comp["name"]] = art_comp
            children.append(file_ref)
        # Enrich with ModelScan / Fickling / ONNX / Safetensors forensics outputs when recorded
        forensics_rows = [row for row in (inventory.get("forensics") or []) if isinstance(row, dict)]
        for i, frow in enumerate(forensics_rows, 1):
            tool_name = _label(frow.get("tool"))
            tool_ver = _label(frow.get("tool_version"), "1.0.0")
            if tool_name:
                extra_tools[tool_name] = tool_ver
            fname = _label(str(frow.get("file") or "").replace("\\", "/").rsplit("/", 1)[-1])
            fprops = _props(
                forensics_tool=tool_name,
                forensics_verdict=_label(frow.get("verdict")),
                forensics_severity=_label(frow.get("severity")),
                forensics_issues=frow.get("issue_count") if type(frow.get("issue_count")) is int else None,
            )
            if fname and fname in file_components_by_name:
                file_components_by_name[fname].setdefault("properties", []).extend(fprops)
            elif fname:
                fref = f"{ref}-forensics-{i}"
                art_comp = _artifact(frow, fref)
                art_comp.setdefault("properties", []).extend(fprops)
                components.append(art_comp)
                file_components_by_name[fname] = art_comp
                children.append(fref)
        seen_pkgs = set()
        for i, package in enumerate(info.get("declared_packages") or [], 1):
            pkg, version = _label(package.get("name")), _label(package.get("version"))
            if pkg and version:
                seen_pkgs.add((pkg.lower(), version))
                lib_ref = f"{ref}-requirement-{i}"
                components.append({"type": "library", "bom-ref": lib_ref, "name": pkg, "version": version,
                                   "properties": _props(source="requirements.txt", evidence="declared")})
                children.append(lib_ref)
        # Enrich with Trivy / supply-chain detected packages when recorded
        for i, package in enumerate(inventory.get("trivy_packages") or [], 1):
            if not isinstance(package, dict):
                continue
            pkg, version = _label(package.get("name")), _label(package.get("version"))
            if pkg and version and (pkg.lower(), version) not in seen_pkgs:
                seen_pkgs.add((pkg.lower(), version))
                lib_ref = f"{ref}-trivy-pkg-{i}"
                components.append({"type": "library", "bom-ref": lib_ref, "name": pkg, "version": version,
                                   "properties": _props(source="trivy", evidence="observed")})
                children.append(lib_ref)
        # Enrich with MLOps / serving / VectorDB infrastructure components when recorded
        for i, svc in enumerate(inventory.get("mlops_assets") or [], 1):
            if not isinstance(svc, dict):
                continue
            sname = _label(svc.get("name") or svc.get("service_kind"))
            if not sname:
                continue
            svc_ref = f"{ref}-mlops-{i}"
            svc_comp = {
                "type": "application", "bom-ref": svc_ref, "name": sname,
                "properties": _props(
                    mlops_kind=_label(svc.get("service_kind")),
                    posture=_label(svc.get("verdict")),
                    source="mlops-prober",
                ),
            }
            sver = _label(svc.get("version"))
            if sver:
                svc_comp["version"] = sver
            components.append(svc_comp)
            children.append(svc_ref)
        if children:
            edges.append({"ref": model["bom-ref"], "dependsOn": children})
        # Registered provider pins are run-scoped. Do not include URLs,
        # account identifiers, agent configurations or credentials.
        for i, pin in enumerate((run.get("provider_snapshots") or {}).values(), 1):
            model_id = _label(pin.get("modelId")) if isinstance(pin, dict) else ""
            if not model_id:
                continue
            if kind == "model" and not files and not source:
                asset["properties"].extend(_props(registered_model=model_id))
                continue
            provider_ref = f"{ref}-provider-{i}"
            components.append({"type": "machine-learning-model", "bom-ref": provider_ref, "name": model_id,
                               "properties": _props(source="registered provider")})
            parent = next((edge for edge in edges if edge["ref"] == ref), None)
            if parent:
                parent["dependsOn"].append(provider_ref)
            else:
                edges.append({"ref": ref, "dependsOn": [provider_ref]})
    if len(roots) == 1:
        root = roots[0]
    else:
        root = {"type": "application", "name": _label(project_name, "AI system"), "bom-ref": "project"}
        components.extend(roots)
        edges.append({"ref": "project", "dependsOn": [item["bom-ref"] for item in roots]})
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
        "serialNumber": uuid.uuid4().urn,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [
                {"type": "application", "name": "AI System Audit Engine", "version": __version__},
                *[{"type": "application", "name": tname, "version": tver}
                  for tname, tver in sorted(extra_tools.items())],
            ]},
            "component": root,
            "properties": _props(scope="Recorded artifacts and declared dependencies only"),
        },
        "components": components, "dependencies": edges,
        "compositions": [{"aggregate": "incomplete", "assemblies": [item["bom-ref"] for item in roots]}],
    }
