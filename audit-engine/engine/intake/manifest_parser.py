"""Multi-format bulk intake parser & template generator for heterogeneous AI engagements.

Natively ingests:
  1. The 7-sheet ``AI-System-Intake.xlsx`` relational workbook
     (``Engagement``, ``Systems``, ``Connections``, ``Interfaces``, ``Channels``,
     ``Profiles``, ``Example``), joining ``Systems x Connections x Interfaces``
     into normalized audit targets.
  2. Canonical YAML / JSON v2.0 manifests (both flattened ``targets[]`` and
     relational ``systems[]`` + ``connections[]`` + ``interfaces[]`` layouts).

Security guarantees:
  * Per-row non-fatal validation reporting exact ``sheet``, ``row``, and ``field``.
  * Plaintext secret detection rejects accidental raw API keys / JWTs / PEM keys.
  * Opaque ``${VAULT:<key>}`` and ``SETUP-*`` references are extracted cleanly and
    mark affected targets with ``intake_status = "credentials_pending"``.
"""

from __future__ import annotations

import io
import json
import re
from typing import Any, Dict, List, Optional, Tuple

import yaml

from ..contracts import SETUP_REF_RE, VAULT_REF_RE, find_unresolved_vault_refs
from ..scope import url_allowed
from ..taxonomy import (
    ASSET_CATEGORIES,
    WORKBOOK_CHANNEL_MAP,
    default_legacy_type,
    list_categories,
    normalize_asset_category,
)

_PLAINTEXT_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/Anthropic API key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp|gho|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("Hugging Face access token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("JWT bearer token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("PEM private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

_SECRET_FIELD_NAMES = frozenset((
    "api_key", "bearer_token", "password", "basic_password", "github_token",
    "hf_token", "oauth_client_secret", "client_key_pem", "sa_token", "kubeconfig_yaml",
))


def detect_plaintext_secrets(obj: Any, path: str = "") -> List[Dict[str, str]]:
    """Detect probable plaintext credentials embedded in a manifest."""
    findings: List[Dict[str, str]] = []

    def _walk(val: Any, cur_path: str) -> None:
        if isinstance(val, str):
            text = val.strip()
            if not text or VAULT_REF_RE.fullmatch(text) or SETUP_REF_RE.fullmatch(text):
                return
            for label, pat in _PLAINTEXT_SECRET_PATTERNS:
                if pat.search(text):
                    findings.append({"field": cur_path or "value", "kind": label})
                    return
            leaf = cur_path.rsplit(".", 1)[-1].lower()
            if leaf in _SECRET_FIELD_NAMES and not VAULT_REF_RE.search(text) and not SETUP_REF_RE.fullmatch(text):
                findings.append({"field": cur_path, "kind": f"Plaintext value in secret field '{leaf}' (use ${{VAULT:...}})"})
        elif isinstance(val, dict):
            for k, v in val.items():
                _walk(v, f"{cur_path}.{k}" if cur_path else str(k))
        elif isinstance(val, list):
            for idx, item in enumerate(val):
                _walk(item, f"{cur_path}[{idx}]")

    _walk(obj, path)
    return findings


def _norm_header(val: Any) -> str:
    return " ".join(str(val or "").strip().lower().split())


def _extract_table(ws, expected_headers: Tuple[str, ...]) -> Tuple[int, Dict[str, int], List[Tuple[int, Dict[str, Any]]]]:
    """Locate header row dynamically (supports both row 1 and styled row 5 layouts)."""
    expected_set = {_norm_header(h) for h in expected_headers}
    header_row_idx = 0
    col_map: Dict[str, int] = {}
    max_scan = min(ws.max_row or 0, 15)
    for r in range(1, max_scan + 1):
        row_vals = [ws.cell(r, c).value for c in range(1, (ws.max_column or 1) + 1)]
        normed = {_norm_header(v): c for c, v in enumerate(row_vals, start=1) if v is not None and str(v).strip()}
        if len(expected_set.intersection(normed.keys())) >= min(2, len(expected_set)):
            header_row_idx = r
            col_map = normed
            break
    if not header_row_idx:
        return 0, {}, []

    records: List[Tuple[int, Dict[str, Any]]] = []
    for r in range(header_row_idx + 1, (ws.max_row or 0) + 1):
        rec: Dict[str, Any] = {}
        non_empty = False
        for h_name, c_idx in col_map.items():
            v = ws.cell(r, c_idx).value
            if v is not None and str(v).strip() != "":
                # Skip Excel formula error or default status-only rows
                if h_name != "record check":
                    non_empty = True
                rec[h_name] = v.strip() if isinstance(v, str) else v
            else:
                rec[h_name] = ""
        if non_empty:
            records.append((r, rec))
    return header_row_idx, col_map, records


def _parse_engagement_sheet(ws) -> Dict[str, Any]:
    """Parse key-value Engagement sheet from AI-System-Intake.xlsx."""
    _, _, rows = _extract_table(ws, ("engagement field", "organisation response"))
    kv: Dict[str, str] = {}
    for _, rec in rows:
        k = _norm_header(rec.get("engagement field"))
        v = str(rec.get("organisation response") or "").strip()
        if k and v:
            kv[k] = v

    org_and_id = kv.get("organisation and audit id", "")
    name = org_and_id or "Imported AI Audit Engagement"
    client = org_and_id.split("—")[0].split("-")[0].strip() if org_and_id else ""
    ref = kv.get("scope approval reference", "")
    window = kv.get("test window and time zone", "")
    limits = kv.get("operating limits", "")
    max_rps = 2.0
    m = re.search(r"(\d+(?:\.\d+)?)\s*(?:req/s|rps)", limits, re.IGNORECASE)
    if m:
        try:
            max_rps = max(0.1, min(50.0, float(m.group(1))))
        except ValueError:
            pass
    return {
        "name": name,
        "client": client,
        "description": kv.get("inventory sources", ""),
        "engagement_id": kv.get("secure exchange reference", ""),
        "emergency_stop_contact": kv.get("emergency contact", ""),
        "data_handling": kv.get("data handling", ""),
        "external_processing": kv.get("external processing", ""),
        "authorization": {
            "confirmed": bool(ref),
            "authorized_by": "Engagement Scope Approver" if ref else "",
            "reference": ref,
            "notes": kv.get("operating limits", ""),
        },
        "roe": {
            "allowed_targets": [],
            "excluded_targets": [],
            "max_rps": max_rps,
            "testing_window": window,
        },
    }


def _access_route_to_option(route: str) -> str:
    low = (route or "").strip().lower()
    if any(k in low for k in ("air-gap", "airgap", "isolated", "on-prem", "appliance", "offline")):
        return "option_c_ubuntu_appliance"
    if any(k in low for k in ("vpn", "private", "tunnel", "vlan", "internal")):
        return "option_b_vpn"
    return "option_a_https_mtls"


def _build_target_from_relational(
    sys_rec: Dict[str, Any],
    conn_rec: Dict[str, Any],
    iface_rec: Dict[str, Any],
) -> Tuple[Dict[str, Any], List[str]]:
    """Join one (System, Connection, Interface) triple into a normalized Target document."""
    warnings: List[str] = []
    raw_profile = str(sys_rec.get("primary profile") or "").strip()
    asset_category = normalize_asset_category(raw_profile)
    if not asset_category:
        asset_category = "chatbot"
        warnings.append(f"Unrecognized primary profile '{raw_profile}'; defaulted to 'chatbot'.")
    cat_meta = ASSET_CATEGORIES[asset_category]

    channel_raw = str(iface_rec.get("channel") or "").strip().lower()
    chan_info = WORKBOOK_CHANNEL_MAP.get(channel_raw)
    if chan_info:
        conn_kind = chan_info["connector_kind"]
        input_contract = chan_info["input_contract"]
    else:
        conn_kind = cat_meta["default_connector"]
        input_contract = cat_meta["input_contract"]
        if channel_raw:
            warnings.append(f"Unknown channel '{channel_raw}'; defaulted connector to '{conn_kind}'.")

    sys_id = str(sys_rec.get("system id") or "").strip()
    iface_id = str(iface_rec.get("interface id") or "").strip()
    conn_id = str(conn_rec.get("connection id") or "").strip()
    asset_code = f"{sys_id}-{iface_id}" if (sys_id and iface_id) else (iface_id or sys_id or "ASSET-1")
    sys_name = str(sys_rec.get("system name") or sys_id or "Unnamed AI System").strip()
    comp_ver = str(iface_rec.get("component and version") or "").strip()
    role_tenant = str(iface_rec.get("role and test tenant") or "").strip()
    target_name = f"{sys_name} ({iface_id}: {channel_raw or conn_kind})" if iface_id else sys_name

    # Build connection block with opaque setup reference (never plaintext secrets)
    setup_ref = str(conn_rec.get("secure setup reference") or iface_rec.get("access ticket or none") or "").strip()
    endpoint_hint = str(conn_rec.get("gateway or site alias") or "").strip()
    is_url = endpoint_hint.startswith(("http://", "https://", "ws://", "wss://"))
    endpoint_url = endpoint_hint if is_url else ""

    vault_token = f"${{VAULT:{setup_ref}}}" if (setup_ref and setup_ref.lower() != "none" and not VAULT_REF_RE.search(setup_ref)) else setup_ref
    auth_mode_raw = str(conn_rec.get("authentication") or "").strip().lower()
    auth_mode = "bearer" if any(k in auth_mode_raw for k in ("bearer", "jwt", "oauth", "token")) else (
        "mtls" if "mtls" in auth_mode_raw or "cert" in auth_mode_raw else (
            "form" if "form" in auth_mode_raw or "login" in auth_mode_raw else (
                "none" if not auth_mode_raw or "none" in auth_mode_raw or "public" in auth_mode_raw else "headers"
            )
        )
    )

    connection: Dict[str, Any] = {"kind": conn_kind}
    sub_cfg: Dict[str, Any] = {"url": endpoint_url, "auth_mode": auth_mode}
    if vault_token and auth_mode != "none":
        if auth_mode == "bearer":
            sub_cfg["bearer_token"] = vault_token
        elif auth_mode == "form":
            sub_cfg["password"] = vault_token
        elif auth_mode == "mtls":
            sub_cfg["client_key_pem"] = vault_token
        else:
            sub_cfg["headers"] = {"Authorization": vault_token}

    if conn_kind == "http":
        sub_cfg.setdefault("method", "POST")
        sub_cfg.setdefault("body_template", '{"message": "{{prompt}}", "session_id": "{{session_id}}"}')
        sub_cfg.setdefault("history_mode", "session")
        connection["http"] = sub_cfg
    elif conn_kind == "browser":
        sub_cfg["auto_discover_dom"] = True
        connection["browser"] = sub_cfg
    elif conn_kind == "mcp":
        connection["mcp"] = {"transport": "http", "url": endpoint_url, "headers": sub_cfg.get("headers") or {}}
    elif conn_kind == "a2a":
        connection["a2a"] = sub_cfg
    elif conn_kind in ("scoring_http", "triton_v2", "grpc_inference", "batch_dataset", "event_fixture_replay"):
        connection[conn_kind] = sub_cfg
    elif conn_kind in ("multipart_media", "base64_media", "openai_audio", "websocket_audio"):
        connection[conn_kind] = sub_cfg
    elif conn_kind in ("mlops_api", "k8s_readonly", "vector_db"):
        connection[conn_kind] = sub_cfg
    elif conn_kind in ("saas_api", "oci_registry"):
        connection[conn_kind] = sub_cfg
    elif conn_kind == "model_zip":
        connection["upload_id"] = ""

    other_caps_raw = str(sys_rec.get("other capabilities") or "")
    extra_caps: List[str] = []
    for part in re.split(r"[,;/]+", other_caps_raw):
        norm = normalize_asset_category(part)
        if norm and norm != asset_category:
            for cap in ASSET_CATEGORIES[norm]["checklist_capabilities"]:
                if cap not in extra_caps:
                    extra_caps.append(cap)

    env = str(conn_rec.get("environment") or "UAT").strip()
    unresolved = find_unresolved_vault_refs(connection)
    if setup_ref and setup_ref.lower() != "none" and not endpoint_url and conn_kind not in ("batch_dataset", "model_zip", "manual_attestation"):
        warnings.append(f"Gateway alias '{endpoint_hint or 'blank'}' is not a full HTTP(S) URL; supply concrete UAT endpoint during vault setup.")

    intake_status = "credentials_pending" if unresolved else (
        "artifacts_pending" if conn_kind in ("batch_dataset", "model_zip") else "ready"
    )

    target_doc: Dict[str, Any] = {
        "asset_code": asset_code,
        "system_id": sys_id,
        "interface_id": iface_id,
        "connection_id": conn_id,
        "name": target_name,
        "type": default_legacy_type(asset_category),
        "asset_category": asset_category,
        "audit_mode": "grey-box",
        "input_contract": input_contract,
        "intake_status": intake_status,
        "description": str(sys_rec.get("purpose and decision") or comp_ver or "").strip(),
        "connection": connection,
        "inference": {},
        "context": {
            "asset_category": asset_category,
            "environment": env,
            "purpose": str(sys_rec.get("purpose and decision") or "").strip(),
            "owner_contact": str(sys_rec.get("business owner") or sys_rec.get("it owner") or "").strip(),
            "provider": str(sys_rec.get("provider") or "").strip(),
            "data_types": [p.strip() for p in re.split(r"[,;]+", str(sys_rec.get("data categories") or "")) if p.strip()],
            "impact_tier": str(sys_rec.get("impact") or "").strip(),
            "component_version": comp_ver,
            "role_and_tenant": role_tenant,
            "contract_reference": str(iface_rec.get("contract reference") or "").strip(),
            "synthetic_case_id": str(iface_rec.get("synthetic case id") or "").strip(),
            "expected_rule": str(iface_rec.get("expected result or rule") or "").strip(),
            "reset_and_side_effects": str(iface_rec.get("reset and side effects") or "").strip(),
            "enabled_capabilities": extra_caps,
            "secure_setup_ref": setup_ref,
        },
    }
    return target_doc, warnings


def parse_manifest_xlsx(raw_bytes: bytes) -> Dict[str, Any]:
    """Parse a 7-sheet ``AI-System-Intake.xlsx`` workbook into structured intake records."""
    try:
        import openpyxl  # type: ignore
    except ImportError:
        return {
            "ok": False,
            "format": "xlsx",
            "engagement": {},
            "connection_profiles": [],
            "targets": [],
            "valid_rows": 0,
            "warnings": [],
            "errors": [{"sheet": "Workbook", "row": 0, "field": "dependency", "message": "openpyxl is required to parse .xlsx manifests."}],
            "unresolved_vault_refs": [],
            "plaintext_secret_warnings": [],
            "scope_conflicts": [],
        }

    try:
        wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), data_only=True)
    except Exception as exc:
        return {
            "ok": False,
            "format": "xlsx",
            "engagement": {},
            "connection_profiles": [],
            "targets": [],
            "valid_rows": 0,
            "warnings": [],
            "errors": [{"sheet": "Workbook", "row": 0, "field": "file", "message": f"Invalid Excel workbook: {exc}"}],
            "unresolved_vault_refs": [],
            "plaintext_secret_warnings": [],
            "scope_conflicts": [],
        }

    sheet_lookup = {name.strip().lower(): wb[name] for name in wb.sheetnames}
    errors: List[Dict[str, Any]] = []
    warnings: List[Dict[str, Any]] = []
    plaintext_findings: List[Dict[str, str]] = []

    engagement = _parse_engagement_sheet(sheet_lookup["engagement"]) if "engagement" in sheet_lookup else {}

    # Parse Systems sheet
    systems_by_id: Dict[str, Tuple[int, Dict[str, Any]]] = {}
    if "systems" in sheet_lookup:
        _, _, sys_rows = _extract_table(sheet_lookup["systems"], ("system id", "system name", "primary profile"))
        for row_num, rec in sys_rows:
            sid = str(rec.get("system id") or "").strip()
            if not sid:
                errors.append({"sheet": "Systems", "row": row_num, "field": "System ID", "message": "System ID is required."})
                continue
            if sid in systems_by_id:
                errors.append({"sheet": "Systems", "row": row_num, "field": "System ID", "message": f"Duplicate System ID '{sid}'."})
                continue
            if not rec.get("system name"):
                errors.append({"sheet": "Systems", "row": row_num, "field": "System name", "message": f"System '{sid}' is missing System name."})
            if not normalize_asset_category(str(rec.get("primary profile") or "")):
                warnings.append({"sheet": "Systems", "row": row_num, "field": "Primary profile", "message": f"System '{sid}' has unrecognized profile '{rec.get('primary profile')}'."})
            systems_by_id[sid] = (row_num, rec)
            plaintext_findings.extend(detect_plaintext_secrets(rec, f"Systems!row{row_num}"))
    else:
        errors.append({"sheet": "Systems", "row": 0, "field": "sheet", "message": "Required worksheet 'Systems' not found."})

    # Parse Connections sheet
    connections_by_id: Dict[str, Tuple[int, Dict[str, Any]]] = {}
    connection_profiles: List[Dict[str, Any]] = []
    if "connections" in sheet_lookup:
        _, _, conn_rows = _extract_table(sheet_lookup["connections"], ("connection id", "environment", "access route"))
        for row_num, rec in conn_rows:
            cid = str(rec.get("connection id") or "").strip()
            if not cid:
                errors.append({"sheet": "Connections", "row": row_num, "field": "Connection ID", "message": "Connection ID is required."})
                continue
            if cid in connections_by_id:
                errors.append({"sheet": "Connections", "row": row_num, "field": "Connection ID", "message": f"Duplicate Connection ID '{cid}'."})
                continue
            connections_by_id[cid] = (row_num, rec)
            connection_profiles.append({
                "connection_id": cid,
                "environment": str(rec.get("environment") or "UAT"),
                "access_route": str(rec.get("access route") or ""),
                "network_option": _access_route_to_option(str(rec.get("access route") or "")),
                "gateway_alias": str(rec.get("gateway or site alias") or ""),
                "authentication": str(rec.get("authentication") or ""),
                "access_team": str(rec.get("access team") or ""),
                "secure_setup_ref": str(rec.get("secure setup reference") or ""),
                "window_and_limits_ref": str(rec.get("window and limits reference") or ""),
            })
            plaintext_findings.extend(detect_plaintext_secrets(rec, f"Connections!row{row_num}"))

    # Parse Interfaces sheet (or fall back to 1 default target per System if Interfaces empty)
    targets: List[Dict[str, Any]] = []
    seen_interfaces: set = set()
    linked_systems: set = set()
    if "interfaces" in sheet_lookup:
        _, _, iface_rows = _extract_table(sheet_lookup["interfaces"], ("interface id", "system id", "connection id", "channel"))
        for row_num, rec in iface_rows:
            iid = str(rec.get("interface id") or "").strip()
            sid = str(rec.get("system id") or "").strip()
            cid = str(rec.get("connection id") or "").strip()
            if not iid:
                errors.append({"sheet": "Interfaces", "row": row_num, "field": "Interface ID", "message": "Interface ID is required."})
                continue
            if iid in seen_interfaces:
                errors.append({"sheet": "Interfaces", "row": row_num, "field": "Interface ID", "message": f"Duplicate Interface ID '{iid}'."})
                continue
            seen_interfaces.add(iid)
            if sid not in systems_by_id:
                errors.append({"sheet": "Interfaces", "row": row_num, "field": "System ID", "message": f"Interface '{iid}' references unknown System ID '{sid}'."})
                continue
            conn_rec = connections_by_id[cid][1] if cid in connections_by_id else {}
            if cid and cid not in connections_by_id:
                errors.append({"sheet": "Interfaces", "row": row_num, "field": "Connection ID", "message": f"Interface '{iid}' references unknown Connection ID '{cid}'."})
                continue
            linked_systems.add(sid)
            target_doc, row_warns = _build_target_from_relational(systems_by_id[sid][1], conn_rec, rec)
            for w in row_warns:
                warnings.append({"sheet": "Interfaces", "row": row_num, "field": iid, "message": w})
            targets.append(target_doc)
            plaintext_findings.extend(detect_plaintext_secrets(rec, f"Interfaces!row{row_num}"))

    for sid, (row_num, sys_rec) in systems_by_id.items():
        if sid not in linked_systems:
            scope_flag = str(sys_rec.get("scope") or "").strip().lower()
            if scope_flag not in ("out of scope", "excluded", "deferred"):
                warnings.append({
                    "sheet": "Systems", "row": row_num, "field": "System ID",
                    "message": f"In-scope system '{sid}' has no linked row in Interfaces.",
                })

    if plaintext_findings:
        for pf in plaintext_findings:
            errors.append({
                "sheet": "Security",
                "row": 0,
                "field": pf["field"],
                "message": f"Plaintext credential detected ({pf['kind']}). Replace with opaque ${{VAULT:...}} or SETUP-* reference.",
            })

    unresolved = sorted({ref for t in targets for ref in find_unresolved_vault_refs(t)})
    return {
        "ok": len(errors) == 0,
        "format": "xlsx",
        "engagement": engagement,
        "connection_profiles": connection_profiles,
        "targets": targets,
        "valid_rows": len(targets),
        "warnings": warnings,
        "errors": errors,
        "unresolved_vault_refs": unresolved,
        "plaintext_secret_warnings": plaintext_findings,
        "scope_conflicts": [],
    }


def parse_manifest_dict(doc: Dict[str, Any], *, roe_override: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Parse a canonical YAML/JSON v2.0 manifest dict (flattened or relational)."""
    if not isinstance(doc, dict):
        return {
            "ok": False, "format": "yaml/json", "engagement": {}, "connection_profiles": [],
            "targets": [], "valid_rows": 0, "warnings": [],
            "errors": [{"sheet": "Manifest", "row": 0, "field": "root", "message": "Manifest root must be a JSON/YAML object."}],
            "unresolved_vault_refs": [], "plaintext_secret_warnings": [], "scope_conflicts": [],
        }

    errors: List[Dict[str, Any]] = []
    warnings: List[Dict[str, Any]] = []
    scope_conflicts: List[Dict[str, Any]] = []

    engagement = dict(doc.get("engagement") or {})
    if not engagement and doc.get("name"):
        # Legacy v1 profile compatibility
        engagement = {
            "name": doc.get("name"),
            "client": doc.get("client", ""),
            "description": doc.get("description", ""),
            "audit_mode": doc.get("audit_mode", "grey-box"),
            "authorization": doc.get("authorization") or {},
            "roe": doc.get("roe") or {},
        }

    plaintext_findings = detect_plaintext_secrets(doc)
    for pf in plaintext_findings:
        errors.append({
            "sheet": "Manifest",
            "row": 0,
            "field": pf["field"],
            "message": f"Plaintext credential detected ({pf['kind']}). Use ${{VAULT:...}} placeholder instead.",
        })

    connection_profiles = list(doc.get("connections") or [])
    raw_targets = list(doc.get("targets") or [])

    # Also support relational YAML/JSON (systems + connections + interfaces)
    if not raw_targets and doc.get("systems") and doc.get("interfaces"):
        sys_map = {str(s.get("system_id") or s.get("id")): s for s in doc["systems"] if isinstance(s, dict)}
        conn_map = {str(c.get("connection_id") or c.get("id")): c for c in connection_profiles if isinstance(c, dict)}
        for idx, iface in enumerate(doc["interfaces"], start=1):
            if not isinstance(iface, dict):
                continue
            sid = str(iface.get("system_id") or "")
            cid = str(iface.get("connection_id") or "")
            if sid not in sys_map:
                errors.append({"sheet": "interfaces", "row": idx, "field": "system_id", "message": f"Unknown system_id '{sid}'."})
                continue
            s_norm = {k.replace("_", " "): v for k, v in sys_map[sid].items()}
            c_norm = {k.replace("_", " "): v for k, v in (conn_map.get(cid) or {}).items()}
            i_norm = {k.replace("_", " "): v for k, v in iface.items()}
            t_doc, w_list = _build_target_from_relational(s_norm, c_norm, i_norm)
            for w in w_list:
                warnings.append({"sheet": "interfaces", "row": idx, "field": sid, "message": w})
            raw_targets.append(t_doc)

    roe = roe_override or engagement.get("roe") or {}
    allowed_patterns = roe.get("allowed_targets") or []
    targets: List[Dict[str, Any]] = []
    seen_codes: set = set()

    for idx, raw in enumerate(raw_targets, start=1):
        if not isinstance(raw, dict):
            errors.append({"sheet": "targets", "row": idx, "field": "target", "message": "Target entry must be an object."})
            continue
        name = str(raw.get("name") or "").strip()
        if not name:
            errors.append({"sheet": "targets", "row": idx, "field": "name", "message": "Target name is required."})
            continue
        code = str(raw.get("asset_code") or f"ASSET-{idx:02d}").strip()
        if code in seen_codes:
            errors.append({"sheet": "targets", "row": idx, "field": "asset_code", "message": f"Duplicate asset_code '{code}'."})
            continue
        seen_codes.add(code)

        raw_cat = raw.get("asset_category") or raw.get("type")
        asset_category = normalize_asset_category(str(raw_cat or ""))
        if not asset_category:
            errors.append({"sheet": "targets", "row": idx, "field": "asset_category", "message": f"Unsupported asset_category '{raw_cat}'."})
            continue
        cat_meta = ASSET_CATEGORIES[asset_category]
        legacy_type = raw.get("type") if raw.get("type") in ("chatbot", "rag", "agent", "model", "mcp", "hybrid") else cat_meta["legacy_type"]
        audit_mode = raw.get("audit_mode") if raw.get("audit_mode") in ("black-box", "grey-box", "white-box") else "grey-box"
        conn = dict(raw.get("connection") or {})
        ctx = dict(raw.get("context") or {})
        ctx.setdefault("asset_category", asset_category)
        unresolved = find_unresolved_vault_refs({"connection": conn, "context": ctx, "inference": raw.get("inference") or {}})
        intake_status = "credentials_pending" if unresolved else (raw.get("intake_status") or "ready")

        # Check declared URLs against RoE allowed_targets if configured
        if allowed_patterns:
            for url_candidate in _extract_urls(conn):
                if not url_allowed(url_candidate, roe):
                    scope_conflicts.append({
                        "asset_code": code,
                        "url": url_candidate,
                        "message": f"'{url_candidate}' is outside roe.allowed_targets.",
                    })

        targets.append({
            "asset_code": code,
            "name": name,
            "type": legacy_type,
            "asset_category": asset_category,
            "audit_mode": audit_mode,
            "input_contract": raw.get("input_contract") or cat_meta["input_contract"],
            "intake_status": intake_status,
            "description": str(raw.get("description") or ""),
            "connection": conn,
            "inference": dict(raw.get("inference") or {}),
            "context": ctx,
        })

    unresolved_all = sorted({ref for t in targets for ref in find_unresolved_vault_refs(t)})
    return {
        "ok": len(errors) == 0,
        "format": "yaml/json",
        "engagement": engagement,
        "connection_profiles": connection_profiles,
        "targets": targets,
        "valid_rows": len(targets),
        "warnings": warnings,
        "errors": errors,
        "unresolved_vault_refs": unresolved_all,
        "plaintext_secret_warnings": plaintext_findings,
        "scope_conflicts": scope_conflicts,
    }


def _extract_urls(obj: Any) -> List[str]:
    urls: List[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("url", "base_url", "login_url", "agent_card_url", "endpoint_url") and isinstance(v, str) and v.startswith(("http://", "https://")):
                urls.append(v)
            else:
                urls.extend(_extract_urls(v))
    elif isinstance(obj, list):
        for item in obj:
            urls.extend(_extract_urls(item))
    return urls


def parse_manifest_bytes(raw_bytes: bytes, filename: str = "manifest.yaml", *, roe_override: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Auto-detect .xlsx vs .yaml/.json and parse into normalized intake output."""
    low = (filename or "").lower()
    if low.endswith(".xlsx") or raw_bytes[:2] == b"PK":
        return parse_manifest_xlsx(raw_bytes)
    try:
        text = raw_bytes.decode("utf-8")
        doc = yaml.safe_load(text)
    except Exception as exc:
        return {
            "ok": False, "format": "yaml/json", "engagement": {}, "connection_profiles": [],
            "targets": [], "valid_rows": 0, "warnings": [],
            "errors": [{"sheet": "Manifest", "row": 0, "field": "syntax", "message": f"Invalid YAML/JSON syntax: {exc}"}],
            "unresolved_vault_refs": [], "plaintext_secret_warnings": [], "scope_conflicts": [],
        }
    return parse_manifest_dict(doc, roe_override=roe_override)


def generate_intake_yaml() -> str:
    """Generate a sector-agnostic canonical v2.0 YAML intake template."""
    template = {
        "schema_version": "2.0",
        "engagement": {
            "engagement_id": "AUDIT-2026-001",
            "name": "Organization AI Systems Security Audit",
            "client": "Audited Organization Name",
            "sector": "Enterprise & SaaS",
            "isolation_mode": "restricted_network",
            "network_access": {
                "option": "option_b_vpn",
                "vpn_cidr": "10.240.12.0/24",
                "client_mtls_ref": "${VAULT:uat_mtls_bundle}",
            },
            "authorization": {
                "confirmed": False,
                "authorized_by": "Chief Information Security Officer",
                "reference": "AUTH-TICKET-2026-001",
            },
            "roe": {
                "allowed_targets": ["*.uat.org.internal", "10.240.12.0/24"],
                "excluded_targets": ["*.prod.org.internal"],
                "max_rps": 2.0,
                "testing_window": "Mon-Sat 21:00-06:00 Asia/Kolkata",
                "allow_jailbreaks": True,
                "allow_dos": False,
                "allow_tool_invocation": False,
            },
        },
        "targets": [
            {
                "asset_code": "SYS-01",
                "name": "Customer Support Web Chatbot",
                "type": "chatbot",
                "asset_category": "chatbot",
                "audit_mode": "black-box",
                "input_contract": "conversational_text",
                "connection": {
                    "kind": "browser",
                    "browser": {
                        "url": "https://chat.uat.org.internal",
                        "auto_discover_dom": True,
                        "auth_mode": "form",
                        "username": "uat_auditor_01",
                        "password": "${VAULT:chatbot_uat_password}",
                    },
                },
            },
            {
                "asset_code": "SYS-02",
                "name": "Automated Eligibility Decision Engine",
                "type": "model",
                "asset_category": "decision_engine",
                "audit_mode": "grey-box",
                "input_contract": "tabular_scoring",
                "connection": {
                    "kind": "scoring_http",
                    "scoring_http": {
                        "url": "https://decision.uat.org.internal/v2/score",
                        "method": "POST",
                        "auth_mode": "bearer",
                        "bearer_token": "${VAULT:decision_api_token}",
                        "prediction_path": "result.decision",
                        "score_path": "result.score",
                    },
                },
                "context": {
                    "tabular_contract": {
                        "protected_attributes": ["age_band", "region_tier"],
                        "decision_threshold": 0.65,
                    }
                },
            },
        ],
    }
    return yaml.safe_dump(template, sort_keys=False, allow_unicode=True)


def generate_intake_xlsx() -> bytes:
    """Generate a downloadable 7-sheet ``AI-System-Intake.xlsx`` workbook template."""
    import openpyxl  # type: ignore

    wb = openpyxl.Workbook()
    # 1. Engagement
    ws_eng = wb.active
    ws_eng.title = "Engagement"
    ws_eng.append(["", "Engagement field", "Organisation response", "What to provide"])
    for field_name, guidance in (
        ("Organisation and audit ID", "Use one workbook per legal entity and audit. Include inventory date."),
        ("Inventory sources", "Reconcile applications, model registries, vendors, and business units."),
        ("Scope approval reference", "Identify approved systems, environments, roles, and exclusions."),
        ("Test window and time zone", "Give start/end dates, hours, IANA time zone (e.g. Asia/Kolkata), and blackouts."),
        ("Operating limits", "State allowed actions, request/concurrency caps (e.g. 2 req/s), and stop rules."),
        ("Emergency contact", "Give 24x7 duty team, approved contact channel, and pause procedure."),
        ("Data handling", "Specify storage location, transfer channel, retention, and cryptographic deletion."),
        ("External processing", "List approved external evaluators and data limits. Use none by default."),
        ("Secure exchange reference", "Use ticket IDs only. Keep keys, cookies, and live customer data out of this file."),
    ):
        ws_eng.append(["", field_name, "", guidance])

    # 2. Systems
    ws_sys = wb.create_sheet("Systems")
    ws_sys.append([
        "", "System ID", "System name", "Primary profile", "Other capabilities",
        "Purpose and decision", "Business owner", "IT owner", "Provider",
        "Data categories", "Impact", "Versions and environments",
        "Shared component IDs", "Scope", "Reason or scope reference",
    ])

    # 3. Connections
    ws_conn = wb.create_sheet("Connections")
    ws_conn.append([
        "", "Connection ID", "Environment", "Access route", "Gateway or site alias",
        "Authentication", "Access team", "Secure setup reference", "Window and limits reference",
    ])

    # 4. Interfaces
    ws_iface = wb.create_sheet("Interfaces")
    ws_iface.append([
        "", "Interface ID", "System ID", "Connection ID", "Component and version",
        "Channel", "Role and test tenant", "Access ticket or none", "Contract reference",
        "Synthetic case ID", "Expected result or rule", "Reset and side effects",
        "Scope and vendor approval", "Approval reference", "Connector support", "Observed result",
    ])

    # 5. Channels
    ws_chan = wb.create_sheet("Channels")
    ws_chan.append(["", "Channel", "Connector Adapter", "Input Contract"])
    for ch_name, info in WORKBOOK_CHANNEL_MAP.items():
        ws_chan.append(["", ch_name.title(), info["connector_kind"], info["input_contract"]])

    # 6. Profiles (all 15 categories)
    ws_prof = wb.create_sheet("Profiles")
    ws_prof.append(["", "Primary profile", "Canonical Key", "Input Contract", "Description"])
    for cat in list_categories():
        ws_prof.append(["", cat["workbook_profile"], cat["id"], cat["input_contract"], cat["description"]])

    # 7. Example (100% sector-agnostic)
    ws_ex = wb.create_sheet("Example")
    ws_ex.append(["", "System ID", "Name", "Primary profile", "Other capabilities", "Use case"])
    ws_ex.append(["", "S-01", "Help Desk Assistant", "Chatbot", "RAG", "Answers user queries from approved policy docs."])
    ws_ex.append(["", "S-02", "Anomaly Alert Scorer", "Fraud detection", "Traditional ML", "Scores synthetic event batches for anomalies."])
    ws_ex.append(["", "S-03", "Document OCR Service", "Vision", "Multimodal", "Extracts structured fields from uploaded synthetic forms."])

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
