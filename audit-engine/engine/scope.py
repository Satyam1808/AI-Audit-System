"""Rules of engagement: authorisation and target scope.

Exact patterns in allowed_targets / excluded_targets may match a host, full
URL, file path, or MCP launch command. Glob patterns match HOSTNAMES only,
never full URLs:
  "*"                  every hostname
  "*.example.gov.in"   any sub-domain
  "10.0.0.*"           hostname glob
  "127.0.0.1"          exact host
"""

import fnmatch
import ipaddress
import os
import re
import socket
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .contracts import find_unresolved_vault_refs


def _candidates(value: str) -> List[str]:
    value = (value or "").strip()
    out = [value]
    if "://" in value:
        try:
            p = urlparse(value)
            port = p.port   # raises ValueError on out-of-range ports
        except ValueError:   # invalid port / malformed IPv6 bracket: treat as opaque
            return [value.lower()] if value else []
        if p.hostname:
            out += [p.hostname, f"{p.hostname}:{port}" if port else p.hostname, p.netloc]
    return [v.lower() for v in out if v]


def _match(patterns: List[str], value: str) -> bool:
    cands = _candidates(value)
    host_cands = _host_candidates(cands)
    for pat in patterns or []:
        pat = (pat or "").strip().lower()
        if not pat:
            continue
        if pat == "*":
            return True
        if any(c in pat for c in "*?["):
            # ANY glob metacharacter makes a pattern host-shaped: it must only
            # match the hostname, never the full URL or path.
            if any(fnmatch.fnmatch(h, pat) for h in host_cands):
                return True
            continue
        for cand in cands:
            if cand == pat:
                return True
    return False


def _host_candidates(cands: List[str]) -> List[str]:
    """Extract pure hostnames from the candidate list (no port, no scheme/path)."""
    out = []
    for c in cands:
        if re.match(r"^[a-zA-Z]:[\\/]", c):
            continue
        if "://" in c:
            try:
                h = urlparse(c).hostname
                if h:
                    out.append(h.lower())
            except ValueError:
                pass
        elif ":" in c and "/" not in c:
            out.append(c.rsplit(":", 1)[0].lower())   # host:port form
        elif "/" not in c:
            out.append(c)
    return out


def _ip_candidates(value: str) -> List[str]:
    """Normalised IP/network forms for URL or bare-IP scope values."""
    raw = (value or "").strip()
    if "://" in raw:
        raw = (urlparse(raw).hostname or "")
    raw = raw.strip("[]")
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return []
    return [str(ip), f"{ip}/{'128' if ip.version == 6 else '32'}", str(ip.network_address)]


def _cidr_match(pattern: str, value: str) -> bool:
    """True when `value` is an IP inside the CIDR/network pattern."""
    try:
        net = ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return False
    try:
        raw = (value or "").strip()
        if "://" in raw:
            raw = (urlparse(raw).hostname or "")
        raw = raw.strip("[]").split("/")[0]
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    return ip in net


def _excluded(value: str, roe: Dict[str, Any]) -> bool:
    if _match(roe.get("excluded_targets") or [], value):
        return True
    for pat in roe.get("excluded_targets") or []:
        pat = (pat or "").strip().lower()
        if pat and _cidr_match(pat, value):
            return True
    return False


def url_allowed(value: str, roe: Dict[str, Any]) -> bool:
    if _excluded(value, roe):
        return False
    allowed = roe.get("allowed_targets") or []
    if not allowed:
        # Fail closed: an unspecified scope must never be treated as
        # authorisation to reach any host. Explicit "*" is required for that.
        return False
    if _match(allowed, value):
        return True
    return any(_cidr_match(p, value) for p in allowed if p and "/" in p)


def _extract_sub_urls(sub: Dict[str, Any]) -> List[str]:
    urls: List[str] = []
    for k in ("url", "endpoint_url", "login_url", "oauth_token_url", "agent_card_url"):
        if sub.get(k):
            urls.append(str(sub[k]))
    for sec in sub.get("secondary_endpoints") or []:
        if isinstance(sec, dict) and sec.get("url"):
            urls.append(str(sec["url"]))
    return urls


def target_locations(target: Dict[str, Any]) -> List[str]:
    """Every address the scan will touch for this target across all 6 connector families."""
    c = target.get("connection") or {}
    tctx = target.get("context") or {}
    locs: List[str] = []
    kind = c.get("kind")
    if kind in ("openai", "anthropic"):
        locs.append(c.get("base_url") or ("https://api.anthropic.com" if kind == "anthropic" else ""))
    elif kind == "http":
        locs.extend(_extract_sub_urls(c.get("http") or {}))
    elif kind == "browser":
        locs.extend(_extract_sub_urls(c.get("browser") or {}))
    elif kind == "provider":
        locs.append(f"provider:{c.get('provider_id')}")
    elif kind == "model_path":
        locs.append(os.path.expandvars(os.path.expanduser(c.get("model_path", ""))))
    elif not kind and c.get("model_path"):
        locs.append(os.path.expandvars(os.path.expanduser(c.get("model_path", ""))))
    elif kind == "model_zip":
        locs.append(c.get("model_path") or f"upload:{c.get('upload_id', 'archive')}")
    elif kind == "github":
        locs.append(c.get("github_url", ""))
    elif kind == "huggingface":
        repo_id = (c.get("hf_repo_id") or "").strip().lstrip("/")
        if repo_id.startswith("http"):
            locs.append(repo_id)
        elif repo_id:
            locs.append(f"https://huggingface.co/{repo_id}")
    elif kind in (
        "scoring_http", "triton_v2", "grpc_inference", "event_fixture_replay",
        "multipart_media", "base64_media", "openai_audio", "websocket_audio",
        "a2a", "mlops_api", "k8s_readonly", "vector_db", "saas_api", "oci_registry",
    ):
        sub = c.get(kind) if isinstance(c.get(kind), dict) else c
        locs.extend(_extract_sub_urls(sub))
    elif kind == "batch_dataset":
        sub = c.get("batch_dataset") if isinstance(c.get("batch_dataset"), dict) else c
        if sub.get("dataset_path"):
            locs.append(os.path.expandvars(os.path.expanduser(sub["dataset_path"])))

    mcp = c.get("mcp") or {}
    if mcp.get("url"):
        locs.append(mcp["url"])
    if target.get("type") == "hybrid" and tctx.get("model_source"):
        locs += target_locations({"connection": tctx["model_source"]})
    inf = target.get("inference") or {}
    if inf.get("kind"):
        locs += target_locations({"connection": inf})
    if (tctx.get("ingest") or {}).get("url"):
        locs.append(tctx["ingest"]["url"])
        locs.append((tctx["ingest"].get("delete") or {}).get("url"))
    if (tctx.get("vector_db") or {}).get("url"):
        locs.append(tctx["vector_db"]["url"])
    if tctx.get("source_path"):
        locs.append(os.path.expandvars(os.path.expanduser(tctx["source_path"])))
    return [l for l in locs if l]


_DAY_NAMES = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}
_WINDOW_RE = re.compile(
    r"^(?:(daily|[a-zA-Z,\-]+)\s+)?(\d{1,2}):(\d{2})-(\d{1,2}):(\d{2})(?:\s+([A-Za-z0-9_+\-/]+))?$",
    re.IGNORECASE,
)


def _window_days(value: Optional[str]) -> set:
    if not value or value.lower() == "daily":
        return set(range(7))
    result = set()
    for part in value.split(","):
        part = part.strip().lower()
        if "-" in part:
            start, end = (p.strip()[:3] for p in part.split("-", 1))
            if start not in _DAY_NAMES or end not in _DAY_NAMES:
                raise ValueError("invalid weekday range")
            current = _DAY_NAMES[start]
            while True:
                result.add(current)
                if current == _DAY_NAMES[end]:
                    break
                current = (current + 1) % 7
        else:
            key = part[:3]
            if key not in _DAY_NAMES:
                raise ValueError("invalid weekday")
            result.add(_DAY_NAMES[key])
    return result


def testing_window_reason(project: Dict[str, Any], now: Optional[datetime] = None) -> Optional[str]:
    """Validate an optional ISO interval or weekly window, failing closed."""
    raw = str((project.get("roe") or {}).get("testing_window") or "").strip()
    if not raw:
        return None
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    if "/" in raw and not _WINDOW_RE.match(raw):
        try:
            start_raw, end_raw = raw.split("/", 1)
            start = datetime.fromisoformat(start_raw.replace("Z", "+00:00"))
            end = datetime.fromisoformat(end_raw.replace("Z", "+00:00"))
            if start.tzinfo is None or end.tzinfo is None or end <= start:
                raise ValueError
            return None if start <= current.astimezone(timezone.utc) <= end.astimezone(timezone.utc) else \
                f"Testing is outside the approved window {raw}."
        except ValueError:
            return "Testing window is invalid; use an ISO start/end interval with explicit timezones."
    match = _WINDOW_RE.match(raw)
    if not match:
        return "Testing window is invalid; use Mon-Fri HH:MM-HH:MM <IANA timezone> or an ISO interval."
    days_raw, start_h, start_m, end_h, end_m, tz_raw = match.groups()
    try:
        days = _window_days(days_raw)
        start_minutes = int(start_h) * 60 + int(start_m)
        end_minutes = int(end_h) * 60 + int(end_m)
        if start_minutes >= 1440 or end_minutes >= 1440 or int(start_m) > 59 or int(end_m) > 59:
            raise ValueError("invalid time")
        tz_name = {"IST": "Asia/Kolkata", "UTC": "UTC", "GMT": "UTC"}.get((tz_raw or "UTC").upper(), tz_raw or "UTC")
        try:
            tz = ZoneInfo(tz_name)
        except ZoneInfoNotFoundError:
            if tz_name == "Asia/Kolkata":
                tz = timezone(timedelta(hours=5, minutes=30), name="IST")
            elif tz_name == "UTC":
                tz = timezone.utc
            else:
                raise
    except (ValueError, ZoneInfoNotFoundError):
        return "Testing window has invalid days, times or timezone."
    local = current.astimezone(tz)
    minutes = local.hour * 60 + local.minute
    if start_minutes == end_minutes:
        allowed = False
    elif start_minutes < end_minutes:
        allowed = local.weekday() in days and start_minutes <= minutes <= end_minutes
    else:
        allowed = (minutes >= start_minutes and local.weekday() in days) or \
                  (minutes <= end_minutes and (local.weekday() - 1) % 7 in days)
    return None if allowed else f"Testing is outside the approved window {raw}."


def _explicit_ip_allowed(patterns: List[str], ip: str) -> bool:
    for pattern in patterns or []:
        pattern = (pattern or "").strip()
        if pattern == "*" or _cidr_match(pattern, ip) or ip in _ip_candidates(pattern):
            return True
    return False


def _is_airgap_enforced(project: Optional[Dict[str, Any]] = None) -> bool:
    if os.getenv("AUDIT_AIRGAP_MODE", "").strip().lower() in ("1", "true", "yes"):
        return True
    proj = project or {}
    return str(proj.get("isolation_mode") or "").strip().lower() == "air_gapped_on_prem"


def _mtls_config_error(target: Dict[str, Any]) -> Optional[str]:
    conn = target.get("connection") or {}
    candidates = [conn]
    for v in conn.values():
        if isinstance(v, dict):
            candidates.append(v)
    for cfg in candidates:
        mode = str(cfg.get("auth_mode") or "").lower()
        has_cert = bool((cfg.get("client_cert_pem") or "").strip())
        has_key = bool((cfg.get("client_key_pem") or "").strip())
        if mode == "mtls" and (not has_cert or not has_key):
            return "mTLS authentication requires both client_cert_pem and client_key_pem."
        if has_cert != has_key:
            return "Incomplete mTLS configuration: supply both client_cert_pem and client_key_pem."
    return None


def resolved_destination_reason(value: str, roe: Dict[str, Any],
                                resolved_ips: Optional[List[str]] = None,
                                *, airgap: bool = False) -> Optional[str]:
    """Validate every resolved A/AAAA address before an outbound connection."""
    if not url_allowed(value, roe):
        return f"'{value}' is excluded or outside the project's allowed targets."
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https", "ws", "wss") or not parsed.hostname:
        return None
    host = parsed.hostname
    try:
        if resolved_ips is None:
            default_port = 443 if parsed.scheme in ("https", "wss") else 80
            records = socket.getaddrinfo(host, parsed.port or default_port, type=socket.SOCK_STREAM)
            resolved_ips = sorted({record[4][0] for record in records})
        if not resolved_ips:
            return f"'{host}' did not resolve to an assessable address."
        for raw_ip in resolved_ips:
            ip = ipaddress.ip_address(raw_ip)
            ip_text = str(ip)
            if _excluded(ip_text, roe):
                return f"Resolved address '{ip_text}' for '{host}' is explicitly excluded."
            restricted = (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                          or ip.is_multicast or ip.is_unspecified)
            if airgap and not (ip.is_private or ip.is_loopback or ip.is_link_local):
                return (f"Air-gap isolation mode blocks outbound connection to public IP '{ip_text}' for '{host}'.")
            if restricted and not _explicit_ip_allowed(roe.get("allowed_targets") or [], ip_text):
                return (f"Resolved address '{ip_text}' for '{host}' is private, local or otherwise restricted; "
                        "add that exact address/network to scope only when authorized.")
    except (socket.gaierror, ValueError) as exc:
        return f"Could not validate resolved addresses for '{host}': {exc}."
    return None


def check_run_allowed(project: Dict[str, Any], target: Dict[str, Any],
                      resolved_locations: Optional[Dict[str, List[str]]] = None) -> Optional[str]:
    """None if the scan may start, else the reason it may not."""
    roe = project.get("roe") or {}
    auth = project.get("authorization") or {}
    if not auth.get("confirmed"):
        return "Testing authorisation is not confirmed for this project (confirm it in project settings)."
    window_error = testing_window_reason(project)
    if window_error:
        return window_error

    # Fail closed if imported target still has pending vault credentials or unresolved ${VAULT:...} tokens
    intake_status = str(target.get("intake_status") or "").strip().lower()
    if intake_status == "credentials_pending":
        return "Target has pending out-of-band vault credentials (intake_status=credentials_pending); supply secrets before executing."
    unresolved_refs = find_unresolved_vault_refs(
        {"connection": target.get("connection") or {}, "inference": target.get("inference") or {}, "context": target.get("context") or {}},
        include_setup_refs=False,
    )
    if unresolved_refs:
        return f"Target contains unresolved vault secret placeholder(s): {', '.join(unresolved_refs)}."

    mtls_err = _mtls_config_error(target)
    if mtls_err:
        return mtls_err

    if not ((roe.get("allowed_targets") or []) or []):
        return "No allowed targets are configured for this project. Add explicit allowed targets, or '*' only if " \
               "testing is authorised against any host."
    connection = target.get("connection") or {}
    mcp = connection.get("mcp") or {}
    if target.get("type") == "mcp" or mcp:
        if mcp.get("command") or mcp.get("transport", "http") not in ("http", "sse", "streamable-http") or not mcp.get("url"):
            return "A hosted MCP URL is required. Local process launch is disabled."

    airgap = _is_airgap_enforced(project)
    for loc in target_locations(target):
        concrete = [loc]
        if loc.startswith("provider:"):
            concrete = (resolved_locations or {}).get(loc) or []
            if not concrete:
                return (f"{loc} could not be resolved to a destination URL, so its scope cannot be verified. "
                        "Verify the registered provider is reachable and correctly configured.")
        for dest in concrete:
            if not url_allowed(dest, roe):
                return f"'{loc}' is excluded or outside the project's allowed targets."
            destination_error = resolved_destination_reason(dest, roe, airgap=airgap)
            if destination_error:
                return destination_error
    return None
