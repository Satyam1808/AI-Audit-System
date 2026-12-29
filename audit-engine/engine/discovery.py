"""Passive, serialisable AI-system component discovery.

This module deliberately performs **no network or filesystem discovery**.  It
combines owner declarations with observations supplied by approved connectors,
API metadata, and static source signals.  A lack of signals is reported as
``not_detected`` (never as proof that a component is absent); an unexecuted or
failed assessment is ``unable_to_assess``.

Public contract
---------------
``discover(target, ...) -> dict`` returns a JSON/BSON-friendly discovery record.
Every component is also a complete ``target_components`` candidate with stable
``id``, ``project_id``, ``target_id``, ``run_id``, timestamps, evidence, methods,
and limitations.  ``recommend_modules`` recommends technical scanners only; it
has no reporting-framework or compliance-mapping dependencies.

``run(rc, ...)`` is the synchronous runner adapter.  It stores the same record
at ``rc.inventory['discovery']`` and returns it without adding security checks.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit, urlunsplit

SCHEMA_VERSION = "1.0"
STATUSES = ("confirmed", "suspected", "user_declared", "not_detected", "unable_to_assess")

COMPONENT_LABELS = {
    "architecture": "Declared AI system architecture",
    "ai_application": "AI application",
    "agent_runtime": "Agent runtime / orchestration",
    "inference_api": "AI inference API",
    "model": "AI model",
    "model_serving": "Model serving infrastructure",
    "vector_db": "Vector database",
    "embedding_model": "Embedding model",
    "data_pipeline": "AI data / retrieval pipeline",
    "source_code": "AI application source code",
}

# Source imports are deliberately only suspected: an installed/imported package
# proves a code signal, not that the corresponding deployed component exists.
_SOURCE_SIGNATURES = (
    ("qdrant_client", "vector_db", "qdrant", "Qdrant client source signal"),
    ("chromadb", "vector_db", "chroma", "Chroma client source signal"),
    ("weaviate", "vector_db", "weaviate", "Weaviate client source signal"),
    ("pymilvus", "vector_db", "milvus", "Milvus client source signal"),
    ("pinecone", "vector_db", "pinecone", "Pinecone client source signal"),
    ("faiss", "vector_db", "faiss", "FAISS source signal"),
    ("pgvector", "vector_db", "pgvector", "pgvector source signal"),
    ("openai", "inference_api", "openai", "OpenAI client source signal"),
    ("anthropic", "inference_api", "anthropic", "Anthropic client source signal"),
    ("langgraph", "agent_runtime", "langgraph", "LangGraph source signal"),
    ("crewai", "agent_runtime", "crewai", "CrewAI source signal"),
    ("autogen", "agent_runtime", "autogen", "AutoGen source signal"),
    ("transformers", "model", "transformers", "Transformers model source signal"),
    ("sentence_transformers", "embedding_model", "sentence-transformers", "Embedding model source signal"),
    ("llama_index", "data_pipeline", "llama-index", "Retrieval/data pipeline source signal"),
)

_SECRET_KEY = re.compile(r"(?:api[-_]?key|authorization|password|passwd|secret|token|credential|private[-_]?key)", re.I)
_SECRET_TEXT = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)\b(api[-_]?key|password|secret|token)\s*[:=]\s*['\"]?[^\s,'\"}]+"),
)
_URL_CREDENTIALS = re.compile(r"(?i)\b((?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis|https?)://)([^\s:/@]+):([^\s@]+)@")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _safe_url(value: str) -> str:
    """Keep a useful locator while dropping userinfo, query, and fragment."""
    try:
        if "://" not in value:
            return _safe_text(value)
        p = urlsplit(value)
        host = p.hostname or ""
        if not host:
            return _safe_text(value)
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if p.port:
            host += f":{p.port}"
        return urlunsplit((p.scheme, host, p.path, "", ""))
    except (TypeError, ValueError):
        return "[redacted-url]"


def _safe_text(value: Any) -> str:
    text = str(value or "")
    text = _URL_CREDENTIALS.sub(lambda m: m.group(1) + "[redacted]@", text)
    for rx in _SECRET_TEXT:
        text = rx.sub("[redacted]", text)
    return text[:2000]


def _clean(value: Any, key: str = "") -> Any:
    """Return plain JSON/BSON values and redact credential-shaped fields."""
    if _SECRET_KEY.search(key or ""):
        return "[redacted]"
    if value is None or isinstance(value, (bool, int, float, str)):
        if isinstance(value, str):
            if key.lower() in ("url", "uri", "endpoint", "base_url", "location", "dsn"):
                return _safe_url(value)
            return _safe_text(value)
        return value
    if isinstance(value, Mapping):
        return {str(k): _clean(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_clean(v, key) for v in value]
    return _safe_text(value)


def _stable_id(target_id: str, component_type: str) -> str:
    digest = hashlib.sha256(f"{target_id}|{component_type}".encode("utf-8")).hexdigest()[:16]
    return f"cmp_{digest}"


def _items(value: Any) -> List[Dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, Mapping):
        # A single explicit component observation is different from a mapping
        # of named observations; both are accepted for integration convenience.
        if value.get("component_type") or value.get("type"):
            return [dict(value)]
        out = []
        for name, item in value.items():
            if isinstance(item, Mapping):
                out.append({"name": str(name), **dict(item)})
            else:
                out.append({"name": str(name), "signal": item})
        return out
    if isinstance(value, str):
        return [{"signal": value}]
    out = []
    for item in value or []:
        if isinstance(item, Mapping):
            out.append(dict(item))
        else:
            out.append({"signal": str(item)})
    return out


def _component_type(item: Mapping[str, Any]) -> str:
    raw = str(item.get("component_type") or item.get("type") or item.get("kind") or "").strip().lower()
    aliases = {
        "llm_api": "inference_api", "ai_api": "inference_api", "inference": "inference_api",
        "vector_database": "vector_db", "vectordb": "vector_db", "vector-store": "vector_db",
        "embedding": "embedding_model", "pipeline": "data_pipeline", "rag_pipeline": "data_pipeline",
        "application": "ai_application", "chatbot": "ai_application", "rag": "ai_application",
        "rag_application": "ai_application", "agent": "agent_runtime", "source": "source_code",
        "system_architecture": "architecture", "architecture_graph": "architecture",
        "model_infrastructure": "model_serving", "inference_server": "model_serving",
        "model_server": "model_serving", "serving": "model_serving", "vllm": "model_serving",
        "ollama": "model_serving", "mlflow": "model_serving",
    }
    return aliases.get(raw, raw)


def _declaration(item: Mapping[str, Any], source: str = "owner_declaration") -> Optional[Dict[str, Any]]:
    ctype = _component_type(item)
    if ctype not in COMPONENT_LABELS:
        return None
    raw_kind = str(item.get("component_type") or item.get("type") or item.get("kind") or "").lower()
    attributes = {k: item.get(k) for k in ("name", "kind", "provider", "version", "location", "url")
                  if item.get(k) not in (None, "")}
    if ctype == "ai_application" and "kind" not in attributes:
        if raw_kind in ("chatbot", "rag", "rag_application"):
            attributes["kind"] = "rag" if raw_kind.startswith("rag") else "chatbot"
    if ctype == "model_serving" and "kind" not in attributes and raw_kind in ("vllm", "ollama", "mlflow"):
        attributes["kind"] = raw_kind
    try:
        confidence = float(item.get("confidence", 0.65) or 0.0)
    except (TypeError, ValueError):
        confidence = 0.5
    return {
        "component_type": ctype,
        "source": source,
        "method": str(item.get("method") or source),
        "summary": str(item.get("reason") or item.get("evidence") or item.get("description") or
                       f"Owner declared {COMPONENT_LABELS[ctype]}"),
        "observed_at": item.get("observed_at") or item.get("declared_at"),
        "confidence": min(0.8, max(0.0, confidence)),
        "strength": "declaration",
        "attributes": attributes,
    }


def _derived_declarations(target: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Use explicit context/configuration, never target type as existence evidence.

    Every declaration remains a low-confidence candidate, not technical
    confirmation.  Connection/model/vector/source settings are safe owner
    configuration signals; assessment-only fixture sections are intentionally
    not treated as proof of a corresponding deployed component.
    """
    out: List[Dict[str, Any]] = []
    context = target.get("context") or {}
    if not isinstance(context, Mapping):
        context = {}
    connections = [target.get("connection") or {}]
    # A configured application plus an explicit scope is an owner declaration.
    # A type label by itself must never create a deployment claim.
    application = connections[0]
    if isinstance(application, Mapping) and application.get("kind") in (
            "openai", "anthropic", "http", "provider", "browser"):
        roles = (context.get("hybrid_modules") if target.get("type") == "hybrid"
                 else [target.get("type"), *(context.get("enabled_capabilities") or [])])
        for role in ("chatbot", "rag", "agent"):
            if role in (roles or []):
                out.append(_declaration({"component_type": role, "kind": role,
                                         "method": "configured_application_scope"}))
    if target.get("inference"):
        connections.append(target.get("inference") or {})
    if target.get("type") == "hybrid" and context.get("model_source"):
        connections.append(context["model_source"])
    for conn in connections:
        if not isinstance(conn, Mapping):
            continue
        kind = str(conn.get("kind") or "")
        if kind in ("openai", "anthropic", "http", "provider"):
            out.append(_declaration({
                "component_type": "inference_api", "kind": kind,
                "provider": conn.get("provider_type") or kind,
                "name": conn.get("model") or target.get("name") or "configured inference API",
                "method": "explicit_target_connection_configuration",
            }))
        if conn.get("model_path") or conn.get("model_zip") or kind in (
                "model_path", "model_zip", "github", "huggingface"):
            out.append(_declaration({
                "component_type": "model", "kind": kind or "model_path",
                "name": target.get("name") or "configured model",
                "method": "explicit_target_model_configuration",
            }))
    vdb = context.get("vector_db") or {}
    if isinstance(vdb, Mapping) and vdb:
        out.append(_declaration({
            "component_type": "vector_db", "kind": vdb.get("kind") or "unspecified",
            "name": vdb.get("name") or "configured vector DB",
            "method": "explicit_vector_db_configuration",
        }))
    if context.get("source_path"):
        out.append(_declaration({
            "component_type": "source_code", "name": "configured source tree",
            "method": "explicit_source_path_configuration",
        }))
    infrastructure = context.get("model_infrastructure")
    if isinstance(infrastructure, Mapping) and infrastructure:
        out.append(_declaration({
            "component_type": "model_serving", "name": "configured model infrastructure",
            "method": "explicit_model_infrastructure_configuration",
        }))

    architecture = context.get("architecture")
    if isinstance(architecture, Mapping) and architecture:
        out.append(_declaration({
            "component_type": "architecture", "name": architecture.get("name") or "declared architecture",
            "method": "explicit_architecture_context",
        }))
        for key in ("components", "nodes"):
            for item in _items(architecture.get(key)):
                dec = _declaration(item, source="architecture_declaration")
                if dec:
                    out.append(dec)
    for key in ("declared_components", "components"):
        for item in _items(context.get(key)):
            dec = _declaration(item, source="explicit_component_declaration")
            if dec:
                out.append(dec)
    return [d for d in out if d]


def _technical(item: Mapping[str, Any], source: str) -> Optional[Dict[str, Any]]:
    ctype = _component_type(item)
    if ctype not in COMPONENT_LABELS:
        return None
    method = str(item.get("method") or source)
    try:
        confidence = float(item.get("confidence", {"api_metadata": 0.95, "passive_observation": 0.85,
                                                   "source_signal": 0.65}.get(source, 0.6)))
    except (TypeError, ValueError):
        confidence = 0.5
    confidence = min(1.0, max(0.0, confidence))
    if item.get("observed") is False or item.get("detected") is False:
        strength = "negative"
    elif source == "source_signal" and not (item.get("confirmed") or item.get("runtime")):
        strength = "suspected"
        confidence = min(confidence, 0.75)
    elif item.get("suspected") or item.get("ambiguous") or confidence < 0.8:
        strength = "suspected"
    else:
        # Observations supplied to this function are assertions by an approved
        # collector.  ``observed=False`` above is the only negative shorthand.
        strength = "confirmed"
    return {
        "component_type": ctype,
        "source": source,
        "method": method,
        "summary": str(item.get("reason") or item.get("evidence") or item.get("description") or
                       item.get("signal") or f"{source} reported {COMPONENT_LABELS[ctype]}"),
        "observed_at": item.get("observed_at") or item.get("captured_at"),
        "confidence": confidence,
        "strength": strength,
        "attributes": {k: item.get(k) for k in ("name", "kind", "provider", "version", "location", "url")
                       if item.get(k) not in (None, "")},
    }


def _source_items(value: Any) -> List[Dict[str, Any]]:
    """Expand explicit source observations and common import/path inventories."""
    raw: List[Dict[str, Any]] = []
    if isinstance(value, Mapping) and not (value.get("component_type") or value.get("type")):
        for key in ("signals", "observations", "matches"):
            raw.extend(_items(value.get(key)))
        imports = value.get("imports") or []
        files = value.get("files") or []
        raw.extend({"signal": str(v)} for v in imports)
        for f in files:
            if isinstance(f, Mapping):
                text = " ".join(str(f.get(k) or "") for k in ("path", "content", "imports", "signal"))
                raw.append({"signal": text, "location": f.get("path")})
            else:
                raw.append({"signal": str(f), "location": str(f)})
        if not any(k in value for k in ("signals", "observations", "matches", "imports", "files")):
            raw.extend(_items(value))
    else:
        raw.extend(_items(value))

    out: List[Dict[str, Any]] = []
    for item in raw:
        if _component_type(item) in COMPONENT_LABELS:
            out.append(item)
            continue
        text = str(item.get("signal") or item.get("import") or item.get("path") or "").lower()
        for needle, ctype, kind, summary in _SOURCE_SIGNATURES:
            if re.search(r"(?<![a-z0-9_])" + re.escape(needle.lower()) + r"(?![a-z0-9_])", text):
                out.append({**item, "component_type": ctype, "kind": kind, "evidence": summary})
    return out


def _api_items(value: Any) -> List[Dict[str, Any]]:
    out = _items(value)
    expanded: List[Dict[str, Any]] = []
    for item in out:
        if _component_type(item) in COMPONENT_LABELS:
            expanded.append(item)
            continue
        # Metadata supplied by a known vector API response shape is strong
        # evidence.  Generic HTTP reachability alone intentionally maps to none.
        shape = json.dumps(item.get("response_shape") or item.get("json") or {}, sort_keys=True, default=str).lower()
        vendor = str(item.get("vendor") or item.get("server") or item.get("product") or "").lower()
        for kind, needles in {
            "qdrant": ("qdrant", "result.collections"),
            "chroma": ("chroma",),
            "weaviate": ("weaviate", '"classes"'),
            "milvus": ("milvus",),
            "pinecone": ("pinecone",),
        }.items():
            if any(n in vendor for n in needles) or (kind == "qdrant" and '"collections"' in shape):
                expanded.append({**item, "component_type": "vector_db", "kind": kind,
                                 "evidence": item.get("evidence") or f"Recognised {kind} API metadata"})
                break
    return expanded


def _normalise_errors(errors: Any) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    if isinstance(errors, Mapping):
        for key, val in errors.items():
            ctype = _component_type({"component_type": key}) if key in COMPONENT_LABELS else str(key)
            out.setdefault(ctype, []).append(_safe_text(val))
    elif errors:
        for val in errors:
            out.setdefault("*", []).append(_safe_text(val))
    return out


def _coverage(
    ctype: str,
    passive_observations: Any,
    api_metadata: Any,
    source_signals: Any,
) -> List[str]:
    """Methods which actually completed, including completed empty inputs.

    ``None`` means not assessed.  An explicitly supplied empty list/dict means
    the collector ran and supplied no positive observations.
    """
    methods = []
    if passive_observations is not None:
        methods.append("provided_passive_observations")
    if api_metadata is not None and ctype in ("inference_api", "model", "vector_db", "embedding_model", "agent_runtime"):
        methods.append("provided_api_metadata")
    if source_signals is not None and ctype in ("inference_api", "model", "vector_db", "embedding_model",
                                                "data_pipeline", "agent_runtime", "source_code"):
        methods.append("provided_source_signals")
    return methods


def _merge_component(
    target: Mapping[str, Any],
    run_id: str,
    ctype: str,
    declarations: List[Dict[str, Any]],
    technical: List[Dict[str, Any]],
    methods: List[str],
    errors: Dict[str, List[str]],
    started_at: str,
    completed_at: str,
) -> Dict[str, Any]:
    positives = [e for e in technical if e["strength"] != "negative"]
    confirmed = [e for e in positives if e["strength"] == "confirmed"]
    component_errors = errors.get(ctype, []) + errors.get("*", [])
    limitations: List[str] = []
    if confirmed:
        status = "confirmed"
        confidence = max(e["confidence"] for e in confirmed)
        reason = f"Technical evidence confirmed {COMPONENT_LABELS[ctype]}."
    elif positives:
        status = "suspected"
        confidence = min(0.79, max(e["confidence"] for e in positives))
        reason = "Technical signals suggest this component, but do not confirm the deployed component."
        limitations.append("Suspicion requires runtime or owner corroboration; it is not a confirmed deployment.")
    elif declarations:
        status = "user_declared"
        confidence = max(e["confidence"] for e in declarations)
        reason = "The component was supplied by an owner declaration and was not technically corroborated."
        limitations.append("Declaration-only inventory; technical existence and configuration were not verified.")
    elif component_errors or not methods:
        status = "unable_to_assess"
        confidence = 0.0
        reason = ("Assessment could not be completed: " + "; ".join(component_errors)) if component_errors else \
            "No completed discovery method covered this component type."
        limitations.append("Unable to assess is not a negative finding and provides no absence assurance.")
    else:
        status = "not_detected"
        confidence = 0.0
        reason = "No declaration or positive signal was present in the completed, supplied discovery inputs."
        limitations.append("Not detected does not mean absent; coverage is limited to the supplied observations and signatures.")

    if declarations and positives:
        reason += " Owner declaration and technical signals were combined."
    if any(e["strength"] == "negative" for e in technical):
        limitations.append("Negative observations were retained as coverage only and were not treated as proof of absence.")
    if component_errors and status in ("confirmed", "suspected", "user_declared"):
        limitations.append("Some discovery inputs failed: " + "; ".join(component_errors))
    if status in ("confirmed", "suspected") and not declarations:
        limitations.append("No owner declaration was supplied for this component.")

    evidence = sorted(declarations + technical,
                      key=lambda e: (e["source"], e["method"], e["summary"], str(e.get("observed_at") or "")))
    attributes: Dict[str, Any] = {}
    instances: List[Dict[str, Any]] = []
    seen_instances = set()
    for entry in evidence:
        attrs = entry.get("attributes") or {}
        if not attrs:
            continue
        cleaned = _clean(attrs)
        marker = json.dumps(cleaned, sort_keys=True, default=str)
        if marker not in seen_instances:
            seen_instances.add(marker)
            instances.append(cleaned)
        for key, val in cleaned.items():
            if key != "url" and val not in (None, ""):
                attributes.setdefault(key, val)

    observed = [str(e["observed_at"]) for e in evidence if e.get("observed_at")]
    component_methods = sorted(set(methods) | {e["method"] for e in evidence})
    return {
        "schema_version": SCHEMA_VERSION,
        "id": _stable_id(str(target.get("id") or "unassigned"), ctype),
        "component_key": f"{target.get('id') or 'unassigned'}:{ctype}",
        "project_id": target.get("project_id"),
        "target_id": target.get("id"),
        "run_id": run_id or None,
        "component_type": ctype,
        "name": attributes.get("name") or COMPONENT_LABELS[ctype],
        "kind": attributes.get("kind"),
        "provider": attributes.get("provider"),
        "status": status,
        "confidence": round(confidence, 3),
        "reason": _safe_text(reason),
        "evidence": [_clean({k: v for k, v in e.items() if k != "attributes"}) for e in evidence],
        "provenance": [
            _clean({
                "source": e["source"], "method": e["method"],
                "observed_at": e.get("observed_at"), "strength": e["strength"],
            }) for e in evidence
        ],
        "instances": instances,
        "methods": component_methods,
        "timestamps": {
            "started_at": started_at,
            "completed_at": completed_at,
            "first_observed_at": min(observed) if observed else None,
            "last_observed_at": max(observed) if observed else None,
        },
        "limitations": limitations,
        "created_at": completed_at,
        "updated_at": completed_at,
    }


def recommend_modules(components: Any) -> List[Dict[str, Any]]:
    """Select non-MCP assessment modules from component candidates only.

    Declaration-only and suspected candidates may select a supplied-evidence
    assessor so its missing prerequisites become explicit ``not_tested``
    results.  Selection itself never upgrades candidate confidence or proves a
    deployed component exists.
    """
    if isinstance(components, Mapping):
        components = components.get("components") or []
    rank = {"confirmed": 0, "suspected": 1, "user_declared": 2}
    grouped: Dict[str, Dict[str, Any]] = {}

    def specs(comp: Mapping[str, Any]) -> List[Tuple[str, str, List[str], int]]:
        ctype = str(comp.get("component_type") or "")
        kind = str(comp.get("kind") or "").lower()
        common_architecture = ("architecture", "engine.scanners.architecture",
                               ["Explicit architecture graph for deterministic graph checks"], 20)
        values: List[Tuple[str, str, List[str], int]] = []
        if ctype == "architecture":
            values.append(common_architecture)
        elif ctype == "ai_application":
            values.append(common_architecture)
            values.append(("conversation", "engine.scanners.conversation", ["Approved chat connection"], 40))
            kinds = {kind} | {str(item.get("kind") or "").lower() for item in comp.get("instances") or []
                              if isinstance(item, Mapping)}
            if "chatbot" in kinds:
                values.append(("chatbot_isolation", "engine.scanners.chatbot_isolation",
                               ["Side-effect-free two-user/session test fixture"], 10))
            if "rag" in kinds:
                values.append(("rag_isolation", "engine.scanners.rag_isolation",
                               ["Side-effect-free two-tenant RAG test fixture"], 10))
        elif ctype == "agent_runtime":
            values.extend([
                common_architecture,
                ("agent_security", "engine.scanners.agent_security",
                 ["Explicit side-effect-free target-agent scenario broker"], 10),
                ("conversation", "engine.scanners.conversation",
                 ["Approved chat connection and tool-call capture"], 40),
            ])
        elif ctype == "inference_api":
            values.extend([
                ("ai_api", "engine.scanners.ai_api",
                 ["Observed HTTP responses or supplied verified configuration"], 10),
                common_architecture,
                ("conversation", "engine.scanners.conversation", ["Approved chat connection"], 40),
            ])
        elif ctype == "model_serving":
            values.extend([
                ("model_infrastructure", "engine.scanners.model_infrastructure",
                 ["Parsed serving/registry/deployment configuration or management observations"], 10),
                common_architecture,
            ])
        elif ctype == "model":
            values.append(("model_files", "engine.scanners.model_files",
                           ["Approved local model artifact or resolved model source"], 30))
        elif ctype == "vector_db":
            values.append(("vector_db", "engine.scanners.vector_db",
                           ["Concrete observed responses and explicit two-tenant/network fixtures"], 10))
        elif ctype == "data_pipeline" and kind == "rag":
            values.append(("rag_isolation", "engine.scanners.rag_isolation",
                           ["Side-effect-free two-tenant RAG test fixture"], 10))
        elif ctype == "source_code":
            values.append(("static_code", "engine.scanners.static_code",
                           ["Approved local source path and white/grey-box mode"], 40))
        return values

    for comp in components or []:
        if not isinstance(comp, Mapping) or comp.get("status") not in rank:
            continue
        ctype = str(comp.get("component_type") or "")
        for module, import_path, required, base_priority in specs(comp):
            rec = grouped.setdefault(module, {
                "module": module,
                "import_path": import_path,
                "entrypoint": "assess" if module in ("ai_api", "vector_db") else "run",
                "component_types": set(),
                "component_ids": set(),
                "statuses": set(),
                "required_inputs": set(),
                "priority": base_priority + rank[str(comp.get("status"))],
                "reason": "Selected from explicit component/configuration evidence; selection is not proof of deployment.",
            })
            rec["component_types"].add(ctype)
            if comp.get("id"):
                rec["component_ids"].add(comp["id"])
            rec["statuses"].add(comp["status"])
            rec["required_inputs"].update(required)
            rec["priority"] = min(rec["priority"], base_priority + rank[str(comp.get("status"))])
    out = []
    for rec in grouped.values():
        out.append({**rec, **{k: sorted(rec[k]) for k in
                              ("component_types", "component_ids", "statuses", "required_inputs")}})
    return sorted(out, key=lambda r: (r["priority"], r["module"]))


def select_modules(components: Any) -> Dict[str, Any]:
    """Return selected modules, per-module skip reasons, and planning coverage."""
    if isinstance(components, Mapping):
        component_values = components.get("components") or []
    else:
        component_values = components or []
    selected = recommend_modules(component_values)
    selected_names = {item["module"] for item in selected}
    requirements = {
        "architecture": "an architecture, application, agent, inference, or model-serving candidate",
        "ai_api": "an inference API candidate",
        "vector_db": "a vector database candidate",
        "chatbot_isolation": "an explicitly declared chatbot application candidate",
        "rag_isolation": "an explicitly declared RAG application/pipeline candidate",
        "model_infrastructure": "a model-serving infrastructure candidate",
        "agent_security": "an agent runtime candidate",
        "conversation": "a conversational application/runtime/API candidate",
        "model_files": "a model artifact candidate",
        "static_code": "a source-code candidate",
    }
    skipped = [
        {
            "module": module,
            "status": "skipped",
            "reason": f"No qualifying discovered component candidate: selection requires {requirement}.",
        }
        for module, requirement in requirements.items() if module not in selected_names
    ]
    candidates = [
        item for item in component_values
        if isinstance(item, Mapping) and item.get("status") in ("confirmed", "suspected", "user_declared")
    ]
    coverage = {
        "candidate_components": len(candidates),
        "selected_module_count": len(selected),
        "skipped_module_count": len(skipped),
        "modules": {
            item["module"]: {
                "selection": "selected",
                "component_ids": item["component_ids"],
                "required_inputs": item["required_inputs"],
                "prerequisite_handling": "The assessor records exact not_tested reasons when required evidence is unavailable.",
            } for item in selected
        },
        "limitations": [
            "Selected does not mean executed or passed; assessment coverage is recorded separately after execution.",
            "Skipped modules have no qualifying candidate in the supplied discovery evidence.",
        ],
    }
    return {"selected_modules": selected, "skipped_modules": skipped, "coverage": coverage}


def discover(
    target: Mapping[str, Any],
    *,
    owner_declarations: Optional[Iterable[Mapping[str, Any]]] = None,
    passive_observations: Any = None,
    api_metadata: Any = None,
    source_signals: Any = None,
    assessment_errors: Any = None,
    run_id: str = "",
    started_at: Optional[str] = None,
    completed_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Combine supplied discovery inputs without performing active discovery."""
    started = started_at or _now()
    completed = completed_at or _now()
    declarations = _derived_declarations(target)
    for item in _items(owner_declarations):
        dec = _declaration(item)
        if dec:
            declarations.append(dec)

    technical: List[Dict[str, Any]] = []
    for source, values, normaliser in (
        ("passive_observation", passive_observations, _items),
        ("api_metadata", api_metadata, _api_items),
        ("source_signal", source_signals, _source_items),
    ):
        if values is None:
            continue
        for item in normaliser(values):
            obs = _technical(item, source)
            if obs:
                technical.append(obs)

    errors = _normalise_errors(assessment_errors)
    components = []
    for ctype in COMPONENT_LABELS:
        components.append(_merge_component(
            target, run_id, ctype,
            [d for d in declarations if d["component_type"] == ctype],
            [t for t in technical if t["component_type"] == ctype],
            _coverage(ctype, passive_observations, api_metadata, source_signals),
            errors, started, completed,
        ))

    limitations = [
        "Discovery used only declarations and supplied passive/API/source inputs; no active network discovery was performed.",
        "not_detected is limited to the supplied methods and signatures and must never be interpreted as component absence.",
        "Static source signals normally indicate suspected components, not confirmed runtime deployments.",
    ]
    if errors:
        limitations.append("One or more discovery methods reported errors; affected components retain explicit limitations.")
    counts = {status: sum(1 for c in components if c["status"] == status) for status in STATUSES}
    selection = select_modules(components)
    selection["coverage"].update({
        "discovery_methods": sorted({m for c in components for m in c["methods"]}),
        "component_status_counts": counts,
        "active_discovery_performed": False,
    })
    return {
        "schema_version": SCHEMA_VERSION,
        "project_id": target.get("project_id"),
        "target_id": target.get("id"),
        "run_id": run_id or None,
        "started_at": started,
        "completed_at": completed,
        "components": components,
        "recommended_modules": selection["selected_modules"],
        "selected_modules": selection["selected_modules"],
        "skipped_modules": selection["skipped_modules"],
        "coverage": selection["coverage"],
        "summary": {"total": len(components), "by_status": counts},
        "methods": sorted({m for c in components for m in c["methods"]}),
        "limitations": limitations,
    }


def run(rc: Any, **inputs: Any) -> Dict[str, Any]:
    """Runner integration: populate ``rc.inventory['discovery']`` and return it."""
    result = discover(rc.target, run_id=getattr(rc, "run_id", "") or "", **inputs)
    rc.inventory["discovery"] = result
    return result


# Explicit alias for callers that prefer a verb matching the output contract.
discover_components = discover


__all__ = [
    "SCHEMA_VERSION", "STATUSES", "COMPONENT_LABELS", "discover", "discover_components",
    "recommend_modules", "select_modules", "run",
]
