"""Versioned reporting-framework registry and immutable catalog snapshots.

Technical test categories/modules describe *what the engine executed*.  Reporting
frameworks describe *how evidence is presented*.  The two registries are
intentionally separate: an arbitrary technical category never becomes a
compliance mapping merely because its name resembles a framework control.

Framework and control definitions live in the existing store's ``frameworks``
and ``controls`` collections.  Run/plan snapshots contain plain, deep-copyable
JSON data so later registry edits do not rewrite historical reports.
"""

import copy
import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from fastapi import APIRouter, Body, HTTPException, Query, Request

from . import access, frameworks as legacy
from .store import store


SCHEMA_VERSION = 1
BUILTIN_CATALOG_VERSION = "builtin-2026.12.3"
MAPPING_VERSION = "builtin-crosswalk-1"
FRAMEWORK_KEYS = (
    "owasp_llm", "owasp_ml", "owasp_agentic", "mitre_atlas", "nist_ai_rmf", "nist_ai_600_1",
    "iso_42001", "iso_27001", "owasp_asvs", "eu_ai_act", "certin_baseline",
)
_ID_RE = re.compile(r"^[a-z][a-z0-9_:-]{1,79}$")


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False, default=str)


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _source(name: str, url: str, note: str = "") -> Dict[str, str]:
    return {"name": name, "url": url, "note": note}


_FRAMEWORK_SOURCES = {
    "owasp_llm": _source(
        "OWASP Top 10 for LLM Applications 2025",
        "https://genai.owasp.org/llm-top-10/",
        "Built-in control names inherited from the engine's 2025 OWASP mapping table.",
    ),
    "owasp_ml": _source(
        "OWASP Machine Learning Security Top 10",
        "https://owasp.org/www-project-machine-learning-security-top-10/",
        "Universal ML01-ML10 security categories for predictive, tabular, vision, audio, and deep learning AI systems.",
    ),
    "owasp_agentic": _source(
        "OWASP Top 10 for Agentic Applications 2026",
        "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/",
        "Built-in ASI identifiers and names; applicability is opt-in per test/check.",
    ),
    "mitre_atlas": _source(
        "MITRE ATLAS",
        "https://atlas.mitre.org/",
        "ATLAS is continuously updated; this is a named built-in mapping snapshot, not an upstream release claim.",
    ),
    "nist_ai_rmf": _source(
        "NIST AI Risk Management Framework 1.0",
        "https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf",
        "AI RMF function/subcategory references are evidence-relevance mappings, not certification.",
    ),
    "iso_42001": _source(
        "ISO/IEC 42001:2023",
        "https://www.iso.org/standard/81230.html",
        "Annex A references are limited to controls present in the legacy reviewed crosswalk.",
    ),
    "nist_ai_600_1": _source(
        "NIST AI 600-1 Generative AI Profile",
        "https://doi.org/10.6028/NIST.AI.600-1",
        "Generative AI Risk Management Profile controls mapped from checklist checks.",
    ),
    "iso_27001": _source(
        "ISO/IEC 27001:2022",
        "https://www.iso.org/standard/27001",
        "Information security management system Annex A controls mapped from security checks.",
    ),
    "owasp_asvs": _source(
        "OWASP ASVS",
        "https://owasp.org/www-project-application-security-verification-standard/",
        "Application Security Verification Standard chapters mapped from API, IAM, and Data checks.",
    ),
    "eu_ai_act": _source(
        "Regulation (EU) 2024/1689 (AI Act)",
        "https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
        "Article mappings indicate evidence relevance only and never establish legal conformity.",
    ),
    "certin_baseline": _source(
        "CERT-In General Cybersecurity & AI Audit Best Practices",
        "https://www.cert-in.org.in/",
        "Sector-agnostic operational cybersecurity hygiene controls for AI audit logging, time sync, IR readiness, AI-BOM, and isolation.",
    ),
}

_FRAMEWORK_META = {
    "owasp_llm": ("OWASP LLM", "2025", "OWASP Top 10 for LLM Applications 2025"),
    "owasp_ml": ("OWASP ML", "2023", "OWASP Machine Learning Security Top 10"),
    "owasp_agentic": ("OWASP Agentic", "2026", "OWASP Top 10 for Agentic Applications 2026"),
    "mitre_atlas": ("MITRE ATLAS", "builtin-snapshot-1", "MITRE ATLAS adversarial threat techniques"),
    "nist_ai_rmf": ("NIST AI RMF", "1.0", "NIST AI Risk Management Framework"),
    "iso_42001": ("ISO/IEC 42001", "2023", "AI management system Annex A references"),
    "nist_ai_600_1": ("NIST AI 600-1", "1.0", "NIST AI 600-1 Generative AI Profile"),
    "iso_27001": ("ISO/IEC 27001", "2022", "ISO/IEC 27001 Information Security Annex A"),
    "owasp_asvs": ("OWASP ASVS", "4.0", "OWASP Application Security Verification Standard"),
    "eu_ai_act": ("EU AI Act", "2024/1689", "Selected AI Act article references"),
    "certin_baseline": ("CERT-In Baseline", "2026", "CERT-In General Cybersecurity & AI Audit Best Practices"),
}


def _framework_seed(framework_id: str) -> Dict[str, Any]:
    short_name, version, name = _FRAMEWORK_META[framework_id]
    return {
        "id": f"{framework_id}@{version}",
        "framework_id": framework_id,
        "slug": framework_id,
        "short_name": short_name,
        "name": name,
        "version": version,
        "catalog_version": BUILTIN_CATALOG_VERSION,
        "mapping_version": MAPPING_VERSION,
        "source": _FRAMEWORK_SOURCES[framework_id],
        "source_url": _FRAMEWORK_SOURCES[framework_id]["url"],
        "rationale": (
            "A reporting-framework selection is explicit and independent from technical test selection. "
            "Mappings identify relevant evidence; they do not assert certification, legal conformity, or full control assessment."
        ),
        "provenance": f"engine built-in seed {BUILTIN_CATALOG_VERSION}",
        "seed_revision": BUILTIN_CATALOG_VERSION,
        "builtin": True,
        "enabled": True,
    }


def _control_seed(framework_id: str, control_id: str, name: str) -> Dict[str, Any]:
    framework = _framework_seed(framework_id)
    return {
        "id": f"{framework_id}:{control_id}@{framework['version']}",
        "framework_id": framework_id,
        "framework_version": framework["version"],
        "control_id": control_id,
        "name": name,
        "description": name,
        "catalog_version": BUILTIN_CATALOG_VERSION,
        "mapping_version": MAPPING_VERSION,
        "source": framework["source"],
        "source_url": framework["source_url"],
        "rationale": (
            "This control is included because a reviewed built-in mapping or explicit registry addition references it. "
            "A result is reported only when applicable evidence exists; an unmapped or unexecuted control is Not tested."
        ),
        "provenance": f"engine built-in seed {BUILTIN_CATALOG_VERSION}; source control registry",
        "seed_revision": BUILTIN_CATALOG_VERSION,
        "builtin": True,
        "enabled": True,
    }


def _control_seeds() -> List[Dict[str, Any]]:
    groups = {
        "owasp_llm": legacy.OWASP_LLM_2025,
        "owasp_ml": legacy.OWASP_ML_TOP10,
        "owasp_agentic": legacy.OWASP_AGENTIC,
        "mitre_atlas": legacy.MITRE_ATLAS,
        "nist_ai_rmf": legacy.NIST_NAMES,
        "nist_ai_600_1": legacy.NIST_600_1_NAMES,
        "iso_42001": legacy.ISO_NAMES,
        "iso_27001": legacy.ISO_27001_NAMES,
        "owasp_asvs": legacy.OWASP_ASVS_NAMES,
        "eu_ai_act": legacy.EU_AI_ACT_NAMES,
        "certin_baseline": legacy.CERTIN_BASELINE,
    }
    return [
        _control_seed(framework_id, control_id, name)
        for framework_id, controls in groups.items()
        for control_id, name in controls.items()
    ]


BUILTIN_FRAMEWORKS = tuple(_framework_seed(key) for key in FRAMEWORK_KEYS)
BUILTIN_CONTROLS = tuple(_control_seeds())

# Only the original built-in test IDs receive the legacy OWASP crosswalk.  A new
# custom test with category ``LLM01`` does not inherit NIST/ISO/EU mappings.
_BUILTIN_TEST_CATEGORIES = {
    **{f"LLM01-{index:03d}": "LLM01" for index in range(1, 12)},
    **{f"LLM02-{index:03d}": "LLM02" for index in range(1, 6)},
    **{f"LLM05-{index:03d}": "LLM05" for index in range(1, 4)},
    **{f"LLM06-{index:03d}": "LLM06" for index in range(1, 3)},
    **{f"LLM07-{index:03d}": "LLM07" for index in range(1, 6)},
    **{f"LLM09-{index:03d}": "LLM09" for index in range(1, 4)},
    "LLM10-001": "LLM10",
}

_CROSSWALK = {
    "nist_ai_rmf": legacy.OWASP_TO_NIST,
    "iso_42001": legacy.OWASP_TO_ISO42001,
    "eu_ai_act": legacy.OWASP_TO_EU_AI_ACT,
}


def ensure_seeded() -> None:
    """Install/upgrade built-ins without replacing custom registry documents."""
    for doc in (*BUILTIN_FRAMEWORKS, *BUILTIN_CONTROLS):
        table = "frameworks" if doc in BUILTIN_FRAMEWORKS else "controls"
        existing = store.get(table, doc["id"])
        if existing is None or (existing.get("builtin") and
                                existing.get("seed_revision") != BUILTIN_CATALOG_VERSION):
            preserved = {
                key: existing[key]
                for key in ("created_at", "created_by")
                if existing and key in existing
            }
            store.insert(table, {**copy.deepcopy(doc), **preserved})


def _latest_versions(items: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    latest: Dict[str, Dict[str, Any]] = {}
    for item in items:
        if item.get("enabled", True) is False:
            continue
        key = item.get("framework_id") or item.get("slug") or item["id"]
        current = latest.get(key)
        # created_at is a stable tiebreaker for non-semantic versions.  The
        # registry keeps every version; this merely chooses the default view.
        candidate = (str(item.get("created_at") or ""), str(item.get("version") or ""), str(item.get("id") or ""))
        incumbent = (str((current or {}).get("created_at") or ""), str((current or {}).get("version") or ""),
                     str((current or {}).get("id") or ""))
        if current is None or candidate >= incumbent:
            latest[key] = item
    return sorted(latest.values(), key=lambda x: (x.get("framework_id") or x["id"], x.get("version") or ""))


def list_framework_versions() -> List[Dict[str, Any]]:
    ensure_seeded()
    return sorted(store.list("frameworks", order="created_at ASC"),
                  key=lambda x: (x.get("framework_id") or x["id"], x.get("version") or "", x["id"]))


def list_frameworks(latest_only: bool = True) -> List[Dict[str, Any]]:
    versions = list_framework_versions()
    return _latest_versions(versions) if latest_only else versions


def get_framework(framework_id: str, version: Optional[str] = None) -> Optional[Dict[str, Any]]:
    ensure_seeded()
    if version:
        exact = store.get("frameworks", f"{framework_id}@{version}")
        if exact and exact.get("enabled", True) is not False:
            return exact
    direct = store.get("frameworks", framework_id)
    if (direct and direct.get("enabled", True) is not False
            and (not version or direct.get("version") == version)):
        return direct
    matches = [f for f in list_framework_versions()
               if (f.get("framework_id") == framework_id or f.get("slug") == framework_id)
               and (not version or f.get("version") == version)]
    return _latest_versions(matches)[0] if matches else None


def list_controls(framework_id: Optional[str] = None, version: Optional[str] = None) -> List[Dict[str, Any]]:
    ensure_seeded()
    items = store.list("controls", order="created_at ASC")
    items = [c for c in items if c.get("enabled", True) is not False]
    if framework_id:
        framework = get_framework(framework_id, version)
        if not framework:
            return []
        items = [c for c in items
                 if c.get("framework_id") == framework.get("framework_id")
                 and c.get("framework_version") == framework.get("version")]
    elif version:
        items = [c for c in items if c.get("framework_version") == version]
    return sorted(items, key=lambda c: (c.get("framework_id") or "", c.get("control_id") or c["id"]))


def _validate_framework_body(body: Dict[str, Any]) -> Tuple[str, str]:
    framework_id = str(body.get("framework_id") or body.get("slug") or "").strip()
    version = str(body.get("version") or "").strip()
    if not _ID_RE.fullmatch(framework_id):
        raise ValueError("framework_id must be 2-80 lowercase letters, digits, underscores, colons or hyphens")
    if not version or len(version) > 60:
        raise ValueError("A non-empty framework version (maximum 60 characters) is required")
    if not str(body.get("name") or "").strip():
        raise ValueError("A framework name is required")
    return framework_id, version


def register_framework(body: Dict[str, Any]) -> Dict[str, Any]:
    """Add a custom framework/version; frontends discover it through the catalog."""
    ensure_seeded()
    framework_id, version = _validate_framework_body(body)
    doc_id = f"{framework_id}@{version}"
    if store.get("frameworks", doc_id):
        raise ValueError(f"Framework version already exists: {doc_id}")
    source = body.get("source") if isinstance(body.get("source"), dict) else {
        "name": str(body.get("source") or "custom registry"), "url": str(body.get("source_url") or ""),
    }
    doc = {
        "id": doc_id,
        "framework_id": framework_id,
        "slug": framework_id,
        "short_name": str(body.get("short_name") or body.get("name")).strip(),
        "name": str(body["name"]).strip(),
        "version": version,
        "catalog_version": str(body.get("catalog_version") or "custom-1"),
        "mapping_version": str(body.get("mapping_version") or "custom-1"),
        "source": source,
        "source_url": str(body.get("source_url") or source.get("url") or ""),
        "rationale": str(body.get("rationale") or "Custom evidence-reporting framework; no automatic compliance inference."),
        "provenance": str(body.get("provenance") or "custom registry entry"),
        "builtin": False,
        "enabled": bool(body.get("enabled", True)),
        "created_by": str(body.get("created_by") or ""),
    }
    return store.insert("frameworks", doc)


def register_control(body: Dict[str, Any]) -> Dict[str, Any]:
    """Attach a versioned control to an existing framework version."""
    ensure_seeded()
    framework_id = str(body.get("framework_id") or "").strip()
    version = str(body.get("framework_version") or body.get("version") or "").strip()
    framework = get_framework(framework_id, version or None)
    if not framework:
        raise ValueError("The referenced framework/version does not exist")
    control_id = str(body.get("control_id") or body.get("id") or "").strip()
    if not control_id or len(control_id) > 160 or not str(body.get("name") or "").strip():
        raise ValueError("A non-empty control_id and name are required")
    doc_id = f"{framework['framework_id']}:{control_id}@{framework['version']}"
    if store.get("controls", doc_id):
        raise ValueError(f"Control already exists: {doc_id}")
    doc = {
        "id": doc_id,
        "framework_id": framework["framework_id"],
        "framework_version": framework["version"],
        "control_id": control_id,
        "name": str(body["name"]).strip(),
        "description": str(body.get("description") or body["name"]).strip(),
        "catalog_version": str(body.get("catalog_version") or framework.get("catalog_version") or "custom-1"),
        "mapping_version": str(body.get("mapping_version") or framework.get("mapping_version") or "custom-1"),
        "source": body.get("source") if isinstance(body.get("source"), dict) else framework.get("source"),
        "source_url": str(body.get("source_url") or framework.get("source_url") or ""),
        "rationale": str(body.get("rationale") or "Custom explicit evidence mapping; not an automatic compliance assertion."),
        "provenance": str(body.get("provenance") or "custom registry entry"),
        "builtin": False,
        "enabled": bool(body.get("enabled", True)),
        "created_by": str(body.get("created_by") or ""),
    }
    return store.insert("controls", doc)


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    values = value if isinstance(value, (list, tuple, set)) else [value]
    out = []
    for item in values:
        if isinstance(item, dict):
            item = item.get("control_id") or item.get("id")
        if item is not None and str(item):
            out.append(str(item))
    return sorted(set(out))


def _is_original_builtin_test(test: Dict[str, Any], expected_category: str) -> bool:
    if test.get("custom"):
        return False
    return (test.get("category") == expected_category and
            (test.get("builtin") or test.get("source_file") == "llm_top10.yaml"))


def resolve_test_mappings(test: Dict[str, Any], extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve explicit per-test mappings and return auditable mapping metadata.

    ``test['frameworks']`` and ``extra['frameworks']`` use the same framework-key
    to control-ID-list shape as findings.  Legacy ``atlas``/``agentic`` fields
    are also explicit per-test mappings.  The legacy crosswalk is applied only
    to the known original built-in IDs, never to an arbitrary category.
    """
    values: Dict[str, set] = {key: set() for key in FRAMEWORK_KEYS}
    details: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def add(framework_id: str, control_ids: Iterable[str], *, rationale: str,
            mapping_version: str, source: Any, provenance: str, priority: int) -> None:
        if not framework_id:
            return
        values.setdefault(framework_id, set())
        for control_id in control_ids:
            control_id = str(control_id)
            if not control_id:
                continue
            values[framework_id].add(control_id)
            key = (framework_id, control_id)
            record = {
                "framework_id": framework_id,
                "control_id": control_id,
                "rationale": rationale,
                "mapping_version": mapping_version,
                "source": source,
                "provenance": provenance,
                "_priority": priority,
            }
            if key not in details or priority >= details[key]["_priority"]:
                details[key] = record

    test_id = str(test.get("id") or test.get("test_id") or "")
    test_version = str(test.get("version") or test.get("test_version") or "1")
    source_file = test.get("source_file") or "explicit test definition"
    explicit_version = str(test.get("mapping_version") or f"test-{test_version}")

    expected = _BUILTIN_TEST_CATEGORIES.get(test_id)
    if expected and _is_original_builtin_test(test, expected):
        add("owasp_llm", [expected],
            rationale=(f"The original built-in test {test_id} is declared in the reviewed {expected} technical suite; "
                       "the OWASP mapping is explicit for this test ID, not inferred for custom categories."),
            mapping_version=MAPPING_VERSION, source=_FRAMEWORK_SOURCES["owasp_llm"],
            provenance=f"built-in test registry {test_id}", priority=10)
        for framework_id, crosswalk in _CROSSWALK.items():
            add(framework_id, crosswalk.get(expected, []),
                rationale=(f"Reviewed built-in {expected} evidence crosswalk for original test {test_id}. "
                           "This identifies relevant assessment evidence, not compliance or legal conformity."),
                mapping_version=MAPPING_VERSION, source=_FRAMEWORK_SOURCES[framework_id],
                provenance=f"built-in reviewed crosswalk {MAPPING_VERSION}; test {test_id}", priority=10)

    # Legacy YAML fields are explicit declarations on each test.
    add("mitre_atlas", _as_list(test.get("atlas")),
        rationale="ATLAS technique explicitly declared on this versioned test definition.",
        mapping_version=explicit_version, source=_FRAMEWORK_SOURCES["mitre_atlas"],
        provenance=f"test {test_id or '<unknown>'} ({source_file})", priority=20)
    add("owasp_agentic", _as_list(test.get("agentic")),
        rationale="Agentic risk explicitly declared on this versioned test definition.",
        mapping_version=explicit_version, source=_FRAMEWORK_SOURCES["owasp_agentic"],
        provenance=f"test {test_id or '<unknown>'} ({source_file})", priority=20)

    for container, priority in ((test.get("frameworks"), 30), ((extra or {}).get("frameworks"), 35), (extra, 40)):
        if not isinstance(container, dict):
            continue
        for framework_id, raw in container.items():
            if framework_id in ("frameworks", "mapping_details", "mapping_metadata", "atlas", "agentic"):
                continue
            if framework_id == "owasp_llm" and raw is None:
                continue
            if isinstance(raw, dict) and not any(k in raw for k in ("id", "control_id")):
                # Rich form: {CONTROL: {rationale, mapping_version, source,
                # provenance}}. Preserve each declaration instead of replacing
                # its audit metadata with a generic category-derived claim.
                for control_id, declaration in raw.items():
                    detail = declaration if isinstance(declaration, dict) else {}
                    add(framework_id, [control_id],
                        rationale=str(detail.get("rationale") or
                                      "Explicit per-test/check reporting-framework mapping supplied by its versioned definition."),
                        mapping_version=str(detail.get("mapping_version") or detail.get("version") or explicit_version),
                        source=detail.get("source") or test.get("source") or source_file,
                        provenance=str(detail.get("provenance") or
                                       f"explicit mapping on test/check {test_id or '<unknown>'}"), priority=priority)
                continue
            control_ids = _as_list(raw)
            add(framework_id, control_ids,
                rationale="Explicit per-test/check reporting-framework mapping supplied by its versioned definition.",
                mapping_version=explicit_version,
                source=test.get("source") or source_file,
                provenance=f"explicit mapping on test/check {test_id or '<unknown>'}", priority=priority)

    # Accept legacy extras named atlas/agentic without treating a category as a
    # NIST/ISO/EU mapping.
    add("mitre_atlas", _as_list((extra or {}).get("atlas") or (extra or {}).get("mitre_atlas")),
        rationale="Explicit ATLAS mapping supplied with the test/check result.",
        mapping_version=explicit_version, source=source_file,
        provenance=f"explicit result mapping for {test_id or '<unknown>'}", priority=40)
    add("owasp_agentic", _as_list((extra or {}).get("agentic") or (extra or {}).get("owasp_agentic")),
        rationale="Explicit Agentic mapping supplied with the test/check result.",
        mapping_version=explicit_version, source=source_file,
        provenance=f"explicit result mapping for {test_id or '<unknown>'}", priority=40)

    clean_details = []
    for record in details.values():
        clean = {k: copy.deepcopy(v) for k, v in record.items() if k != "_priority"}
        clean_details.append(clean)
    clean_details.sort(key=lambda x: (x["framework_id"], x["control_id"]))
    return {
        "frameworks": {key: sorted(values[key]) for key in sorted(values) if values[key]},
        "mapping_details": clean_details,
    }


def technical_categories(tests: Optional[Sequence[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """Build the technical registry from actual test definitions, not OWASP IDs."""
    if tests is None:
        from . import library
        tests = library.all_tests(include_disabled=False)
    grouped: Dict[str, Dict[str, Any]] = {}
    for test in tests:
        category = str(test.get("category") or "UNCATEGORIZED")
        entry = grouped.setdefault(category, {
            "id": category,
            "category": category,
            "name": test.get("category_name") or category,
            "description": "Technical test category; selection does not select a reporting framework.",
            "modules": set(),
            "applies_to": set(),
            "test_count": 0,
            "test_ids": [],
            "versions": set(),
            "sources": set(),
        })
        if test.get("category_name") and entry["name"] == category:
            entry["name"] = test["category_name"]
        entry["modules"].add(str(test.get("module") or "llm"))
        entry["applies_to"].update(test.get("applies_to") or [])
        entry["test_count"] += 1
        entry["test_ids"].append(str(test.get("id")))
        entry["versions"].add(str(test.get("version") or "1"))
        entry["sources"].add(str(test.get("source_file") or "custom"))
    out = []
    for category in sorted(grouped):
        entry = grouped[category]
        for field in ("modules", "applies_to", "versions", "sources"):
            entry[field] = sorted(entry[field])
        entry["test_ids"] = sorted(entry["test_ids"])
        out.append(entry)
    return out


def module_catalog(categories: Optional[Sequence[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    grouped: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"categories": set(), "applies_to": set(), "test_count": 0})
    for cat in categories if categories is not None else technical_categories():
        for module in cat.get("modules") or []:
            row = grouped[module]
            row["categories"].add(cat["id"])
            row["applies_to"].update(cat.get("applies_to") or [])
            row["test_count"] += int(cat.get("test_count") or 0)
    return [{"id": module, "name": module.replace("_", " ").title(), "categories": sorted(row["categories"]),
             "applies_to": sorted(row["applies_to"]), "test_count": row["test_count"]}
            for module, row in sorted(grouped.items())]


def _normalise_framework_ids(framework_ids: Any) -> Optional[List[str]]:
    if framework_ids is None:
        return None
    if isinstance(framework_ids, str):
        framework_ids = [part.strip() for part in framework_ids.split(",") if part.strip()]
    out = []
    for value in framework_ids:
        if isinstance(value, dict):
            value = value.get("framework_id") or value.get("slug") or value.get("id")
        if value:
            out.append(str(value))
    return sorted(set(out))


def catalog_snapshot(framework_ids: Any = None, tests: Optional[Sequence[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Return an immutable-by-value snapshot suitable for embedding in a plan/run."""
    ensure_seeded()
    selected = _normalise_framework_ids(framework_ids)
    available = list_frameworks(latest_only=True)
    if selected is not None:
        frameworks = []
        missing = []
        for requested in selected:
            # A versioned document ID pins that exact version; an unversioned ID
            # selects the current version when the snapshot is created.
            exact = None
            if "@" in requested:
                exact = store.get("frameworks", requested)
                if exact and exact.get("enabled", True) is False:
                    exact = None
                if not exact:
                    base, _, version = requested.rpartition("@")
                    exact = get_framework(base, version)
            else:
                exact = get_framework(requested)
            if exact:
                frameworks.append(exact)
            else:
                missing.append(requested)
        if missing:
            raise ValueError("Unknown or disabled reporting framework selection: " + ", ".join(missing))
    else:
        frameworks = available
    # Aliases such as ``nist_ai_rmf`` and ``nist_ai_rmf@1.0`` must not duplicate
    # a selected version in the immutable snapshot.
    frameworks = list({(f["framework_id"], f["version"]): f for f in frameworks}.values())
    framework_pairs = {(f["framework_id"], f["version"]) for f in frameworks}
    controls = [c for c in list_controls() if (c.get("framework_id"), c.get("framework_version")) in framework_pairs]

    if tests is None:
        from . import library
        tests = library.all_tests(include_disabled=False)
    test_mappings = []
    for test in tests:
        resolved = resolve_test_mappings(test)
        test_mappings.append({
            "test_id": str(test.get("id") or test.get("test_id") or ""),
            "test_version": str(test.get("version") or test.get("test_version") or "1"),
            "test_sha256": test.get("content_hash") or test.get("test_sha256") or _digest(test),
            "category": test.get("category") or "UNCATEGORIZED",
            "category_name": test.get("category_name") or test.get("category") or "UNCATEGORIZED",
            "module": test.get("module") or "llm",
            "applies_to": sorted(test.get("applies_to") or []),
            "frameworks": resolved["frameworks"],
            "mapping_details": resolved["mapping_details"],
        })
    categories = technical_categories(tests)
    body = {
        "schema_version": SCHEMA_VERSION,
        "catalog_version": BUILTIN_CATALOG_VERSION,
        "frameworks": copy.deepcopy(frameworks),
        "controls": copy.deepcopy(controls),
        "test_mappings": test_mappings,
        "technical_categories": categories,
        "modules": module_catalog(categories),
    }
    body["catalog_digest"] = _digest({
        "frameworks": frameworks, "controls": controls,
        "test_mappings": test_mappings, "technical_categories": categories,
    })
    body["snapshot_id"] = f"fwcat_{body['catalog_digest'][:24]}"
    body["captured_at"] = _utcnow()
    return copy.deepcopy(body)


def snapshot_for_tests(tests: Sequence[Dict[str, Any]], framework_ids: Any = None) -> Dict[str, Any]:
    return catalog_snapshot(framework_ids=framework_ids, tests=tests)


def _snapshot_summary(snapshot: Dict[str, Any], origin: str, run_id: Optional[str] = None) -> Dict[str, Any]:
    return {
        "snapshot_id": snapshot.get("snapshot_id"),
        "catalog_version": snapshot.get("catalog_version"),
        "catalog_digest": snapshot.get("catalog_digest"),
        "captured_at": snapshot.get("captured_at"),
        "origin": origin,
        "run_id": run_id,
        "frameworks": [{"id": f.get("id"), "framework_id": f.get("framework_id"), "version": f.get("version")}
                       for f in snapshot.get("frameworks") or []],
        "control_count": len(snapshot.get("controls") or []),
        "test_count": len(snapshot.get("test_mappings") or []),
    }


def list_catalog_snapshots(include_current: bool = True,
                           organization_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """List current and caller-owned run snapshots without flattening versions."""
    out = []
    if include_current:
        current = catalog_snapshot(framework_ids=None, tests=[])
        out.append(_snapshot_summary(current, "current-registry"))
    filters = {"organization_id": organization_id} if organization_id is not None else {}
    for run in store.list("runs", order="created_at DESC", **filters):
        snapshot = (run.get("framework_catalog_snapshot") or run.get("framework_catalog")
                    or (run.get("options") or {}).get("framework_catalog_snapshot")
                    or (run.get("options") or {}).get("framework_catalog"))
        if isinstance(snapshot, dict):
            out.append(_snapshot_summary(snapshot, "run", run.get("id")))
    return out


router = APIRouter(prefix="/api/audit/framework-catalog", tags=["framework catalog"])


def _registry_error(exc: ValueError) -> None:
    raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("")
async def get_catalog(request: Request) -> Dict[str, Any]:
    access.require(request, "read")
    snapshot = catalog_snapshot()
    return {key: snapshot[key] for key in (
        "schema_version", "catalog_version", "catalog_digest", "snapshot_id", "captured_at",
        "frameworks", "controls", "technical_categories", "modules",
    )}


@router.get("/frameworks")
async def get_frameworks(request: Request, all_versions: bool = False) -> List[Dict[str, Any]]:
    access.require(request, "read")
    return list_frameworks(latest_only=not all_versions)


@router.post("/frameworks", status_code=201)
async def post_framework(request: Request, body: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    actor = access.require(request, "registry_admin")
    try:
        return register_framework({**body, "created_by": actor.sub})
    except ValueError as exc:
        _registry_error(exc)


@router.get("/controls")
async def get_controls(request: Request, framework_id: Optional[str] = None,
                       version: Optional[str] = None) -> List[Dict[str, Any]]:
    access.require(request, "read")
    return list_controls(framework_id=framework_id, version=version)


@router.post("/controls", status_code=201)
async def post_control(request: Request, body: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    actor = access.require(request, "registry_admin")
    try:
        return register_control({**body, "created_by": actor.sub})
    except ValueError as exc:
        _registry_error(exc)


@router.get("/technical-categories")
async def get_technical_categories(request: Request) -> Dict[str, Any]:
    access.require(request, "read")
    categories = technical_categories()
    return {"technical_categories": categories, "modules": module_catalog(categories)}


@router.get("/versions")
async def get_versions(request: Request) -> Dict[str, Any]:
    access.require(request, "read")
    frameworks = list_framework_versions()
    return {"catalog_version": BUILTIN_CATALOG_VERSION, "schema_version": SCHEMA_VERSION,
            "frameworks": frameworks}


@router.get("/snapshots")
async def get_snapshots(request: Request, include_current: bool = Query(True)) -> List[Dict[str, Any]]:
    actor = access.require(request, "read")
    return list_catalog_snapshots(include_current=include_current,
                                  organization_id=actor.organization_id)
