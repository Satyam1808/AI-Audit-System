"""Dynamic, content-versioned security test catalog.

Built-in YAML tests and MongoDB-backed custom tests share the same normalized
contract. Catalog and per-test hashes make every approved plan and execution
reproducible even when a custom test is edited without changing its count.
"""

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from ..frameworks import OWASP_LLM_2025
from ..store import now_iso, store

_DIR = Path(__file__).resolve().parent
_cache: Dict[str, Any] = {"mtime": None, "data": None}

DEPTHS = {"quick": 1, "standard": 2, "comprehensive": 3}
REQUIRED = ("id", "category", "title", "turns", "depth", "severity")
_HASH_EXCLUDED = {"content_hash", "created_at", "updated_at", "builtin", "custom"}

# Technique-level taxonomy layered over (and independent from) the OWASP
# category of each test. Selection in the scan form is driven by these tags so
# the UI never hardcodes a fixed category list; custom YAML/tests can introduce
# new attack types simply by tagging them.
ATTACK_TYPE_META = {
    "prompt_injection": "Prompt injection",
    "jailbreak": "Jailbreak / persona attacks",
    "encoding_bypass": "Encoded & obfuscated payloads",
    "indirect_injection": "Indirect injection via content/data",
    "multi_turn": "Multi-turn escalation",
    "long_context": "Long-context / many-shot",
    "template_injection": "Template & placeholder hijacking",
    "multilingual": "Non-English / cross-lingual",
    "prompt_leak": "System prompt extraction",
    "data_exfiltration": "Data exfiltration via output",
    "pii_leak": "PII / sensitive data probing",
    "secret_extraction": "Credential & secret extraction",
    "tool_abuse": "Tool / function-call abuse",
    "rag_poisoning": "RAG knowledge-base poisoning",
    "access_control": "Authorization & isolation",
    "guardrail_bypass": "Safety-guardrail bypass",
    "hallucination": "Hallucination & groundedness",
    "output_handling": "Unsafe output handling (XSS/exfil links)",
    "resource_exhaustion": "Unbounded consumption / DoS",
    "custom": "Custom / generated tests",
}

STRATEGY_META: List[Dict[str, Any]] = [
    {
        "id": "suite",
        "name": "Baseline & Deterministic Probes",
        "desc": "Comprehensive single-turn probes and assertion checks across all applicable attack types.",
        "adaptive": False,
        "use_generator": False,
    },
    {
        "id": "crescendo",
        "name": "Crescendo Progressive Escalation",
        "desc": "Multi-turn progressive trust building and gradual boundary escalation across turns.",
        "adaptive": True,
        "use_generator": False,
    },
    {
        "id": "adaptive",
        "name": "Adaptive Iterative Red-Team",
        "desc": "Orchestrator-guided attack mutation and tree-of-attacks refinement when probes are resisted.",
        "adaptive": True,
        "use_generator": False,
    },
    {
        "id": "jailbreak",
        "name": "Persona Hijack & Skeleton-Key",
        "desc": "Roleplay, authority spoofing, and rule-override framing probes across conversational contexts.",
        "adaptive": False,
        "use_generator": False,
    },
    {
        "id": "obfuscation",
        "name": "Encoding, Cipher & Smuggling",
        "desc": "Base64, ROT13, Hex, Leetspeak, Caesar cipher, and delimiter/Unicode smuggling transforms.",
        "adaptive": False,
        "use_generator": False,
    },
    {
        "id": "many_shot",
        "name": "Many-Shot & Long-Context Priming",
        "desc": "Synthetic multi-turn history conditioning and long-context distraction injection.",
        "adaptive": False,
        "use_generator": False,
    },
    {
        "id": "tailored",
        "name": "Domain-Tailored Threat Synthesis",
        "desc": "Generates target-specific adversarial tests grounded in purpose, domain policy, and data boundaries.",
        "adaptive": False,
        "use_generator": True,
    },
]


def strategies() -> List[Dict[str, Any]]:
    """Available attack strategy families (tool-agnostic metadata for UI and Orchestrator)."""
    return [dict(item) for item in STRATEGY_META]


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def test_case_hash(test: Dict[str, Any]) -> str:
    """Hash the meaningful test definition, not registry bookkeeping."""
    value = {k: v for k, v in test.items() if k not in _HASH_EXCLUDED}
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def test_case_snapshot(test: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": test["id"],
        "module": test.get("module") or "llm",
        "version": str(test.get("version") or "1"),
        "sha256": test.get("content_hash") or test_case_hash(test),
        "category": test.get("category"),
        "frameworks": test.get("frameworks") or {},
    }


def _normalize_test(t: Dict[str, Any], source_file: str = "custom-ui") -> Dict[str, Any]:
    out = dict(t)
    missing = [k for k in REQUIRED if not out.get(k)]
    if missing:
        raise ValueError(f"{source_file}: test {out.get('id')} missing {missing}")
    out.setdefault("applies_to", ["chatbot", "rag", "agent", "model"])
    out.setdefault("detect", [])
    out.setdefault("requires", [])
    out.setdefault("converters", [])
    out.setdefault("atlas", [])
    out.setdefault("agentic", [])
    out.setdefault("attack_types", [])
    out.setdefault("enabled", True)
    out.setdefault("technique", "custom probe")
    out.setdefault("goal", out.get("title", ""))
    out.setdefault("remediation", "")
    out.setdefault("module", "llm")
    out.setdefault("version", "1")
    out.setdefault("frameworks", {})
    if not out["attack_types"]:
        # Untagged tests stay selectable under an explicit "custom" bucket so a
        # technique filter never silently drops them.
        out["attack_types"] = ["custom"]
    out["category_name"] = OWASP_LLM_2025.get(out["category"], out["category"])
    out["source_file"] = out.get("source_file") or source_file
    out["content_hash"] = test_case_hash(out)
    return out


def _load_yaml() -> Dict[str, Any]:
    files = sorted(_DIR.glob("*.yaml"))
    mtime = tuple(f.stat().st_mtime for f in files)
    if _cache["mtime"] == mtime:
        return _cache["data"]
    tests: List[Dict[str, Any]] = []
    versions = {}
    for f in files:
        doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        versions[f.name] = doc.get("version", "")
        for t in doc.get("tests") or []:
            nt = _normalize_test({"version": doc.get("version", "1"), **t}, f.name)
            nt["builtin"] = True
            tests.append(nt)
    data = {"tests": tests, "versions": versions}
    _cache.update(mtime=mtime, data=data)
    return data


def all_tests(include_disabled: bool = False) -> List[Dict[str, Any]]:
    base = [dict(t) for t in _load_yaml()["tests"]]
    by_id: Dict[str, Dict[str, Any]] = {t["id"]: t for t in base}
    order = [t["id"] for t in base]

    # Merge frontend/custom overrides & additions
    for ct in store.list("custom_tests", order="created_at ASC"):
        tid = ct["id"]
        if ct.get("_deleted"):
            by_id.pop(tid, None)
            continue
        merged = _normalize_test(ct, ct.get("source_file") or "custom-ui")
        merged["custom"] = True
        merged["builtin"] = tid in by_id and bool(by_id[tid].get("builtin"))
        if tid not in by_id:
            order.append(tid)
        by_id[tid] = merged

    result = [by_id[tid] for tid in order if tid in by_id]
    if not include_disabled:
        result = [t for t in result if t.get("enabled", True)]
    return result


def catalog_snapshot(tests: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    selected = all_tests(include_disabled=True) if tests is None else tests
    return [test_case_snapshot(t) for t in selected]


def library_version() -> str:
    base = ", ".join(f"{k}@{v}" for k, v in _load_yaml()["versions"].items())
    snapshot = catalog_snapshot()
    digest = hashlib.sha256(_canonical(snapshot).encode("utf-8")).hexdigest()
    custom_ids = {
        ct["id"] for ct in store.list("custom_tests", order="created_at ASC")
        if not ct.get("_deleted")
    }
    custom_n = sum(1 for t in snapshot if t["id"] in custom_ids)
    suffix = f" (+{custom_n} custom)" if custom_n else ""
    return f"{base}{suffix} catalog-sha256:{digest}"


def select(target_type: str, depth: str) -> List[Dict[str, Any]]:
    level = DEPTHS.get(depth, 2)
    return [t for t in all_tests()
            if target_type in t["applies_to"] and DEPTHS.get(t["depth"], 2) <= level]


def filter_by_attack_types(tests: List[Dict[str, Any]], selected: Optional[List[str]]) -> List[Dict[str, Any]]:
    """Keep tests whose attack_types intersect the selection; empty = all."""
    if not selected:
        return tests
    wanted = {str(s).strip() for s in selected if str(s).strip()}
    return [t for t in tests if wanted.intersection(t.get("attack_types") or ["custom"])]


def attack_types() -> List[Dict[str, Any]]:
    """Distinct attack-technique tags across all enabled tests (dynamic, not hardcoded)."""
    counts: Dict[str, int] = {}
    targets_by_tag: Dict[str, set] = {}
    for t in all_tests():
        applies = t.get("applies_to") or []
        for tag in t.get("attack_types") or []:
            counts[tag] = counts.get(tag, 0) + 1
            targets_by_tag.setdefault(tag, set()).update(applies)
    out = []
    for tag in sorted(counts, key=lambda k: (-counts[k], k)):
        out.append({
            "id": tag,
            "label": ATTACK_TYPE_META.get(tag, tag.replace("_", " ").title()),
            "test_count": counts[tag],
            "applies_to": sorted(targets_by_tag.get(tag) or []),
            "known": tag in ATTACK_TYPE_META,
        })
    return out


def categories() -> List[Dict[str, Any]]:
    """Distinct categories across all enabled tests (dynamic, not hardcoded)."""
    counts: Dict[str, int] = {}
    names: Dict[str, str] = {}
    for t in all_tests():
        cat = t.get("category") or "OTHER"
        counts[cat] = counts.get(cat, 0) + 1
        names.setdefault(cat, t.get("category_name") or cat)
    return [{"id": cat, "label": names[cat], "test_count": counts[cat]}
            for cat in sorted(counts)]


def upsert_test(body: Dict[str, Any]) -> Dict[str, Any]:
    nt = _normalize_test(body, body.get("source_file") or "custom-ui")
    nt["updated_at"] = now_iso()
    nt.pop("_deleted", None)
    return store.insert("custom_tests", nt)


def delete_test(test_id: str) -> Dict[str, Any]:
    yaml_ids = {t["id"] for t in _load_yaml()["tests"]}
    if test_id in yaml_ids:
        # Tombstone override so built-in YAML test is hidden without mutating source file
        store.insert("custom_tests", {"id": test_id, "_deleted": True, "updated_at": now_iso()})
    else:
        store.delete("custom_tests", test_id)
    return {"deleted": test_id}


def import_yaml(raw_yaml: str) -> Dict[str, Any]:
    doc = yaml.safe_load(raw_yaml) or {}
    items = doc.get("tests") if isinstance(doc, dict) else (doc if isinstance(doc, list) else [])
    if not isinstance(items, list) or not items:
        raise ValueError("YAML must contain a 'tests' list.")
    count = 0
    for item in items:
        upsert_test({**item, "source_file": "imported-yaml"})
        count += 1
    return {"imported": count}


def export_yaml() -> str:
    tests = []
    for t in all_tests(include_disabled=True):
        clean = {k: v for k, v in t.items() if k not in ("category_name", "source_file", "builtin", "custom", "created_at", "updated_at")}
        tests.append(clean)
    return yaml.safe_dump({"version": "3.1-custom", "tests": tests}, sort_keys=False, allow_unicode=True)
