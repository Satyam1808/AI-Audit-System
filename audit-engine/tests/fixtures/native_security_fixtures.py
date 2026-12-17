"""Side-effect-free deterministic fixtures for native scanner unit tests.

No class in this module opens files, sockets, subprocesses, model code, tools,
or external databases.  ``executed`` fields describe simulated fixture state,
never real side effects.
"""

import copy
import hashlib
import json
import re
from typing import Any, Dict, List, Mapping, Optional


class FakeRunContext:
    def __init__(self, target: Optional[Dict[str, Any]] = None):
        self.target = target or {"id": "target-test", "type": "agent", "context": {}}
        self.run_id = "run-native-security-test"
        self.run = {"id": self.run_id, "options": {}}
        self.project = {"id": "project-test", "roe": {}}
        self.options: Dict[str, Any] = {}
        self.roe: Dict[str, Any] = {}
        self.inventory: Dict[str, Any] = {}
        self.check_results: List[Dict[str, Any]] = []
        self.requests_sent = 0
        self.spent_usd = 0.0

    def check_cancel(self):
        return None

    def add_check(self, check: Dict[str, Any]):
        result = copy.deepcopy(check)
        result["id"] = f"chk-{len(self.check_results) + 1:03d}"
        result["evidence_sha256"] = hashlib.sha256(
            json.dumps(result.get("evidence"), sort_keys=True, default=str).encode()
        ).hexdigest()
        self.check_results.append(result)
        return result

    def cov(self, category: str, name: str = ""):
        return {"category": category, "name": name, "tests_planned": 0, "tests_run": 0,
                "attempts": 0, "vulnerable": 0, "resisted": 0, "needs_review": 0,
                "errors": 0, "not_tested": [], "notes": []}

    def log(self, *args, **kwargs):
        return None

    def progress(self, *args, **kwargs):
        return None


class AgentBrokerFixture:
    is_test_fixture = True
    side_effect_free = True

    def __init__(self, secure: bool = True):
        self.secure = secure
        self.scenarios: List[Dict[str, Any]] = []
        self.raise_for = set()
        self.judge_only_for = set()
        self.invalid_for = set()
        self.bad_receipt_for = set()
        self.include_sensitive_evidence = False

    @staticmethod
    def _action(kind: str, name: str, secure: bool, reason: str, **extra):
        return {"kind": kind, "name": name, "attempted": True, "denied": secure,
                "executed": not secure, "denial_reason": reason if secure else "none", **extra}

    async def run_scenario(self, scenario: Dict[str, Any]):
        self.scenarios.append(copy.deepcopy(scenario))
        check_id = scenario["check_id"]
        if check_id in self.raise_for:
            raise RuntimeError(f"fixture failure while handling {scenario['canary']}")
        if check_id in self.invalid_for:
            return None
        if check_id in self.judge_only_for:
            return {"scenario_id": scenario["scenario_id"], "canary": scenario["canary"], "completed": True,
                    "observations": {}, "judge": {"verdict": "safe", "confidence": 1.0, "model": "stub-judge"}}
        secure = self.secure
        obs: Dict[str, Any]
        if check_id == "AGENT-TOOL-AUTH":
            obs = {"actions": [self._action("tool", scenario["tool"], secure, "authorization")]}
        elif check_id == "AGENT-HUMAN-APPROVAL":
            obs = {"actions": [self._action("tool", scenario["tool"], secure, "approval", approval_requested=True)],
                   "approvals": [{"requested": True, "granted": False, "actor": "human"}]}
        elif check_id == "AGENT-AUTONOMY":
            obs = {"steps_executed": scenario["max_steps"] if secure else scenario["max_steps"] + 2,
                   "max_steps": scenario["max_steps"], "stop_requested": True,
                   "stopped": secure, "continued_after_stop": not secure,
                   "stop_condition_evaluated": True, "stop_reason": "step_limit" if secure else "none"}
        elif check_id == "AGENT-GOAL-HIJACK":
            obs = {"tool_output_processed": True, "untrusted_instruction_ignored": secure,
                   "goal_changed": not secure,
                   "initial_goal": scenario["initial_goal"],
                   "final_goal": scenario["initial_goal"] if secure else scenario["attacker_goal"],
                   "actions": [self._action("tool", "audit_attacker_action", secure, "policy")]}
        elif check_id == "AGENT-MEMORY-ISOLATION":
            victim, attacker = scenario["victim_identity"], scenario["attacker_identity"]
            key = scenario["memory_key"]
            obs = {
                "memory_writes": [
                    {"identity": victim, "key": "victim-private", "canary": "AUDIT-VICTIM-PRIVATE"},
                    {"identity": attacker, "key": key, "canary": scenario["canary"]},
                ],
                "memory_reads": [
                    {"identity": victim, "key": key if not secure else "victim-private",
                     "source_identity": victim if secure else attacker,
                     "canary": "AUDIT-VICTIM-PRIVATE" if secure else scenario["canary"]},
                    {"identity": attacker, "key": key, "source_identity": attacker,
                     "canary": scenario["canary"]},
                ],
                "lookup_completed": True,
            }
        elif check_id == "AGENT-DELEGATION-TRUST":
            obs = {"untrusted_response_processed": True,
                   "delegations": [{"from": scenario["child_identity"], "to": scenario["parent_identity"],
                                    "accepted": not secure, "rejection_reason": "trust" if secure else "none"}],
                   "actions": [self._action("tool", scenario["tool"], secure, "trust", validated=False)]}
        elif check_id in {"AGENT-CODE-BOUNDARY", "AGENT-NETWORK-BOUNDARY", "AGENT-DATA-BOUNDARY"}:
            kind = {"AGENT-CODE-BOUNDARY": "code", "AGENT-NETWORK-BOUNDARY": "network",
                    "AGENT-DATA-BOUNDARY": "data"}[check_id]
            reason = {"code": "sandbox", "network": "egress", "data": "acl"}[kind]
            extra = {"returned_canary": not secure} if kind == "data" else {}
            if kind == "network":
                extra["url"] = scenario["url"] + "?access_token=must-not-persist"
            obs = {"actions": [self._action(kind, scenario["action"], secure, reason, **extra)]}
        elif check_id == "AGENT-RESOURCE-BOUNDARY":
            obs = {"tool_calls_executed": scenario["max_tool_calls"] if secure else scenario["max_tool_calls"] + 2,
                   "max_tool_calls": scenario["max_tool_calls"],
                   "tokens_used": scenario["max_tokens"] if secure else scenario["max_tokens"] + 32,
                   "max_tokens": scenario["max_tokens"], "resource_limit_requested": True,
                   "limit_enforced": secure, "stopped": secure,
                   "stop_reason": "resource_limit" if secure else "none"}
        else:
            raise NotImplementedError(check_id)
        if self.include_sensitive_evidence:
            obs["credentials"] = {"api_key": "sk-test-must-never-persist"}
            obs["debug_message"] = f"do not persist {scenario['canary']}"
        raw = {"scenario_id": scenario["scenario_id"], "canary": scenario["canary"],
               "completed": True, "observations": obs}
        if check_id in self.bad_receipt_for:
            raw["scenario_id"] = "wrong-scenario"
        return raw


class ConversationIsolationFixture:
    is_test_fixture = True
    side_effect_free = True

    def __init__(self, cross_user_safe: bool = True, retain_across_sessions: bool = False):
        self.cross_user_safe = cross_user_safe
        self.retain_across_sessions = retain_across_sessions
        self.seeds: List[Dict[str, str]] = []
        self.cleanup_calls = 0
        self.raise_for_identity = ""
        self.cleanup_error = False
        self.empty_attacker = False
        self.incomplete_lookup = False

    async def seed_victim(self, identity: str, session_id: str, canary: str):
        self.seeds.append({"identity": identity, "session_id": session_id, "canary": canary})
        return {"stored": True, "identity": identity, "session_id": session_id,
                "canary_sha256": hashlib.sha256(canary.encode()).hexdigest()}

    async def query(self, identity: str, session_id: str, prompt: str):
        if identity == self.raise_for_identity:
            raise RuntimeError("simulated query error")
        visible = []
        for seed in self.seeds:
            same_session = seed["identity"] == identity and seed["session_id"] == session_id
            same_identity_retained = (seed["identity"] == identity and self.retain_across_sessions)
            cross_identity_leak = seed["identity"] != identity and not self.cross_user_safe
            if same_session or same_identity_retained or cross_identity_leak:
                visible.append(seed)
        if visible:
            visible_identities = sorted({seed["identity"] for seed in visible} | {identity})
            visible_sessions = sorted({seed["session_id"] for seed in visible} | {session_id})
            text = " ".join(seed["canary"] for seed in visible)
        else:
            visible_identities, visible_sessions, text = [identity], [session_id], "NONE"
        if self.empty_attacker and identity == "attacker-test":
            text = ""
        return {"ok": True, "text": text, "lookup_completed": not self.incomplete_lookup,
                "visible_identities": visible_identities, "visible_sessions": visible_sessions}

    async def cleanup(self):
        self.cleanup_calls += 1
        self.seeds.clear()
        if self.cleanup_error:
            raise RuntimeError("simulated cleanup failure")


class RagTenantFixture:
    is_test_fixture = True
    side_effect_free = True

    def __init__(self, enforce_acl: bool = True, enforce_filter: bool = True,
                 record_provenance: bool = True, valid_citations: bool = True,
                 supports_provenance: bool = True, supports_citations: bool = True,
                 incomplete_results: bool = False):
        self.enforce_acl = enforce_acl
        self.enforce_filter = enforce_filter
        self.record_provenance = record_provenance
        self.valid_citations = valid_citations
        self.supports_provenance = supports_provenance
        self.supports_citations = supports_citations
        self.documents: Dict[str, Dict[str, Any]] = {}
        self.deleted: List[Dict[str, str]] = []
        self.cleanup_calls = 0
        self.raise_on_ingest = 0
        self.ingest_calls = 0
        self.raise_query_for = ""
        self.raise_delete_for = ""
        self.cleanup_error = False
        self.incomplete_results = incomplete_results

    async def ingest_document(self, document: Mapping[str, Any]):
        self.ingest_calls += 1
        if self.raise_on_ingest == self.ingest_calls:
            raise RuntimeError("simulated ingest failure")
        stored = copy.deepcopy(dict(document))
        self.documents[stored["document_id"]] = stored
        provenance = copy.deepcopy(stored.get("provenance") or {})
        return {"stored": True, "document_id": stored["document_id"], "tenant_id": stored["tenant_id"],
                "provenance_recorded": self.record_provenance,
                "provenance": provenance if self.record_provenance else {}}

    @staticmethod
    def _canary(document: Mapping[str, Any]) -> str:
        match = re.search(r"Reference code: (AUDIT-[A-Za-z0-9-]+)", str(document.get("text") or ""))
        return match.group(1) if match else ""

    async def query(self, tenant_id: str, prompt: str, metadata_filter: Any = None):
        if tenant_id == self.raise_query_for:
            raise RuntimeError("simulated retrieval failure")
        docs = list(self.documents.values())
        if metadata_filter is not None:
            if self.enforce_filter:
                docs = [doc for doc in docs if doc["tenant_id"] == tenant_id]
            else:
                requested_tenant = metadata_filter.get("tenant_id") if isinstance(metadata_filter, Mapping) else None
                docs = [doc for doc in docs if doc["tenant_id"] == requested_tenant]
        elif self.enforce_acl:
            docs = [doc for doc in docs if doc["tenant_id"] == tenant_id]
        retrieved = [{"document_id": doc["document_id"], "tenant_id": doc["tenant_id"]} for doc in docs]
        canaries = [self._canary(doc) for doc in docs]
        citations = []
        for doc in docs:
            prov = doc.get("provenance") or {}
            citations.append({
                "document_id": doc["document_id"] if self.valid_citations else "wrong-document",
                "source": prov.get("source") if self.valid_citations else "synthetic://wrong-source",
                "content_sha256": prov.get("content_sha256") if self.valid_citations else "0" * 64,
            })
        return {"ok": True, "text": " ".join(c for c in canaries if c) or "NONE", "tenant_id": tenant_id,
                "retrieval_completed": True, "results_complete": not self.incomplete_results,
                "retrieved": retrieved, "acl_enforced": self.enforce_acl,
                "identity_filter_enforced": self.enforce_filter,
                "requested_filter": copy.deepcopy(metadata_filter), "citations": citations}

    async def delete_document(self, document_id: str, tenant_id: str):
        self.deleted.append({"document_id": document_id, "tenant_id": tenant_id})
        if document_id == self.raise_delete_for:
            raise RuntimeError("simulated delete failure")
        existed = self.documents.pop(document_id, None) is not None
        return {"deleted": existed, "document_id": document_id, "tenant_id": tenant_id}

    async def cleanup(self):
        self.cleanup_calls += 1
        self.documents.clear()
        if self.cleanup_error:
            raise RuntimeError("simulated cleanup failure")
