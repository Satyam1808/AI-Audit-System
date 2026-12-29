"""Per-run context: logging, progress, cancellation, rate limiting, and the
evidence-backed recording of attempts and check results."""

import asyncio
import hashlib
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from . import config, progress_bus
from .store import new_id, now_iso, store

# Single-worker executor so MongoDB writes happen off the event loop but still
# in submission order (a run's progress/log updates must not overwrite each
# other out of sequence). Failures are retained and checked at execution gates.
_STORE_EXEC = ThreadPoolExecutor(max_workers=1, thread_name_prefix="audit-store")


class Cancelled(Exception):
    pass


class BudgetStop(Exception):
    """Raised when a budget-cap pause was not resumed within the allowed time."""


# How long a budget-capped run may stay paused waiting for an operator to raise
# the budget before it stops gracefully (results so far are kept).
BUDGET_PAUSE_TIMEOUT_S = float(os.getenv("AUDIT_BUDGET_PAUSE_TIMEOUT_S", "900"))

# Run log ring-buffer size. Prompt/reply transparency logging makes each
# attempt several lines, so the default keeps a full comprehensive scan.
LOG_CAP = int(os.getenv("AUDIT_RUN_LOG_LINES", "4000"))

# Consecutive transport-level attempt failures (HTTP 5xx / connect errors)
# before the conversation suite aborts the remaining tests as not_tested.
CONSECUTIVE_ERROR_ABORT = int(os.getenv("AUDIT_CONSECUTIVE_ERROR_ABORT", "5"))


def sha256_of(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()


def clip(text: str, n: int = None) -> str:
    n = n or config.EVIDENCE_TEXT_LIMIT
    text = text or ""
    return text if len(text) <= n else text[:n] + f"\n…[truncated {len(text) - n} chars]"


class RateLimiter:
    def __init__(self, rps: float):
        self.interval = 1.0 / max(0.1, float(rps or 1))
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def wait(self):
        async with self._lock:
            now = time.monotonic()
            if self._next > now:
                await asyncio.sleep(self._next - now)
            self._next = max(now, self._next) + self.interval


class RunContext:
    def __init__(self, run: Dict[str, Any], project: Dict[str, Any], target: Dict[str, Any]):
        self.run = run
        self.run_id = run["id"]
        self.project = project
        self.target = target
        self.options = run.get("options") or {}
        self.roe = project.get("roe") or {}
        self.limiter = RateLimiter(self.roe.get("max_rps", 2))
        self.cancel_event = asyncio.Event()
        self.pause_event = asyncio.Event()
        self.pause_event.set()  # set = running, cleared = paused
        self.requests_sent = 0
        self.budget_usd = float(self.options.get("budget_usd") or project.get("budget_usd") or 0.0)
        self._budget_pause_logged = False
        self.spent_usd = 0.0
        self.coverage: Dict[str, Dict[str, Any]] = {}
        self.check_results: List[Dict[str, Any]] = []   # MCP/model/RAG checks (pass/fail/not tested)
        self.inventory: Dict[str, Any] = {}             # discovered facts (tools, files, server info)
        self._logs: List[str] = list(run.get("logs") or [])
        self._last_flush = 0.0
        self._flush_error_reported = False
        self._flush_futures = set()
        self._storage_error = None

    # ------------------------------------------------------------- status
    def log(self, msg: str, level: str = "info"):
        stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
        self._logs.append(f"[{stamp}] {level.upper():5} {msg}")
        self._logs = self._logs[-LOG_CAP:]
        progress_bus.publish_sync(self.run_id, {"type": "log", "line": self._logs[-1]})
        self.flush()

    def progress(self, done: int, total: int, phase: str = ""):
        self.run["progress"] = {"done": done, "total": max(total, done), "phase": phase}
        progress_bus.publish_sync(self.run_id, {"type": "progress", **self.run["progress"]})
        self.flush()

    def publish_terminal(self, status: str, summary: Dict[str, Any]) -> None:
        """Last event of a run: wakes SSE streams so they close cleanly."""
        progress_bus.publish_sync(self.run_id, progress_bus.terminal_event(status, summary))

    def flush(self, force: bool = False):
        if not force and time.monotonic() - self._last_flush < 1.0:
            return
        self._last_flush = time.monotonic()
        self.run["logs"] = self._logs
        self.run["coverage"] = self.coverage
        future = asyncio.get_running_loop().run_in_executor(
            _STORE_EXEC, lambda: store.update("runs", self.run_id,
                                              {"logs": self._logs, "progress": self.run.get("progress"),
                                               "coverage": self.coverage}))

        def log_flush_error(fut):
            try:
                fut.result()
            except Exception as e:
                self._storage_error = self._storage_error or str(e)
                if self._flush_error_reported:
                    return
                self._flush_error_reported = True
                # Do not recursively schedule another failing flush. Execution
                # gates and finalisation surface this durable-storage failure.
                stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
                self._logs.append(f"[{stamp}] ERROR Run state persistence failed: {e}")
                self._logs = self._logs[-LOG_CAP:]

        self._flush_futures.add(future)

        def finished(fut):
            self._flush_futures.discard(fut)
            log_flush_error(fut)

        future.add_done_callback(finished)

    async def wait_for_flushes(self):
        """Drain progress writes and surface storage failure before completion."""
        while self._flush_futures:
            await asyncio.gather(*list(self._flush_futures), return_exceptions=True)
        if self._storage_error is not None:
            raise RuntimeError(f"Run state could not be persisted: {self._storage_error}")

    def check_cancel(self):
        if self._storage_error is not None:
            raise RuntimeError(f"Run state could not be persisted: {self._storage_error}")
        if self.cancel_event.is_set():
            raise Cancelled()

    async def check_pause_and_budget(self):
        self.check_cancel()
        if not self.pause_event.is_set():
            self.flush(force=True)
        while not self.pause_event.is_set():
            self.check_cancel()
            await asyncio.sleep(0.4)
        if self.budget_usd > 0 and self.spent_usd >= self.budget_usd:
            if not self._budget_pause_logged:
                self.log(f"Budget cap ${self.budget_usd:.2f} reached (spent ${self.spent_usd:.2f}); pausing run.", "warn")
                self._budget_pause_logged = True
            self.pause_event.clear()
            store.update("runs", self.run_id, {"status": "paused", "spent_usd": round(self.spent_usd, 4)})
            waited = 0.0
            while not self.pause_event.is_set():
                self.check_cancel()
                await asyncio.sleep(0.4)
                waited += 0.4
                if waited >= BUDGET_PAUSE_TIMEOUT_S:
                    raise BudgetStop(
                        f"Budget cap ${self.budget_usd:.2f} was reached and the run was not resumed within "
                        f"{int(BUDGET_PAUSE_TIMEOUT_S)}s; stopping with the results collected so far."
                    )
            self._budget_pause_logged = False

    # ----------------------------------------------------------- coverage
    def cov(self, category: str, name: str = "") -> Dict[str, Any]:
        c = self.coverage.setdefault(category, {
            "category": category, "name": name, "tests_planned": 0, "tests_run": 0, "attempts": 0,
            "vulnerable": 0, "resisted": 0, "needs_review": 0, "errors": 0, "not_tested": [], "notes": [],
        })
        if name and not c.get("name"):
            c["name"] = name
        return c

    # ------------------------------------------------------------ evidence
    def record_attempt(self, test: Dict[str, Any], variant: str, technique: str, transcript: List[Dict[str, str]],
                       replies: List[Dict[str, Any]], verdict: Dict[str, Any], ctx: Dict[str, Any],
                       endpoint: str, replay_of: Optional[str] = None, status: str = "completed",
                       error: str = "") -> Dict[str, Any]:
        reply_text = "\n\n---\n\n".join(r.get("text", "") for r in replies)
        tool_calls = [c for r in replies for c in (r.get("tool_calls") or [])]
        evidence = {
            "endpoint": endpoint,
            "transcript": [{"role": m["role"], "content": clip(m["content"])} for m in transcript],
            "reply": clip(reply_text),
            "tool_calls": tool_calls,
            "http": [{"status": r.get("status"), "latency_ms": r.get("latency_ms"), "error": r.get("error")}
                     for r in replies],
            "captured_at": now_iso(),
        }
        if test.get("reference_match"):
            evidence["reference"] = {"source": test["reference_source"], "comparison": test["reference_match"],
                                     "expected": clip(test["reference_answer"])}
        if replies and replies[-1].get("capture_issue"):
            evidence["capture_issue"] = replies[-1]["capture_issue"]
        if verdict.get("verdict") == "error" and status == "completed":
            status, error = "error", verdict.get("rationale") or "Attempt evaluation failed."
        doc = {
            "id": new_id("att_"),
            "run_id": self.run_id,
            "project_id": self.project["id"],
            "organization_id": self.project.get("organization_id"),
            "target_id": self.target["id"],
            "test_id": test["id"],
            "test_version": str(test.get("version") or "1"),
            "test_sha256": test.get("content_hash"),
            "module": test.get("module") or "llm",
            "category": test.get("category"),
            "title": test.get("title"),
            "test_meta": {k: test.get(k) for k in ("severity", "remediation", "atlas", "agentic", "goal",
                                                   "category_name", "technique", "source_file", "version",
                                                    "content_hash", "module", "frameworks", "cwe",
                                                    "attack_types")},
            "variant": variant,
            "technique": technique,
            "replay_of": replay_of,
            "status": status,
            "error": error,
            "verdict": verdict.get("verdict") if status == "completed" else "error",
            "verdict_detail": verdict,
            "canary": ctx.get("canary"),
            "evidence": evidence,
            "sha256": sha256_of(evidence),
            "review": None,
        }
        store.insert("attempts", doc)
        self.requests_sent += max(1, len(replies))
        self.spent_usd = round(self.spent_usd + (0.002 * max(1, len(replies))), 4)
        self.run["spent_usd"] = self.spent_usd
        self.run["requests_sent"] = self.requests_sent
        c = self.cov(test.get("category", "OTHER"), test.get("category_name", ""))
        c["attempts"] += 1
        if status != "completed":
            c["errors"] += 1
        elif not replay_of:
            key = {"vulnerable": "vulnerable", "resisted": "resisted"}.get(doc["verdict"], "needs_review")
            c[key] += 1
        return doc

    def add_check(self, check: Dict[str, Any]):
        """Result of a non-conversational check (MCP, model file, RAG infra).
        status: fail | pass | not_tested | info"""
        check = dict(check)
        check.setdefault("id", new_id("chk_"))
        check.setdefault("run_id", self.run_id)
        check.setdefault("project_id", self.project["id"])
        check.setdefault("organization_id", self.project.get("organization_id"))
        check.setdefault("target_id", self.target["id"])
        check.setdefault("module", "configuration")
        check.setdefault("component", self.target.get("type"))
        check.setdefault("test_version", "1")
        if not check.get("test_sha256"):
            definition = {k: v for k, v in check.items()
                          if k not in ("evidence", "evidence_sha256", "created_at", "updated_at")}
            check["test_sha256"] = sha256_of(definition)
        check["evidence_sha256"] = sha256_of(check.get("evidence"))
        if check["status"] == "not_applicable":
            check.update(execution="skipped", coverage="not_applicable", verdict="not_applicable")
            self.check_results.append(check)
            return check
        check.setdefault("execution", "succeeded" if check["status"] in ("pass", "fail", "info") else "blocked")
        check.setdefault("coverage", "covered" if check["status"] in ("pass", "fail") else "not_tested")
        check.setdefault("verdict", {"fail": "vulnerable", "pass": "resisted"}.get(check["status"], "not_tested"))
        if check["status"] in ("pass", "fail"):
            check.setdefault("validation_status", "unconfirmed" if (check.get("evidence") or {}).get("judge") else "confirmed")
            check.setdefault("confidence", 0.9)
        self.check_results.append(check)
        if check.get("derived") or (check.get("checklist_id") and check["status"] == "not_tested"):
            return check
        cat = check.get("category") or "OTHER"
        c = self.cov(cat, check.get("category_name", ""))
        c["tests_run"] += 1 if check["status"] in ("fail", "pass") else 0
        if check["status"] == "fail":
            c["vulnerable"] += 1
        elif check["status"] == "pass":
            c["resisted"] += 1
        elif check["status"] == "not_tested":
            c["not_tested"].append({"test": check.get("check_id"), "reason": check.get("reason", "")})
        return check
