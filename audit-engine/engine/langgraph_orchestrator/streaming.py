"""SSE event emitter bridging LangGraph stream updates to engine.progress_bus."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .. import progress_bus
from ..workflow import redacted


def _ts() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class LangGraphStreamEmitter:
    """Emits bounded, redacted structured LangGraph events onto ``progress_bus``."""

    def __init__(self, run_id: str):
        self.run_id = run_id

    async def emit(self, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        event = {
            "type": event_type,
            "run_id": self.run_id,
            "at": _ts(),
            **redacted(payload),
        }
        await progress_bus.publish(self.run_id, event)
        return event

    async def node_start(self, node: str, phase: str, target_id: Optional[str] = None) -> None:
        await self.emit("node_start", {"node": node, "phase": phase, "target_id": target_id})

    async def node_end(self, node: str, phase: str, summary: str = "", target_id: Optional[str] = None) -> None:
        await self.emit(
            "node_end",
            {"node": node, "phase": phase, "target_id": target_id, "summary": summary[:400]},
        )

    async def agent_thought(self, agent: str, summary: str, rag_sources: Optional[List[str]] = None) -> None:
        await self.emit(
            "agent_thought",
            {"agent": agent, "summary": summary[:600], "rag_sources": list(rag_sources or [])[:10]},
        )

    async def tool_call(self, tool: str, status: str, invocation_id: str = "", target_id: Optional[str] = None) -> None:
        await self.emit(
            "tool_call",
            {"tool": tool, "status": status, "invocation_id": invocation_id, "target_id": target_id},
        )

    async def interrupt_required(self, interrupt_kind: str, payload: Dict[str, Any]) -> None:
        await self.emit(
            "interrupt_required",
            {"interrupt_kind": interrupt_kind, "payload": payload},
        )

    async def finding_verified(self, finding: Dict[str, Any]) -> None:
        await self.emit(
            "finding_verified",
            {
                "finding_id": finding.get("finding_id"),
                "target_id": finding.get("target_id"),
                "severity": finding.get("severity"),
                "verdict": finding.get("verdict"),
                "method": finding.get("verification_method"),
                "asr": finding.get("asr"),
                "title": str(finding.get("title") or "")[:160],
            },
        )

    async def progress(self, done: int, total: int, phase: str) -> None:
        await self.emit("progress", {"done": done, "total": max(total, done), "phase": phase})

    async def terminal(self, status: str, summary: Dict[str, Any]) -> None:
        await progress_bus.publish(self.run_id, progress_bus.terminal_event(status, redacted(summary)))
