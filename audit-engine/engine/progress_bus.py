"""Run progress event bus: in-process fan-out with optional Redis pub/sub.

The engine executes runs as asyncio tasks in one process, so in-process queues
are the primary transport for live progress (SSE). When REDIS_URL is configured
and reachable, events are additionally published to a per-run Redis channel so
multi-worker / multi-process deployments fan out progress consistently.

Redis is strictly optional: if the package is missing or the server is
unreachable, the bus stays in-process and nothing else changes.
"""

import asyncio
import json
import logging
import os
from typing import Any, AsyncIterator, Dict, Set

logger = logging.getLogger(__name__)

REDIS_URL = os.getenv("REDIS_URL", "").strip()
_CHANNEL_PREFIX = "audit:run:"

LANGGRAPH_EVENT_TYPES = frozenset((
    "node_start",
    "node_end",
    "agent_thought",
    "tool_call",
    "tool_result",
    "interrupt_required",
    "finding_verified",
    "progress",
    "log",
    "terminal",
))

_subscribers: Dict[str, Set[asyncio.Queue]] = {}
_redis: Any = None
_redis_broken = False


def _get_redis():
    global _redis, _redis_broken
    if _redis_broken or not REDIS_URL:
        return None
    if _redis is None:
        try:
            import redis.asyncio as aioredis  # optional dependency

            _redis = aioredis.from_url(REDIS_URL, decode_responses=True)
        except Exception as exc:  # noqa: BLE001
            _redis_broken = True
            logger.warning("Redis progress bus unavailable (%s); using in-process fan-out only.", exc)
    return _redis


async def publish(run_id: str, event: Dict[str, Any]) -> None:
    """Fan an event out to in-process subscribers and (optionally) Redis."""
    _fan_out_local(run_id, event)
    await _publish_redis(run_id, event)


def publish_sync(run_id: str, event: Dict[str, Any]) -> None:
    """Sync entry point for RunContext log/progress: local fan-out now, Redis
    publication scheduled on the running loop (best effort, never raises)."""
    _fan_out_local(run_id, event)
    r = _get_redis()
    if r is None:
        return
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(_publish_redis(run_id, event))
    except RuntimeError:
        pass


async def _publish_redis(run_id: str, event: Dict[str, Any]) -> None:
    r = _get_redis()
    if r is None:
        return
    try:
        await r.publish(_CHANNEL_PREFIX + run_id, json.dumps(event, default=str, ensure_ascii=False))
    except Exception:  # noqa: BLE001 - optional layer, never block the run
        pass


def _fan_out_local(run_id: str, event: Dict[str, Any]) -> None:
    for q in list(_subscribers.get(run_id, ())):
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            pass  # a slow consumer must never stall the run


def is_locally_active(run_id: str) -> bool:
    """True when the run executes in this process (legacy runner or LangGraph runtime)."""
    from . import runner

    if run_id in runner._active:
        return True
    try:
        from .langgraph_orchestrator import runtime as lg_runtime

        return run_id in lg_runtime._active_graphs
    except Exception:
        return False


def structured_event(event_type: str, run_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Build a normalized structured SSE payload for LangGraph & runner streams."""
    return {"type": str(event_type or "progress"), "run_id": run_id, **dict(payload or {})}


def terminal_event(status: str, summary: Dict[str, Any]) -> Dict[str, Any]:
    return {"type": "terminal", "status": status, "summary": summary}


async def subscribe(run_id: str, *, timeout_s: float = 45.0) -> AsyncIterator[Dict[str, Any]]:
    """Yield progress events for a run until a terminal event arrives.

    Locally active runs read the in-process queue (no serialization); runs from
    other processes read the Redis channel when configured. Between events a
    ``{"__heartbeat__": True}`` keepalive is yielded so idle connections are not
    dropped. If the run is neither locally active nor Redis-reachable, the
    generator ends immediately and the caller falls back to polling.
    """
    queue: asyncio.Queue = asyncio.Queue(maxsize=500)
    local = is_locally_active(run_id)
    pubsub = None
    if local:
        _subscribers.setdefault(run_id, set()).add(queue)
    else:
        r = _get_redis()
        if r is not None:
            try:
                pubsub = r.pubsub()
                await pubsub.subscribe(_CHANNEL_PREFIX + run_id)
            except Exception:  # noqa: BLE001
                pubsub = None
        if pubsub is None:
            return
    try:
        while True:
            event = None
            try:
                if pubsub is not None:
                    msg = await asyncio.wait_for(pubsub.get_message(ignore_subscribe_messages=True),
                                                 timeout=timeout_s)
                    if msg is not None and msg.get("data"):
                        event = json.loads(msg["data"])
                else:
                    event = await asyncio.wait_for(queue.get(), timeout=timeout_s)
            except asyncio.TimeoutError:
                pass
            except (json.JSONDecodeError, TypeError, ValueError):
                event = None
            if event is None:
                yield {"__heartbeat__": True}
                continue
            yield event
            if event.get("type") == "terminal":
                return
    finally:
        if local:
            _subscribers.get(run_id, set()).discard(queue)
        if pubsub is not None:
            try:
                await pubsub.close()
            except Exception:  # noqa: BLE001
                pass
