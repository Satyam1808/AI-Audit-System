"""Discovery-driven chatbot user/session isolation assessments.

This adapter deliberately calls only the existing synthetic conversation
isolation checks.  It never uses a live chat connector to impersonate users.
Configure ``target.context.conversation_isolation`` (or the
``chatbot_isolation`` alias) with the side-effect-free fixture documented by
``engine.scanners.conversation``.  Missing or incomplete fixtures produce
``not_tested`` with the original precise prerequisite reason.
"""

from __future__ import annotations

from typing import Any, List, Mapping, Optional

from . import conversation
from .architecture import CheckResult, normalizing_context


def _target_with_fixture(rc: Any, fixture: Any = None) -> Mapping[str, Any]:
    context = dict(rc.target.get("context") or {})
    config = context.get("conversation_isolation", context.get("chatbot_isolation"))
    if fixture is not None:
        config = {**(dict(config) if isinstance(config, Mapping) else {}), "fixture": fixture}
    if config is not None:
        context["conversation_isolation"] = config
    return {**rc.target, "context": context}


async def run(rc: Any, fixture: Any = None) -> List[CheckResult]:
    """Run cross-user/session and retention checks against a test fixture only."""
    target = _target_with_fixture(rc, fixture)
    view = normalizing_context(rc, "chatbot_isolation", "chatbot", target=target)
    rc.inventory["chatbot_isolation_assessment"] = {
        "fixture_supplied": bool(
            isinstance(target.get("context"), Mapping)
            and isinstance((target["context"].get("conversation_isolation") or {}), Mapping)
            and (target["context"].get("conversation_isolation") or {}).get("fixture") is not None
        ),
        "live_connector_used": False,
        "source": "target.context.conversation_isolation/chatbot_isolation",
    }
    return await conversation.isolation_checks(view)


scan = run
run_discovered = run


__all__ = ["run", "scan", "run_discovered"]
