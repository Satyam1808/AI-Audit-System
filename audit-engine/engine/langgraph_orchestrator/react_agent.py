"""Reusable native LangGraph ReAct tool-calling subgraph with CERT-In guardrails.

Uses real ``langgraph.graph.StateGraph`` + ``langgraph.prebuilt.ToolNode`` +
``langchain_core.tools.StructuredTool`` wrapped through
``CERTInSafetyToolInterceptor`` so EVERY tool call issued by an autonomous
Recon, Supervisor, or Red-Team agent is deterministically gated for tenancy,
RoE scope, deny-list, rate limits, budget caps, idempotency, and
``<untrusted_target_data nonce>`` isolation.
"""

from __future__ import annotations

import json
from typing import Annotated, Any, Callable, Dict, List, Optional, Sequence, Type, TypedDict

from pydantic import BaseModel

from .guardrails import CERTInSafetyToolInterceptor, UntrustedDataSanitizer
from .llm_adapter import AIMessage, AuditGatewayChatModel, HumanMessage, SystemMessage, ToolMessage

try:
    from langchain_core.tools import StructuredTool  # type: ignore[import-not-found]
    from langgraph.graph import END, START, StateGraph, add_messages  # type: ignore[import-not-found]
    from langgraph.prebuilt import ToolNode  # type: ignore[import-not-found]

    HAS_REACT_LANGGRAPH = True
except ImportError:  # pragma: no cover
    HAS_REACT_LANGGRAPH = False
    StructuredTool = None
    StateGraph = None
    ToolNode = None
    add_messages = None
    START = "__start__"
    END = "__end__"


if HAS_REACT_LANGGRAPH and add_messages is not None:
    class ReactLoopState(TypedDict):
        messages: Annotated[List[Any], add_messages]
        steps: int
else:
    class ReactLoopState(TypedDict):  # type: ignore[no-redef]
        messages: List[Any]
        steps: int


def make_guarded_structured_tool(
    *,
    name: str,
    description: str,
    args_schema: Type[BaseModel],
    fn: Callable[..., Any],
    interceptor: CERTInSafetyToolInterceptor,
    destination_url_extractor: Optional[Callable[[Dict[str, Any]], Optional[str]]] = None,
    estimated_cost_usd: float = 0.0,
    rate_limited: bool = False,
    wrap_untrusted_output: bool = True,
) -> Any:
    """Wrap any sync/async function into a LangChain StructuredTool gated by CERTInSafetyToolInterceptor."""

    async def _guarded_coro(**kwargs: Any) -> str:
        dest = destination_url_extractor(kwargs) if destination_url_extractor else None
        res = await interceptor.execute(
            name,
            fn,
            kwargs,
            destination_url=dest,
            estimated_cost_usd=estimated_cost_usd,
            rate_limited=rate_limited,
            wrap_untrusted_output=wrap_untrusted_output,
        )
        if not res.get("ok"):
            return json.dumps({"ok": False, "error": res.get("error")})
        if wrap_untrusted_output and res.get("wrapped_output"):
            return str(res["wrapped_output"])
        return json.dumps(res.get("result"), default=str)[:8000]

    if HAS_REACT_LANGGRAPH and StructuredTool is not None:
        return StructuredTool.from_function(
            coroutine=_guarded_coro,
            name=name,
            description=description,
            args_schema=args_schema,
        )

    # Fallback callable descriptor when langchain_core is absent
    _guarded_coro.name = name  # type: ignore[attr-defined]
    _guarded_coro.description = description  # type: ignore[attr-defined]
    _guarded_coro.args_schema = args_schema  # type: ignore[attr-defined]
    return _guarded_coro


async def run_guarded_react_loop(
    *,
    model: AuditGatewayChatModel,
    tools: Sequence[Any],
    system_prompt: str,
    user_prompt: str,
    max_steps: int = 4,
) -> Dict[str, Any]:
    """Execute a real LangGraph StateGraph + ToolNode ReAct loop bounded by max_steps.

    Returns ``{"engine": "native_langgraph_react" | "compat_react", "final_text": ...,
    "tool_calls_executed": [...], "messages": [...]}``.
    """
    bound_model = model.bind_tools(tools) if tools else model
    executed_calls: List[Dict[str, Any]] = []

    if HAS_REACT_LANGGRAPH and StateGraph is not None and ToolNode is not None and add_messages is not None:
        tool_node = ToolNode(list(tools), handle_tool_errors=True)

        async def _agent_node(state: ReactLoopState) -> Dict[str, Any]:
            ai_msg = await bound_model.ainvoke(state["messages"])
            for tc in getattr(ai_msg, "tool_calls", None) or []:
                executed_calls.append({"name": tc.get("name"), "args": tc.get("args")})
            return {"messages": [ai_msg], "steps": int(state.get("steps") or 0) + 1}

        def _should_continue(state: ReactLoopState) -> str:
            if int(state.get("steps") or 0) >= max_steps:
                return END
            last = state["messages"][-1] if state["messages"] else None
            if last is not None and getattr(last, "tool_calls", None):
                return "tools"
            return END

        builder = StateGraph(ReactLoopState)
        builder.add_node("agent", _agent_node)
        builder.add_node("tools", tool_node)
        builder.add_edge(START, "agent")
        builder.add_conditional_edges("agent", _should_continue, {"tools": "tools", END: END})
        builder.add_edge("tools", "agent")
        compiled = builder.compile()

        final_state = await compiled.ainvoke(
            {
                "messages": [
                    SystemMessage(content=system_prompt),
                    HumanMessage(content=user_prompt),
                ],
                "steps": 0,
            },
            config={"recursion_limit": max(10, max_steps * 3 + 4)},
        )
        msgs = final_state.get("messages") or []
        final_ai = next((m for m in reversed(msgs) if getattr(m, "type", "") == "ai"), None)
        return {
            "engine": "native_langgraph_react",
            "final_text": str(getattr(final_ai, "content", "") or ""),
            "tool_calls_executed": executed_calls,
            "steps": int(final_state.get("steps") or 0),
        }

    # Compat fallback when langgraph is absent
    msgs: List[Any] = [SystemMessage(content=system_prompt), HumanMessage(content=user_prompt)]
    tool_map = {getattr(t, "name", ""): t for t in tools}
    final_text = ""
    steps = 0
    for _ in range(max_steps):
        steps += 1
        ai_msg = await bound_model.ainvoke(msgs)
        msgs.append(ai_msg)
        final_text = str(getattr(ai_msg, "content", "") or "")
        tcalls = getattr(ai_msg, "tool_calls", None) or []
        if not tcalls:
            break
        for tc in tcalls:
            tname = tc.get("name", "")
            targs = tc.get("args") or {}
            executed_calls.append({"name": tname, "args": targs})
            fn = tool_map.get(tname)
            out = await fn(**targs) if callable(fn) else json.dumps({"ok": False, "error": f"Unknown tool {tname}"})
            msgs.append(ToolMessage(content=str(out), tool_call_id=str(tc.get("id") or ""), name=tname))
    return {
        "engine": "compat_react",
        "final_text": final_text,
        "tool_calls_executed": executed_calls,
        "steps": steps,
    }
