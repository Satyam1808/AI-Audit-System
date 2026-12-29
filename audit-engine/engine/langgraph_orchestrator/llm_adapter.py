"""Custom LangChain BaseChatModel adapter wrapping Frontend-configured models.

All LangGraph agents bind directly to the user's already-deployed models
configured from the Frontend UI (``LLM Providers`` & ``Settings -> Decision Models``
/ ``Agents & Skills``) via the existing ``agents_mgr`` / ``roles`` / Node Vault
LLM Gateway connectors. Zero local GPU/vLLM/Ollama servers are required on the
audit host.

Features:
- Inherits from real ``langchain_core.language_models.chat_models.BaseChatModel``
  when ``langchain-core`` is installed, and falls back to a contract-identical
  async base class in minimal environments so tests run identically everywhere.
- Supports native OpenAI/Anthropic ``tool_calls`` when ``connector.supports_tools``
  is True, plus automatic strict JSON-schema prompting + Pydantic validation +
  1 schema-repair retry when a model does not return native ``tool_calls``.
- Strips ``<think>...</think>`` reasoning blocks and automatically retries with
  expanded ``max_tokens`` when reasoning models exhaust tokens inside thinking.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Type, Union

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .. import agents_mgr, roles
from ..connectors.base import ChatConnector

try:
    from langchain_core.callbacks import AsyncCallbackManagerForLLMRun, CallbackManagerForLLMRun
    from langchain_core.language_models.chat_models import BaseChatModel as _LCBaseChatModel
    from langchain_core.messages import (
        AIMessage,
        BaseMessage,
        HumanMessage,
        SystemMessage,
        ToolMessage,
    )
    from langchain_core.outputs import ChatGeneration, ChatResult as LCChatResult

    HAS_LANGCHAIN_CORE = True
except ImportError:  # pragma: no cover - exercised when langchain-core is absent
    HAS_LANGCHAIN_CORE = False
    AsyncCallbackManagerForLLMRun = Any  # type: ignore[misc, assignment]
    CallbackManagerForLLMRun = Any  # type: ignore[misc, assignment]

    @dataclass
    class BaseMessage:  # type: ignore[no-redef]
        content: Any
        type: str = "generic"

    @dataclass
    class SystemMessage(BaseMessage):  # type: ignore[no-redef]
        type: str = "system"

    @dataclass
    class HumanMessage(BaseMessage):  # type: ignore[no-redef]
        type: str = "human"

    @dataclass
    class ToolMessage(BaseMessage):  # type: ignore[no-redef]
        tool_call_id: str = ""
        name: str = ""
        type: str = "tool"

    @dataclass
    class AIMessage(BaseMessage):  # type: ignore[no-redef]
        tool_calls: List[Dict[str, Any]] = field(default_factory=list)
        additional_kwargs: Dict[str, Any] = field(default_factory=dict)
        response_metadata: Dict[str, Any] = field(default_factory=dict)
        type: str = "ai"

    @dataclass
    class ChatGeneration:  # type: ignore[no-redef]
        message: AIMessage

    @dataclass
    class LCChatResult:  # type: ignore[no-redef]
        generations: List[ChatGeneration]
        llm_output: Dict[str, Any] = field(default_factory=dict)

    class _LCBaseChatModel(BaseModel):  # type: ignore[no-redef]
        model_config = ConfigDict(arbitrary_types_allowed=True)

        async def ainvoke(self, messages: Sequence[Any], **kwargs: Any) -> AIMessage:
            result = await self._agenerate(list(messages), **kwargs)
            return result.generations[0].message

        def invoke(self, messages: Sequence[Any], **kwargs: Any) -> AIMessage:
            import asyncio

            return asyncio.run(self.ainvoke(messages, **kwargs))


def _message_to_wire(msg: Any) -> Dict[str, str]:
    if isinstance(msg, dict):
        role = str(msg.get("role") or "user").lower()
        return {"role": role, "content": str(msg.get("content") or "")}
    mtype = getattr(msg, "type", "human")
    content = getattr(msg, "content", "")
    if isinstance(content, list):
        content = "\n".join(
            part.get("text", str(part)) if isinstance(part, dict) else str(part)
            for part in content
        )
    if mtype == "system":
        return {"role": "system", "content": str(content)}
    if mtype in ("ai", "assistant"):
        return {"role": "assistant", "content": str(content)}
    if mtype == "tool":
        name = getattr(msg, "name", "tool")
        return {"role": "user", "content": f"[TOOL_RESULT:{name}]\n{content}"}
    return {"role": "user", "content": str(content)}


def _tool_spec_to_openai_function(tool: Any) -> Dict[str, Any]:
    if isinstance(tool, dict):
        if "function" in tool and isinstance(tool["function"], dict):
            return tool["function"]
        return {
            "name": str(tool.get("name") or "unnamed_tool"),
            "description": str(tool.get("description") or ""),
            "parameters": tool.get("parameters") or {"type": "object", "properties": {}},
        }
    name = getattr(tool, "name", None) or getattr(tool, "__name__", "tool")
    description = getattr(tool, "description", None) or (getattr(tool, "__doc__", "") or "").strip()
    args_schema = getattr(tool, "args_schema", None)
    params = (
        args_schema.model_json_schema()
        if args_schema is not None and hasattr(args_schema, "model_json_schema")
        else {"type": "object", "properties": {}}
    )
    return {"name": str(name), "description": str(description), "parameters": params}


class AuditGatewayChatModel(_LCBaseChatModel):
    """LangChain BaseChatModel backed by Frontend-configured models via ChatConnector."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    role_slug: str = "auditor"
    organization_id: str = ""
    provider_pin: Optional[Dict[str, Any]] = None
    temperature: Optional[float] = None
    max_tokens: Optional[int] = None
    strip_reasoning_tags: bool = True
    native_tool_calling: Optional[bool] = None
    bound_tools: List[Dict[str, Any]] = Field(default_factory=list)
    connector_override: Optional[Any] = Field(default=None, exclude=True)

    @property
    def _llm_type(self) -> str:
        return f"audit_gateway:{self.role_slug}"

    def bind_tools(self, tools: Sequence[Any], **kwargs: Any) -> "AuditGatewayChatModel":
        specs = [_tool_spec_to_openai_function(t) for t in tools]
        return self.model_copy(update={"bound_tools": specs})

    def with_structured_output(self, schema: Type[BaseModel], **kwargs: Any) -> "_StructuredGatewayRunnable":
        return _StructuredGatewayRunnable(model=self, schema=schema)

    async def _resolve_connector(self) -> Tuple[Optional[ChatConnector], bool, Dict[str, Any]]:
        """Return (connector, should_close, agent_model_config)."""
        if self.connector_override is not None:
            return self.connector_override, False, {}
        resolved_role = roles.resolve_executor_role(
            self.role_slug,
            fallbacks=("auditor", "judge", "writer", "generator"),
        )
        if not resolved_role:
            return None, False, {}
        ag = agents_mgr.get_agent(resolved_role, masked=False) or {}
        mc = ag.get("model_config") or {}
        conn = await agents_mgr.connector_for_agent(resolved_role)
        return conn, True, mc

    def _effective_params(self, mc: Dict[str, Any], kwargs: Dict[str, Any]) -> Tuple[float, int]:
        temp = (
            kwargs.get("temperature")
            if kwargs.get("temperature") is not None
            else (self.temperature if self.temperature is not None else float(mc.get("temperature", 0.2)))
        )
        mtok = (
            kwargs.get("max_tokens")
            if kwargs.get("max_tokens") is not None
            else (self.max_tokens if self.max_tokens is not None else int(mc.get("max_tokens", 2048)))
        )
        return float(temp), int(mtok)

    def _inject_json_tool_instructions(
        self, wire_messages: List[Dict[str, str]], tools: List[Dict[str, Any]]
    ) -> List[Dict[str, str]]:
        tool_desc = json.dumps(tools, ensure_ascii=False)
        suffix = (
            "\n\nTOOL CALLING PROTOCOL (JSON FALLBACK): You may call one of the following tools by "
            'responding ONLY with JSON: {"tool": "<tool_name>", "args": {...}, "thought": "<why>"}. '
            f"Available tools: {tool_desc}"
        )
        out = list(wire_messages)
        if out and out[0]["role"] == "system":
            out[0] = {"role": "system", "content": out[0]["content"] + suffix}
        else:
            out.insert(0, {"role": "system", "content": suffix.strip()})
        return out

    @staticmethod
    def _normalize_native_calls(raw_calls: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
        normalized: List[Dict[str, Any]] = []
        for call in raw_calls or []:
            if not isinstance(call, dict) or not call.get("name"):
                continue
            args = call.get("arguments")
            if args is None:
                args = call.get("args", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {"raw": args}
            if not isinstance(args, dict):
                args = {"value": args}
            normalized.append({
                "id": str(call.get("id") or f"call_{uuid.uuid4().hex[:12]}"),
                "name": str(call["name"]),
                "args": args,
                "type": "tool_call",
            })
        return normalized

    @staticmethod
    def _parse_json_fallback_call(text: str, valid_names: Set[str]) -> List[Dict[str, Any]]:
        obj = roles.parse_json_block(text or "")
        if not isinstance(obj, dict):
            return []
        tool_name = obj.get("tool") or obj.get("name")
        if not isinstance(tool_name, str) or tool_name not in valid_names:
            return []
        args = obj.get("args") if isinstance(obj.get("args"), dict) else (
            obj.get("arguments") if isinstance(obj.get("arguments"), dict) else {}
        )
        return [{
            "id": f"call_{uuid.uuid4().hex[:12]}",
            "name": tool_name,
            "args": args,
            "type": "tool_call",
        }]

    def _generate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[CallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> LCChatResult:
        import asyncio

        return asyncio.run(self._agenerate(messages, stop=stop, **kwargs))

    async def _agenerate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[AsyncCallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> LCChatResult:
        conn, should_close, mc = await self._resolve_connector()
        if conn is None:
            raise RuntimeError(
                f"No frontend-configured model is available for role '{self.role_slug}'. "
                "Configure a registered model in Settings -> Decision Models or Agents & Skills."
            )
        wire = [_message_to_wire(m) for m in messages]
        temp, mtok = self._effective_params(mc, kwargs)
        tools = list(self.bound_tools)
        use_native = (
            bool(self.native_tool_calling)
            if self.native_tool_calling is not None
            else bool(getattr(conn, "supports_tools", False))
        )
        send_tools = tools if (tools and use_native) else None
        if tools and not use_native:
            wire = self._inject_json_tool_instructions(wire, tools)

        try:
            res = await conn.send(wire, tools=send_tools, temperature=temp, max_tokens=mtok)
            if (
                not getattr(res, "ok", False)
                and "reasoning" in str(getattr(res, "error", "") or "").lower()
                and mtok < 8192
            ):
                expanded = min(8192, max(4096, mtok * 3))
                res = await conn.send(wire, tools=send_tools, temperature=temp, max_tokens=expanded)
        finally:
            if should_close and hasattr(conn, "aclose"):
                await conn.aclose()

        if not getattr(res, "ok", False):
            raise RuntimeError(f"Gateway model call failed for '{self.role_slug}': {getattr(res, 'error', 'unknown error')}")

        raw_text = str(getattr(res, "text", "") or "")
        clean_text = roles.clean_model_text(raw_text) if self.strip_reasoning_tags else raw_text
        parsed_calls = self._normalize_native_calls(getattr(res, "tool_calls", None))
        if tools and not parsed_calls:
            parsed_calls = self._parse_json_fallback_call(clean_text, {t["name"] for t in tools})

        ai_msg = AIMessage(
            content=clean_text,
            tool_calls=parsed_calls,
            response_metadata={
                "role_slug": self.role_slug,
                "connector": conn.describe() if hasattr(conn, "describe") else "gateway",
                "latency_ms": getattr(res, "latency_ms", 0),
                "native_tool_calling": use_native,
            },
        )
        return LCChatResult(
            generations=[ChatGeneration(message=ai_msg)],
            llm_output={"role_slug": self.role_slug},
        )


class _StructuredGatewayRunnable:
    """Enforces strict Pydantic structured output with 1 automatic JSON-repair retry."""

    def __init__(self, model: AuditGatewayChatModel, schema: Type[BaseModel]):
        self.model = model
        self.schema = schema

    async def ainvoke(self, messages: Sequence[Any], **kwargs: Any) -> BaseModel:
        json_schema = json.dumps(self.schema.model_json_schema(), ensure_ascii=False)
        instruction = (
            "Return ONLY a single valid JSON object matching this exact JSON Schema "
            f"(no markdown prose outside JSON):\n{json_schema}"
        )
        prompt_msgs = list(messages)
        if prompt_msgs and _message_to_wire(prompt_msgs[0])["role"] == "system":
            first = _message_to_wire(prompt_msgs[0])
            prompt_msgs[0] = SystemMessage(content=f"{first['content']}\n\n{instruction}")
        else:
            prompt_msgs.insert(0, SystemMessage(content=instruction))

        last_err = ""
        for attempt in range(2):
            ai_msg = await self.model.ainvoke(prompt_msgs, **kwargs)
            obj = roles.parse_json_block(str(ai_msg.content or ""))
            if obj is not None:
                try:
                    return self.schema.model_validate(obj)
                except ValidationError as exc:
                    last_err = str(exc)[:600]
            else:
                last_err = "Response did not contain a parseable JSON object."
            if attempt == 0:
                prompt_msgs.append(AIMessage(content=str(ai_msg.content or "")[:2000]))
                prompt_msgs.append(
                    HumanMessage(
                        content=(
                            f"Your previous JSON failed schema validation: {last_err}\n"
                            "Return ONLY the corrected JSON object matching the schema."
                        )
                    )
                )
        raise ValueError(f"Structured output validation failed after repair retry: {last_err}")


from typing import Set, Tuple  # noqa: E402
