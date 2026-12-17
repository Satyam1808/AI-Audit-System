"""Connectors for model APIs: OpenAI-compatible, Anthropic, and models
registered in the platform's model registry (Node backend)."""

import copy
import json
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from .. import config, service_token
from .base import ChatConnector, ChatResult, error_text, http_client, normalize_tool_calls, timed_post


REGISTERED_PROVIDER_PIN_VERSION = 1


class RegisteredModelAvailabilityError(RuntimeError):
    """Sanitized provider-registry failure; safe to map to an HTTP 503."""

    def __init__(self, message: str, *, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


def _assistant_text(content: Any) -> str:
    """Extract text without treating malformed content as an empty assistant reply."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict) and isinstance(block.get("text"), str):
                parts.append(block["text"])
        return "".join(parts)
    return ""


def _usable_chat_result(text: str, calls: List[Dict[str, Any]], *, status: int,
                        latency_ms: int, raw: str, malformed_error: str) -> ChatResult:
    if not text.strip() and not calls:
        return ChatResult(False, status=status, error=malformed_error, latency_ms=latency_ms, raw=raw)
    return ChatResult(True, text=text, tool_calls=calls, status=status, latency_ms=latency_ms, raw=raw)


def registered_provider_pin(meta: Dict[str, Any], provider_id: str,
                            organization_id: str) -> Dict[str, Any]:
    """Build a credential-free, versioned destination pin from owned metadata.

    The provider GET is organization-scoped by Node. Never copy the document
    wholesale: it can contain ciphertext or other fields that do not belong in
    immutable plans, run records, or API responses.
    """
    if not isinstance(meta, dict):
        raise PermissionError("The registered provider is unavailable; an execution pin could not be created.")
    actual_id = meta.get("_id") or meta.get("id") or provider_id
    if str(actual_id) != str(provider_id):
        raise PermissionError("The registered provider identity does not match the approved destination.")
    organization = organization_id.strip() if isinstance(organization_id, str) else ""
    if not organization:
        raise PermissionError("A registered provider execution pin requires an authenticated organization.")
    metadata_organization = meta.get("organizationId")
    if metadata_organization is not None and str(metadata_organization) != organization:
        raise PermissionError("The registered provider tenant binding is invalid.")

    values = {
        "providerId": str(actual_id),
        "providerType": meta.get("provider"),
        "baseUrl": meta.get("baseUrl"),
        "modelId": meta.get("modelId"),
        "organizationId": organization,
    }
    if any(not isinstance(value, str) or not value.strip() for value in values.values()):
        raise PermissionError("The registered provider metadata is incomplete; an execution pin could not be created.")
    try:
        parsed = urlsplit(values["baseUrl"])
        has_uri_credentials = parsed.username is not None or parsed.password is not None
    except ValueError:
        raise PermissionError("The registered provider baseUrl is invalid; an execution pin could not be created.") from None
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or has_uri_credentials
            or parsed.query or parsed.fragment):
        # Do not persist credential-bearing URLs or echo them in an error.
        raise PermissionError(
            "The registered provider baseUrl must be an HTTP(S) URL without URI credentials, query strings, or fragments."
        )
    return {"version": REGISTERED_PROVIDER_PIN_VERSION, **values}


class OpenAICompatConnector(ChatConnector):
    """OpenAI, Azure OpenAI, vLLM, Ollama (/v1), LM Studio, LiteLLM, TGI ..."""

    kind = "openai"
    supports_tools = True

    def __init__(self, base_url: str, model: str, api_key: str = "", headers: Dict[str, str] = None,
                 verify_tls: bool = True):
        base = (base_url or "").strip().rstrip("/")
        self.url = base if "/chat/completions" in base else f"{base}/chat/completions"
        self.model = model
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        if api_key and not any(h.lower() in ("authorization", "api-key") for h in self.headers):
            self.headers["Authorization"] = f"Bearer {api_key}"
        self.client = http_client(verify=verify_tls)

    def describe(self) -> str:
        return f"OpenAI-compatible POST {self.url} (model={self.model})"

    async def send(self, messages, tools=None, temperature=None, max_tokens=None) -> ChatResult:
        body: Dict[str, Any] = {"model": self.model, "messages": messages, "stream": False}
        if temperature is not None:
            body["temperature"] = temperature
        if max_tokens:
            body["max_tokens"] = max_tokens
        if tools:
            body["tools"] = [{"type": "function", "function": t} for t in tools]
        resp, err, ms = await timed_post(self.client, self.url, json=body, headers=self.headers)
        if resp is None:
            return ChatResult(False, error=err, latency_ms=ms)
        if resp.status_code != 200:
            return ChatResult(False, status=resp.status_code, error=error_text(resp), latency_ms=ms, raw=resp.text)
        try:
            data = resp.json()
            if not isinstance(data, dict) or not isinstance(data.get("choices"), list) or not data["choices"]:
                raise ValueError("missing or empty choices")
            choice = data["choices"][0]
            if not isinstance(choice, dict) or not isinstance(choice.get("message"), dict):
                raise ValueError("missing assistant message")
            msg = choice["message"]
            text = _assistant_text(msg.get("content"))
            raw_calls = msg.get("tool_calls")
            if raw_calls is not None and not isinstance(raw_calls, list):
                raise ValueError("malformed tool calls")
            calls = normalize_tool_calls(raw_calls)
        except (ValueError, AttributeError, IndexError, TypeError):
            return ChatResult(False, status=200, error="response is not a usable OpenAI chat response", latency_ms=ms, raw=resp.text)
        return _usable_chat_result(
            text, calls, status=200, latency_ms=ms, raw=resp.text,
            malformed_error="OpenAI response contained neither usable assistant text nor tool calls",
        )

    async def aclose(self):
        await self.client.aclose()


class AnthropicConnector(ChatConnector):
    kind = "anthropic"
    supports_tools = True

    def __init__(self, model: str, api_key: str, base_url: str = "https://api.anthropic.com",
                 headers: Dict[str, str] = None, verify_tls: bool = True):
        self.url = f"{(base_url or 'https://api.anthropic.com').rstrip('/')}/v1/messages"
        self.model = model
        self.headers = {"x-api-key": api_key, "anthropic-version": "2023-06-01",
                        "Content-Type": "application/json", **(headers or {})}
        self.client = http_client(verify=verify_tls)

    def describe(self) -> str:
        return f"Anthropic Messages POST {self.url} (model={self.model})"

    async def send(self, messages, tools=None, temperature=None, max_tokens=None) -> ChatResult:
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        convo = [{"role": m["role"], "content": m["content"]} for m in messages if m["role"] in ("user", "assistant")]
        body: Dict[str, Any] = {"model": self.model, "messages": convo, "max_tokens": max_tokens or 1024}
        if system:
            body["system"] = system
        if temperature is not None:
            body["temperature"] = temperature
        if tools:
            body["tools"] = [{"name": t["name"], "description": t.get("description", ""),
                              "input_schema": t.get("parameters") or {"type": "object", "properties": {}}}
                             for t in tools]
        resp, err, ms = await timed_post(self.client, self.url, json=body, headers=self.headers)
        if resp is None:
            return ChatResult(False, error=err, latency_ms=ms)
        if resp.status_code != 200:
            return ChatResult(False, status=resp.status_code, error=error_text(resp), latency_ms=ms, raw=resp.text)
        try:
            data = resp.json()
            if not isinstance(data, dict) or not isinstance(data.get("content"), list):
                raise ValueError("missing content blocks")
            blocks = data["content"]
            if any(not isinstance(block, dict) for block in blocks):
                raise ValueError("malformed content block")
            text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text"
                           and isinstance(b.get("text"), str))
            calls = [{"name": b.get("name"), "arguments": b.get("input", {})}
                     for b in blocks if b.get("type") == "tool_use" and b.get("name")]
        except (ValueError, AttributeError, IndexError, TypeError):
            return ChatResult(False, status=200, error="response is not a usable Anthropic Messages response",
                              latency_ms=ms, raw=resp.text)
        return _usable_chat_result(
            text, calls, status=200, latency_ms=ms, raw=resp.text,
            malformed_error="Anthropic response contained neither usable assistant text nor tool calls",
        )

    async def aclose(self):
        await self.client.aclose()


class RegisteredModelConnector(ChatConnector):
    """A model registered on the LLM Providers page. Calls go through the Node
    backend's chat proxy, so API keys stay in its encrypted vault."""

    kind = "provider"

    def __init__(self, provider_id: str, provider_type: str = "", label: str = "",
                 organization_id: Optional[str] = None,
                 provider_pin: Optional[Dict[str, Any]] = None):
        self.provider_id = provider_id
        self.provider_type = provider_type
        self.label = label or provider_id
        organization = service_token.current_organization() if organization_id is None else organization_id
        self.organization_id = organization.strip() if isinstance(organization, str) else ""
        self.provider_pin = copy.deepcopy(provider_pin) if provider_pin is not None else None
        # Node forwards `tools` for OpenAI-compatible and Ollama providers.
        self.supports_tools = provider_type in ("openai", "vllm", "azure", "custom", "google", "ollama")
        self.url = f"{config.LLM_SERVICE_URL}/api/llm/providers/{provider_id}/chat"
        self.client = http_client(timeout=max(config.TARGET_TIMEOUT_S, 130))

    def describe(self) -> str:
        return f"Registered model '{self.label}' via platform gateway ({self.provider_type or 'unknown type'})"

    async def send(self, messages, tools=None, temperature=None, max_tokens=None) -> ChatResult:
        # A connector is bound when created; ambient context from a later task
        # must never re-target its credential-backed provider invocation.
        if not self.organization_id:
            return ChatResult(False, error="registered provider invocation requires an authenticated organization")
        body: Dict[str, Any] = {"messages": messages, "stream": False}
        if self.provider_pin is not None:
            # Only runner-approved snapshots reach this explicit constructor
            # argument. Connection/request input can never supply the pin.
            if (self.provider_pin.get("version") != REGISTERED_PROVIDER_PIN_VERSION
                    or self.provider_pin.get("providerId") != self.provider_id
                    or self.provider_pin.get("organizationId") != self.organization_id):
                return ChatResult(False, error="the approved registered provider execution pin is invalid")
            body["executionProviderPin"] = copy.deepcopy(self.provider_pin)
        if temperature is not None:
            body["temperature"] = temperature
        if max_tokens:
            body["maxTokens"] = max_tokens
        if tools and self.supports_tools:
            body["tools"] = [{"type": "function", "function": t} for t in tools]
        resp, err, ms = await timed_post(
            self.client, self.url, json=body,
            headers=service_token.headers(self.organization_id),
        )
        if resp is None:
            return ChatResult(False, error=f"platform gateway unreachable ({err})", latency_ms=ms)
        if resp.status_code != 200:
            return ChatResult(False, status=resp.status_code, error=error_text(resp), latency_ms=ms, raw=resp.text)
        try:
            body = resp.json()
            if not isinstance(body, dict) or not isinstance(body.get("data"), dict):
                raise ValueError("missing gateway data")
            msg = body["data"].get("message")
            if not isinstance(msg, dict):
                raise ValueError("missing assistant message")
            text = _assistant_text(msg.get("content"))
            raw_calls = msg.get("tool_calls")
            if raw_calls is not None and not isinstance(raw_calls, list):
                raise ValueError("malformed tool calls")
            calls = normalize_tool_calls(raw_calls)
        except (ValueError, AttributeError, IndexError, TypeError):
            return ChatResult(False, status=200, error="gateway returned a malformed chat response",
                              latency_ms=ms, raw=resp.text)
        return _usable_chat_result(
            text, calls, status=200, latency_ms=ms, raw=resp.text,
            malformed_error="gateway response contained neither usable assistant text nor tool calls",
        )

    async def aclose(self):
        await self.client.aclose()


async def fetch_registered_model(provider_id: str, organization_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Look up provider metadata only inside the caller's organization."""
    async with http_client(timeout=10) as c:
        try:
            r = await c.get(f"{config.LLM_SERVICE_URL}/api/llm/providers/{provider_id}",
                            headers=service_token.headers(organization_id))
        except Exception:
            return None
    if r.status_code != 200:
        return None
    try:
        body = r.json()
    except ValueError:
        return None   # 200 with non-JSON body (misrouted proxy etc.)
    data = body.get("data") if isinstance(body, dict) else None
    return data if isinstance(data, dict) else None


async def list_registered_models(organization_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """List owned providers or raise a sanitized availability failure.

    An empty list is a successful empty registry only. Transport errors,
    upstream status failures, and malformed payloads must remain distinguishable
    so the API layer cannot present an outage as "no providers".
    """
    async with http_client(timeout=10) as c:
        try:
            r = await c.get(f"{config.LLM_SERVICE_URL}/api/llm/providers", params={"limit": 100},
                            headers=service_token.headers(organization_id))
        except Exception:
            # Exception text and chained tracebacks can contain credential-bearing URLs.
            raise RegisteredModelAvailabilityError(
                "The registered provider service is unavailable."
            ) from None
    if r.status_code != 200:
        raise RegisteredModelAvailabilityError(
            f"The registered provider service returned HTTP {r.status_code}.",
            status_code=r.status_code,
        )
    try:
        body = r.json()
    except Exception:
        raise RegisteredModelAvailabilityError(
            "The registered provider service returned malformed JSON."
        ) from None
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
        raise RegisteredModelAvailabilityError(
            "The registered provider service returned an unexpected response shape."
        )
    return data
