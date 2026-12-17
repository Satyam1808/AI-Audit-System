"""Build the right chat connector for a target's connection settings."""

from typing import Any, Dict, Optional

from .. import service_token
from .base import ChatConnector, ChatResult
from .browser import BrowserConnector
from .chat_apis import (
    AnthropicConnector,
    OpenAICompatConnector,
    RegisteredModelConnector,
    fetch_registered_model,
    registered_provider_pin,
)
from .http_generic import HttpChatConnector

CHAT_KINDS = ("provider", "openai", "anthropic", "http", "browser")


async def build_chat_connector(conn: Dict[str, Any], organization_id: Optional[str] = None,
                               provider_pin: Optional[Dict[str, Any]] = None) -> Optional[ChatConnector]:
    """Build an unsealed chat connector without crossing provider tenancy.

    ``provider_pin`` is an internal runner argument, never a connection field.
    When present, metadata must still match it at connector construction; Node
    repeats this owned check immediately before every credential-backed call.
    """
    kind = (conn or {}).get("kind")
    if kind == "provider":
        organization = (organization_id if organization_id is not None
                        else conn.get("organization_id") or service_token.current_organization())
        if not isinstance(organization, str) or not organization.strip() or not conn.get("provider_id"):
            return None
        organization = organization.strip()
        # Never fall back to caller-supplied provider metadata after a failed
        # ownership lookup: Node must confirm this exact provider in this org.
        meta = await fetch_registered_model(conn["provider_id"], organization_id=organization)
        if not meta:
            if provider_pin is not None:
                raise PermissionError("The approved registered provider is unavailable; refusing to execute.")
            return None
        current_pin = None
        if provider_pin is not None:
            current_pin = registered_provider_pin(meta, conn["provider_id"], organization)
            if current_pin != provider_pin:
                raise PermissionError(
                    "The registered provider destination changed after approval; create and approve a new plan."
                )
        return RegisteredModelConnector(
            conn["provider_id"], meta.get("provider") or "", meta.get("name") or conn["provider_id"],
            organization_id=organization, provider_pin=current_pin,
        )
    verify_tls = bool(conn.get("verify_tls", True) and not conn.get("allow_insecure_tls"))
    if kind == "openai":
        return OpenAICompatConnector(conn.get("base_url", ""), conn.get("model", ""), conn.get("api_key", ""),
                                     conn.get("headers"), verify_tls)
    if kind == "anthropic":
        return AnthropicConnector(conn.get("model", ""), conn.get("api_key", ""),
                                  conn.get("base_url") or "https://api.anthropic.com", conn.get("headers"),
                                  verify_tls)
    if kind == "http":
        return HttpChatConnector(conn.get("http") or {})
    if kind == "browser":
        return BrowserConnector(conn.get("browser") or {})
    return None


__all__ = ["ChatConnector", "ChatResult", "build_chat_connector", "CHAT_KINDS"]
