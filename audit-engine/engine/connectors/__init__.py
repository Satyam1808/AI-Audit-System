"""Build the right audit connector for any of the 15 AI system categories."""

from typing import Any, Dict, Optional

from .. import service_token
from .a2a_client import A2AClient, A2AError
from .base import (
    BaseAuditConnector,
    ChatConnector,
    ChatResult,
    InfraProbeResult,
    MediaResult,
    ScoringResult,
)
from .browser import BrowserConnector
from .chat_apis import (
    AnthropicConnector,
    OpenAICompatConnector,
    RegisteredModelConnector,
    fetch_registered_model,
    registered_provider_pin,
)
from .http_generic import HttpChatConnector
from .mcp_client import MCPClient, MCPError
from .media_inference import MediaInferenceConnector
from .mlops_infra import MLOpsInfraConnector
from .saas_connector import ArtifactAndSaaSConnector
from .tabular_scoring import TabularScoringConnector

CHAT_KINDS = ("provider", "openai", "anthropic", "http", "browser")
TABULAR_KINDS = ("scoring_http", "triton_v2", "grpc_inference", "batch_dataset", "event_fixture_replay")
MEDIA_KINDS = ("multipart_media", "base64_media", "openai_audio", "websocket_audio")
AGENT_PROTOCOL_KINDS = ("mcp", "a2a")
MLOPS_INFRA_KINDS = ("mlops_api", "k8s_readonly", "vector_db")
SAAS_ARTIFACT_KINDS = ("saas_api", "oci_registry", "model_zip", "model_path", "github", "huggingface", "manual_attestation")

ALL_CONNECTOR_KINDS = (
    CHAT_KINDS
    + TABULAR_KINDS
    + MEDIA_KINDS
    + AGENT_PROTOCOL_KINDS
    + MLOPS_INFRA_KINDS
    + SAAS_ARTIFACT_KINDS
)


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


async def build_connector(
    conn: Dict[str, Any],
    organization_id: Optional[str] = None,
    provider_pin: Optional[Dict[str, Any]] = None,
) -> Optional[BaseAuditConnector]:
    """Universal connector factory covering all 6 connector families."""
    c = conn or {}
    kind = c.get("kind")
    if kind in CHAT_KINDS:
        return await build_chat_connector(c, organization_id=organization_id, provider_pin=provider_pin)
    if kind in TABULAR_KINDS:
        return TabularScoringConnector(c.get(kind) or c, kind=kind)
    if kind in MEDIA_KINDS:
        return MediaInferenceConnector(c.get(kind) or c, kind=kind)
    if kind == "a2a":
        return A2AClient(c.get("a2a") or c)
    if kind in MLOPS_INFRA_KINDS:
        return MLOpsInfraConnector(c.get(kind) or c, kind=kind)
    if kind in ("saas_api", "oci_registry"):
        return ArtifactAndSaaSConnector(c.get(kind) or c, kind=kind)
    return None


__all__ = [
    "BaseAuditConnector",
    "ChatConnector",
    "ChatResult",
    "ScoringResult",
    "MediaResult",
    "InfraProbeResult",
    "TabularScoringConnector",
    "MediaInferenceConnector",
    "A2AClient",
    "A2AError",
    "MCPClient",
    "MCPError",
    "MLOpsInfraConnector",
    "ArtifactAndSaaSConnector",
    "build_chat_connector",
    "build_connector",
    "CHAT_KINDS",
    "TABULAR_KINDS",
    "MEDIA_KINDS",
    "AGENT_PROTOCOL_KINDS",
    "MLOPS_INFRA_KINDS",
    "SAAS_ARTIFACT_KINDS",
    "ALL_CONNECTOR_KINDS",
]
