"""Credential the engine uses when it calls back into the Node backend
(registered-model chat proxy).

Either a fixed ENGINE_SERVICE_TOKEN shared by both services, or the
per-boot token the Node proxy attaches to every request it forwards here.
"""

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Dict, Optional

from . import config

_current = config.ENGINE_SERVICE_TOKEN
# Organization is request/task-local, never a process-wide "current tenant".
# asyncio.create_task copies this context, so approved background scans retain
# the organization that authorized their provider credentials.
_current_organization: ContextVar[str] = ContextVar("audit_service_organization", default="")


def remember(token: str, client_host: str = "") -> None:
    global _current
    if not token or config.ENGINE_SERVICE_TOKEN:
        return
    if not _current or token == _current or client_host in ("127.0.0.1", "::1", "localhost"):
        _current = token


def remember_organization(organization_id: str) -> None:
    """Bind subsequent provider calls in this async context to one tenant."""
    _current_organization.set(organization_id.strip() if isinstance(organization_id, str) else "")


def current_organization() -> str:
    return _current_organization.get()


@contextmanager
def organization(organization_id: Optional[str]):
    """Explicit tenant scope for internal service callers and isolated tests."""
    token = _current_organization.set(organization_id.strip() if isinstance(organization_id, str) else "")
    try:
        yield
    finally:
        _current_organization.reset(token)


def headers(organization_id: Optional[str] = None) -> Dict[str, str]:
    h = {"Content-Type": "application/json"}
    if _current:
        h["x-service-token"] = _current
    organization_id = current_organization() if organization_id is None else organization_id
    if organization_id:
        h["x-service-organization"] = organization_id
    if config.AUDIT_API_KEY:
        h["x-api-key"] = config.AUDIT_API_KEY
    return h


def available() -> bool:
    return bool(_current)
