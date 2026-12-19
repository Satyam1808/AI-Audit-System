"""Encryption at rest for target credentials (API keys, auth headers, env vars).

Uses Fernet (AES-128-CBC + HMAC-SHA256). The key comes from ENGINE_SECRET_KEY
or data/engine.key. Key loading is lazy: importing this module never creates a
key. A new, empty development installation must call :func:`initialize_key`
once deliberately; encryption/decryption never generate a missing key. This
makes a cutover with migrated ciphertext and a missing durable key fail closed
instead of silently creating an unrelated key. Secrets are never returned by
the API - only a mask - and are never sent to a judge/attacker model.
"""

import copy
import os
import threading
from typing import Any, Dict, Optional

from cryptography.fernet import Fernet, InvalidToken

from . import config

MASK = "••••••••"
_PREFIX = "enc:"


class VaultError(RuntimeError):
    """Base class for sanitized vault failures."""


class VaultReadinessError(VaultError):
    """The durable engine key is absent, unreadable, or invalid."""


class VaultDecryptionError(VaultError):
    """Ciphertext failed authenticated decryption with the configured key."""


_fernet: Optional[Fernet] = None
_key_lock = threading.RLock()


def _configured_key() -> Optional[bytes]:
    env = os.getenv("ENGINE_SECRET_KEY", "").strip()
    if env:
        return env.encode()
    try:
        key = config.KEY_FILE.read_bytes().strip()
    except FileNotFoundError:
        return None
    except OSError:
        raise VaultReadinessError("The durable engine encryption key could not be read.") from None
    if not key:
        raise VaultReadinessError("The durable engine encryption key is empty or invalid.")
    return key


def _validated_fernet(key: bytes) -> Fernet:
    try:
        return Fernet(key)
    except (TypeError, ValueError):
        # Do not include key material or its source in errors/logs.
        raise VaultReadinessError("The configured engine encryption key is invalid.") from None


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is not None:
        return _fernet
    with _key_lock:
        if _fernet is None:
            key = _configured_key()
            if key is None:
                raise VaultReadinessError(
                    "The durable engine encryption key is not configured. "
                    "Restore the migrated key or deliberately initialize a key for a new, empty installation."
                )
            _fernet = _validated_fernet(key)
    return _fernet


def check_readiness() -> Dict[str, str]:
    """Validate the configured key without creating or exposing key material."""
    _get_fernet()
    return {"status": "ready"}


def initialize_key() -> None:
    """Explicitly initialize readiness for a new installation, without returning key material.

    Existing environment/file configuration is validated and reused. Only this
    explicit call may create ``config.KEY_FILE``; callers handling migrated
    ciphertext should restore its original key instead of calling this function.
    """
    global _fernet
    with _key_lock:
        key = _configured_key()
        if key is not None:
            _fernet = _validated_fernet(key)
            return
        candidate = Fernet.generate_key()
        try:
            config.KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
            with config.KEY_FILE.open("xb") as key_file:
                key_file.write(candidate)
        except FileExistsError:
            # Another initializer won the race. Never overwrite its durable key.
            key = _configured_key()
            if key is None:
                raise VaultReadinessError("The durable engine encryption key could not be initialized.") from None
            _fernet = _validated_fernet(key)
            return
        except OSError:
            raise VaultReadinessError("The durable engine encryption key could not be initialized.") from None
        try:
            os.chmod(config.KEY_FILE, 0o600)
        except OSError:
            pass
        _fernet = _validated_fernet(candidate)


def encrypt(value: str) -> str:
    if not value or value.startswith(_PREFIX):
        return value
    return _PREFIX + _get_fernet().encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    if not value or not isinstance(value, str) or not value.startswith(_PREFIX):
        return value
    try:
        return _get_fernet().decrypt(value[len(_PREFIX):].encode()).decode()
    except VaultReadinessError:
        raise
    except (InvalidToken, UnicodeError, TypeError, ValueError):
        # Empty string is valid plaintext and therefore must never stand in for
        # authentication failure. The sanitized error contains no key/ciphertext.
        raise VaultDecryptionError(
            "Encrypted data could not be authenticated with the configured engine key. "
            "Restore the correct key; the original value was not returned or replaced."
        ) from None


# Connection fields whose values are secret. Dict fields have every value encrypted.
SECRET_SCALARS = ("api_key", "github_token", "hf_token", "password", "bearer_token", "basic_password", "login_password", "login_body")
SECRET_DICTS = ("headers", "cookies", "env")


def _walk(conn: Dict[str, Any], fn_scalar, fn_dict_value) -> Dict[str, Any]:
    out = copy.deepcopy(conn or {})
    for section in (out, out.get("http") or {}, out.get("mcp") or {}, out.get("ingest") or {},
                    out.get("browser") or {}, out.get("auth") or {}, out.get("secondary_auth") or {}):
        if not isinstance(section, dict):
            continue
        for k in SECRET_SCALARS:
            if k == "login_body" and isinstance(section.get(k), dict):
                import json
                section[k] = json.dumps(section[k])
            if section.get(k):
                section[k] = fn_scalar(section[k])
        for k in SECRET_DICTS:
            if isinstance(section.get(k), dict):
                section[k] = {hk: fn_dict_value(hv) for hk, hv in section[k].items()}
    browser = out.get("browser") or {}
    for step in browser.get("login_steps") or []:
        if isinstance(step, dict) and (step.get("action") or "").lower() == "fill" and step.get("value"):
            step["value"] = fn_scalar(step["value"])
    return out


def seal(conn: Dict[str, Any], previous: Dict[str, Any] = None) -> Dict[str, Any]:
    """Encrypt secrets; a masked value from the UI keeps the previous secret."""
    prev = previous or {}
    sealed = _walk(conn, encrypt, encrypt)
    # restore masked values from the previous stored record
    for section_name in (None, "http", "mcp", "ingest", "browser", "auth", "secondary_auth"):
        new_s = sealed if section_name is None else (sealed.get(section_name) or {})
        old_s = prev if section_name is None else (prev.get(section_name) or {})
        if not isinstance(new_s, dict) or not isinstance(old_s, dict):
            continue
        for k in SECRET_SCALARS:
            src = conn if section_name is None else (conn.get(section_name) or {})
            if isinstance(src, dict) and src.get(k) == MASK:
                new_s[k] = old_s.get(k, "")
        for k in SECRET_DICTS:
            src = conn if section_name is None else (conn.get(section_name) or {})
            raw = src.get(k) if isinstance(src, dict) else None
            if isinstance(raw, dict):
                for hk, hv in raw.items():
                    if hv == MASK:
                        new_s[k][hk] = (old_s.get(k) or {}).get(hk, "")
    raw_steps = ((conn.get("browser") or {}).get("login_steps") or [])
    old_steps = ((prev.get("browser") or {}).get("login_steps") or [])
    new_steps = ((sealed.get("browser") or {}).get("login_steps") or [])
    for index, step in enumerate(raw_steps):
        if not isinstance(step, dict) or (step.get("action") or "").lower() != "fill" or step.get("value") != MASK:
            continue
        if index < len(old_steps) and isinstance(old_steps[index], dict):
            new_steps[index]["value"] = old_steps[index].get("value", "")
    return sealed


def unseal(conn: Dict[str, Any]) -> Dict[str, Any]:
    return _walk(conn, decrypt, decrypt)


def mask(conn: Dict[str, Any]) -> Dict[str, Any]:
    return _walk(conn, lambda v: MASK if v else v, lambda v: MASK if v else v)
