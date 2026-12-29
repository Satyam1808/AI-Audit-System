"""Per-engagement AES-256-GCM envelope encryption and crypto-shredding.

Every tenant-scoped vector payload stores sensitive chunk/finding/memory text
ONLY in authenticated ciphertext (``<field>_enc``) encrypted with a random
256-bit per-project Data Encryption Key (DEK).  Each DEK is sealed at rest via
``engine.vault.encrypt()`` (fail-closed) and every ciphertext binds its exact
ownership tuple ``organization_id|project_id|target_id|point_id`` into AES-GCM
Additional Authenticated Data (AAD).

Consequences:
  - Cross-tenant payload decryption fails closed (wrong DEK + AAD mismatch).
  - Shredding a project's DEK instantly renders all historical payloads across
    live Qdrant storage, WAL files, and disk backups cryptographically unreadable.
"""

from __future__ import annotations

import base64
import hashlib
import os
import sys
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import vault

_CIPHERTEXT_PREFIX = "v1:gcm:"
_KEY_TABLE_PREFERRED = "encryption_keys"
_KEY_TABLE_FALLBACK = "settings"


class VectorCryptoError(RuntimeError):
    """Base error for vector payload encryption/decryption failures."""


class DekNotFoundError(VectorCryptoError):
    """No active DEK exists for the requested organization/project."""


class DekShreddedError(VectorCryptoError):
    """The project's DEK has been cryptographically shredded."""


class PayloadDecryptionError(VectorCryptoError):
    """Payload ciphertext failed AES-256-GCM authentication or AAD binding."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_aad(organization_id: str, project_id: str, target_id: str, point_id: str) -> bytes:
    """Canonical AAD binding ciphertext to exact tenant, engagement, asset, and point."""
    if not organization_id or not project_id or not point_id:
        raise VectorCryptoError("organization_id, project_id, and point_id are required for AAD binding.")
    return f"{organization_id}|{project_id}|{target_id or ''}|{point_id}".encode("utf-8")


def _dek_doc_id(organization_id: str, project_id: str, version: int = 1) -> str:
    digest = hashlib.sha256(f"{organization_id}|{project_id}".encode("utf-8")).hexdigest()[:16]
    return f"vdb_dek_{digest}_v{version}"


class KeyManager:
    """Manages per-project AES-256-GCM DEKs sealed by the engine master key.

    Automatically uses the dedicated ``encryption_keys`` MongoDB table when
    registered in ``store.TABLES`` (Wave 2), and falls back cleanly to the
    existing ``settings`` table (Wave 1) or an in-memory map (unit tests).
    """

    def __init__(
        self,
        store_: Any = None,
        *,
        seal_fn: Optional[Callable[[str], str]] = None,
        unseal_fn: Optional[Callable[[str], str]] = None,
        allow_ephemeral_memory: bool = False,
    ) -> None:
        self._store = store_
        self._seal = seal_fn or vault.encrypt
        self._unseal = unseal_fn or vault.decrypt
        self._allow_ephemeral = allow_ephemeral_memory
        self._memory_records: Dict[str, Dict[str, Any]] = {}
        self._dek_cache: Dict[str, bytes] = {}
        self._lock = threading.RLock()

    def _table(self) -> Optional[str]:
        if self._store is None:
            return None
        store_mod = sys.modules.get("engine.store")
        if store_mod is not None and _KEY_TABLE_PREFERRED in getattr(store_mod, "TABLES", ()):
            return _KEY_TABLE_PREFERRED
        if _KEY_TABLE_PREFERRED in getattr(self._store, "TABLES", ()):
            return _KEY_TABLE_PREFERRED
        return _KEY_TABLE_FALLBACK

    def _get_record(self, doc_id: str) -> Optional[Dict[str, Any]]:
        if self._store is None:
            rec = self._memory_records.get(doc_id)
            return dict(rec) if rec else None
        table = self._table()
        raw = self._store.get(table, doc_id)
        if not isinstance(raw, Mapping):
            return None
        if table == _KEY_TABLE_FALLBACK and isinstance(raw.get("value"), Mapping):
            return dict(raw["value"])
        return dict(raw)

    def _save_record(self, doc_id: str, record: Dict[str, Any]) -> None:
        if self._store is None:
            if not self._allow_ephemeral:
                raise VectorCryptoError("KeyManager requires a store or allow_ephemeral_memory=True.")
            self._memory_records[doc_id] = dict(record)
            return
        table = self._table()
        if table == _KEY_TABLE_FALLBACK:
            self._store.insert(table, {"id": doc_id, "value": dict(record)})
        else:
            self._store.insert(table, {"id": doc_id, **record})

    def get_or_create_dek(
        self,
        organization_id: str,
        project_id: str,
        *,
        version: int = 1,
    ) -> Tuple[str, bytes]:
        """Return ``(dek_id, raw_32_byte_key)``, creating a sealed DEK if absent."""
        if not organization_id or not project_id:
            raise VectorCryptoError("organization_id and project_id are required to issue a DEK.")
        dek_id = _dek_doc_id(organization_id, project_id, version=version)
        with self._lock:
            existing = self._get_record(dek_id)
            if existing is not None:
                if existing.get("organization_id") != organization_id or existing.get("project_id") != project_id:
                    raise DekNotFoundError("DEK ownership verification failed.")
                if existing.get("status") == "shredded" or not existing.get("sealed_key"):
                    raise DekShreddedError(f"DEK {dek_id} for project {project_id} has been cryptographically shredded.")
                cached = self._dek_cache.get(dek_id)
                if cached is not None:
                    return dek_id, cached
                raw_b64 = self._unseal(str(existing["sealed_key"]))
                raw = base64.b64decode(raw_b64.encode("ascii"))
                if len(raw) != 32:
                    raise VectorCryptoError("Unsealed DEK has invalid key length.")
                self._dek_cache[dek_id] = raw
                return dek_id, raw

            raw = os.urandom(32)
            raw_b64 = base64.b64encode(raw).decode("ascii")
            sealed = self._seal(raw_b64)
            record = {
                "id": dek_id,
                "dek_id": dek_id,
                "organization_id": organization_id,
                "project_id": project_id,
                "algorithm": "AES-256-GCM",
                "version": version,
                "status": "active",
                "sealed_key": sealed,
                "created_at": _now_iso(),
                "shredded_at": None,
            }
            self._save_record(dek_id, record)
            self._dek_cache[dek_id] = raw
            return dek_id, raw

    def get_dek(self, dek_id: str, organization_id: str, project_id: str) -> bytes:
        """Fetch an active DEK only if it belongs to ``(organization_id, project_id)``."""
        with self._lock:
            existing = self._get_record(dek_id)
            if existing is None:
                raise DekNotFoundError(f"DEK {dek_id} was not found.")
            if existing.get("organization_id") != organization_id or existing.get("project_id") != project_id:
                raise DekNotFoundError("Cross-tenant DEK access denied.")
            if existing.get("status") == "shredded" or not existing.get("sealed_key"):
                self._dek_cache.pop(dek_id, None)
                raise DekShreddedError(f"DEK {dek_id} has been cryptographically shredded.")
            cached = self._dek_cache.get(dek_id)
            if cached is not None:
                return cached
            raw_b64 = self._unseal(str(existing["sealed_key"]))
            raw = base64.b64decode(raw_b64.encode("ascii"))
            if len(raw) != 32:
                raise VectorCryptoError("Unsealed DEK has invalid key length.")
            self._dek_cache[dek_id] = raw
            return raw

    def get_dek_status(self, organization_id: str, project_id: str, *, version: int = 1) -> Optional[Dict[str, Any]]:
        dek_id = _dek_doc_id(organization_id, project_id, version=version)
        rec = self._get_record(dek_id)
        if not rec or rec.get("organization_id") != organization_id or rec.get("project_id") != project_id:
            return None
        return {
            "dek_id": dek_id,
            "organization_id": organization_id,
            "project_id": project_id,
            "algorithm": rec.get("algorithm", "AES-256-GCM"),
            "status": rec.get("status"),
            "has_key_material": bool(rec.get("sealed_key")),
            "created_at": rec.get("created_at"),
            "shredded_at": rec.get("shredded_at"),
        }

    def shred_project_dek(self, organization_id: str, project_id: str, *, version: int = 1) -> Dict[str, Any]:
        """Destroy a project's DEK so all encrypted payloads become unrecoverable."""
        dek_id = _dek_doc_id(organization_id, project_id, version=version)
        with self._lock:
            self._dek_cache.pop(dek_id, None)
            existing = self._get_record(dek_id)
            if existing is None:
                return {
                    "dek_id": dek_id,
                    "organization_id": organization_id,
                    "project_id": project_id,
                    "status": "absent",
                    "shredded": False,
                    "shredded_at": None,
                }
            if existing.get("organization_id") != organization_id or existing.get("project_id") != project_id:
                raise DekNotFoundError("Cannot shred DEK belonging to another organization/project.")
            shredded_at = _now_iso()
            shredded_record = {
                **existing,
                "status": "shredded",
                "sealed_key": None,
                "shredded_at": shredded_at,
            }
            self._save_record(dek_id, shredded_record)
            return {
                "dek_id": dek_id,
                "organization_id": organization_id,
                "project_id": project_id,
                "status": "shredded",
                "shredded": True,
                "shredded_at": shredded_at,
            }

    def encrypt_text(
        self,
        plaintext: str,
        *,
        organization_id: str,
        project_id: str,
        target_id: str,
        point_id: str,
    ) -> Tuple[str, str]:
        """Encrypt a string with AES-256-GCM bound to AAD; returns ``(dek_id, token)``."""
        dek_id, key = self.get_or_create_dek(organization_id, project_id)
        nonce = os.urandom(12)
        aad = build_aad(organization_id, project_id, target_id, point_id)
        ct = AESGCM(key).encrypt(nonce, str(plaintext or "").encode("utf-8"), aad)
        token = (
            _CIPHERTEXT_PREFIX
            + base64.b64encode(nonce).decode("ascii")
            + ":"
            + base64.b64encode(ct).decode("ascii")
        )
        return dek_id, token

    def decrypt_text(
        self,
        token: str,
        *,
        dek_id: str,
        organization_id: str,
        project_id: str,
        target_id: str,
        point_id: str,
    ) -> str:
        """Authenticate and decrypt a ciphertext token; fails closed on any mismatch."""
        if not isinstance(token, str) or not token.startswith(_CIPHERTEXT_PREFIX):
            raise PayloadDecryptionError("Ciphertext is missing required AES-256-GCM envelope prefix.")
        key = self.get_dek(dek_id, organization_id, project_id)
        rest = token[len(_CIPHERTEXT_PREFIX):]
        parts = rest.split(":", 1)
        if len(parts) != 2:
            raise PayloadDecryptionError("Malformed AES-256-GCM envelope.")
        try:
            nonce = base64.b64decode(parts[0].encode("ascii"))
            ct = base64.b64decode(parts[1].encode("ascii"))
            aad = build_aad(organization_id, project_id, target_id, point_id)
            raw = AESGCM(key).decrypt(nonce, ct, aad)
            return raw.decode("utf-8")
        except InvalidTag as exc:
            raise PayloadDecryptionError("Authenticated decryption failed (wrong DEK or AAD mismatch).") from exc
        except Exception as exc:
            raise PayloadDecryptionError(f"Ciphertext decoding failed: {type(exc).__name__}") from exc

    def encrypt_payload_fields(
        self,
        payload: Mapping[str, Any],
        sensitive_fields: Sequence[str],
        *,
        organization_id: str,
        project_id: str,
        target_id: str,
        point_id: str,
    ) -> Dict[str, Any]:
        out = dict(payload)
        dek_id: Optional[str] = None
        for field in sensitive_fields:
            if field in out and out[field] is not None:
                dek_id, token = self.encrypt_text(
                    str(out[field]),
                    organization_id=organization_id,
                    project_id=project_id,
                    target_id=target_id,
                    point_id=point_id,
                )
                out.pop(field, None)
                out[f"{field}_enc"] = token
        if dek_id:
            out["dek_id"] = dek_id
        return out

    def decrypt_payload_fields(
        self,
        payload: Mapping[str, Any],
        sensitive_fields: Sequence[str],
        *,
        organization_id: str,
        project_id: str,
        target_id: str,
        point_id: str,
    ) -> Dict[str, Any]:
        out = dict(payload)
        dek_id = str(out.get("dek_id") or "")
        for field in sensitive_fields:
            enc_key = f"{field}_enc"
            if enc_key in out and out[enc_key] is not None:
                if not dek_id:
                    raise PayloadDecryptionError(f"Encrypted field {enc_key} has no dek_id.")
                out[field] = self.decrypt_text(
                    str(out[enc_key]),
                    dek_id=dek_id,
                    organization_id=organization_id,
                    project_id=project_id,
                    target_id=target_id,
                    point_id=point_id,
                )
                out.pop(enc_key, None)
        return out
