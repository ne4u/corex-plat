"""Fernet helpers for DNS provider account credentials."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from ..core.config import get_settings

ENC_PREFIX = "enc:"

_fernet: Fernet | None = None
settings = get_settings()


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is not None:
        return _fernet
    key = os.environ.get("DNS_SECRETS_KEY") or getattr(settings, "DNS_SECRETS_KEY", None) or settings.SECRET_KEY
    if not key:
        raise RuntimeError("No secret key material available for DNS secrets. Set SECRET_KEY or DNS_SECRETS_KEY.")
    derived = hashlib.pbkdf2_hmac("sha256", key.encode("utf-8"), b"corex-dns-secrets", 100_000, dklen=32)
    _fernet = Fernet(base64.urlsafe_b64encode(derived))
    return _fernet


def store_secret(plaintext: str) -> str:
    """Return ``enc:<fernet>`` for persistence."""
    return ENC_PREFIX + _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def load_secret(stored: str | None) -> str | None:
    """Decrypt a stored secret; return None if empty/missing."""
    if not stored:
        return None
    if not stored.startswith(ENC_PREFIX):
        raise ValueError("DNS secret is not encrypted")
    try:
        return _get_fernet().decrypt(stored[len(ENC_PREFIX) :].encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("DNS secret decryption failed") from exc


def encrypt_credentials(credentials: dict[str, Any] | None) -> str | None:
    if not credentials:
        return None
    cleaned = {str(k): str(v) for k, v in credentials.items() if v is not None and str(v) != ""}
    if not cleaned:
        return None
    return store_secret(json.dumps(cleaned, sort_keys=True, separators=(",", ":")))


def decrypt_credentials(stored: str | None) -> dict[str, str]:
    raw = load_secret(stored)
    if not raw:
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("DNS credentials payload is not an object")
    return {str(k): str(v) for k, v in data.items() if v is not None and str(v) != ""}
