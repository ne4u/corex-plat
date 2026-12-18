"""Fernet helpers for CrowdSec LAPI / CTI API keys."""

from __future__ import annotations

import base64
import hashlib
import os
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from ..core.config import get_settings

ENC_PREFIX = "enc:"
SECRET_MASK = "********"

_fernet: Fernet | None = None
settings = get_settings()


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is not None:
        return _fernet
    key = os.environ.get("CROWDSEC_SECRETS_KEY") or settings.SECRET_KEY
    if not key:
        raise RuntimeError(
            "No secret key material available for CrowdSec secrets. "
            "Set SECRET_KEY or CROWDSEC_SECRETS_KEY."
        )
    derived = hashlib.pbkdf2_hmac(
        "sha256", key.encode("utf-8"), b"corex-crowdsec-secrets", 100_000, dklen=32
    )
    _fernet = Fernet(base64.urlsafe_b64encode(derived))
    return _fernet


def encrypt_secret(plaintext: str) -> str:
    return _get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("CrowdSec secret decryption failed") from exc


def is_encrypted(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(ENC_PREFIX)


def store_secret(plaintext: str) -> str:
    """Return ``enc:<fernet>`` for persistence."""
    return ENC_PREFIX + encrypt_secret(plaintext)


def load_secret(stored: str | None) -> str | None:
    """Decrypt a stored secret; return None if empty/missing."""
    if not stored:
        return None
    if is_encrypted(stored):
        return decrypt_secret(stored[len(ENC_PREFIX) :])
    # Legacy / plaintext (should not happen after first save).
    return stored
