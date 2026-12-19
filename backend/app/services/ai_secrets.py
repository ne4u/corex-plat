"""Fernet helpers for bring-your-own-key AI provider API keys."""

from __future__ import annotations

import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken

from ..core.config import get_settings

ENC_PREFIX = "enc:"

_fernet: Fernet | None = None
settings = get_settings()


def _get_fernet() -> Fernet:
    global _fernet
    if _fernet is not None:
        return _fernet
    key = os.environ.get("AI_SECRETS_KEY") or settings.AI_SECRETS_KEY or settings.SECRET_KEY
    if not key:
        raise RuntimeError("No secret key material available for AI secrets. Set SECRET_KEY or AI_SECRETS_KEY.")
    derived = hashlib.pbkdf2_hmac("sha256", key.encode("utf-8"), b"corex-ai-secrets", 100_000, dklen=32)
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
        raise ValueError("AI secret is not encrypted")
    try:
        return _get_fernet().decrypt(stored[len(ENC_PREFIX) :].encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("AI secret decryption failed") from exc


def key_last4(plaintext: str) -> str:
    return plaintext[-4:] if len(plaintext) >= 8 else ""
