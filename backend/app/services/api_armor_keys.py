"""API key hashing and display masking.

Keys are stored and shipped to the policy agent as SHA-256 hex digests.
The agent hashes the presented header and compares digests. Callers only
ever show ``mask_api_key`` prefixes.
"""

from __future__ import annotations

import hashlib
import re

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_JWT_ENV_RE = re.compile(r"^API_ARMOR_JWT_[A-Z0-9_]+$")
JWT_SECRET_ENV_PREFIX = "API_ARMOR_JWT_"


def hash_api_key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def is_key_hash(value: str) -> bool:
    return bool(value) and bool(_HASH_RE.match(value))


def mask_api_key(value: str) -> str:
    # Eight-character keys are fully exposed by a 4+4 split. Hide anything
    # shorter than 16 characters.
    if not value or is_key_hash(value) or len(value) < 16:
        return "****"
    return f"{value[:4]}…{value[-4:]}"


def stored_key_hash(value: str) -> str:
    """Return the digest, hashing plaintext and leaving an existing digest alone."""
    if is_key_hash(value):
        return value
    return hash_api_key(value)


def jwt_secret_env_ok(name: str | None) -> bool:
    if not name:
        return False
    return bool(_JWT_ENV_RE.match(name))
