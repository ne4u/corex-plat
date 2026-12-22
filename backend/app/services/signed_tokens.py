"""HMAC-signed, expiring, single-use tokens.

Shared by chat write confirmations and approval-webhook decision links. A
token is ``<b64url(json payload)>.<b64url(hmac)>``; each purpose derives its
own key from ``SECRET_KEY`` so a token minted for one use cannot be replayed
as another. Single use is recorded in the database so every worker sees it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from ..core.config import get_settings

settings = get_settings()


class SignedTokenError(ValueError):
    """``code`` is one of malformed | invalid | rejected | expired | used | unrecorded."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


def _key(purpose: str) -> bytes:
    return hashlib.sha256(f"{purpose}:".encode() + settings.SECRET_KEY.encode("utf-8")).digest()


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def issue(purpose: str, payload: dict[str, Any], ttl_secs: int) -> str:
    body_obj = {**payload, "exp": int(time.time()) + int(ttl_secs), "jti": secrets.token_urlsafe(12)}
    body = b64(json.dumps(body_obj, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = b64(hmac.new(_key(purpose), body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


def mark_used(jti: str, ttl: int) -> bool:
    """True on the first use of ``jti``. Raises ``unrecorded`` when the use
    cannot be written, so a token is refused rather than replayable."""
    from ..core.database import SessionLocal
    from ..models.ai import AiConfirmUse
    from ..models.base import utcnow

    now = utcnow()
    db = SessionLocal()
    try:
        db.query(AiConfirmUse).filter(AiConfirmUse.expires_at < now).delete(synchronize_session=False)
        db.add(AiConfirmUse(jti=jti, expires_at=now + timedelta(seconds=max(ttl, 1))))
        db.commit()
        return True
    except IntegrityError:
        db.rollback()
        return False
    except SQLAlchemyError as exc:
        db.rollback()
        raise SignedTokenError("unrecorded") from exc
    finally:
        db.close()


def was_used(jti: str) -> bool:
    from ..core.database import SessionLocal
    from ..models.ai import AiConfirmUse

    db = SessionLocal()
    try:
        return db.query(AiConfirmUse.jti).filter(AiConfirmUse.jti == jti).first() is not None
    except SQLAlchemyError as exc:
        raise SignedTokenError("unrecorded") from exc
    finally:
        db.close()


def verify(
    purpose: str,
    token: str,
    *,
    check: Callable[[dict[str, Any]], bool] | None = None,
    single_use: bool = True,
) -> dict[str, Any]:
    """Payload of a valid token. ``check`` runs before the use is spent, so a
    token presented by the wrong party is not burned."""
    try:
        body, sig = token.split(".", 1)
        body_bytes = body.encode("ascii")
        sig.encode("ascii")
    except ValueError as exc:  # also covers UnicodeEncodeError
        raise SignedTokenError("malformed") from exc
    expected = b64(hmac.new(_key(purpose), body_bytes, hashlib.sha256).digest())
    if not hmac.compare_digest(expected, sig):
        raise SignedTokenError("invalid")
    try:
        payload = json.loads(unb64(body))
    except (ValueError, json.JSONDecodeError) as exc:
        raise SignedTokenError("malformed") from exc
    if not isinstance(payload, dict):
        raise SignedTokenError("malformed")
    if check is not None and not check(payload):
        raise SignedTokenError("rejected")
    remaining = int(payload.get("exp", 0)) - int(time.time())
    if remaining <= 0:
        raise SignedTokenError("expired")
    if single_use and not mark_used(str(payload.get("jti")), remaining):
        raise SignedTokenError("used")
    return payload
