"""Signed, single-use confirmation tokens for chat-initiated write tool calls.

The model can propose a mutating tool call, but it only runs after the user
approves it in the UI. The token binds the user, tool name, exact arguments,
tool-call id, and expiry, so the browser cannot alter what is executed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from datetime import timedelta
from typing import Any

from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from ...core.config import get_settings

settings = get_settings()


class ConfirmError(ValueError):
    pass


def _key() -> bytes:
    return hashlib.sha256(b"corex-ai-chat-confirm:" + settings.SECRET_KEY.encode("utf-8")).digest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def issue(
    *,
    user_id: int | None,
    username: str,
    tool: str,
    arguments: dict[str, Any],
    call_id: str,
    function_name: str,
) -> str:
    """``tool`` is the coreX tool to run; ``function_name`` is the name the model called."""
    payload = {
        "uid": user_id,
        "sub": username,
        "tool": tool,
        "args": arguments,
        "cid": call_id,
        "fn": function_name,
        "exp": int(time.time()) + settings.AI_CHAT_CONFIRM_TTL_SECONDS,
        "jti": secrets.token_urlsafe(12),
    }
    body = _b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = _b64(hmac.new(_key(), body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


def _mark_used(jti: str, ttl: int) -> bool:
    """Return True if this is the first use of ``jti``.

    Recorded in the database so every worker sees it; if the write cannot be
    made the confirmation is refused rather than risk a replay.
    """
    from ...core.database import SessionLocal
    from ...models.ai import AiConfirmUse
    from ...models.base import utcnow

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
        raise ConfirmError("Could not record the confirmation; please try again") from exc
    finally:
        db.close()


def verify(token: str, *, user_id: int | None, username: str) -> dict[str, Any]:
    try:
        body, sig = token.split(".", 1)
        body_bytes = body.encode("ascii")
        sig.encode("ascii")
    except ValueError as exc:  # also covers UnicodeEncodeError
        raise ConfirmError("Malformed confirmation token") from exc
    expected = _b64(hmac.new(_key(), body_bytes, hashlib.sha256).digest())
    if not hmac.compare_digest(expected, sig):
        raise ConfirmError("Invalid confirmation token")
    try:
        payload = json.loads(_unb64(body))
    except (ValueError, json.JSONDecodeError) as exc:
        raise ConfirmError("Malformed confirmation token") from exc
    if payload.get("sub") != username or payload.get("uid") != user_id:
        raise ConfirmError("Confirmation token belongs to a different user")
    remaining = int(payload.get("exp", 0)) - int(time.time())
    if remaining <= 0:
        raise ConfirmError("Confirmation token expired")
    if not _mark_used(str(payload.get("jti")), remaining):
        raise ConfirmError("Confirmation token already used")
    return payload
