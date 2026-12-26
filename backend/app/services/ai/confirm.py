"""Signed, single-use confirmation tokens for chat-initiated write tool calls.

The model can propose a mutating tool call, but it only runs after the user
approves it in the UI. The token binds the user, tool name, exact arguments,
tool-call id, and expiry, so the browser cannot alter what is executed.
"""

from __future__ import annotations

from typing import Any

from ...core.config import get_settings
from .. import signed_tokens
from ..signed_tokens import b64 as _b64  # noqa: F401  (kept for callers/tests)
from ..signed_tokens import unb64 as _unb64  # noqa: F401

settings = get_settings()

PURPOSE = "corex-ai-chat-confirm"

_MESSAGES = {
    "malformed": "Malformed confirmation token",
    "invalid": "Invalid confirmation token",
    "rejected": "Confirmation token belongs to a different user",
    "expired": "Confirmation token expired",
    "used": "This approval was already used, so the action may have run. Check the current state before you ask for it again.",
    "unrecorded": "Could not record the confirmation; please try again",
}


class ConfirmError(ValueError):
    pass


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
    }
    return signed_tokens.issue(PURPOSE, payload, settings.AI_CHAT_CONFIRM_TTL_SECONDS)


def verify(token: str, *, user_id: int | None, username: str) -> dict[str, Any]:
    try:
        return signed_tokens.verify(
            PURPOSE,
            token,
            check=lambda p: p.get("sub") == username and p.get("uid") == user_id,
        )
    except signed_tokens.SignedTokenError as exc:
        raise ConfirmError(_MESSAGES.get(exc.code, "Invalid confirmation token")) from exc
