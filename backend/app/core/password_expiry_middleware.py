"""Middleware that blocks API access when a user's password has expired.

The JWT issued at login carries a ``pwd_exp`` boolean claim computed from the
configured rotation policy. This middleware decodes the Bearer token (no DB
hit) and, when ``pwd_exp`` is true, rejects all requests except a whitelist of
auth/session/password endpoints needed to perform the forced password change.

This is a defense-in-depth backstop: the frontend also shows a blocking modal.
If the claim is absent (tokens issued before this feature shipped) the
request is allowed through — the next token refresh will add the claim.
"""

import re

from .middleware import access_token_payload
from .orjson_response import OrjsonResponse

# Endpoints always allowed even when the password is expired. Matched against
# the path with the /api/v1 prefix stripped. Patterns are regexes anchored to
# the full path.
_WHITELIST_PATTERNS: list[re.Pattern] = [
    re.compile(r"^/auth/token$"),
    re.compile(r"^/auth/change-password$"),
    re.compile(r"^/auth/logout$"),
    re.compile(r"^/auth/refresh$"),
    re.compile(r"^/auth/session$"),
    re.compile(r"^/auth/me$"),
    re.compile(r"^/auth/preferences$"),
    re.compile(r"^/auth/totp/"),
    re.compile(r"^/health$"),
    re.compile(r"^/system/health$"),
]

_API_PREFIX = "/api/v1"


def _is_whitelisted(path: str) -> bool:
    if path.startswith(_API_PREFIX):
        path = path[len(_API_PREFIX) :]
    return any(p.search(path) for p in _WHITELIST_PATTERNS)


class PasswordExpiryMiddleware:
    """Return 403 ``password_change_required`` for non-auth endpoints when the
    JWT ``pwd_exp`` claim is true.

    Plain ASGI (not BaseHTTPMiddleware) to avoid an extra task per request.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or ""
        if not path.startswith(_API_PREFIX) or _is_whitelisted(path):
            await self.app(scope, receive, send)
            return

        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers") or []
        }
        auth = headers.get("authorization")
        if not auth or not auth.lower().startswith("bearer "):
            await self.app(scope, receive, send)
            return

        token = auth.split(" ", 1)[1]
        payload = decode_access_token(token)
        if not payload or payload.get("pwd_exp") is not True:
            await self.app(scope, receive, send)
            return

        response = OrjsonResponse(
            status_code=403,
            content={"detail": "password_change_required"},
        )
        await response(scope, receive, send)
