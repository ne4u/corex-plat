"""Validation/parsing helpers for Angie upstream sticky affinity options."""

from __future__ import annotations

import re
from typing import Any

STICKY_MODES = {"cookie", "route", "learn"}

# These token shapes deliberately exclude whitespace, quotes, semicolons, and
# braces: accepted values can therefore never terminate or escape the sticky
# directive they are interpolated into.
_LEARN_VAR_RE = re.compile(r"\$[A-Za-z0-9_]+")
_ROUTE_TOKEN_RE = re.compile(r"(?:\$[A-Za-z0-9_]+|[A-Za-z0-9_.-]+)")
_SECRET_RE = re.compile(r"[A-Za-z0-9$_.-]+")
_COOKIE_VALUE_RE = re.compile(r"[A-Za-z0-9$_.:/=-]+")
_TIME_RE = re.compile(r"\d+(?:ms|s|m|h|d|w|M|y)?")
_SIZE_RE = re.compile(r"\d+[kKmMgG]")
_SAMESITE = {"lax", "strict", "none"}


def sticky_mode(options: dict[str, Any] | None) -> str | None:
    mode = str((options or {}).get("sticky_mode") or "cookie").strip().lower()
    return mode if mode in STICKY_MODES else None


def token_list(value: Any) -> list[str]:
    """Parse a list or comma/whitespace-separated string of config tokens."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        raw = [str(item) for item in value]
    else:
        raw = re.split(r"[,\s]+", str(value))
    return [item.strip() for item in raw if item.strip()]


def _opt_string(options: dict[str, Any], key: str) -> str:
    value = options.get(key)
    if value is None:
        return ""
    return str(value).strip()


def valid_route_token(token: str) -> bool:
    return bool(_ROUTE_TOKEN_RE.fullmatch(token))


def valid_learn_variable(token: str) -> bool:
    return bool(_LEARN_VAR_RE.fullmatch(token))


def _valid_cookie_value(value: str) -> bool:
    return bool(_COOKIE_VALUE_RE.fullmatch(value))


def validate_sticky_affinity(
    *,
    enabled: bool,
    protocol: str | None,
    cookie_name: str | None,
    options: dict[str, Any] | None,
) -> None:
    """Validate backend affinity options or raise ValueError.

    The UI stores these controls in the existing backend ``options`` JSON object
    so no database migration is required. Validation lives service-side because
    ``options`` is deliberately a flexible JSON escape hatch in the schema.
    """
    if not enabled:
        return

    opts = options or {}
    if (protocol or "http") == "tcp":
        raise ValueError("sticky_sessions is only supported for HTTP-based protocols")

    mode = sticky_mode(opts)
    if mode is None:
        raise ValueError("options.sticky_mode must be one of: cookie, route, learn")

    secret = _opt_string(opts, "sticky_secret")
    if secret:
        if mode == "learn":
            raise ValueError("options.sticky_secret is only supported for cookie and route affinity modes")
        if not _SECRET_RE.fullmatch(secret):
            raise ValueError("options.sticky_secret contains unsupported characters")

    if mode == "cookie":
        if not cookie_name:
            raise ValueError("cookie_name is required when sticky_sessions uses cookie mode")
        for key, label in (
            ("sticky_cookie_path", "cookie path"),
            ("sticky_cookie_domain", "cookie domain"),
        ):
            value = _opt_string(opts, key)
            if value and not _valid_cookie_value(value):
                raise ValueError(f"options.{key} contains unsupported characters")
        samesite = _opt_string(opts, "sticky_cookie_samesite").lower()
        if samesite and samesite not in _SAMESITE:
            raise ValueError("options.sticky_cookie_samesite must be one of: lax, strict, none")
        max_age = opts.get("sticky_cookie_max_age")
        if max_age not in (None, ""):
            try:
                if int(max_age) < 0:
                    raise ValueError
            except (TypeError, ValueError):
                raise ValueError("options.sticky_cookie_max_age must be a non-negative integer") from None

    elif mode == "route":
        sources = token_list(opts.get("sticky_route_sources"))
        if not sources:
            raise ValueError("options.sticky_route_sources is required for route affinity mode")
        if any(not valid_route_token(token) for token in sources):
            raise ValueError("options.sticky_route_sources contains an invalid route token")

    elif mode == "learn":
        create = token_list(opts.get("sticky_learn_create"))
        lookup = token_list(opts.get("sticky_learn_lookup"))
        if not create:
            raise ValueError("options.sticky_learn_create is required for learn affinity mode")
        if not lookup:
            raise ValueError("options.sticky_learn_lookup is required for learn affinity mode")
        if any(not valid_learn_variable(token) for token in create):
            raise ValueError("options.sticky_learn_create entries must be Angie variable names such as $upstream_cookie_session")
        if any(not valid_learn_variable(token) for token in lookup):
            raise ValueError("options.sticky_learn_lookup entries must be Angie variable names such as $cookie_session")

        timeout = _opt_string(opts, "sticky_learn_timeout")
        if timeout and not _TIME_RE.fullmatch(timeout):
            raise ValueError("options.sticky_learn_timeout must be an Angie time value such as 300s, 30m, or 1h")
        zone_size = _opt_string(opts, "sticky_learn_zone_size")
        if zone_size and not _SIZE_RE.fullmatch(zone_size):
            raise ValueError("options.sticky_learn_zone_size must be a memory size such as 512k, 1m, or 10m")
