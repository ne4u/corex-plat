"""Operator-tunable Angie directives (timeouts, retries, buffers, limits).

Every knob is a DB/env setting named ``angie_<directive>``, read through
``services.settings.get_setting`` so it can be changed at runtime without a
code change. Values are strictly validated before they reach the config
text, because settings are free-form strings and a stray ``;`` or ``}``
would otherwise be an injection into angie.conf.

Semantics shared by every knob:

* setting unset            -> the default below is emitted (``None`` default
                              means "emit nothing", i.e. Angie's own default)
* setting set to ""        -> directive omitted (operator opt-out)
* setting set but invalid  -> warning logged, default used

The generator in ``angie.py`` decides *where* each group is emitted
(main / http / stream / listener); this module only decides *what*.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

_DURATION_RE = re.compile(r"^\d+(ms|s|m|h|d)?$")
_SIZE_RE = re.compile(r"^\d+[kKmM]?$")
_INT_RE = re.compile(r"^\d+$")
_BUFFERS_RE = re.compile(r"^\d+ \d+[kKmM]?$")
_OPEN_FILE_CACHE_RE = re.compile(r"^(?:off|max=\d+(?: inactive=\d+(?:ms|s|m|h|d)?)?)$")
_CERT_CACHE_RE = re.compile(
    r"^max=\d+(?: inactive=\d+(?:ms|s|m|h|d)?)?(?: valid=\d+(?:ms|s|m|h|d)?)?$"
)

# `proxy_next_upstream` condition tokens Angie/nginx accept for HTTP.
_NEXT_UPSTREAM_TOKENS = frozenset({
    "error", "timeout", "invalid_header",
    "http_500", "http_502", "http_503", "http_504",
    "http_403", "http_404", "http_429",
    "non_idempotent", "off",
})

_TRUE = {"on", "true", "1", "yes"}
_FALSE = {"off", "false", "0", "no"}


def _norm_ws(value: str) -> str:
    return " ".join(value.split())


def _valid(kind: str, value: str) -> str | None:
    """Return the normalised value if valid for *kind*, else None."""
    value = _norm_ws(value)
    if kind == "duration":
        return value if _DURATION_RE.match(value) else None
    if kind == "size":
        return value if _SIZE_RE.match(value) else None
    if kind == "int":
        return value if _INT_RE.match(value) and int(value) > 0 else None
    if kind == "buffers":
        return value if _BUFFERS_RE.match(value) else None
    if kind == "bool":
        low = value.lower()
        if low in _TRUE:
            return "on"
        if low in _FALSE:
            return "off"
        return None
    if kind == "next_upstream":
        tokens = value.split()
        if tokens and all(t in _NEXT_UPSTREAM_TOKENS for t in tokens):
            if "off" in tokens and len(tokens) > 1:
                return None
            return " ".join(tokens)
        return None
    if kind == "open_file_cache":
        return value if _OPEN_FILE_CACHE_RE.match(value) else None
    if kind == "cert_cache":
        return value if _CERT_CACHE_RE.match(value) else None
    raise ValueError(f"unknown knob kind {kind!r}")


@dataclass(frozen=True)
class Knob:
    directive: str
    default: str | None
    kind: str

    @property
    def key(self) -> str:
        return f"angie_{self.directive}"


# ---- http{} : upstream (proxy) behaviour --------------------------------
# Applied at http scope so every proxy location (primary, WebP fallback,
# named backend-rule locations) inherits them. MCP gateway locations set
# their own proxy_read_timeout/proxy_send_timeout and keep overriding.
HTTP_PROXY_KNOBS: tuple[Knob, ...] = (
    Knob("proxy_connect_timeout", "5s", "duration"),
    Knob("proxy_read_timeout", "60s", "duration"),
    Knob("proxy_send_timeout", "60s", "duration"),
    # Retry another server on 5xx from the upstream. nginx never retries a
    # non-idempotent request that was already sent unless `non_idempotent`
    # is listed, which stays opt-in.
    Knob("proxy_next_upstream", "error timeout http_502 http_503 http_504", "next_upstream"),
    Knob("proxy_next_upstream_timeout", None, "duration"),
    Knob("proxy_buffer_size", "16k", "size"),
    Knob("proxy_buffers", "8 16k", "buffers"),
    Knob("proxy_busy_buffers_size", "32k", "size"),
)

# ---- http{} : downstream (client) limits --------------------------------
HTTP_CLIENT_KNOBS: tuple[Knob, ...] = (
    Knob("client_header_timeout", "10s", "duration"),
    Knob("client_body_timeout", "30s", "duration"),
    Knob("send_timeout", "60s", "duration"),
    Knob("large_client_header_buffers", "4 16k", "buffers"),
    Knob("reset_timedout_connection", "on", "bool"),
    Knob("keepalive_requests", "1000", "int"),
    # Opt-in: needs an Angie build with ngx_http_ssl_module cert caching.
    Knob("ssl_certificate_cache", None, "cert_cache"),
)

# ---- http{} : static file descriptor cache -------------------------------
# Only affects files Angie serves itself (error pages, the ACME HTTP-01
# webroot, UI assets). Negative lookups are not cached (open_file_cache_errors
# stays off), so a freshly written challenge file is visible immediately.
STATIC_FILE_KNOBS: tuple[Knob, ...] = (
    Knob("open_file_cache", "max=1000 inactive=20s", "open_file_cache"),
    Knob("open_file_cache_valid", "30s", "duration"),
    Knob("open_file_cache_min_uses", "2", "int"),
)

# ---- http{} : HTTP/3 stream tuning (unset = Angie default) --------------
HTTP3_KNOBS: tuple[Knob, ...] = (
    Knob("http3_max_concurrent_streams", None, "int"),
    Knob("http3_stream_buffer_size", None, "size"),
)

# ---- http{} : proxy cache extras (only emitted inside cache locations) ---
CACHE_KNOBS: tuple[Knob, ...] = (
    Knob("proxy_cache_revalidate", "on", "bool"),
    Knob("proxy_cache_lock_timeout", "5s", "duration"),
    Knob("proxy_cache_min_uses", "1", "int"),
)

# ---- access_log buffering (stdout copy; opt-in) --------------------------
ACCESS_LOG_BUFFER = Knob("access_log_buffer", None, "size")
ACCESS_LOG_FLUSH = Knob("access_log_flush", "1s", "duration")

# ---- main{} --------------------------------------------------------------
# worker_shutdown_timeout is unset by default (old workers drain forever);
# set it to bound how long long-lived connections keep a retired worker alive.
MAIN_KNOBS: tuple[Knob, ...] = (
    Knob("worker_shutdown_timeout", None, "duration"),
)

# ---- stream{} ------------------------------------------------------------
STREAM_KNOBS: tuple[Knob, ...] = (
    Knob("proxy_connect_timeout", "5s", "duration"),
)


def _get(db: Session | None, key: str, default: str | None) -> str | None:
    if db is None:
        return default
    try:
        from app.services.settings import get_setting

        return get_setting(db, key, default)
    except Exception:
        return default


def knob_value(db: Session | None, knob: Knob) -> str | None:
    """Resolved, validated value for *knob*, or None when it is omitted."""
    raw = _get(db, knob.key, knob.default)
    if raw is None:
        return None
    raw = str(raw).strip()
    if raw == "":
        return None
    cleaned = _valid(knob.kind, raw)
    if cleaned is not None:
        return cleaned
    logger.warning(
        "Ignoring invalid setting %s=%r (expected %s); using default %r",
        knob.key, raw, knob.kind, knob.default,
    )
    if knob.default is None:
        return None
    return _valid(knob.kind, knob.default)


def render_knobs(
    db: Session | None,
    knobs: Iterable[Knob],
    *,
    skip: Iterable[str] = (),
) -> list[str]:
    """``directive  value;`` lines, omitting any directive listed in *skip*
    (used so an operator's raw ``haproxy_global_options`` entry for the same
    directive doesn't produce a duplicate-directive config error)."""
    skipped = set(skip)
    out: list[str] = []
    for knob in knobs:
        if knob.directive in skipped:
            continue
        value = knob_value(db, knob)
        if value is not None:
            out.append(f"{knob.directive}  {value};")
    return out


def setting_flag(db: Session | None, key: str, default: bool = False) -> bool:
    """Boolean feature switch (``angie_*`` opt-in directives)."""
    raw = _get(db, key, "true" if default else "false")
    return str(raw if raw is not None else "").strip().lower() in _TRUE


def setting_int(db: Session | None, key: str, default: int, *, lo: int, hi: int) -> int:
    """Bounded integer setting; out-of-range / garbage falls back to default."""
    raw = _get(db, key, str(default))
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    if val < lo or val > hi:
        return default
    return val
