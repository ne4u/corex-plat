"""Operator-tunable Angie directives (timeouts, retries, buffers, limits).

Every knob is a DB/env setting named ``angie_<directive>``, read through
``services.settings.get_setting`` so it can be changed at runtime without a
code change. Values are strictly validated before they reach the config
text, because settings are free-form strings and a stray ``;`` or ``}``
would otherwise be an injection into angie.conf.

Lookup order for every key: database row, then an environment variable with
the upper-cased key (``ANGIE_PROXY_CONNECT_TIMEOUT``), then the built-in
default. Only the keys defined here get the environment fallback.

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
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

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
    if kind == "nonzero_size":
        return value if _SIZE_RE.match(value) and parse_size(value) else None
    if kind == "workers":
        ok = value == "auto" or (_INT_RE.match(value) and 0 < int(value) <= _MAX_WORKERS)
        return value if ok else None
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
)

# ---- http{} : proxy response buffers -------------------------------------
# Angie validates these three as a group (see proxy_buffer_lines), so they
# are emitted together rather than through render_knobs. An unset busy size
# is derived from the other two instead of using a fixed default.
PROXY_BUFFER_SIZE = Knob("proxy_buffer_size", "16k", "size")
PROXY_BUFFERS = Knob("proxy_buffers", "8 16k", "buffers")
PROXY_BUSY_BUFFERS_SIZE = Knob("proxy_busy_buffers_size", None, "size")
PROXY_BUFFER_KNOBS: tuple[Knob, ...] = (PROXY_BUFFER_SIZE, PROXY_BUFFERS, PROXY_BUSY_BUFFERS_SIZE)

# What a slow visitor has not taken yet goes to disk once the buffers are full,
# by default up to 1 GB for each download. With 16 MB, seven slow downloads
# wrote 69 MB instead of 374, for half the CPU time, and up to that size the
# backend is still done at once. Beyond, it waits for the visitor.
PROXY_MAX_TEMP_FILE_SIZE = Knob("proxy_max_temp_file_size", "16m", "size")

# ---- http{} : downstream (client) limits --------------------------------
HTTP_CLIENT_KNOBS: tuple[Knob, ...] = (
    Knob("client_header_timeout", "10s", "duration"),
    Knob("client_body_timeout", "30s", "duration"),
    # A larger body goes to disk first. With Angie's 16k, a post of 40 KB took
    # 62 instead of 21 microseconds. With 0, Angie never answers.
    Knob("client_body_buffer_size", "128k", "nonzero_size"),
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
    # While one visitor's page is fetched, the others wait for the stored copy.
    # Whether it may be stored is only known afterwards. If not, they were
    # served one after the other: 20 at once waited 4.8 s for a page of 50 ms.
    # Longer spares a slow backend while the cache is still empty.
    Knob("proxy_cache_lock_timeout", "200ms", "duration"),
    Knob("proxy_cache_min_uses", "1", "int"),
)

# ---- access_log buffering (stdout copy; opt-in) --------------------------
ACCESS_LOG_BUFFER = Knob("access_log_buffer", None, "size")
ACCESS_LOG_FLUSH = Knob("access_log_flush", "1s", "duration")

# ---- main{} --------------------------------------------------------------
# After an Apply, the old workers stay until their last connection ends, which
# can take days for WebSockets. Six Applies with open streams left 8 old
# workers behind, and 266 MB. Whatever is still open after this time is closed.
MAIN_KNOBS: tuple[Knob, ...] = (
    Knob("worker_shutdown_timeout", "1h", "duration"),
)

# `auto` is one for each core, and every node counts its own. Angie sees all
# cores of the machine, even if its container may only use some of them: on 2
# CPUs, 11 workers served 20,000 to 55,000 requests/s, and 2 workers 90,000.
WORKER_PROCESSES = Knob("worker_processes", "auto", "workers")
_MAX_WORKERS = 1024  # Angie's own limit

# Every worker reserves about 420 bytes for each connection it could have, so
# 65,535 cost 27 MB for each core. Without ANGIE_MAXCONN, the workers share
# this total, but each has room for at least 16,384 connections.
_TOTAL_CONNECTIONS = 262_144
_WORKER_CONNECTIONS_RANGE = (16_384, 65_535)

# Per-worker fd limit. Unset derives from worker_connections (see
# worker_rlimit_nofile) — rendered by its own helper, not render_knobs.
WORKER_RLIMIT_NOFILE = Knob("worker_rlimit_nofile", None, "int")
# fs.nr_open default — setrlimit(RLIMIT_NOFILE) above it fails even as root.
_NR_OPEN_DEFAULT = 1_048_576

# ---- stream{} ------------------------------------------------------------
STREAM_KNOBS: tuple[Knob, ...] = (
    Knob("proxy_connect_timeout", "5s", "duration"),
    # How long a TCP connection may be silent. Angie's 10 minutes cut idle
    # connections of database pools, whose next query then failed.
    Knob("proxy_timeout", "1h", "duration"),
)


# Opt-in boolean switches and integer settings that are not plain knobs.
FLAG_KEYS: tuple[str, ...] = (
    "angie_quic_bpf", "angie_quic_gso", "angie_quic_retry", "angie_aio_threads")
LISTEN_BACKLOG_KEY = "angie_listen_backlog"

ALL_KNOBS: tuple[Knob, ...] = (
    *HTTP_PROXY_KNOBS,
    *PROXY_BUFFER_KNOBS,
    PROXY_MAX_TEMP_FILE_SIZE,
    *HTTP_CLIENT_KNOBS,
    *STATIC_FILE_KNOBS,
    *HTTP3_KNOBS,
    *CACHE_KNOBS,
    ACCESS_LOG_BUFFER,
    ACCESS_LOG_FLUSH,
    *MAIN_KNOBS,
    WORKER_PROCESSES,
    WORKER_RLIMIT_NOFILE,
    *STREAM_KNOBS,
)
KNOBS_BY_KEY: dict[str, Knob] = {k.key: k for k in ALL_KNOBS}
ENV_KEYS: frozenset[str] = frozenset({*KNOBS_BY_KEY, *FLAG_KEYS, LISTEN_BACKLOG_KEY})

_UNSET = object()


def _stored(db: Session | None, key: str) -> str | None:
    """Raw DB value (may be ""), or None when there is no row."""
    if db is None:
        return None
    try:
        from app.models.models import Setting

        row = db.query(Setting).filter(Setting.key == key).first()
    except Exception:
        return None
    return row.value if row is not None else None


def env_value(key: str) -> str | None:
    """Environment fallback for allowlisted tuning keys ("" is kept)."""
    if key not in ENV_KEYS:
        return None
    return os.environ.get(key.upper())


def _get(db: Session | None, key: str, default: str | None) -> str | None:
    stored = _stored(db, key)
    if stored is not None:
        return stored
    env = env_value(key)
    if env is not None:
        return env
    return default


def deployment_default(key: str) -> str:
    """What a key resolves to with no DB row: env value or built-in default.

    Used by the settings UI so "reset" shows (and restores) the real
    deployment default instead of a hard-coded number.
    """
    env = env_value(key)
    if key == LISTEN_BACKLOG_KEY:
        from app.core.config import get_settings

        return str(get_settings().ANGIE_LISTEN_BACKLOG) if env is None else env
    if key == WORKER_RLIMIT_NOFILE.key and env is None:
        return derived_worker_rlimit_nofile(worker_connections(None))
    if env is not None:
        return env
    if key in FLAG_KEYS:
        return "false"
    knob = KNOBS_BY_KEY.get(key)
    return (knob.default or "") if knob else ""


def _resolve(knob: Knob, raw: str | None) -> str | None:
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


def knob_value(db: Session | None, knob: Knob, override: Any = _UNSET) -> str | None:
    """Resolved, validated value for *knob*, or None when it is omitted.

    *override* simulates a pending write: a string replaces the stored value,
    ``None`` simulates deleting the row (env / built-in default applies).
    """
    if override is _UNSET:
        raw = _get(db, knob.key, knob.default)
    elif override is None:
        env = env_value(knob.key)
        raw = env if env is not None else knob.default
    else:
        raw = override
    return _resolve(knob, raw)


def is_set(db: Session | None, knob: Knob) -> bool:
    """Whether somebody chose a value, in the settings or the environment."""
    return _get(db, knob.key, None) is not None


def worker_processes(db: Session | None) -> str:
    """`worker_processes`: a number, or `auto`."""
    # Left out for an empty value, Angie would start a single worker.
    return knob_value(db, WORKER_PROCESSES) or "auto"


def worker_count(db: Session | None) -> int:
    """How many workers to calculate with. For `auto` it is as many as this
    machine has cores, although another node may have more or fewer."""
    value = worker_processes(db)
    return int(value) if value.isdigit() else os.cpu_count() or 1


def worker_connections(db: Session | None) -> int:
    """`worker_connections`: how many connections one worker can have."""
    from app.core.config import get_settings

    least, most = _WORKER_CONNECTIONS_RANGE
    return get_settings().ANGIE_MAXCONN or max(least, min(most, _TOTAL_CONNECTIONS // worker_count(db)))


def connection_capacity(db: Session | None) -> int:
    """How many connections all workers can have together."""
    return worker_count(db) * worker_connections(db)


def derived_worker_rlimit_nofile(worker_connections: int) -> str:
    """Two fds per connection slot: worker_connections counts client and
    upstream sockets, the rest covers cache/static files and logs."""
    return str(min(2 * max(1, int(worker_connections)), _NR_OPEN_DEFAULT))


def worker_rlimit_nofile(db: Session | None, worker_connections: int) -> str | None:
    """Resolved `worker_rlimit_nofile`, or None when the operator opted out.

    Container fd limits differ per runtime (compose sets 262144; k8s
    inherits the runtime default, often a 1024 soft limit), so the
    directive is always emitted unless explicitly set to "". Workers set
    soft and hard to this value, so it must fit under the container's
    hard limit — above it setrlimit fails (alert, not fatal) and workers
    keep the old soft limit.
    """
    raw = _get(db, WORKER_RLIMIT_NOFILE.key, None)
    if raw is None:
        return derived_worker_rlimit_nofile(worker_connections)
    raw = str(raw).strip()
    if raw == "":
        return None
    cleaned = _valid(WORKER_RLIMIT_NOFILE.kind, raw)
    if cleaned is not None and int(cleaned) <= _NR_OPEN_DEFAULT:
        return cleaned
    logger.warning(
        "Ignoring invalid setting %s=%r (expected 1..%d); deriving from worker_connections",
        WORKER_RLIMIT_NOFILE.key, raw, _NR_OPEN_DEFAULT,
    )
    return derived_worker_rlimit_nofile(worker_connections)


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


# ---- proxy buffer group --------------------------------------------------
# Angie (nginx) rejects the whole config unless, with
#   size = max(proxy_buffer_size, one proxy_buffers buffer):
#   * proxy_buffers has at least 2 buffers
#   * size <= proxy_busy_buffers_size <= (count - 1) * buffer
# An unset busy size defaults to 2 * size inside Angie, which can itself
# violate the upper bound, so it is derived here instead.

# Angie's built-in values when a directive is omitted (one 4k page on the
# Linux targets the dataplane image is built for).
_ANGIE_BUFFER_SIZE_DEFAULT = 4096
_ANGIE_BUFFERS_DEFAULT = (8, 4096)


class BufferGroupError(ValueError):
    """The effective proxy buffer settings would fail Angie validation."""


def parse_size(value: str) -> int | None:
    m = re.fullmatch(r"(\d+)([kKmM]?)", value.strip())
    if not m:
        return None
    mult = {"": 1, "k": 1024, "m": 1024 * 1024}[m.group(2).lower()]
    return int(m.group(1)) * mult


def format_size(n: int) -> str:
    if n % (1024 * 1024) == 0:
        return f"{n // (1024 * 1024)}m"
    if n % 1024 == 0:
        return f"{n // 1024}k"
    return str(n)


def _parse_buffers(value: str) -> tuple[int, int] | None:
    parts = value.split()
    if len(parts) != 2 or not parts[0].isdigit():
        return None
    size = parse_size(parts[1])
    return (int(parts[0]), size) if size is not None else None


def check_buffer_group(buffer_size: str | None, buffers: str | None, busy: str | None) -> str | None:
    """Return a derived busy size when *busy* is None, validating the group.

    Raises BufferGroupError with an operator-facing message when invalid.
    Returns the busy value to emit (the explicit one, or the derived one).
    Values that can't be parsed (e.g. a raw option using a variable) skip
    validation and derivation and return *busy* unchanged.
    """
    bs = _ANGIE_BUFFER_SIZE_DEFAULT if buffer_size is None else parse_size(buffer_size)
    bufs = _ANGIE_BUFFERS_DEFAULT if buffers is None else _parse_buffers(buffers)
    if bs is None or bufs is None:
        return busy
    count, one = bufs
    if count < 2:
        raise BufferGroupError(f"proxy_buffers needs at least 2 buffers (got {buffers!r}).")
    size = max(bs, one)
    upper = (count - 1) * one
    if busy is None:
        if upper < size:
            raise BufferGroupError(
                f"proxy_buffers {buffers or '8 4k'} is too small for proxy_buffer_size "
                f"{buffer_size or '4k'}: (count - 1) x buffer size ({format_size(upper)}) must be "
                f"at least {format_size(size)}. Add buffers or raise their size."
            )
        return format_size(min(2 * size, upper))
    busy_n = parse_size(busy)
    if busy_n is None:
        return busy
    if busy_n < size:
        raise BufferGroupError(
            f"proxy_busy_buffers_size {busy} must be at least {format_size(size)} "
            "(the larger of proxy_buffer_size and one proxy_buffers buffer)."
        )
    if busy_n > upper:
        raise BufferGroupError(
            f"proxy_busy_buffers_size {busy} must be at most {format_size(upper)} "
            "(all proxy_buffers minus one buffer)."
        )
    return busy


def proxy_buffer_lines(
    db: Session | None,
    raw: dict[str, str] | None = None,
    overrides: dict[str, str | None] | None = None,
) -> list[str]:
    """Validated proxy buffer directives for http{} scope.

    *raw* holds values the operator already sets via raw global options;
    those directives are not re-emitted but still count toward validation.
    *overrides* simulates pending setting writes (see knob_value).
    """
    raw = raw or {}
    overrides = overrides or {}

    def value(knob: Knob) -> str | None:
        if knob.directive in raw:
            return raw[knob.directive]
        if knob.key in overrides:
            return knob_value(db, knob, overrides[knob.key])
        return knob_value(db, knob)

    bs, bufs, busy = (value(k) for k in PROXY_BUFFER_KNOBS)
    busy = check_buffer_group(bs, bufs, busy)
    out: list[str] = []
    for knob, val in zip(PROXY_BUFFER_KNOBS, (bs, bufs, busy)):
        if knob.directive not in raw and val is not None:
            out.append(f"{knob.directive}  {val};")
    return out


def proxy_temp_file_lines(db: Session | None, raw: dict[str, str] | None = None) -> list[str]:
    """`proxy_max_temp_file_size`, unless a raw option sets it."""
    raw = raw or {}
    limit = knob_value(db, PROXY_MAX_TEMP_FILE_SIZE)
    if limit is None or PROXY_MAX_TEMP_FILE_SIZE.directive in raw:
        return []
    if parse_size(limit):
        # Angie refuses a limit smaller than one buffer.
        one = parse_size(raw.get("proxy_buffer_size") or knob_value(db, PROXY_BUFFER_SIZE) or "")
        many = _parse_buffers(raw.get("proxy_buffers") or knob_value(db, PROXY_BUFFERS) or "")
        limit = max([limit, *(format_size(n) for n in (one, many and many[1]) if n)], key=parse_size)
    return [f"{PROXY_MAX_TEMP_FILE_SIZE.directive}  {limit};"]


def duration_ms(value: str | None) -> int:
    """Milliseconds of a time such as `60s`, `1h` or `60` (seconds)."""
    m = re.fullmatch(r"(\d+)(ms|s|m|h|d)?", (value or "").strip())
    unit = {"ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}
    return int(m[1]) * unit[m[2] or "s"] if m else 0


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


def validate_setting_value(key: str, value: str) -> str | None:
    """Error message for a value the generator would reject, else None."""
    value = value.strip()
    if value == "":
        return None
    if key in FLAG_KEYS:
        return None if value.lower() in _TRUE | _FALSE else f"{key} must be true or false."
    if key == LISTEN_BACKLOG_KEY:
        if value.isdigit() and int(value) <= 1_048_576:
            return None
        return f"{key} must be a whole number from 0 to 1048576."
    if key == WORKER_RLIMIT_NOFILE.key:
        if value.isdigit() and 0 < int(value) <= _NR_OPEN_DEFAULT:
            return None
        return f"{key} must be a whole number from 1 to {_NR_OPEN_DEFAULT}."
    if key == WORKER_PROCESSES.key and _valid(WORKER_PROCESSES.kind, value) is None:
        return f"{key} must be auto or a whole number from 1 to {_MAX_WORKERS}."
    knob = KNOBS_BY_KEY.get(key)
    if knob is None:
        return f"{key} is not an Angie tuning setting."
    if knob.kind == "nonzero_size" and _valid(knob.kind, value) is None:
        return f"{key} must be a size larger than 0, such as {knob.default}."
    return None if _valid(knob.kind, value) is not None else f"{key}: invalid {knob.kind} value {value!r}."


def validate_pending(db: Session, overrides: dict[str, str | None]) -> str | None:
    """Error message if applying *overrides* (key -> value, None = delete the
    row) would produce settings the generator rejects, else None."""
    for key, value in overrides.items():
        if key not in ENV_KEYS:
            return f"{key} is not an Angie tuning setting."
        if value is not None:
            err = validate_setting_value(key, value)
            if err:
                return err
    if any(k.key in overrides for k in PROXY_BUFFER_KNOBS):
        from app.services.angie import raw_global_directives

        try:
            proxy_buffer_lines(db, raw_global_directives(db), overrides)
        except BufferGroupError as exc:
            return str(exc)
    return None


def tuning_state(db: Session) -> dict[str, dict[str, str | None]]:
    """Stored overrides (None = no row) and deployment defaults per key."""
    keys = sorted(ENV_KEYS)
    return {
        "stored": {k: _stored(db, k) for k in keys},
        "defaults": {k: deployment_default(k) for k in keys},
    }
