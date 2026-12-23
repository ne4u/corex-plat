"""Valkey (Redis-compatible) client for caching, rate limiting, task queue, and token revocation.

Replaces the former memcache.py module. Valkey provides:
- Native list types (LPUSH/BRPOP) for the task queue instead of CAS-retry on a JSON blob.
- Atomic INCR for rate limiting.
- TTL-based key expiry for caching and token revocation.
- Optional persistence (AOF/RDB) so the token denylist survives restarts.
"""

import hashlib
import json
import logging
import time
from collections.abc import Callable
from functools import wraps
from typing import Any

from sqlalchemy.orm import Session

from .config import get_settings, valkey_connection_params

logger = logging.getLogger(__name__)

_settings = get_settings()

# Lazy-init: the client is created on first use so that startup doesn't fail
# when Valkey isn't reachable yet (e.g. compose cold start). Every public
# function degrades gracefully (returns None / True / passes through) if the
# client can't connect.
_client = None
_client_topology: tuple | None = None
_topology_cache: tuple[float, tuple] | None = None
# Effective topology is re-resolved at most this often. The TTL keeps
# runtime HA-setting changes propagating to every worker without putting
# a settings query on each cache operation.
_TOPOLOGY_CACHE_TTL = 5.0


def _parse_sentinel_hosts(raw: str) -> list[tuple[str, int]]:
    hosts = []
    for chunk in str(raw or "").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if ":" in chunk:
            host, port = chunk.rsplit(":", 1)
            try:
                hosts.append((host, int(port)))
                continue
            except ValueError:
                pass
        hosts.append((chunk, 26379))
    return hosts


def _effective_sentinel_topology(refresh: bool = False) -> tuple[bool, tuple, str]:
    """Resolve ``(enabled, hosts, service)`` exactly like the agent bundle.

    The HA settings endpoint persists Sentinel topology in the database and
    generated policy-agent bundles follow those database values through
    ``get_ha_config``. The backend client must resolve the same effective
    topology — otherwise an operator applying a database-only Sentinel
    change points agents at one primary while backend CAPTCHA reads keep
    following the environment-only topology.
    """
    global _topology_cache
    now = time.monotonic()
    if not refresh and _topology_cache is not None and now - _topology_cache[0] < _TOPOLOGY_CACHE_TTL:
        return _topology_cache[1]

    enabled = bool(getattr(_settings, "VALKEY_SENTINEL_ENABLED", False))
    hosts_raw = getattr(_settings, "VALKEY_SENTINEL_HOSTS", "") or ""
    service = getattr(_settings, "VALKEY_SENTINEL_SERVICE", "mymaster")
    try:
        from ..models.auth import Setting
        from .database import SessionLocal

        with SessionLocal() as db:
            rows = (
                db.query(Setting)
                .filter(
                    Setting.key.in_(
                        [
                            "valkey_sentinel_enabled",
                            "valkey_sentinel_hosts",
                            "valkey_sentinel_service",
                        ]
                    )
                )
                .all()
            )
            values = {row.key: row.value for row in rows if row.value is not None}
        if "valkey_sentinel_enabled" in values:
            enabled = str(values["valkey_sentinel_enabled"]).lower() in ("true", "1", "yes")
        if "valkey_sentinel_hosts" in values:
            hosts_raw = values["valkey_sentinel_hosts"]
        if "valkey_sentinel_service" in values:
            service = values["valkey_sentinel_service"]
    except Exception:
        # Before migrations (startup leader election) or without a database
        # the environment topology is the only available source.
        pass

    topology = (enabled, tuple(_parse_sentinel_hosts(hosts_raw)), str(service or "mymaster"))
    _topology_cache = (now, topology)
    return topology


def refresh_topology() -> None:
    """Drop cached topology and client so the next operation reconnects.

    Called when HA settings change; other workers pick the change up within
    ``_TOPOLOGY_CACHE_TTL`` seconds even without an explicit invalidation.
    """
    global _client_topology
    _effective_sentinel_topology(refresh=True)
    _client_topology = None
    _reset_client()


def _get_client():
    """Return a shared Valkey client, or None if Valkey is unreachable.

    When ``VALKEY_SENTINEL_ENABLED`` is true, the client is resolved through
    Sentinel (``master_for``) so that failover is handled transparently —
    if the current master changes, ``_reset_client()`` is called on the next
    error and the new master is discovered. When Sentinel is disabled (the
    default), the direct ``VALKEY_HOST:VALKEY_PORT`` connection is used,
    preserving the original single-instance behavior.
    """
    global _client, _client_topology
    topology = _effective_sentinel_topology()
    if _client is not None:
        if _client_topology == topology:
            return _client
        # The effective topology changed (HA settings applied). Reconnect
        # rather than keeping a client pinned to the old primary.
        _reset_client()

    try:
        from valkey import Valkey
    except ImportError:
        return None

    host, port, db, password, username = valkey_connection_params(_settings)
    sentinel_enabled, sentinel_hosts, service_name = topology

    # Sentinel mode (HA)
    if sentinel_enabled:
        try:
            from valkey.sentinel import Sentinel

            if not sentinel_hosts:
                logger.warning("Sentinel enabled but no hosts configured; falling back to direct")
            else:
                sentinel_password = getattr(_settings, "VALKEY_SENTINEL_PASSWORD", None) or None
                sentinel_kwargs = (
                    {
                        "password": sentinel_password,
                        "socket_connect_timeout": 1,
                        "socket_timeout": 1,
                    }
                    if sentinel_password
                    else None
                )
                sentinel = Sentinel(
                    list(sentinel_hosts),
                    socket_connect_timeout=1,
                    socket_timeout=1,
                    sentinel_kwargs=sentinel_kwargs,
                    password=password,
                    username=username,
                    decode_responses=True,
                )
                client = sentinel.master_for(service_name, db=db)
                client.ping()
                _client = client
                _client_topology = topology
                return client
        except Exception as e:
            logger.debug("Valkey Sentinel not available: %s", e)
            _client = None
            # Fall through to direct mode as a last resort

    # Direct mode (single-instance or Sentinel fallback)
    try:
        client = Valkey(
            host=host,
            port=port,
            db=db,
            password=password,
            username=username,
            socket_connect_timeout=1,
            socket_timeout=1,
            decode_responses=True,
        )
        client.ping()
        _client = client
        _client_topology = topology
        return client
    except Exception as e:
        logger.debug("Valkey not available: %s", e)
        _client = None
        return None


def _reset_client() -> None:
    """Drop the cached client so the next call re-connects (used on failures)."""
    global _client
    if _client is not None:
        try:
            _client.close()
        except Exception:
            pass
    _client = None


def _hash_key(args: tuple, kwargs: dict) -> str:
    """Build a stable, deterministic hash key for cached function results.

    Uses sha256 over a JSON-serialized representation so the key is stable
    across processes and restarts (Python's built-in ``hash()`` is salted per
    process via ``PYTHONHASHSEED``, which would produce different keys in each
    uvicorn worker and on every restart — defeating the shared Valkey cache).

    SQLAlchemy sessions and other ORM objects are skipped (they are not part
    of the cacheable identity). Unhashable args are stringified.
    """
    clean_args = []
    for arg in args:
        if isinstance(arg, Session):
            continue
        clean_args.append(arg)
    clean_kwargs = []
    for k, v in sorted(kwargs.items()):
        if isinstance(v, Session):
            continue
        clean_kwargs.append((k, v))
    payload = json.dumps(
        (clean_args, clean_kwargs),
        default=str,
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def is_available() -> bool:
    return _get_client() is not None


# Valkey evicts nothing here: at its memory limit it refuses writes, so new
# bans, counters and sessions are lost. Warn well before that.
MEMORY_WARN_RATIO = 0.8
_MEMORY_LOG_INTERVAL_SECONDS = 3600
_memory_logged_at: float | None = None


def memory_usage(info: dict[str, Any]) -> dict[str, Any]:
    """Memory use against ``maxmemory`` from an INFO reply.

    ``used_percent`` is None when no limit is set.
    """
    used = int(info.get("used_memory", 0) or 0)
    limit = int(info.get("maxmemory", 0) or 0)
    return {
        "used_bytes": used,
        "max_bytes": limit,
        "used_percent": round(used * 100 / limit, 1) if limit else None,
        "warning": bool(limit) and used >= limit * MEMORY_WARN_RATIO,
    }


def log_memory_pressure() -> None:
    """Log a warning, at most once an hour, when Valkey is nearly full."""
    global _memory_logged_at
    client = _get_client()
    if client is None:
        return
    try:
        memory = memory_usage(client.info("memory"))
    except Exception:
        _reset_client()
        return
    if not memory["warning"]:
        _memory_logged_at = None
        return
    now = time.monotonic()
    if _memory_logged_at is not None and now - _memory_logged_at < _MEMORY_LOG_INTERVAL_SECONDS:
        return
    _memory_logged_at = now
    logger.warning(
        "Valkey uses %s%% of its memory limit (%d of %d bytes). At the limit it refuses writes. "
        "Raise VALKEY_MAXMEMORY.",
        memory["used_percent"],
        memory["used_bytes"],
        memory["max_bytes"],
    )


def health() -> dict[str, Any]:
    """Live health probe — ping the server and report topology mode.

    Unlike ``is_available()`` (which only checks that a client object exists,
    possibly cached from an earlier successful connection), this performs a
    real PING so health endpoints reflect the current service state.
    """
    sentinel_enabled, _hosts, _service = _effective_sentinel_topology()
    mode = "sentinel" if sentinel_enabled else "standalone"
    client = _get_client()
    if client is None:
        return {"available": False, "error": "could not connect", "mode": mode}
    try:
        client.ping()
        return {"available": True, "error": None, "mode": mode, "memory": memory_usage(client.info("memory"))}
    except Exception as exc:
        _reset_client()
        return {"available": False, "error": str(exc), "mode": mode}


# ---------------------------------------------------------------------------
# Function-result caching
# ---------------------------------------------------------------------------


def cache(ttl: int = 10, key_prefix: str = "cache") -> Callable[..., Any]:
    """Decorator that caches a function result in Valkey for ``ttl`` seconds."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            client = _get_client()
            if not client:
                return func(*args, **kwargs)

            cache_key = f"{key_prefix}:{func.__name__}:{_hash_key(args, kwargs)}"
            try:
                cached = client.get(cache_key)
                if cached is not None:
                    return json.loads(cached)
            except Exception:
                _reset_client()

            result = func(*args, **kwargs)
            try:
                client.set(cache_key, json.dumps(result, default=str), ex=ttl)
            except Exception:
                _reset_client()
            return result

        return wrapper

    return decorator


def cache_set(key: str, value: Any, ttl: int = 60) -> bool:
    client = _get_client()
    if not client:
        return False
    try:
        client.set(key, json.dumps(value, default=str), ex=ttl)
        return True
    except Exception:
        _reset_client()
        return False


def cache_get(key: str) -> Any:
    client = _get_client()
    if not client:
        return None
    try:
        cached = client.get(key)
        if cached is None:
            return None
        return json.loads(cached)
    except Exception:
        _reset_client()
        return None


def cache_delete(key: str) -> bool:
    """Delete a single cache key. Best-effort; returns False if Valkey is down."""
    client = _get_client()
    if not client:
        return False
    try:
        client.delete(key)
        return True
    except Exception:
        _reset_client()
        return False


# ---------------------------------------------------------------------------
# Rate limiting (fixed-window counter)
# ---------------------------------------------------------------------------


def check_rate_limit(key: str, max_requests: int, window_seconds: int) -> bool:
    """Fixed-window rate limiter. Returns True if the request is allowed."""
    client = _get_client()
    if not client:
        return True

    now = int(time.time())
    window = now // window_seconds
    bucket_key = f"ratelimit:{key}:{window}"

    try:
        # SET NX EX atomically creates the key with a TTL only if it doesn't
        # exist, matching the old memcached add()+incr() pattern.
        client.set(bucket_key, 0, ex=window_seconds, nx=True)
        count = client.incr(bucket_key)
        return count <= max_requests
    except Exception:
        _reset_client()
        return True


def get_rate_limit_remaining(key: str, max_requests: int, window_seconds: int) -> int:
    client = _get_client()
    if not client:
        return max_requests
    now = int(time.time())
    window = now // window_seconds
    bucket_key = f"ratelimit:{key}:{window}"
    try:
        count = client.get(bucket_key)
        return max(0, max_requests - int(count or 0))
    except Exception:
        _reset_client()
        return max_requests


# ---------------------------------------------------------------------------
# Task queue (backed by Valkey lists — LPUSH/BRPOP)
# ---------------------------------------------------------------------------


def enqueue(queue_name: str, payload: Any) -> bool:
    client = _get_client()
    if not client:
        return False
    key = f"queue:{queue_name}"
    try:
        client.lpush(key, json.dumps(payload, default=str))
        return True
    except Exception:
        _reset_client()
        return False


def dequeue(queue_name: str, timeout: int = 1) -> Any | None:
    client = _get_client()
    if not client:
        return None
    key = f"queue:{queue_name}"
    try:
        result = client.brpop(key, timeout=timeout)
        if result is None:
            return None
        # brpop returns (key, value) tuple; with decode_responses both are str.
        _key, value = result
        return json.loads(value)
    except Exception:
        _reset_client()
        return None


def queue_length(queue_name: str) -> int:
    client = _get_client()
    if not client:
        return 0
    try:
        return client.llen(f"queue:{queue_name}")
    except Exception:
        _reset_client()
        return 0


def queued_task_ids(queue_name: str) -> set[int]:
    """Return task IDs currently present in a task queue.

    Used during startup reconciliation to distinguish a pending task whose
    queue entry survived a process restart from one that was never enqueued.
    """
    client = _get_client()
    if not client:
        return set()
    try:
        entries = client.lrange(f"queue:{queue_name}", 0, -1)
    except Exception:
        _reset_client()
        return set()

    ids: set[int] = set()
    for raw in entries:
        try:
            payload = json.loads(raw)
            task_id = payload.get("task_id") if isinstance(payload, dict) else None
            if isinstance(task_id, int):
                ids.add(task_id)
        except Exception:
            continue
    return ids


# ---------------------------------------------------------------------------
# JWT token revocation
# ---------------------------------------------------------------------------


def is_token_revoked(token: str) -> bool:
    """Sessions ended before `services/revocations.py` saved them in the database."""
    client = _get_client()
    if not client:
        return False
    try:
        return client.exists(f"revoked:token:{token}") > 0
    except Exception:
        _reset_client()
        return False


# ---------------------------------------------------------------------------
# Captcha validation cookie (_cv) — client-bound token
# ---------------------------------------------------------------------------


def set_cv_token(token: str, binding_hash: str, ttl: int) -> bool:
    """Store the client-binding hash for a solved captcha cookie token.

    Unlike ``cache_set`` (which JSON-encodes the value), this stores the raw
    hash string so the HAProxy Lua validation action can compare it directly
    with the hash it computes from the live request's IP / User-Agent / JA4.
    """
    client = _get_client()
    if not client:
        return False
    try:
        client.set(f"cap:_cv:{token}", binding_hash, ex=ttl)
        return True
    except Exception:
        _reset_client()
        return False


def get_cv_token(token: str) -> str | None:
    """Return the stored binding hash for a captcha cookie token (or None)."""
    client = _get_client()
    if not client:
        return None
    try:
        return client.get(f"cap:_cv:{token}")
    except Exception:
        _reset_client()
        return None


# ---------------------------------------------------------------------------
# Cache invalidation (prefix scan + delete)
# ---------------------------------------------------------------------------


def invalidate(prefix: str, max_batches: int = 1000) -> int:
    """Delete all cache keys matching ``{prefix}:*``.

    Uses a bounded SCAN (capped by ``max_batches`` batches of ~200 keys) so a
    large keyspace can't block Valkey. Returns the number of keys deleted.
    Best-effort: returns 0 if Valkey is unavailable.
    """
    client = _get_client()
    if not client:
        return 0
    pattern = f"{prefix}:*"
    deleted = 0
    try:
        cursor = 0
        batches = 0
        while True:
            cursor, keys = client.scan(cursor=cursor, match=pattern, count=200)
            if keys:
                deleted += client.delete(*keys)
            batches += 1
            if cursor == 0 or batches >= max_batches:
                break
        return deleted
    except Exception:
        _reset_client()
        return deleted
