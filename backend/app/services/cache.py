"""Cache clearing service — clears shared-memory and disk cache zones.

Angie's ``proxy_cache`` zones are purged through the ``ngx_http_cache_purge``
module, which exposes a PURGE endpoint inside the dataplane (emitted by
``services/angie.py`` alongside the ``proxy_cache_path`` zones — one literal
``proxy_cache_purge`` location per zone, under ``/_purge/cache_<backend>``).

Per-backend purges target ``/_purge/cache_<backend>`` (whole-zone wildcard);
the global purge clears every zone. Until the caching config is emitted, the
PURGE requests 404 and the callers degrade to "clear failed" messages —
the same contract ``varnish.purge_*`` had when Varnish was unreachable.

HAProxy keeps its caches in the memory of its process, and a reload empties them.
"""

import logging
from typing import Any

import requests
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.models import Backend, CacheConfig
from .angie import _cache_id, cache_purge_key

logger = logging.getLogger(__name__)
settings = get_settings()

_PURGE_TIMEOUT = 10


def _purge_haproxy() -> bool:
    """Empty the caches of all backends. HAProxy has no command for that, but
    each reload starts a new process with new caches. Visitors do not notice."""
    from .haproxy import reload_haproxy

    result = reload_haproxy()
    if result["status"] != "ok":
        logger.warning("HAProxy cache clear failed: %s", result.get("message"))
    return result["status"] == "ok"


def _purge_zone(cache_id: str) -> bool:
    """PURGE a whole cache zone via the dataplane's /_purge endpoint."""
    base = getattr(settings, "ANGIE_API_URL", "http://127.0.0.1:8404/status/").rstrip("/")
    # ANGIE_API_URL points at the /status/ tree; purge lives next to it.
    if base.endswith("/status"):
        base = base[: -len("/status")]
    url = f"{base}/_purge/{cache_id}"
    try:
        resp = requests.request(
            "PURGE", url, headers={"X-Corex-Purge-Key": cache_purge_key()}, timeout=_PURGE_TIMEOUT)
    except requests.RequestException as exc:
        logger.warning("Cache purge request to %s failed: %s", url, exc)
        return False
    # 200/204 = purged; 404 = zone/key absent — treat as already clear.
    ok = resp.status_code in (200, 204, 404)
    if not ok:
        logger.warning("Cache purge %s returned %s", url, resp.status_code)
    return ok


def _zone_for_backend(backend: Backend) -> str:
    """The backend's cache in `/_purge/<id>`, as the angie.py emitter names it."""
    return _cache_id(backend.name)


def clear_backend_cache(db: Session, backend_id: int) -> dict[str, Any]:
    """Clear the cache for a specific backend.

    Both tiers live in the backend's ``proxy_cache`` zone (shared-memory keys
    + disk files managed by the cache manager), so a single zone PURGE covers
    ``memory_cleared`` and ``disk_cleared`` together.

    Returns a summary dict with ``memory_cleared``, ``disk_cleared``,
    ``message``, and ``failed`` (names of backends) keys.
    """
    backend = db.get(Backend, backend_id)
    if not backend:
        return {"memory_cleared": False, "disk_cleared": False, "message": "Backend not found"}

    cc = db.query(CacheConfig).filter(CacheConfig.backend_id == backend_id).first()
    if not cc:
        return {"memory_cleared": False, "disk_cleared": False, "message": "No cache config for this backend"}

    memory_cleared = False
    disk_cleared = False
    messages = []
    failed: list[str] = []

    # A backend switched to TCP keeps its cache config, but has no cache.
    if backend.protocol != "tcp" and (cc.disk_cache_enabled or cc.haproxy_enabled):
        from .proxy_engine import is_haproxy

        haproxy = is_haproxy()
        purged = _purge_haproxy() if haproxy else _purge_zone(_zone_for_backend(backend))
        if purged:
            disk_cleared = cc.disk_cache_enabled and not haproxy
            memory_cleared = cc.haproxy_enabled
            messages.append(f"Cache cleared for backend '{backend.name}'")
            if haproxy:
                messages.append("HAProxy can only empty all caches at once, so those of other backends are empty now, too")
        else:
            messages.append(f"Cache clear failed for backend '{backend.name}'")
            failed.append(backend.name)

    if not messages:
        messages.append("No cache enabled for this backend")

    return {
        "memory_cleared": memory_cleared,
        "disk_cleared": disk_cleared,
        "message": "; ".join(messages),
        "failed": failed,
    }


def clear_all_caches(db: Session) -> dict[str, Any]:
    """Clear all caches for all backends.

    Returns a summary dict with ``memory_cleared``, ``disk_cleared``,
    ``message``, and ``failed`` (names of backends) keys.
    """
    memory_cleared = False
    disk_cleared = False
    messages = []
    failures: list[str] = []

    configs = (
        db.query(CacheConfig)
        .filter((CacheConfig.disk_cache_enabled == True) | (CacheConfig.haproxy_enabled == True))  # noqa: E712
        .all()
    )
    if configs:
        backend_ids = {cc.backend_id for cc in configs}
        backends = {
            b.id: b for b in db.query(Backend).filter(Backend.id.in_(backend_ids)).all() if b.protocol != "tcp"
        }
        from .proxy_engine import is_haproxy

        haproxy = is_haproxy()
        all_purged = haproxy and bool(backends) and _purge_haproxy()
        for cc in configs:
            backend = backends.get(cc.backend_id)
            if not backend:
                continue
            purged = all_purged if haproxy else _purge_zone(_zone_for_backend(backend))
            if purged:
                memory_cleared = memory_cleared or cc.haproxy_enabled
                disk_cleared = disk_cleared or (cc.disk_cache_enabled and not haproxy)
            else:
                failures.append(backend.name)
        cleared = len(backends) - len(failures)
        if cleared:
            messages.append(f"Cleared {cleared} cache zone(s)")
        if failures:
            messages.append(f"Cache clear failed for: {', '.join(sorted(failures))}")

    if not messages:
        messages.append("No caches configured")

    return {
        "memory_cleared": memory_cleared,
        "disk_cleared": disk_cleared,
        "message": "; ".join(messages),
        "failed": sorted(failures),
    }
