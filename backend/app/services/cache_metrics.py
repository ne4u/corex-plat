"""Cache metrics sampler — periodically captures cache stats for time-series charts.

Reads the counters of Angie's cache zones (``/status/http/caches``), and of what
compression and WebP save (``/status/http/metric_zones``), every
CACHE_METRICS_SAMPLE_INTERVAL_SECONDS, stores them in a CacheMetricSnapshot row
for each backend that has any, and prunes old data.
"""

import logging
import threading
import time
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from ..core import leader
from ..core.config import get_settings
from ..core.database import SessionLocal
from ..models.models import Backend, CacheConfig, CacheMetricSnapshot
from . import stats
from .angie import _cache_zone
from .settings import get_setting

logger = logging.getLogger(__name__)
settings = get_settings()


def _disk_cache_globally_enabled(db: Session) -> bool:
    """Check if the global disk_cache_enabled setting is on."""
    return get_setting(db, "disk_cache_enabled", str(settings.DISK_CACHE_ENABLED)).lower() in ("true", "1", "yes")


def sample_cache_metrics() -> None:
    """Capture a single cache metrics snapshot and store it."""
    db = None
    try:
        db = SessionLocal()

        disk_globally_enabled = _disk_cache_globally_enabled(db)

        # A backend has one cache zone, whichever tiers are on. Its row is one
        # of the disk cache if that is on, as the zone then goes by its
        # settings. In both columns, everything would count twice.
        zones = stats.get_cache_zone_stats()

        saved = stats.get_bytes_saved()
        configs = {cc.backend_id: cc for cc in db.query(CacheConfig)}

        sample_time = datetime.now(UTC).replace(tzinfo=None)
        for backend in db.query(Backend).all():
            cc = configs.get(backend.id)
            on_disk = bool(cc and cc.disk_cache_enabled and disk_globally_enabled)
            counters: dict[str, int] = {}
            if cc and (cc.haproxy_enabled or on_disk):
                # Angie has no zone if the config is not applied yet, for a TCP
                # backend, or if it did not answer.
                counters = zones.get(_cache_zone(backend.name)) or {}
            if not counters and backend.id not in saved:
                continue

            db.add(CacheMetricSnapshot(
                created_at=sample_time,
                backend_id=backend.id,
                haproxy_stats={} if on_disk else counters,
                disk_cache_stats=counters if on_disk else {},
                bytes_saved=saved.get(backend.id, {}),
            ))

        db.commit()
        logger.debug("Cache metric snapshots stored")
    except Exception as exc:
        logger.exception("Failed to sample cache metrics: %s", exc)
    finally:
        if db:
            try:
                db.close()
            except Exception:
                pass


def prune_cache_metrics(db: Session) -> int:
    """Delete cache metric snapshots older than the retention window."""
    cutoff = (datetime.now(UTC) - timedelta(days=settings.CACHE_METRICS_RETENTION_DAYS)).replace(tzinfo=None)
    result = db.query(CacheMetricSnapshot).filter(CacheMetricSnapshot.created_at < cutoff).delete()
    db.commit()
    return result


def _bucket(ts: datetime, step: int) -> datetime:
    """Floor a timestamp to the start of a step bucket."""
    epoch = ts.replace(tzinfo=UTC).timestamp()
    return datetime.fromtimestamp((epoch // step) * step, tz=UTC)


def _auto_step(start: datetime, end: datetime) -> int:
    """Pick a reasonable aggregation step based on the requested range."""
    duration = (end - start).total_seconds()
    if duration <= 300:
        return 5
    if duration <= 3600:
        return 30
    if duration <= 86400:
        return 300
    if duration <= 604800:
        return 3600
    return 86400


# What did it, as Angie counts it, and what that is called in the answer.
_SAVED = {
    "compress": "brotli_zstd_bytes_saved",
    "gzip": "native_compression_bytes_saved",
    "webp": "webp_bytes_saved",
}


def _hit_rate(hits: int, misses: int) -> float | None:
    """None if there was no request: 0 % would mean that all missed."""
    total = hits + misses
    return round(hits / total * 100, 2) if total > 0 else None


_USAGE = ("memory_used", "memory_size", "disk_used", "disk_size")


def _usage(samples: Iterable[dict[str, int]]) -> dict[str, int | None]:
    """How full these caches are together. None if Angie did not say."""
    known = [s for s in samples if s.get("memory_size")]
    return {key: sum(s.get(key, 0) for s in known) if known else None for key in _USAGE}


def _counter_delta(cur: int, prev: int) -> int:
    """Delta between two cumulative counter readings, handling resets.

    A negative delta means the counter reset (process restart, cache clear).
    Treat the current reading as a fresh counter starting from 0.
    """
    d = cur - prev
    return d if d >= 0 else cur


def get_cache_metrics(
    db: Session,
    from_ts: datetime | None = None,
    to_ts: datetime | None = None,
    step: int | None = None,
    backend_id: int | None = None,
) -> dict[str, Any]:
    """Query cache metrics, aggregated into time buckets.

    Angie counts from its start on. This function derives how much each counter
    rose from one sample of a backend to the next, and sums that into buckets.
    Summing the counters themselves would multiply them by the number of samples
    in the bucket and produce a staircase that only ever rises.

    A backend has one cache, whichever tiers are on: the index is in memory, the
    responses are files. So a hit is not one of memory or of disk, and
    ``cache_*`` counts it once. ``haproxy_*`` and ``memory_cache_*`` are only the
    backends without disk cache, ``disk_*`` the others. What the memory of a
    cache does is ``memory_used`` of ``memory_size``.

    Angie's status does not have the number of objects in a cache:
    ``disk_cache_objects`` is always 0.

    ``backends`` are those with a cache. ``savings`` are all that saved bytes in
    any way, the one that saved the most first.

    Returns {"snapshots": [...], "summary": {...}, "backends": [...], "savings": [...]}.
    """
    now = datetime.now(UTC).replace(tzinfo=None)
    if to_ts is None:
        to_ts = now
    if from_ts is None:
        from_ts = to_ts - timedelta(hours=1)
    if step is None or step <= 0:
        step = _auto_step(from_ts, to_ts)

    # Normalize timestamps to UTC naive for SQLite comparison
    if from_ts.tzinfo:
        from_ts = from_ts.astimezone(UTC).replace(tzinfo=None)
    if to_ts.tzinfo:
        to_ts = to_ts.astimezone(UTC).replace(tzinfo=None)

    # Fetch one extra sample interval before the window so the first in-window
    # delta has a baseline. Without this, the first bucket would always be 0.
    sample_interval = settings.CACHE_METRICS_SAMPLE_INTERVAL_SECONDS
    fetch_from = from_ts - timedelta(seconds=sample_interval * 2)

    query = db.query(CacheMetricSnapshot).filter(
        CacheMetricSnapshot.created_at >= fetch_from,
        CacheMetricSnapshot.created_at <= to_ts,
    )
    if backend_id is not None:
        query = query.filter(CacheMetricSnapshot.backend_id == backend_id)

    snapshots = query.order_by(CacheMetricSnapshot.created_at).all()

    # bucket_time -> accumulators
    buckets: dict[datetime, dict[str, int]] = {}

    def _ensure_bucket(b: datetime) -> dict[str, int]:
        return buckets.setdefault(
            b,
            {
                "haproxy_hit": 0,
                "haproxy_miss": 0,
                "disk_hit": 0,
                "disk_miss": 0,
                # Bandwidth-saved accumulators (bytes):
                "memory_cache_bytes_saved": 0,
                "disk_cache_bytes_saved": 0,
                **dict.fromkeys(_SAVED.values(), 0),
            },
        )

    # One for both tiers: a backend that changes from one to the other keeps
    # its zone, and with it the counters.
    prev: dict[int, dict[str, int]] = {}
    # The last sample of each backend: in each bucket, and of all.
    fill: dict[datetime, dict[int, dict[str, int]]] = {}
    latest: dict[int, dict[str, int]] = {}
    per_backend: dict[int, dict[str, int]] = {}
    for snap in snapshots:
        for tier, saved, counters in (
            ("haproxy", "memory_cache_bytes_saved", snap.haproxy_stats),
            ("disk", "disk_cache_bytes_saved", snap.disk_cache_stats),
        ):
            # Rows of older versions have other names in them, or count the
            # refreshes as hits and misses.
            if not counters or "refreshes" not in counters:
                continue
            last = prev.get(snap.backend_id)
            prev[snap.backend_id] = counters
            if snap.created_at < from_ts:
                continue
            bucket_time = _bucket(snap.created_at, step)
            bucket = _ensure_bucket(bucket_time)
            fill.setdefault(bucket_time, {})[snap.backend_id] = counters
            latest[snap.backend_id] = counters
            totals = per_backend.setdefault(snap.backend_id, {"hits": 0, "misses": 0, "bytes_saved": 0})
            if last is None:
                continue
            for key, name in (("hits", f"{tier}_hit"), ("misses", f"{tier}_miss"), ("bytes_saved", saved)):
                rise = _counter_delta(counters[key], last[key])
                bucket[name] += rise
                totals[key] += rise

    # --- What compression and WebP saved ---
    prev_saved: dict[tuple[int, str], int] = {}
    savings: dict[int, dict[str, int]] = {
        bid: {"cache_bytes_saved": totals["bytes_saved"], **dict.fromkeys(_SAVED.values(), 0)}
        for bid, totals in per_backend.items()
    }
    for snap in snapshots:
        for how, name in _SAVED.items():
            value = (snap.bytes_saved or {}).get(how)
            if value is None:
                continue
            before = prev_saved.get((snap.backend_id, how))
            prev_saved[snap.backend_id, how] = value
            if snap.created_at >= from_ts:
                bucket = _ensure_bucket(_bucket(snap.created_at, step))
                if before is not None:
                    rise = _counter_delta(value, before)
                    bucket[name] += rise
                    of_backend = savings.setdefault(
                        snap.backend_id, dict.fromkeys(("cache_bytes_saved", *_SAVED.values()), 0))
                    of_backend[name] += rise

    # --- Build response ---
    result_snapshots: list[dict[str, Any]] = []
    total_haproxy_hits = 0
    total_haproxy_miss = 0
    total_disk_hits = 0
    total_disk_miss = 0
    total_memory_cache_bytes_saved = 0
    total_disk_cache_bytes_saved = 0
    total_saved = dict.fromkeys(_SAVED.values(), 0)

    for bucket_time in sorted(buckets.keys()):
        b = buckets[bucket_time]
        h_hit = b["haproxy_hit"]
        h_miss = b["haproxy_miss"]
        d_hit = b["disk_hit"]
        d_miss = b["disk_miss"]
        mem_bytes = b["memory_cache_bytes_saved"]
        disk_bytes = b["disk_cache_bytes_saved"]
        saved = {name: b[name] for name in _SAVED.values()}

        total_haproxy_hits += h_hit
        total_haproxy_miss += h_miss
        total_disk_hits += d_hit
        total_disk_miss += d_miss
        total_memory_cache_bytes_saved += mem_bytes
        total_disk_cache_bytes_saved += disk_bytes
        for name, value in saved.items():
            total_saved[name] += value

        total_bandwidth_saved = mem_bytes + disk_bytes + sum(saved.values())

        result_snapshots.append(
            {
                "timestamp": bucket_time.isoformat(),
                "cache_hit": h_hit + d_hit,
                "cache_miss": h_miss + d_miss,
                "hit_rate": _hit_rate(h_hit + d_hit, h_miss + d_miss),
                "cache_bytes_saved": mem_bytes + disk_bytes,
                **_usage(fill.get(bucket_time, {}).values()),
                "haproxy_cache_hit": h_hit,
                "haproxy_cache_miss": h_miss,
                "disk_cache_hit": d_hit,
                "disk_cache_miss": d_miss,
                "disk_cache_objects": 0,
                "haproxy_hit_rate": _hit_rate(h_hit, h_miss),
                "disk_hit_rate": _hit_rate(d_hit, d_miss),
                # Bandwidth-saved fields (bytes per interval):
                "memory_cache_bytes_saved": mem_bytes,
                "disk_cache_bytes_saved": disk_bytes,
                **saved,
                "total_bandwidth_saved": total_bandwidth_saved,
            }
        )

    total_hits = total_haproxy_hits + total_disk_hits
    total_misses = total_haproxy_miss + total_disk_miss
    total_bandwidth = (
        total_memory_cache_bytes_saved
        + total_disk_cache_bytes_saved
        + sum(total_saved.values())
    )

    summary = {
        "hit_rate": _hit_rate(total_hits, total_misses),
        "total_hits": total_hits,
        "total_misses": total_misses,
        "total_cache_bytes_saved": total_memory_cache_bytes_saved + total_disk_cache_bytes_saved,
        # A backend that no longer has a cache is not in the last bucket.
        **_usage(fill[max(fill)].values() if fill else ()),
        "haproxy_hit_rate": _hit_rate(total_haproxy_hits, total_haproxy_miss),
        "disk_hit_rate": _hit_rate(total_disk_hits, total_disk_miss),
        "total_haproxy_hits": total_haproxy_hits,
        "total_haproxy_miss": total_haproxy_miss,
        "total_disk_hits": total_disk_hits,
        "total_disk_miss": total_disk_miss,
        # Bandwidth-saved totals (bytes):
        "total_memory_cache_bytes_saved": total_memory_cache_bytes_saved,
        "total_disk_cache_bytes_saved": total_disk_cache_bytes_saved,
        **{f"total_{name}": value for name, value in total_saved.items()},
        "total_bandwidth_saved": total_bandwidth,
    }

    per_backend_result = [
        {
            "backend_id": bid,
            **totals,
            "hit_rate": _hit_rate(totals["hits"], totals["misses"]),
            **_usage([latest[bid]]),
        }
        for bid, totals in sorted(per_backend.items())
    ]

    names = {bid: name for bid, name in db.query(Backend.id, Backend.name)}
    savings_result = sorted(
        (
            # No name: the backend is deleted.
            {"backend_id": bid, "name": names.get(bid), **saved, "total_bandwidth_saved": sum(saved.values())}
            for bid, saved in savings.items()
            if any(saved.values())
        ),
        key=lambda row: (-row["total_bandwidth_saved"], row["backend_id"]),
    )

    return {
        "snapshots": result_snapshots,
        "summary": summary,
        "backends": per_backend_result,
        "savings": savings_result,
    }


def _sampler_loop() -> None:
    _last_prune_at = 0.0
    while True:
        try:
            time.sleep(settings.CACHE_METRICS_SAMPLE_INTERVAL_SECONDS)
            leader.pause_while_lost()
            sample_cache_metrics()
            now = time.monotonic()
            if now - _last_prune_at >= 3600:
                _last_prune_at = now
                try:
                    db = SessionLocal()
                    prune_cache_metrics(db)
                    db.close()
                except Exception:
                    pass
        except Exception as exc:
            logger.exception("Cache metrics sampler loop error: %s", exc)


def start_sampler() -> None:
    """Start a background thread that samples cache metrics."""
    sample_cache_metrics()
    thread = threading.Thread(target=_sampler_loop, daemon=True)
    thread.start()
