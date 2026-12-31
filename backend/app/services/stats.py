"""Data-plane stats — Angie ``api`` module replacing the HAProxy stats socket.

Fetches ``GET <ANGIE_API_URL>/`` (the ``/status/`` JSON tree) and translates it
into the same pseudo-CSV dict shape metrics.py and the frontend consume
(``type``/``pxname``/``svname``/``scur``/``hrsp_*``/``bin``/``bout``…), so the
aggregation, charts and tests are unchanged.

Status-tree coverage requires the generator to emit:
  - ``status_zone <name>;`` in every generated server block (server_zones)
  - ``zone <name> <size>;`` in every upstream block (upstreams + peer stats)
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from typing import Any

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..core.valkey_client import cache, cache_get, cache_set
from .angie_tuning import connection_capacity
from .cpu_load import LIVE_BASELINE_KEY, METRICS_BASELINE_KEY, sample_environment_cpu

logger = logging.getLogger(__name__)
settings = get_settings()

_ANGIE_PAGE_SIZE = 4096  # nginx slab page size used for slabs memory math

# nginx-recode takes all pages of its zone at the start and manages them itself.
# So this zone is always full, which says nothing about the images in it.
RESERVED_ZONES = {"recode_webp"}


def _fetch_status(path: str = "") -> dict[str, Any]:
    """GET a branch of the Angie status tree. Returns {} on failure."""
    url = settings.ANGIE_API_URL.rstrip("/")
    if path:
        url = f"{url}/{path.lstrip('/')}"
    req = urllib.request.Request(url + "/", headers={"Accept": "application/json"})
    user = getattr(settings, "ANGIE_STATS_USER", "")
    if user:
        import base64

        cred = base64.b64encode(f"{user}:{getattr(settings, 'ANGIE_STATS_PASS', '')}".encode()).decode()
        req.add_header("Authorization", f"Basic {cred}")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("error"):
                logger.debug("angie api %s -> %s", path or "/", data.get("error"))
                return {}
            return data if isinstance(data, dict) else {}
    except urllib.error.HTTPError as exc:
        # HTTPError is also a response object and holds the socket until closed.
        exc.close()
        # A branch is not there while the config has nothing for it.
        missing = exc.code == 404 and path
        logger.log(logging.DEBUG if missing else logging.WARNING, "angie api fetch %s failed: %s", path or "/", exc)
        return {}
    except Exception as exc:
        logger.warning("angie api fetch %s failed: %s", path or "/", exc)
        return {}


def _to_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _hrsp_buckets(responses: dict[str, Any]) -> dict[str, int]:
    """Bucket an Angie ``responses`` object ({"200": n, "404": n…}) into
    hrsp_1xx…hrsp_5xx/hrsp_other counters matching HAProxy CSV fields."""
    out = {f"hrsp_{c}xx": 0 for c in "12345"}
    out["hrsp_other"] = 0
    for code, count in responses.items():
        try:
            c = int(code)
        except (TypeError, ValueError):
            continue
        bucket = f"hrsp_{c // 100}xx" if 100 <= c <= 599 else "hrsp_other"
        out[bucket] += _to_int(count)
    return out


def _zone_to_frontend_row(name: str, zone: dict[str, Any]) -> dict[str, Any]:
    req = zone.get("requests", {}) or {}
    data = zone.get("data", {}) or {}
    row: dict[str, Any] = {
        "pxname": name,
        "svname": "FRONTEND",
        "type": "0",
        "status": "OPEN",
        "scur": _to_int(req.get("processing")),
        "rate": 0,
        "req_rate": 0,
        "dreq": _to_int(req.get("discarded")),
        "dresp": 0,
        "bin": _to_int(data.get("received")),
        "bout": _to_int(data.get("sent")),
        "qcur": 0,
        "econ": 0,
        "wretr": 0,
        "wredis": 0,
        "rtime": 0,
        "ctime": 0,
        "qtime": 0,
        "last_chk": "",
    }
    row.update(_hrsp_buckets(zone.get("responses", {}) or {}))
    return row


def _peer_state(peer: dict[str, Any]) -> str:
    """Angie says `unavailable` after too many errors. Here and in the UI it is `unavail`."""
    state = str(peer.get("state", "unknown")).lower()
    return "unavail" if state == "unavailable" else state


def _peer_to_server_row(upstream: str, addr: str, peer: dict[str, Any]) -> dict[str, Any]:
    health = peer.get("health", {}) or {}
    data = peer.get("data", {}) or {}
    selected = peer.get("selected", {}) or {}
    state = str(peer.get("state", "unknown")).upper()  # UP/DOWN/UNAVAILABLE/…
    row: dict[str, Any] = {
        "pxname": upstream,
        "svname": peer.get("server") or addr,
        "type": "2",
        "status": state,
        "scur": _to_int(selected.get("current")),
        "rate": 0,
        "req_rate": 0,
        "dreq": 0,
        "dresp": 0,
        "bin": _to_int(data.get("received")),
        "bout": _to_int(data.get("sent")),
        "qcur": 0,
        "econ": _to_int(health.get("fails")),
        "wretr": 0,
        "wredis": 0,
        "rtime": _to_float(health.get("response_time")),
        "ctime": _to_float(health.get("header_time")),
        "qtime": 0,
        "last_chk": str(health.get("unavailable", "")),
        "weight": _to_int(peer.get("weight"), 1),
        "backup": "1" if peer.get("backup") else "0",
    }
    row.update(_hrsp_buckets(peer.get("responses", {}) or {}))
    return row


def _upstream_to_backend_row(name: str, upstream: dict[str, Any]) -> dict[str, Any]:
    peers = upstream.get("peers", {}) or {}
    resp: dict[str, Any] = {}
    received = sent = scur = fails = 0
    rtimes: list[float] = []
    states: list[str] = []
    for peer in peers.values():
        for code, count in (peer.get("responses") or {}).items():
            resp[code] = resp.get(code, 0) + _to_int(count)
        d = peer.get("data") or {}
        received += _to_int(d.get("received"))
        sent += _to_int(d.get("sent"))
        scur += _to_int((peer.get("selected") or {}).get("current"))
        h = peer.get("health") or {}
        fails += _to_int(h.get("fails"))
        if h.get("response_time") is not None:
            rtimes.append(_to_float(h.get("response_time")))
        states.append(_peer_state(peer))

    if states and all(s == "down" for s in states):
        status = "DOWN"
    elif states and any(s in ("down", "unavail") for s in states):
        status = "UP" if any(s == "up" for s in states) else "DOWN"
    else:
        status = "UP" if states else "no check"

    row: dict[str, Any] = {
        "pxname": name,
        "svname": "BACKEND",
        "type": "1",
        "status": status,
        "scur": scur,
        "rate": 0,
        "req_rate": 0,
        "dreq": 0,
        "dresp": 0,
        "bin": received,
        "bout": sent,
        "qcur": 0,
        "econ": fails,
        "wretr": 0,
        "wredis": 0,
        "rtime": sum(rtimes) / len(rtimes) if rtimes else 0,
        "ctime": 0,
        "qtime": 0,
        "last_chk": "",
        "keepalive": _to_int(upstream.get("keepalive")),
    }
    row.update(_hrsp_buckets(resp))
    return row


def _connection_capacity() -> int:
    """How many connections Angie can have: all workers together, because its
    status counts them together, too."""
    with SessionLocal() as db:
        return connection_capacity(db)


@cache(ttl=5, key_prefix="angie")
def _haproxy_info() -> dict[str, Any]:
    from .haproxy import show_info

    info: dict[str, Any] = {}
    for line in show_info().splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        info[key.strip()] = value.strip()
    return info


def _haproxy_stat_rows() -> list[dict[str, Any]]:
    from .haproxy import show_stat

    text = show_stat()
    if not text:
        return []
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return []
    header = [col.strip() for col in lines[0].lstrip("# ").split(",")]
    rows: list[dict[str, Any]] = []
    for line in lines[1:]:
        values = line.split(",")
        row = {header[i]: values[i] if i < len(values) else "" for i in range(len(header))}
        rows.append(row)
    return rows


@cache(ttl=5, key_prefix="angie")
def get_process_info(metrics_snapshot: bool = False) -> dict[str, Any]:
    """Normalize the data-plane process snapshot into the ``show info`` shape
    metrics.py reads (CurrConns/Maxconn/CumReq/CumInBytes/…).

    ``metrics_snapshot`` selects the stored-Metrics CPU baseline so a
    dashboard poll cannot change the interval a history point averages.
    CPU comes from the environment sampler for both Angie and HAProxy.
    HAProxy ``Idle_pct`` is not that series.
    """
    from .proxy_engine import is_haproxy

    if is_haproxy():
        raw = _haproxy_info()
        info = {
            "Pid": raw.get("Pid", "0"),
            "Name": "HAProxy",
            "Version": raw.get("Version", ""),
            "CurrConns": raw.get("CurrConns", "0"),
            "ConnAccepted": raw.get("CumConns", raw.get("ConnRate", "0")),
            "Maxconn": raw.get("Maxconn", "0"),
            "CumReq": raw.get("CumReq", "0"),
            "CumInBytes": raw.get("BytesIn", raw.get("CumInBytes", "0")),
            "TotalBytesOut": raw.get("BytesOut", raw.get("TotalBytesOut", "0")),
            "Idle_pct": raw.get("Idle_pct", "0"),
            "PoolUsed_MB": "0",
        } if raw else {}
        _attach_cpu_load(info, metrics_snapshot=metrics_snapshot)
        return info

    root = _fetch_status()
    if not root:
        info: dict[str, Any] = {}
        _attach_cpu_load(info, metrics_snapshot=metrics_snapshot)
        return info
    conn = root.get("connections", {}) or {}
    http = root.get("http", {}) or {}

    total_req = 0
    bytes_in = bytes_out = 0
    for zone in (http.get("server_zones") or {}).values():
        total_req += _to_int((zone.get("requests") or {}).get("total"))
        d = zone.get("data") or {}
        bytes_in += _to_int(d.get("received"))
        bytes_out += _to_int(d.get("sent"))

    # Shared-zone memory usage (pages used × page size) → MB. Roughly the
    # PoolUsed_MB equivalent: the slab allocator footprint, not process RSS.
    shm_used_pages = 0
    for name, zone in (root.get("slabs") or {}).items():
        if name not in RESERVED_ZONES:
            shm_used_pages += _to_int((zone.get("pages") or {}).get("used"))

    angie_info = root.get("angie", {}) or {}
    info = {
        "Pid": "0",  # OSS api tree exposes no pid; dataplane_version fills in
        "Name": "Angie",
        "Version": str(angie_info.get("version", "")),
        "ConfigGeneration": str(angie_info.get("generation", "")),
        "ConfigLoadTime": str(angie_info.get("load_time", "")),
        "CurrConns": str(conn.get("active", 0)),
        "ConnAccepted": str(conn.get("accepted", 0)),
        "ConnDropped": str(conn.get("dropped", 0)),
        "ConnIdle": str(conn.get("idle", 0)),
        "Maxconn": str(_connection_capacity()),
        "CumReq": str(total_req),
        "CumInBytes": str(bytes_in),
        "TotalBytesOut": str(bytes_out),
        "PoolUsed_MB": str(round(shm_used_pages * _ANGIE_PAGE_SIZE / (1024 * 1024), 3)),
    }
    _attach_cpu_load(info, metrics_snapshot=metrics_snapshot)
    return info


@cache(ttl=5, key_prefix="angie")
def get_backend_stats() -> list[dict[str, Any]]:
    """Translate /status/http/ into pseudo-CSV rows (frontend/backend/server)."""
    from .proxy_engine import is_haproxy

    if is_haproxy():
        return _haproxy_stat_rows()
    http = _fetch_status("http")
    rows: list[dict[str, Any]] = []
    for name, zone in (http.get("server_zones") or {}).items():
        rows.append(_zone_to_frontend_row(name, zone))
    for name, upstream in (http.get("upstreams") or {}).items():
        rows.append(_upstream_to_backend_row(name, upstream))
        for addr, peer in (upstream.get("peers") or {}).items():
            rows.append(_peer_to_server_row(name, addr, peer))
    return rows


def _attach_cpu_load(info: dict[str, Any], metrics_snapshot: bool = False) -> None:
    """Write the sampled environment CPU into the process_info snapshot.

    ``CpuLoad`` is stored only when a real percent was measured. The source
    name is stored whenever a counter was readable, including the first
    sample that cannot yet produce a delta.
    """
    baseline_key = METRICS_BASELINE_KEY if metrics_snapshot else LIVE_BASELINE_KEY
    sample = sample_environment_cpu(baseline_key=baseline_key)
    if sample.source:
        info["CpuLoadSource"] = sample.source
    if sample.percent is not None:
        info["CpuLoad"] = str(round(sample.percent, 2))


def cpu_load_sample(info: dict[str, Any]) -> float | None:
    """Measured CPU percent from a process_info snapshot, or None if absent.

    A missing ``CpuLoad`` is not a real 0% load. Historical rows from before
    this collector, and the first sample after start, have no percent.
    """
    if "CpuLoad" not in info or info.get("CpuLoad") in (None, ""):
        return None
    try:
        return max(0.0, min(100.0, float(info["CpuLoad"])))
    except (TypeError, ValueError):
        return None


def _compute_cpu_load(info: dict[str, Any]) -> float:
    # The Metrics chart and StatsResponse.cpu_load are floats. When no sample
    # exists, keep the API compatible with 0.0; cpu_load_sample() is the
    # distinction between a missing sample and a measured idle host.
    sample = cpu_load_sample(info)
    return 0.0 if sample is None else sample


def _compute_memory_usage_mb(info: dict[str, Any]) -> float:
    return _to_float(info.get("PoolUsed_MB"), 0.0)


@cache(ttl=5, key_prefix="angie")
def get_stats() -> dict[str, Any]:
    info = get_process_info()
    stats_rows = get_backend_stats()
    listeners = [s for s in stats_rows if s.get("type") == "0"]
    backends = [s for s in stats_rows if s.get("type") == "1"]
    return {
        "process_id": _to_int(info.get("Pid")),
        "cpu_load": _compute_cpu_load(info),
        "memory_usage": _compute_memory_usage_mb(info),
        "current_connections": _to_int(info.get("CurrConns")),
        "max_connections": _to_int(info.get("Maxconn")),
        "total_requests": _to_int(info.get("CumReq")),
        "bytes_in": _to_int(info.get("CumInBytes")),
        "bytes_out": _to_int(info.get("TotalBytesOut")),
        "listeners": listeners,
        "backends": backends,
    }


# Requests of Angie itself, to renew an old copy.
_CACHE_REFRESHED = ("expired", "revalidated")


def _cache_total(zone: dict[str, Any], states: tuple[str, ...], counter: str) -> int:
    return sum(_to_int((zone.get(state) or {}).get(counter)) for state in states)


def _cache_visitors(zone: dict[str, Any], counter: str) -> tuple[int, int]:
    """What visitors got from the cache, and what from the backend.

    Not in it: `bypass`, for requests that no cache rule allows to be cached.
    They are not looked up, so they say nothing about how well the cache works.

    A visitor gets an old copy (`stale`) at once, and Angie renews it in the
    background (`proxy_cache_background_update`). It counts that request too:
    as `expired` or `revalidated`, or as one more `stale` if the backend failed.
    So half of all these are visitors.
    """
    old = _cache_total(zone, ("stale", *_CACHE_REFRESHED), counter)
    return _cache_total(zone, ("hit", "updating"), counter) + (old + 1) // 2, _cache_total(zone, ("miss",), counter)


@cache(ttl=5, key_prefix="angie")
def get_cache_zone_stats() -> dict[str, dict[str, int]]:
    """Counters of each cache zone since Angie started, and how full it is now, by the zone's name.

    `bytes_saved` is what visitors got from the cache. `memory_*` is the index
    in shared memory, `disk_*` the stored responses, in bytes. A size of 0 is
    not known.
    """
    out: dict[str, dict[str, int]] = {}
    slabs = _fetch_status("slabs")
    for name, zone in _fetch_status("http/caches").items():
        if not isinstance(zone, dict):
            continue
        hits, misses = _cache_visitors(zone, "responses")
        pages = (slabs.get(name) or {}).get("pages") or {}
        pages_used = _to_int(pages.get("used"))
        out[name] = {
            "hits": hits,
            "misses": misses,
            "refreshes": _cache_total(zone, _CACHE_REFRESHED, "responses"),
            "bytes_saved": _cache_visitors(zone, "bytes")[0],
            "memory_used": pages_used * _ANGIE_PAGE_SIZE,
            "memory_size": (pages_used + _to_int(pages.get("free"))) * _ANGIE_PAGE_SIZE,
            "disk_used": _to_int(zone.get("size")),
            "disk_size": _to_int(zone.get("max_size")),
        }
    return out


def get_bytes_saved() -> dict[int, dict[str, int]]:
    """How many bytes smaller responses got since Angie started, by the ID of
    the backend and by what did it: `compress` (zstd and brotli), `gzip` or
    `webp`. Reloads do not reset it."""
    from .angie import SAVED_ZONE

    out: dict[int, dict[str, int]] = {}
    for key, value in _fetch_status(f"http/metric_zones/{SAVED_ZONE}/metrics").items():
        backend_id, _, how = key.partition(".")
        if how:
            out.setdefault(_to_int(backend_id), {})[how] = _to_int(value)
    return out


# ---------------------------------------------------------------------------
# Live status — structured (un-flattened) view of the Angie /status/ tree for
# the Metrics → Status tab. The HAProxy-shaped rows above stay untouched for
# their existing consumers (MCP, /haproxy-stats, snapshot sampling).
# ---------------------------------------------------------------------------

LIVE_SLAB_WARN_PCT = 80
LIVE_SLAB_CRIT_PCT = 95
LIVE_CACHE_WARN_PCT = 95
LIVE_CONN_WARN_PCT = 80

# Last cumulative dropped-connection count seen, so a *rising* counter (rather
# than a stale historic total) raises the alert. The baseline is shared through
# Valkey so every worker compares against the same previous snapshot; the
# process-local copy only covers a Valkey outage.
_DROPPED_BASELINE_KEY = "angie:live:dropped_baseline"
_last_dropped: dict[str, int] = {}


def _dropped_rise(dropped: int) -> int:
    """Increase in Angie's dropped-connection counter since the last snapshot.

    A counter that went down (Angie restart) re-baselines without alerting.
    """
    shared = cache_get(_DROPPED_BASELINE_KEY)
    previous = shared if isinstance(shared, int) else _last_dropped.get("value")
    _last_dropped["value"] = dropped
    cache_set(_DROPPED_BASELINE_KEY, dropped, ttl=3600)
    if previous is None or dropped <= previous:
        return 0
    return dropped - previous


def _pct(used: float, total: float) -> int:
    if total <= 0:
        return 0
    return min(100, int(round(used * 100 / total)))


def _live_peer(addr: str, peer: dict[str, Any]) -> dict[str, Any]:
    health = peer.get("health") or {}
    selected = peer.get("selected") or {}
    data = peer.get("data") or {}
    state = _peer_state(peer)
    max_conns = peer.get("max_conns")
    max_conns = _to_int(max_conns) if max_conns is not None else None
    current = _to_int(selected.get("current"))
    busy = state == "busy" or bool(max_conns and current >= max_conns)
    responses = _hrsp_buckets(peer.get("responses") or {})
    return {
        "address": addr,
        "server": peer.get("server") or addr,
        "service": peer.get("service") or "",
        "state": state,
        "backup": bool(peer.get("backup")),
        "weight": _to_int(peer.get("weight"), 1),
        "max_conns": max_conns,
        "connections": current,
        "busy": busy,
        "selected_total": _to_int(selected.get("total")),
        "last_selected": selected.get("last"),
        "fails": _to_int(health.get("fails")),
        "unavailable": _to_int(health.get("unavailable")),
        "downtime_ms": _to_int(health.get("downtime")),
        "downstart": health.get("downstart"),
        "header_time_ms": _to_float(health.get("header_time")),
        "response_time_ms": _to_float(health.get("response_time")),
        "bytes_in": _to_int(data.get("received")),
        "bytes_out": _to_int(data.get("sent")),
        "responses": {k.removeprefix("hrsp_"): v for k, v in responses.items()},
    }


def _live_upstreams(http: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for name, upstream in sorted((http.get("upstreams") or {}).items()):
        if not isinstance(upstream, dict):
            continue
        peers = [
            _live_peer(addr, peer)
            for addr, peer in (upstream.get("peers") or {}).items()
            if isinstance(peer, dict)
        ]
        states = [p["state"] for p in peers]
        if not peers:
            status = "empty"
        elif all(s == "down" for s in states):
            status = "down"
        elif any(s in ("down", "unavail") for s in states):
            status = "degraded"
        else:
            status = "up"
        out.append({
            "name": name,
            "status": status,
            "keepalive": _to_int(upstream.get("keepalive")),
            "zone": upstream.get("zone") or "",
            "peers_up": sum(1 for s in states if s == "up"),
            "peers": peers,
        })
    return out


def _live_server_zones(http: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for name, zone in sorted((http.get("server_zones") or {}).items()):
        if not isinstance(zone, dict):
            continue
        req = zone.get("requests") or {}
        data = zone.get("data") or {}
        ssl = zone.get("ssl") or {}
        out.append({
            "name": name,
            "processing": _to_int(req.get("processing")),
            "requests_total": _to_int(req.get("total")),
            "discarded": _to_int(req.get("discarded")),
            "responses": {k.removeprefix("hrsp_"): v for k, v in _hrsp_buckets(zone.get("responses") or {}).items()},
            "bytes_in": _to_int(data.get("received")),
            "bytes_out": _to_int(data.get("sent")),
            "ssl": {
                "handshaked": _to_int(ssl.get("handshaked")),
                "reused": _to_int(ssl.get("reused")),
                "timedout": _to_int(ssl.get("timedout")),
                "failed": _to_int(ssl.get("failed")),
            },
        })
    return out


def _live_shared_zones(root: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for name, zone in sorted((root.get("slabs") or {}).items()):
        if not isinstance(zone, dict):
            continue
        pages = zone.get("pages") or {}
        used = _to_int(pages.get("used"))
        free = _to_int(pages.get("free"))
        total = used + free
        out.append({
            "name": name,
            "pages_used": used,
            "pages_free": free,
            "pages_total": total,
            "percent_used": _pct(used, total),
            "bytes_total": total * _ANGIE_PAGE_SIZE,
            "reserved": name in RESERVED_ZONES,
        })
    return out


def _live_caches(root: dict[str, Any], http: dict[str, Any]) -> list[dict[str, Any]]:
    zones = http.get("caches") or root.get("caches") or {}
    out: list[dict[str, Any]] = []
    if not isinstance(zones, dict):
        return out
    for name, zone in sorted(zones.items()):
        if not isinstance(zone, dict):
            continue
        # As on the Caching page.
        hits, misses = _cache_visitors(zone, "responses")
        total = hits + misses
        size = _to_int(zone.get("size"))
        max_size = _to_int(zone.get("max_size") or zone.get("limit_size"))
        out.append({
            "name": name,
            "cold": bool(zone.get("cold")),
            "size": size,
            "max_size": max_size,
            "percent_used": _pct(size, max_size),
            "hits": hits,
            "misses": misses,
            "hit_ratio": round(hits * 100 / total, 1) if total else None,
            "bytes_served": _cache_visitors(zone, "bytes")[0],
        })
    return out


def _live_alerts(
    upstreams: list[dict[str, Any]],
    shared_zones: list[dict[str, Any]],
    caches: list[dict[str, Any]],
    connections: dict[str, Any],
) -> dict[str, Any]:
    """Problems (red) and warnings (amber) derived from the live snapshot.

    Items carry a machine ``kind`` + raw ``value`` so the UI can localise them.
    """
    items: list[dict[str, Any]] = []

    def add(severity: str, kind: str, target: str, value: Any = None) -> None:
        items.append({"severity": severity, "kind": kind, "target": target, "value": value})

    for up in upstreams:
        if up["status"] == "down":
            add("problem", "upstream_down", up["name"])
            continue
        for peer in up["peers"]:
            target = f"{up['name']} / {peer['server']}"
            if peer["state"] == "down":
                add("problem", "peer_down", target)
            elif peer["state"] == "unavail":
                add("warning", "peer_unavailable", target)
            if peer["busy"]:
                add("warning", "peer_busy", target, peer["connections"])

    for zone in shared_zones:
        if zone["reserved"]:
            continue
        if zone["percent_used"] >= LIVE_SLAB_CRIT_PCT:
            add("problem", "zone_full", zone["name"], zone["percent_used"])
        elif zone["percent_used"] >= LIVE_SLAB_WARN_PCT:
            add("warning", "zone_high", zone["name"], zone["percent_used"])

    for cache_zone in caches:
        if cache_zone["max_size"] and cache_zone["percent_used"] >= LIVE_CACHE_WARN_PCT:
            add("warning", "cache_full", cache_zone["name"], cache_zone["percent_used"])

    rise = _dropped_rise(_to_int(connections.get("dropped")))
    if rise:
        add("warning", "connections_dropped", "connections", rise)
    max_conns = _to_int(connections.get("max"))
    if max_conns and _pct(_to_int(connections.get("active")), max_conns) >= LIVE_CONN_WARN_PCT:
        add("warning", "connections_high", "connections", _to_int(connections.get("active")))

    problems = sum(1 for i in items if i["severity"] == "problem")
    warnings = sum(1 for i in items if i["severity"] == "warning")
    return {"problems": problems, "warnings": warnings, "items": items}


@cache(ttl=5, key_prefix="angie")
def get_live_status() -> dict[str, Any]:
    """Structured live view of the Angie status tree (peers, zones, slabs, caches)."""
    from .proxy_engine import is_haproxy

    if is_haproxy():
        rows = _haproxy_stat_rows()
        if not rows:
            return {"available": False}
        return {"available": True, "engine": "haproxy", "rows": rows}
    root = _fetch_status()
    if not root:
        return {"available": False}
    http = root.get("http") or _fetch_status("http")
    conn = root.get("connections") or {}
    angie_info = root.get("angie") or {}

    connections = {
        "active": _to_int(conn.get("active")),
        "idle": _to_int(conn.get("idle")),
        "accepted": _to_int(conn.get("accepted")),
        "dropped": _to_int(conn.get("dropped")),
        "max": _connection_capacity(),
    }
    upstreams = _live_upstreams(http)
    server_zones = _live_server_zones(http)
    shared_zones = _live_shared_zones(root)
    caches = _live_caches(root, http)
    return {
        "available": True,
        "angie": {
            "version": str(angie_info.get("version", "")),
            "build_time": angie_info.get("build_time"),
            "address": angie_info.get("address"),
            "generation": _to_int(angie_info.get("generation")),
            "load_time": angie_info.get("load_time"),
        },
        "connections": connections,
        "upstreams": upstreams,
        "server_zones": server_zones,
        "shared_zones": shared_zones,
        "caches": caches,
        "alerts": _live_alerts(upstreams, shared_zones, caches, connections),
    }
