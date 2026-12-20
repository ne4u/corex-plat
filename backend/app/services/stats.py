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
from ..core.valkey_client import cache

logger = logging.getLogger(__name__)
settings = get_settings()

_ANGIE_PAGE_SIZE = 4096  # nginx slab page size used for slabs memory math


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
        logger.warning("angie api fetch %s failed: %s", path or "/", exc)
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


def _peer_to_server_row(upstream: str, addr: str, peer: dict[str, Any]) -> dict[str, Any]:
    health = peer.get("health", {}) or {}
    data = peer.get("data", {}) or {}
    selected = peer.get("selected", {}) or {}
    state = str(peer.get("state", "unknown")).upper()  # up/down/unavail/checking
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
        states.append(str(peer.get("state", "unknown")).lower())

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


@cache(ttl=5, key_prefix="angie")
def get_process_info() -> dict[str, Any]:
    """Normalize the Angie ``/status/`` root into the ``show info`` key/value
    shape metrics.py reads (CurrConns/Maxconn/CumReq/CumInBytes/…)."""
    root = _fetch_status()
    if not root:
        return {}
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
    for zone in (root.get("slabs") or {}).values():
        shm_used_pages += _to_int((zone.get("pages") or {}).get("used"))

    angie_info = root.get("angie", {}) or {}
    return {
        "Pid": "0",  # OSS api tree exposes no pid; dataplane_version fills in
        "Name": "Angie",
        "Version": str(angie_info.get("version", "")),
        "ConfigGeneration": str(angie_info.get("generation", "")),
        "ConfigLoadTime": str(angie_info.get("load_time", "")),
        "CurrConns": str(conn.get("active", 0)),
        "ConnAccepted": str(conn.get("accepted", 0)),
        "ConnDropped": str(conn.get("dropped", 0)),
        "ConnIdle": str(conn.get("idle", 0)),
        "Maxconn": str(getattr(settings, "ANGIE_MAXCONN", 65535)),
        "CumReq": str(total_req),
        "CumInBytes": str(bytes_in),
        "TotalBytesOut": str(bytes_out),
        "PoolUsed_MB": str(round(shm_used_pages * _ANGIE_PAGE_SIZE / (1024 * 1024), 3)),
    }


@cache(ttl=5, key_prefix="angie")
def get_backend_stats() -> list[dict[str, Any]]:
    """Translate /status/http/ into pseudo-CSV rows (frontend/backend/server)."""
    http = _fetch_status("http")
    rows: list[dict[str, Any]] = []
    for name, zone in (http.get("server_zones") or {}).items():
        rows.append(_zone_to_frontend_row(name, zone))
    for name, upstream in (http.get("upstreams") or {}).items():
        rows.append(_upstream_to_backend_row(name, upstream))
        for addr, peer in (upstream.get("peers") or {}).items():
            rows.append(_peer_to_server_row(name, addr, peer))
    return rows


def _compute_cpu_load(info: dict[str, Any]) -> float:
    # OSS /status/ exposes no CPU metric — report 0 rather than fabricating.
    # (The old HAProxy Idle_pct inversion is gone; worker CPU can be added
    # later via /proc inside the dataplane container if needed.)
    return _to_float(info.get("CpuLoad"), 0.0)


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


@cache(ttl=5, key_prefix="angie")
def get_cache_zone_stats() -> dict[str, Any]:
    """Translate ``/status/caches`` into the varnishstat-shaped dict
    cache_metrics.py stores per snapshot (cache_hit/cache_miss/n_object…).

    Angie reports per-zone ``hit``/``miss``/``expired``/``stale``/``updating``/
    ``bypass``/``revalidated`` objects with ``responses``+``bytes`` counters;
    we sum them across zones. ``n_object``/``n_lru_nuked`` have no direct OSS
    equivalent — ``size``/``limit_size`` are reported instead.
    """
    tree = _fetch_status("caches")
    zones = tree.get("caches", tree) if isinstance(tree, dict) else {}
    out = {"cache_hit": 0, "cache_miss": 0, "n_object": 0, "n_lru_nuked": 0,
           "bytes_served": 0, "size": 0, "limit_size": 0}
    if not isinstance(zones, dict):
        return out
    for zone in zones.values():
        if not isinstance(zone, dict):
            continue
        zone_responses = 0
        for bucket in ("hit", "miss", "bypass", "expired", "stale", "updating", "revalidated"):
            b = zone.get(bucket) or {}
            resp = _to_int(b.get("responses"))
            zone_responses += resp
            if bucket == "hit":
                out["cache_hit"] += resp
            else:
                out["cache_miss"] += resp
            out["bytes_served"] += _to_int(b.get("bytes"))
        out["size"] += _to_int(zone.get("size"))
        out["limit_size"] += _to_int(zone.get("limit_size"))
        # `entries` is not exposed by OSS; approximate object count from
        # the zone's total responses for schema compatibility.
        out["n_object"] += zone_responses
    return out


def get_lua_module_stats() -> dict[str, Any]:
    """Bytes-saved counters from the compression/webp path.

    The HAProxy-era Rust modules reported via ``show compress-stats`` /
    ``show webp-stats`` CLI commands. Under Angie these counters come from
    the xngin status tree (``/status/http/xngin``) and Angie cache stats —
    placeholder zeroes until the agent+xngin reporting lands in Phase 2.
    """
    return {"brotli_zstd_bytes_saved": 0, "webp_bytes_saved": 0}
