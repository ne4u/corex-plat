"""HAProxy's statistics in the shape of Angie's status tree.

`stats.py` and the pages behind it read one shape for both proxies. HAProxy
has its numbers in three commands of the runtime socket. All count from the
last reload on: a reload starts a new process.
"""

import csv
import io
from datetime import UTC, datetime, timedelta
from typing import Any

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..core.valkey_client import cache

settings = get_settings()

_COMMANDS = ("show info", "show cache", "show stat")
_MARK = "@@corex@@"
# What two sections of one listener or backend have together.
_SUMS = frozenset((
    "qcur scur stot bin bout dreq dresp ereq econ eresp wretr wredis rate req_rate req_tot cli_abrt srv_abrt lbtot "
    "hrsp_1xx hrsp_2xx hrsp_3xx hrsp_4xx hrsp_5xx hrsp_other comp_in comp_out comp_byp comp_rsp conn_rate conn_tot "
    "connect reuse cache_lookups cache_hits ssl_sess ssl_reused_sess ssl_failed_handshake"
).split())
_STATES = {"UP": "up", "NO": "up", "OPEN": "up", "DOWN": "down", "MAINT": "down", "DRAIN": "draining", "NOLB": "draining"}


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


@cache(ttl=5, key_prefix="angie")
def _texts() -> dict[str, str]:
    """The answers to `_COMMANDS`. Empty if HAProxy cannot be asked."""
    if getattr(settings, "SWARM_MODE", False):
        # There is no container to run a command in, but its receiver answers.
        from . import dataplane

        return dataplane.get_runtime_texts()
    from .runtime import get_runtime

    script = "; ".join(
        f"echo '{command}' | socat stdio {settings.HAPROXY_SOCKET_PATH} && echo '{_MARK}'" for command in _COMMANDS)
    code, output = get_runtime().dataplane_exec(["sh", "-c", script], timeout=8)
    answers = output.split(_MARK)
    return dict(zip(_COMMANDS, answers)) if code == 0 and len(answers) > len(_COMMANDS) else {}


def parse_rows(text: str) -> list[dict[str, Any]]:
    """The rows of `show stat` without those of coreX itself (`cx:…`). A listener
    or backend can have more than one section (`web`, `web:h2`), here it is one."""
    text = text.strip().removeprefix("# ")
    if not text.startswith("pxname,"):
        return []
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in csv.DictReader(io.StringIO(text)):
        name, server = raw.get("pxname") or "", raw.get("svname") or ""
        if not name or name.startswith("cx:"):
            continue
        row = {key: value for key, value in raw.items() if key and key != "-" and value is not None}
        row["pxname"] = name.partition(":")[0]
        known = rows.setdefault((row["pxname"], server), row)
        if known is not row:
            for key in _SUMS:
                if row.get(key):
                    known[key] = str(_int(known.get(key)) + _int(row[key]))
    return list(rows.values())


def rows() -> list[dict[str, Any]]:
    return parse_rows(_texts().get("show stat", ""))


def info() -> dict[str, str]:
    pairs = (line.partition(":") for line in _texts().get("show info", "").splitlines())
    return {key.strip(): value.strip() for key, colon, value in pairs if colon}


def process_info() -> dict[str, Any]:
    """As `stats.get_process_info` has it for Angie."""
    raw = info()
    if not raw:
        return {}
    received = sum(_int(row.get("bin")) for row in rows() if row.get("svname") == "FRONTEND")
    return {
        "Pid": raw.get("Pid", "0"),
        "Name": "HAProxy",
        "Version": raw.get("Version", ""),
        "CurrConns": raw.get("CurrConns", "0"),
        "ConnAccepted": raw.get("CumConns", "0"),
        "Maxconn": raw.get("Maxconn", "0"),
        "CumReq": raw.get("CumReq", "0"),
        "CumInBytes": str(received),
        "TotalBytesOut": raw.get("TotalBytesOut", "0"),
        "Idle_pct": raw.get("Idle_pct", "0"),
        "PoolUsed_MB": raw.get("PoolUsed_MB", "0"),
    }


def _responses(row: dict[str, Any]) -> dict[str, int]:
    """By a status code of each class: HAProxy counts the classes only."""
    return {code: _int(row.get(f"hrsp_{code[0]}xx")) for code in ("100", "200", "300", "400", "500")}


def _peer(row: dict[str, Any]) -> dict[str, Any]:
    status = str(row.get("status") or "")
    down = _int(row.get("lastchg")) if _STATES.get(status.partition(" ")[0].upper()) == "down" else 0
    peer = {
        "server": row["svname"],
        "state": _STATES.get(status.partition(" ")[0].upper(), status.lower() or "unknown"),
        "weight": _int(row.get("uweight") or row.get("weight") or 1),
        "backup": _int(row.get("bck")) > 0,
        "selected": {"current": _int(row.get("scur")), "total": _int(row.get("lbtot"))},
        "health": {
            "fails": _int(row.get("econ")) + _int(row.get("eresp")),
            "unavailable": _int(row.get("chkdown")),
            "downtime": _int(row.get("downtime")) * 1000,
            "header_time": _int(row.get("rtime")),
            "response_time": _int(row.get("ttime")),
        },
        "data": {"received": _int(row.get("bout")), "sent": _int(row.get("bin"))},
        "responses": _responses(row),
    }
    if down:
        peer["health"]["downstart"] = (datetime.now(UTC) - timedelta(seconds=down)).isoformat(timespec="seconds")
    if limit := _int(row.get("slim")):
        peer["max_conns"] = limit
    return peer


def _free_blocks(text: str) -> dict[str, int]:
    """Of each cache, how many of its blocks of 1 KB are free."""
    free = {}
    for line in text.splitlines():
        # 0xffffa2b6f080: cache_6 (shctx:0xffffa2b6f000, available blocks:102400)
        name, _, rest = line.partition(": ")[2].partition(" (shctx:")
        if rest:
            free[name] = _int(rest.partition("available blocks:")[2].rstrip(")"))
    return free


def _caches(by_name: dict[str, dict[str, Any]], text: str) -> dict[str, dict[str, Any]]:
    """By the names that Angie's caches have."""
    from ..models.models import Backend, CacheConfig
    from .angie import _cache_zone, _safe_name
    from .haproxy_backends import cache_name, cache_size_mb

    free = _free_blocks(text)
    caches: dict[str, dict[str, Any]] = {}
    with SessionLocal() as db:
        for config, backend in db.query(CacheConfig, Backend).join(Backend, CacheConfig.backend_id == Backend.id):
            row = by_name.get(_safe_name(backend.name))
            if row is None or cache_name(backend) not in free:
                continue
            hits = _int(row.get("cache_hits"))
            size = cache_size_mb(config) << 20
            caches[_cache_zone(backend.name)] = {
                # HAProxy does not count the bytes of hits. This takes them for
                # responses of average size.
                "hit": {"responses": hits,
                        "bytes": _int(row.get("bout")) * hits // max(1, _int(row.get("req_tot")))},
                "miss": {"responses": _int(row.get("cache_lookups")) - hits},
                "size": max(0, size - (free[cache_name(backend)] << 10)),
                "max_size": size,
            }
    return caches


def bytes_saved() -> dict[int, dict[str, int]]:
    """As `stats.get_bytes_saved`. HAProxy has one counter for all encodings,
    so all of it is `compress` here."""
    from ..models.models import Backend
    from .angie import _safe_name

    by_name = {row["pxname"]: row for row in rows() if row.get("svname") == "BACKEND"}
    out = {}
    with SessionLocal() as db:
        for backend_id, name in db.query(Backend.id, Backend.name):
            row = by_name.get(_safe_name(name)) or {}
            if _int(row.get("comp_rsp")):
                out[backend_id] = {"compress": max(0, _int(row.get("comp_in")) - _int(row.get("comp_out")))}
    return out


def status() -> dict[str, Any]:
    """The branches of Angie's `/status/` that HAProxy has numbers for."""
    raw = info()
    if not raw:
        return {}
    zones: dict[str, Any] = {}
    upstreams: dict[str, Any] = {}
    backends: dict[str, dict[str, Any]] = {}
    for row in rows():
        name = row["pxname"]
        if row["svname"] == "FRONTEND":
            zones[name] = {
                "requests": {"processing": _int(row.get("scur")), "total": _int(row.get("req_tot") or row.get("stot")),
                             "discarded": _int(row.get("dreq"))},
                "responses": _responses(row),
                "data": {"received": _int(row.get("bin")), "sent": _int(row.get("bout"))},
                "ssl": {"handshaked": _int(row.get("ssl_sess")), "reused": _int(row.get("ssl_reused_sess")),
                        "failed": _int(row.get("ssl_failed_handshake"))},
            }
        elif row["svname"] == "BACKEND":
            backends[name] = row
            upstreams.setdefault(name, {"peers": {}})
        else:
            address = row.get("addr") or row["svname"]
            peers = upstreams.setdefault(name, {"peers": {}})["peers"]
            peers[address if address not in peers else f"{address} ({row['svname']})"] = _peer(row)
    loaded = datetime.now(UTC) - timedelta(seconds=_int(raw.get("Uptime_sec")))
    return {
        "angie": {"version": raw.get("Version", ""), "load_time": loaded.isoformat(timespec="seconds")},
        "connections": {"active": _int(raw.get("CurrConns")), "accepted": _int(raw.get("CumConns"))},
        "http": {"server_zones": zones, "upstreams": upstreams,
                 "caches": _caches(backends, _texts().get("show cache", ""))},
    }
