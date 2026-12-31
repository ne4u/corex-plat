"""Shared-zone viewer — the Angie replacement for the HAProxy stick-table viewer.

Sources zone state from the Angie ``api`` module's ``/status/`` tree:

- ``http.limit_reqs.<zone>``  — rate-limit zones (pass/rejected counters)
- ``http.limit_conns.<zone>`` — connection-limit zones
- ``http.caches.<zone>``      — proxy_cache zones (hit/miss/size counters)
- ``slabs.<zone>``            — shared-memory zones (pages/slots usage)
- ``http.xngin.groups.<g>``   — xngin agent-group stats

Agent-side state the status tree can't see (ban tables, rate-limit
windows, beacon trust) comes from the policy-agent's debug API
(``POLICY_AGENT_DEBUG_URL``, ``/debug/*`` endpoints) — merged in as
``agent:*`` tables. Agent tables support ``clear`` via ``POST
/debug/clear``; engine-zone counters remain read-only.

API contract is identical to the old service (``list_tables`` / ``get_table`` /
``clear_*`` returning the same dict shapes) so the System → Diagnostics UI and its
tests keep working.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from ..core import valkey_client
from ..core.config import get_settings
from .policy_debug import debug_auth_headers
from .stats import _fetch_status

logger = logging.getLogger(__name__)
settings = get_settings()


def _cache_key(name: str) -> str:
    return f"stick_table:{name}"


def _invalidate_cache(name: str) -> None:
    client = valkey_client._get_client()
    if not client:
        return
    try:
        client.delete(_cache_key(name))
    except Exception:
        valkey_client._reset_client()


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _flatten_counters(obj: Any, prefix: str = "") -> dict[str, str]:
    """Flatten a nested status subtree into dotted ``name -> str(value)``."""
    out: dict[str, str] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.update(_flatten_counters(v, f"{prefix}{k}."))
    elif obj is not None:
        out[prefix.rstrip(".")] = str(obj)
    return out


def _zones() -> dict[str, dict[str, Any]]:
    """Return {display_name: {type, size, used, counters}} for every zone."""
    root = _fetch_status()
    http = root.get("http", {}) or {}
    zones: dict[str, dict[str, Any]] = {}

    for name, z in (http.get("limit_reqs") or {}).items():
        counters = _flatten_counters(z)
        used = _int(z.get("pass", 0)) + _int(z.get("rejected", 0))
        zones[f"limit_req:{name}"] = {"type": "limit_req", "size": 0, "used": used, "counters": counters}

    for name, z in (http.get("limit_conns") or {}).items():
        counters = _flatten_counters(z)
        used = _int(z.get("passed", 0)) + _int(z.get("rejected", 0))
        zones[f"limit_conn:{name}"] = {"type": "limit_conn", "size": 0, "used": used, "counters": counters}

    for name, z in (http.get("caches") or {}).items():
        counters = _flatten_counters(z)
        # Angie's `size` is what the cache takes now, `max_size` its limit.
        zones[f"cache:{name}"] = {
            "type": "cache",
            "size": _int(z.get("max_size", z.get("size", 0))),
            "used": _int(z.get("used", _int(z.get("size", 0)))),
            "counters": counters,
        }

    for name, z in (root.get("slabs") or {}).items():
        counters = _flatten_counters(z)
        used_pages = _int((z.get("pages") or {}).get("used", 0))
        total_pages = used_pages + _int((z.get("pages") or {}).get("free", 0))
        zones[f"slab:{name}"] = {"type": "slab", "size": total_pages, "used": used_pages, "counters": counters}

    for name, g in ((http.get("xngin") or {}).get("groups") or {}).items():
        counters = _flatten_counters(g)
        zones[f"xngin:{name}"] = {"type": "xngin_group", "size": 0, "used": 0, "counters": counters}

    return zones


# ---------------------------------------------------------------------------
# Policy-agent debug API — agent-side tables (bans/rate keys/trust)
# ---------------------------------------------------------------------------


def _agent_url() -> str:
    return getattr(settings, "POLICY_AGENT_DEBUG_URL", "http://policy-agent:9200").rstrip("/")


def _agent_get(path: str) -> Any | None:
    try:
        with httpx.Client(base_url=_agent_url(), timeout=3.0) as c:
            r = c.get(path, headers=debug_auth_headers())
            r.raise_for_status()
            return r.json()
    except Exception as e:
        logger.debug("policy-agent debug API %s unavailable: %s", path, e)
        return None


def _agent_zones() -> dict[str, dict[str, Any]]:
    """Agent-side tables — bans, rate-limit windows, beacon trust.

    Entries carry the real per-key state the engine's counters-only
    zones can't expose; ``used`` = live entry count.
    """
    zones: dict[str, dict[str, Any]] = {}

    bans = _agent_get("/debug/bans")
    if bans is not None:
        counters: dict[str, str] = {}
        xdp_ips = set(bans.get("xdp_ips") or [])

        def _edge(ip: str) -> str:
            return " xdp=mirrored" if ip in xdp_ips else ""

        for ip, ttl in bans.get("ips") or []:
            counters[f"ip:{ip}"] = f"expires_in={ttl}s{_edge(ip)}"
        for ip, ttl in bans.get("edge_ips") or []:
            counters[f"edge-ip:{ip}"] = f"expires_in={ttl}s xdp-only{_edge(ip)}"
        for fp, ttl in bans.get("ja4s") or []:
            counters[f"ja4:{fp}"] = f"expires_in={ttl}s"
        for fp, ttl in bans.get("ja4ts") or []:
            counters[f"ja4t:{fp}"] = f"expires_in={ttl}s"
        for key, ttl in bans.get("keys") or []:
            counters[f"key:{key}"] = f"expires_in={ttl}s"
        zones["agent:bans"] = {
            "type": "agent_bans", "size": 0, "used": len(counters),
            "counters": counters, "agent_table": "bans",
        }

    rl = _agent_get("/debug/ratelimits")
    if rl is not None:
        counters = {}
        for e in rl.get("entries") or []:
            counters[f"{e['ns']}|{e['rule']}|{e['key']}"] = (
                f"count={e['count']} newest_age={e['newest_age_secs']}s")
        # Strict HA counters are central. The enforcing agent keeps only a
        # warm local shadow, so an arbitrary replica's local entries are not
        # a complete zones view. Central metadata deliberately exposes the
        # key hash rather than user IDs/API keys/header values.
        for e in rl.get("shared_entries") or []:
            key_hash = str(e.get("key_hash") or "")[:12]
            algorithm = e.get("algorithm") or "sliding"
            count = e.get("count")
            count_txt = f"shared_count={count}" if count is not None else "shared_count=unknown"
            counters[f"shared|{e.get('ns')}|{e.get('rule')}|{key_hash}"] = (
                f"{count_txt} algorithm={algorithm}"
            )
        zones["agent:rate_limits"] = {
            "type": "agent_ratelimit", "size": 0, "used": len(counters),
            "counters": counters, "agent_table": "ratelimits",
        }

    pp = _agent_get("/debug/page_protect")
    if pp is not None:
        counters = {}
        for item in pp.get("trusted_ips") or []:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                ip, ttl = item[0], item[1]
                counters[f"ip:{ip}"] = f"expires_in={ttl}s"
        counters["cxids"] = str(pp.get("live_cxids", 0))
        zones["agent:beacon_trust"] = {
            # Without `cxids`, which is a number and not an entry.
            "type": "agent_beacon_trust", "size": 0, "used": len(counters) - 1,
            "counters": counters, "agent_table": "trusted",
        }

    return zones


def _haproxy_socket(command: str) -> str:
    from .runtime import get_runtime

    code, output = get_runtime().dataplane_exec(
        ["sh", "-c", f"echo {command!r} | socat stdio {settings.HAPROXY_SOCKET_PATH}"],
        timeout=8,
    )
    return output if code == 0 else ""


def _haproxy_zones() -> dict[str, dict[str, Any]]:
    """HAProxy stick tables, plus the agent debug tables."""
    zones: dict[str, dict[str, Any]] = {}
    listing = _haproxy_socket("show table")
    names: list[str] = []
    for line in listing.splitlines():
        # `# table: backend, type: ip, size:1024, used:3`
        if "table:" not in line:
            continue
        name = line.split("table:", 1)[1].split(",", 1)[0].strip()
        if name:
            names.append(name)
    for name in names:
        dump = _haproxy_socket(f"show table {name}")
        counters: dict[str, str] = {}
        for line in dump.splitlines():
            if not line or line.startswith("#"):
                continue
            key = ""
            for part in line.split():
                if part.startswith("key="):
                    key = part.split("=", 1)[1]
                    break
            if key:
                counters[key] = line
        zones[f"stick:{name}"] = {
            "type": "stick_table",
            "size": 0,
            "used": len(counters),
            "counters": counters,
        }
    return zones


def _all_zones() -> dict[str, dict[str, Any]]:
    from .proxy_engine import is_haproxy

    zones = _zones()
    if is_haproxy():
        zones.update(_haproxy_zones())
    zones.update(_agent_zones())
    return zones


# ---------------------------------------------------------------------------
# Public API — same signatures as the HAProxy version
# ---------------------------------------------------------------------------


def list_tables() -> list[dict[str, Any]]:
    """Return a list of all shared zones with type/size/used counts."""
    zones = _all_zones()
    return [
        {"name": name, "type": z["type"], "size": z["size"], "used": z["used"]}
        for name, z in sorted(zones.items())
    ]


def get_table(
    name: str,
    limit: int = 100,
    offset: int = 0,
    search: str | None = None,
) -> dict[str, Any]:
    """Fetch a paginated slice of a zone's counter "entries".

    Counters are flattened to entries of the form
    ``{key: <counter.path>, use: 0, exp: 0, stores: {value: <v>}}`` so the
    existing dynamic-store-columns UI renders them without changes.
    """
    max_page = getattr(settings, "STICK_TABLE_MAX_PAGE_SIZE", 500)
    limit = max(1, min(limit, max_page))
    offset = max(0, offset)

    zones = _all_zones()
    zone = zones.get(name)
    if zone is None:
        return {
            "name": name,
            "type": "",
            "size": 0,
            "used": 0,
            "total": 0,
            "offset": offset,
            "limit": limit,
            "entries": [],
        }

    entries = [
        {"key": key, "use": 0, "exp": 0, "stores": {"value": val}}
        for key, val in sorted(zone["counters"].items())
    ]
    if search:
        s_lower = search.lower()
        entries = [e for e in entries if s_lower in e["key"].lower()]

    total = len(entries)
    return {
        "name": name,
        "type": zone["type"],
        "size": zone["size"],
        "used": zone["used"],
        "total": total,
        "offset": offset,
        "limit": limit,
        "entries": entries[offset : offset + limit],
    }


def clear_entry(name: str, key: str) -> dict[str, Any]:
    """Per-entry clear isn't exposed by either API — the engine's status
    tree is read-only and the agent clears whole tables only."""
    return {"ok": False, "cleared": 0}


def clear_table(name: str) -> dict[str, Any]:
    """Clear an agent-side table via ``POST /debug/clear``.

    Engine zones (limit_req/limit_conn/cache/slab) remain read-only —
    OSS Angie has no runtime clear for them.
    """
    zone = _all_zones().get(name)
    if zone is None:
        return {"ok": False, "cleared": 0}
    agent_table = zone.get("agent_table")
    if not agent_table:
        return {"ok": False, "cleared": 0}
    try:
        with httpx.Client(base_url=_agent_url(), timeout=3.0) as c:
            r = c.post("/debug/clear", json={"table": agent_table}, headers=debug_auth_headers())
            r.raise_for_status()
            _invalidate_cache(name)
            return {"ok": True, "cleared": zone["used"]}
    except Exception as e:
        logger.debug("policy-agent clear %s failed: %s", agent_table, e)
        return {"ok": False, "cleared": 0}
