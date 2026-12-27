"""XDP host defense (``xdp-guard`` sidecar) — settings, bundle section, status.

Ownership split (mirrors the agent and the sidecar):

* The ``xdp-guard`` sidecar loads and pins the XDP program and owns the
  loader-side knobs that live in its environment: interfaces, attach mode,
  baseline allowlist, map capacities. They are reported read-only here.
* The policy agent owns everything below once ``xdp_enabled`` is on: the
  per-class modes, guarded ports, TTL ceiling, sampling, the operator's
  allowed networks (added to the baseline allowlist), and which lists are
  pushed into the kernel maps. Those settings are emitted as the ``xdp``
  section of ``policy-agent.json``.

Safety rules enforced here (and again in the agent):

* ``enforce`` is refused unless the sidecar is attached and its maps are
  reachable, so an operator cannot "enforce" something that is not running.
* IP-ban mirroring is switched off whenever any pool restores the client IP
  from a header (``restore_client_ip``): the agent's ``src-ip`` is then not the
  L3 peer the kernel sees.
* Port 22 is never guarded.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import time
from typing import Any

from sqlalchemy.orm import Session

from .settings import get_setting, set_setting

logger = logging.getLogger(__name__)

MODES = ("off", "monitor", "enforce")
NEVER_GUARD_PORTS = (22,)
DEFAULT_PORTS = [80, 443]
MIN_KERNEL = (5, 10)
# The sidecar publishes its status every 5 seconds.
MAX_SIDECAR_AGE_SECS = 30
MAX_ALLOW_CIDRS = 256

_DEFAULTS: dict[str, Any] = {
    "enabled": False,
    "mode": "monitor",
    "ja4t_mode": "monitor",
    "ports": DEFAULT_PORTS,
    "max_ttl_secs": 86400,
    "sample_rate": 0,
    "mirror_rate_bans": True,
    "mirror_crowdsec": False,
    "cidr_lists": [],
    "ja4t_lists": [],
    "allow_cidrs": [],
}

_KEY = "xdp_{}".format


def _truthy(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _json_list(raw: str | None, default: list) -> list:
    import json

    if not raw:
        return list(default)
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return list(default)
    return data if isinstance(data, list) else list(default)


def _int(raw: str | None, default: int) -> int:
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        return default


def get_xdp_settings(db: Session) -> dict[str, Any]:
    """Stored settings with defaults applied (what the UI edits)."""
    d = _DEFAULTS
    mode = (get_setting(db, _KEY("mode"), d["mode"]) or d["mode"]).lower()
    ja4t_mode = (get_setting(db, _KEY("ja4t_mode"), d["ja4t_mode"]) or d["ja4t_mode"]).lower()
    ports = [p for p in _json_list(get_setting(db, _KEY("ports"), None), d["ports"]) if isinstance(p, int)]
    return {
        "enabled": _truthy(get_setting(db, _KEY("enabled"), "false")),
        "mode": mode if mode in MODES else d["mode"],
        "ja4t_mode": ja4t_mode if ja4t_mode in MODES else d["ja4t_mode"],
        "ports": ports or list(d["ports"]),
        "max_ttl_secs": _int(get_setting(db, _KEY("max_ttl_secs"), None), d["max_ttl_secs"]),
        "sample_rate": _int(get_setting(db, _KEY("sample_rate"), None), d["sample_rate"]),
        "mirror_rate_bans": _truthy(get_setting(db, _KEY("mirror_rate_bans"), "true"), default=True),
        "mirror_crowdsec": _truthy(get_setting(db, _KEY("mirror_crowdsec"), "false")),
        "cidr_lists": [str(x) for x in _json_list(get_setting(db, _KEY("cidr_lists"), None), [])],
        "ja4t_lists": [str(x) for x in _json_list(get_setting(db, _KEY("ja4t_lists"), None), [])],
        "allow_cidrs": [str(x) for x in _json_list(get_setting(db, _KEY("allow_cidrs"), None), [])],
    }


def realip_active(db: Session) -> bool:
    """True when any pool restores the client IP from a header."""
    from ..models.proxy import Backend

    return db.query(Backend).filter(Backend.restore_client_ip.is_(True)).count() > 0


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _validate_ports(value: Any) -> list[int]:
    if not isinstance(value, list) or not value:
        raise ValueError("ports must be a non-empty list of TCP/UDP ports")
    out: list[int] = []
    for p in value:
        if isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535:
            raise ValueError(f"invalid port: {p!r}")
        if p in NEVER_GUARD_PORTS:
            raise ValueError(f"port {p} is never guarded (it keeps administrative access reachable)")
        if p not in out:
            out.append(p)
    if len(out) > 64:
        raise ValueError("at most 64 guarded ports are supported")
    return sorted(out)


def _validate_allow_cidrs(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("allow_cidrs must be a list of IP addresses and CIDRs")
    out: list[str] = []
    for item in value:
        try:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError:
            raise ValueError(f"Never drop these addresses: {item!r} is not an IP address or network") from None
        if net.prefixlen == 0:
            raise ValueError(f"Never drop these addresses: {item!r} would protect every address")
        if str(net) not in out:
            out.append(str(net))
    if len(out) > MAX_ALLOW_CIDRS:
        raise ValueError(f"at most {MAX_ALLOW_CIDRS} allowed networks are supported")
    return out


def _validate_list_names(db: Session, names: Any, model_name: str, what: str) -> list[str]:
    from ..models import models as m

    if not isinstance(names, list):
        raise ValueError(f"{what} must be a list of list names")
    model = getattr(m, model_name)
    out: list[str] = []
    for n in names:
        if not isinstance(n, str) or not n.strip():
            raise ValueError(f"invalid list name: {n!r}")
        n = n.strip()
        if not db.query(model).filter(model.name == n).first():
            raise ValueError(f"{what}: list {n!r} does not exist")
        if n not in out:
            out.append(n)
    return out


def update_xdp_settings(db: Session, patch: dict[str, Any]) -> dict[str, Any]:
    """Apply a partial update. Raises ``ValueError`` on invalid input."""
    import json

    cur = get_xdp_settings(db)
    new = dict(cur)
    for k in ("mode", "ja4t_mode"):
        if patch.get(k) is not None:
            v = str(patch[k]).lower()
            if v not in MODES:
                raise ValueError(f"{k} must be one of {', '.join(MODES)}")
            new[k] = v
    if patch.get("enabled") is not None:
        new["enabled"] = bool(patch["enabled"])
    if patch.get("mirror_rate_bans") is not None:
        new["mirror_rate_bans"] = bool(patch["mirror_rate_bans"])
    if patch.get("mirror_crowdsec") is not None:
        new["mirror_crowdsec"] = bool(patch["mirror_crowdsec"])
    if patch.get("ports") is not None:
        new["ports"] = _validate_ports(patch["ports"])
    if patch.get("max_ttl_secs") is not None:
        v = patch["max_ttl_secs"]
        if isinstance(v, bool) or not isinstance(v, int) or not 60 <= v <= 7 * 86400:
            raise ValueError("max_ttl_secs must be between 60 and 604800")
        new["max_ttl_secs"] = v
    if patch.get("sample_rate") is not None:
        v = patch["sample_rate"]
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 100000:
            raise ValueError("sample_rate must be between 0 and 100000 (0 disables sampling)")
        new["sample_rate"] = v
    if patch.get("cidr_lists") is not None:
        new["cidr_lists"] = _validate_list_names(db, patch["cidr_lists"], "NetworkList", "cidr_lists")
    if patch.get("ja4t_lists") is not None:
        new["ja4t_lists"] = _validate_list_names(db, patch["ja4t_lists"], "Ja4List", "ja4t_lists")

    if patch.get("allow_cidrs") is not None:
        new["allow_cidrs"] = _validate_allow_cidrs(patch["allow_cidrs"])

    # Enforcing something that is not running would be a silent no-op the
    # operator believes is protecting them.
    wants_enforce = new["enabled"] and "enforce" in (new["mode"], new["ja4t_mode"])
    was_enforce = cur["enabled"] and "enforce" in (cur["mode"], cur["ja4t_mode"])
    if wants_enforce and not was_enforce:
        pre = preflight(fetch_agent_status())
        if not pre["ready"]:
            failing = "; ".join(c["message"] for c in pre["checks"] if not c["ok"] and c["level"] == "error")
            raise ValueError(f"Cannot switch XDP to enforce: {failing or 'xdp-guard is not ready'}")

    set_setting(db, _KEY("enabled"), "true" if new["enabled"] else "false")
    set_setting(db, _KEY("mode"), new["mode"])
    set_setting(db, _KEY("ja4t_mode"), new["ja4t_mode"])
    set_setting(db, _KEY("ports"), json.dumps(new["ports"]))
    set_setting(db, _KEY("max_ttl_secs"), str(new["max_ttl_secs"]))
    set_setting(db, _KEY("sample_rate"), str(new["sample_rate"]))
    set_setting(db, _KEY("mirror_rate_bans"), "true" if new["mirror_rate_bans"] else "false")
    set_setting(db, _KEY("mirror_crowdsec"), "true" if new["mirror_crowdsec"] else "false")
    set_setting(db, _KEY("cidr_lists"), json.dumps(new["cidr_lists"]))
    set_setting(db, _KEY("ja4t_lists"), json.dumps(new["ja4t_lists"]))
    set_setting(db, _KEY("allow_cidrs"), json.dumps(new["allow_cidrs"]))
    return get_xdp_settings(db)


# ---------------------------------------------------------------------------
# Bundle section
# ---------------------------------------------------------------------------


def bundle_xdp(db: Session) -> dict[str, Any]:
    """``xdp`` section of ``policy-agent.json`` (see ``XdpCfg`` in config.rs)."""
    s = get_xdp_settings(db)
    realip = realip_active(db) if s["enabled"] else False
    return {
        "enabled": s["enabled"],
        "mode": s["mode"],
        "ja4t_mode": s["ja4t_mode"],
        "ports": s["ports"],
        "max_ttl_secs": s["max_ttl_secs"],
        "sample_rate": s["sample_rate"],
        # The kernel sees the L3 peer; with header-restored client IPs the
        # agent's src-ip is a different address, so never mirror those.
        "mirror_ip_bans": not realip,
        "mirror_rate_bans": s["mirror_rate_bans"],
        # The agent also leaves these out when mirror_ip_bans is off.
        "mirror_crowdsec": s["mirror_crowdsec"],
        "cidr_lists": s["cidr_lists"],
        "ja4t_lists": s["ja4t_lists"],
        "allow_cidrs": s["allow_cidrs"],
        "max_list_entries": 50000,
        "reconcile_secs": 30,
    }


# ---------------------------------------------------------------------------
# Status + preflight
# ---------------------------------------------------------------------------


def fetch_agent_status() -> dict[str, Any] | None:
    """The agent's ``/debug/xdp`` document, or None when unreachable."""
    from .stick_tables import _agent_get

    data = _agent_get("/debug/xdp")
    return data if isinstance(data, dict) else None


def _kernel_tuple(release: str | None) -> tuple[int, int] | None:
    m = re.match(r"^(\d+)\.(\d+)", release or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def _sidecar_age(agent: dict[str, Any], sidecar: dict[str, Any]) -> float | None:
    """Seconds since the sidecar last published its status, None when unknown."""
    age = agent.get("sidecar_age_secs")
    if isinstance(age, (int, float)):
        return age
    published = sidecar.get("published_unix")  # an agent that does not send the age
    return max(0.0, time.time() - published) if isinstance(published, (int, float)) else None


def preflight(agent: dict[str, Any] | None) -> dict[str, Any]:
    """Readiness checks derived from the live agent + sidecar status.

    ``ready`` means the program is attached and the agent can reach the maps.
    Levels: ``error`` blocks enforcing, ``warn`` is advisory.
    """
    checks: list[dict[str, Any]] = []

    def add(cid: str, ok: bool, level: str, message: str) -> None:
        checks.append({"id": cid, "ok": ok, "level": level, "message": message})

    if agent is None:
        add("agent", False, "error", "The policy agent debug API is unreachable.")
        return {"ready": False, "checks": checks}
    add("agent", True, "error", "Policy agent reachable.")

    supported = bool(agent.get("platform_supported", True))
    add(
        "platform",
        supported,
        "error",
        "Linux agent." if supported else "XDP needs a Linux host kernel (Docker Desktop / macOS are not supported).",
    )

    sidecar = agent.get("sidecar") if isinstance(agent.get("sidecar"), dict) else None
    # The file stays behind when the sidecar stops, so what it says only counts
    # while it is being refreshed.
    age = _sidecar_age(agent, sidecar) if sidecar is not None else None
    start_hint = "Start the sidecar (`docker compose --profile xdp up -d xdp-guard`)."
    if sidecar is None:
        add("sidecar", False, "error", f"No xdp-guard status. {start_hint}")
    elif age is None or age > MAX_SIDECAR_AGE_SECS:
        since = "at an unknown time" if age is None else f"{int(age)} s ago"
        add("sidecar", False, "error", f"xdp-guard is not running: it last reported {since}. {start_hint}")
    else:
        add("sidecar", True, "error", "xdp-guard is running.")
    kernel = _kernel_tuple((sidecar or {}).get("kernel"))
    if kernel is not None:
        add(
            "kernel",
            kernel >= MIN_KERNEL,
            "error",
            f"Kernel {sidecar['kernel']}."
            if kernel >= MIN_KERNEL
            else f"Kernel {sidecar['kernel']} is older than {MIN_KERNEL[0]}.{MIN_KERNEL[1]}.",
        )
    ifaces = (sidecar or {}).get("ifaces") or []
    attached = [i for i in ifaces if not i.get("error")]
    add(
        "attached",
        bool(attached),
        "error",
        f"Attached to {', '.join(i.get('name', '?') for i in attached)}."
        if attached
        else "The XDP program is not attached to any interface.",
    )
    if attached and all(i.get("mode") == "generic" for i in attached):
        add(
            "driver_mode",
            True,
            "warn",
            "Running in generic (skb) mode: the NIC driver has no native XDP, so drops happen later and cost more.",
        )
    add(
        "maps",
        bool(agent.get("available")),
        "error",
        "Pinned maps reachable by the agent."
        if agent.get("available")
        else "The agent cannot open the pinned maps (bpffs not shared with policy-agent, or the sidecar is down).",
    )
    ready = all(c["ok"] for c in checks if c["level"] == "error")
    return {"ready": ready, "checks": checks}


def health_summary(db: Session) -> dict[str, Any]:
    """Compact status for the Dashboard health panel.

    ``enabled`` False means the feature is off and the panel hides the row.
    When enabled, ``ok`` is the preflight verdict (sidecar attached, maps
    reachable) and ``error`` names the first failing check.
    """
    settings = get_xdp_settings(db)
    if not settings["enabled"]:
        return {"enabled": False, "ok": False, "mode": settings["mode"], "error": None}
    pre = preflight(fetch_agent_status())
    failing = next((c["message"] for c in pre["checks"] if not c["ok"] and c["level"] == "error"), None)
    return {"enabled": True, "ok": bool(pre["ready"]), "mode": settings["mode"], "error": failing}


def get_xdp_status(db: Session) -> dict[str, Any]:
    """Settings + live status + preflight for the UI."""
    agent = fetch_agent_status()
    settings = get_xdp_settings(db)
    return {
        "settings": settings,
        "ports_user_configured": get_setting(db, _KEY("ports"), None) is not None,
        "realip_active": realip_active(db),
        "agent": agent,
        "preflight": preflight(agent),
    }
