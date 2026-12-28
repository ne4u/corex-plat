"""Listener bind and force-HTTPS validation shared by the API and Angie emit.

`angie -t` does not notice a port that is already taken: the reload fails, and
so does the next start, with every site down. So clashes are found here.
"""

import ipaddress
import re
from collections.abc import Iterable
from types import SimpleNamespace
from typing import Any, NamedTuple

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.proxy import Listener
from .emit_helpers import hostport

_LISTENER_ATTRS = (
    "id", "name", "bind_address", "bind_port", "enabled", "ssl_enabled",
    "force_https", "options", "mode", "protocol",
)

STATUS_PORT = 8404

_WILDCARDS = frozenset({"0.0.0.0", "*", "::", "[::]"})


def normalize_bind_address(address: str | None) -> str:
    """One spelling of the address: IPv6 without brackets."""
    raw = (address or "0.0.0.0").strip().lower()
    try:
        return ipaddress.ip_address(raw.strip("[]")).compressed
    except ValueError:
        return raw


def bind_key(listener: Any) -> tuple[str, int]:
    return normalize_bind_address(getattr(listener, "bind_address", None)), int(listener.bind_port)


def force_https_source_port(listener: Any) -> int:
    """Validated plaintext companion source port for a TLS force-HTTPS listener."""
    raw = (getattr(listener, "options", None) or {}).get("force_https_source_port", 80)
    if raw in (None, ""):
        return 80
    if isinstance(raw, bool):
        raise ValueError("force_https_source_port must be an integer between 1 and 65535")
    if isinstance(raw, int):
        port = raw
    elif isinstance(raw, str) and re.fullmatch(r"[0-9]+", raw):
        port = int(raw)
    else:
        raise ValueError("force_https_source_port must be an integer between 1 and 65535")
    if not 1 <= port <= 65535:
        raise ValueError("force_https_source_port must be an integer between 1 and 65535")
    return port


def is_legacy_force_https(listener: Any) -> bool:
    return bool(
        getattr(listener, "enabled", True)
        and getattr(listener, "force_https", False)
        and not getattr(listener, "ssl_enabled", False)
    )


def is_canonical_force_https(listener: Any) -> bool:
    return bool(
        getattr(listener, "enabled", True)
        and getattr(listener, "force_https", False)
        and getattr(listener, "ssl_enabled", False)
    )


def inferred_legacy_target_port(listener: Any, listeners: Iterable[Any]) -> int:
    """Best-effort HTTPS target for a legacy plaintext redirect listener."""
    addr = normalize_bind_address(getattr(listener, "bind_address", None))
    tls = [
        lsn for lsn in listeners
        if getattr(lsn, "enabled", True)
        and getattr(lsn, "ssl_enabled", False)
        and normalize_bind_address(getattr(lsn, "bind_address", None)) == addr
    ]
    return int(tls[0].bind_port) if len(tls) == 1 else 443


def legacy_redirect_listeners(listener: Any, listeners: Iterable[Any]) -> list[Any]:
    """The HTTPS listeners that a legacy plaintext redirect listener leads to."""
    listeners = list(listeners)
    addr, port = normalize_bind_address(listener.bind_address), inferred_legacy_target_port(listener, listeners)
    found = {
        address: lsn for lsn in listeners for address, lsn_port in [bind_key(lsn)]
        if lsn.enabled and lsn.ssl_enabled and not is_tcp_listener(lsn)
        and lsn_port == port and _overlap(address, addr)
    }
    # A listener for all addresses only gets what the one for this address does
    # not. But from all addresses, visitors get to each of them.
    return [found[addr]] if addr in found and addr not in _WILDCARDS else list(found.values())


def redirect_target(host_var: str, port: int) -> str:
    suffix = "" if int(port) == 443 else f":{int(port)}"
    return f"https://{host_var}{suffix}$request_uri"


def validate_listener_set(listeners: Iterable[Any]) -> None:
    """Reject duplicate enabled binds and ambiguous force-HTTPS companions."""
    rows = list(listeners)
    enabled = [l for l in rows if getattr(l, "enabled", True)]
    errors: list[str] = []

    actual: dict[tuple[str, int], Any] = {}
    for lsn in enabled:
        key = bind_key(lsn)
        owner = actual.get(key)
        if owner is not None:
            errors.append(
                f"listeners '{getattr(owner, 'name', owner.id)}' and '{lsn.name}' both bind "
                f"{hostport(*key)}"
            )
        else:
            actual[key] = lsn
        # Validate the option even when this particular listener is invalid in
        # other ways; users should get the precise port error too.
        if getattr(lsn, "force_https", False) and getattr(lsn, "ssl_enabled", False):
            try:
                force_https_source_port(lsn)
            except ValueError as exc:
                errors.append(f"listener '{lsn.name}': {exc}")

    claims: dict[tuple[str, int], list[Any]] = {}
    for lsn in enabled:
        if not is_canonical_force_https(lsn):
            continue
        try:
            port = force_https_source_port(lsn)
        except ValueError:
            continue
        key = (normalize_bind_address(lsn.bind_address), port)
        claims.setdefault(key, []).append(lsn)

    for key, claimants in claims.items():
        occupant = actual.get(key)
        if len(claimants) > 1:
            names = "', '".join(l.name for l in claimants)
            errors.append(
                f"force-HTTPS companions for listeners '{names}' all claim {hostport(*key)}"
            )
            continue
        claimant = claimants[0]
        if occupant is None:
            continue
        same_listener = occupant is claimant or (
            getattr(occupant, "id", None) is not None
            and getattr(occupant, "id", None) == getattr(claimant, "id", None)
        )
        if same_listener:
            errors.append(
                f"force-HTTPS companion for listener '{claimant.name}' claims {hostport(*key)}, "
                "the TLS listener's own bind; choose a distinct plaintext source port"
            )
            continue
        if is_legacy_force_https(occupant):
            # The legacy row is itself the redirect-only server on this bind;
            # generation suppresses the canonical companion rather than
            # emitting a second competing server block.
            continue
        errors.append(
            f"force-HTTPS companion for listener '{claimant.name}' claims {hostport(*key)}, "
            f"already bound by listener '{occupant.name}'"
        )

    # One legacy plaintext redirect cannot unambiguously fan out to several
    # canonical TLS owners sharing the same plaintext bind.
    legacy_use: dict[int, list[Any]] = {}
    for key, claimants in claims.items():
        occupant = actual.get(key)
        if occupant is not None and is_legacy_force_https(occupant):
            legacy_use.setdefault(int(occupant.id), []).extend(claimants)
    for users in legacy_use.values():
        if len(users) > 1:
            names = "', '".join(l.name for l in users)
            errors.append(
                f"legacy plaintext force-HTTPS redirect is ambiguous for TLS listeners '{names}'"
            )

    if errors:
        raise ValueError("; ".join(errors))


class _Bind(NamedTuple):
    address: str
    port: int
    kind: str  # "HTTP" or "TCP"
    redirect: bool  # the plaintext companion of a force-HTTPS listener


def is_tcp_listener(listener: Any) -> bool:
    return (getattr(listener, "mode", None) == "tcp"
            or getattr(listener, "protocol", None) == "tcp")


def _binds(listener: Any) -> list[_Bind]:
    if not getattr(listener, "enabled", True):
        return []
    address, port = bind_key(listener)
    binds = [_Bind(address, port, "TCP" if is_tcp_listener(listener) else "HTTP", False)]
    if is_canonical_force_https(listener):
        binds.append(_Bind(address, force_https_source_port(listener), "HTTP", True))
    return binds


def _overlap(a: str, b: str) -> bool:
    """Whether one connection could arrive at both addresses. IPv4 and IPv6
    wildcards are separate sockets in Angie."""
    return a == b or ((":" in a) == (":" in b) and (a in _WILDCARDS or b in _WILDCARDS))


def _reserved_ports(db: Session) -> dict[int, str]:
    """Ports that something else in the Angie container listens on, and what
    that is. Only on IPv4: `listen 8404;` does not include `[::]:8404`."""
    from .mcp_config import get_multi_replica_servers

    settings = get_settings()
    ports = {STATUS_PORT: "Angie's status page"}
    if not settings.REMOTE_NODE_API_DISABLED:
        port = settings.REMOTE_NODE_API_LISTEN.rpartition(":")[2]
        if port.isdigit():
            ports[int(port)] = "the receiver for configuration updates"
    if get_multi_replica_servers(db):
        ports[settings.MCP_UPSTREAM_PORT] = "MCP servers with replicas"
    # Without containers, the other services share the network with Angie.
    for entry in settings.COREX_HOST_PORTS.split(","):
        port, _, name = entry.strip().partition("=")
        if port.isdigit():
            ports[int(port)] = f"coreX ({name or 'another service'})"
    return ports


def _clash(bind: _Bind, reserved: dict[int, str], others: Iterable[tuple[Any, _Bind]]) -> str | None:
    """Why Angie cannot bind this next to the others, or None."""
    what = f"port {bind.port}" + (" of the force-HTTPS redirect" if bind.redirect else "")
    if bind.port in reserved and _overlap(bind.address, "0.0.0.0"):
        return f"{what} is already used by {reserved[bind.port]}"
    for owner, other in others:
        # Two of the same kind share a socket, see `shares_wildcard_socket`.
        if (other.port == bind.port and other.kind != bind.kind
                and _overlap(bind.address, other.address)):
            return (
                f"{what} is already used by {other.kind} listener '{owner.name}' on "
                f"{other.address}, and an HTTP and a TCP listener cannot share a port"
            )
    return None


def unbindable(db: Session) -> dict[tuple[int, bool], str]:
    """Enabled listeners in the database that would keep Angie from starting:
    {(listener id, only its force-HTTPS redirect): reason}.

    New ones are refused on save, but rows can be older than that check or
    come from a backup. The older listener keeps the port.
    """
    rows = db.query(Listener).filter(Listener.enabled.is_(True)).order_by(Listener.id).all()
    reserved = _reserved_ports(db)
    kept: list[tuple[Any, _Bind]] = []
    out: dict[tuple[int, bool], str] = {}
    binds = [(row, bind) for row in rows for bind in _binds(row)]
    for row, bind in sorted(binds, key=lambda b: b[1].redirect):
        reason = _clash(bind, reserved, kept)
        if reason:
            out[(row.id, bind.redirect)] = f"listener '{row.name}': {reason}"
        else:
            kept.append((row, bind))
    return out


def wildcard_ports(db: Session) -> set[tuple[bool, int]]:
    """(is IPv6, port) of every listener bind on all addresses."""
    rows = db.query(Listener).filter(Listener.enabled.is_(True)).all()
    return {(":" in b.address, b.port) for row in rows for b in _binds(row) if b.address in _WILDCARDS}


def shares_wildcard_socket(address: str, port: int | str, wildcards: set[tuple[bool, int]]) -> bool:
    """Whether Angie serves this address from the socket on all addresses. It
    does unless the `listen` has a socket option such as `backlog`: that forces
    a bind of its own, which fails."""
    address = normalize_bind_address(address)
    return address not in _WILDCARDS and (":" in address, int(port)) in wildcards


def validate_mcp_upstream_port(db: Session) -> None:
    """Raise when a listener has the port that MCP servers with replicas need."""
    port = get_settings().MCP_UPSTREAM_PORT
    if port not in _reserved_ports(db):
        return
    for row in db.query(Listener).filter(Listener.enabled.is_(True)).all():
        if any(b.port == port and _overlap(b.address, "0.0.0.0") for b in _binds(row)):
            raise ValueError(
                f"MCP servers with replicas need port {port}, which listener '{row.name}' uses. "
                "Move the listener to another port first"
            )


def _snapshot(obj: Any) -> SimpleNamespace:
    return SimpleNamespace(**{k: getattr(obj, k, None) for k in _LISTENER_ATTRS})


def validate_listeners_in_db(db: Session) -> None:
    validate_listener_set(db.query(Listener).all())


def validate_prospective_listener(db: Session, data: dict[str, Any], listener_id: int | None = None) -> None:
    """Validate the listener table as it would look after create/update."""
    rows = [_snapshot(l) for l in db.query(Listener).all()]
    if listener_id is None:
        candidate = SimpleNamespace(**{k: data.get(k) for k in _LISTENER_ATTRS})
        candidate.id = data.get("id") or -1
        candidate.enabled = data.get("enabled", True)
        candidate.ssl_enabled = data.get("ssl_enabled", False)
        candidate.force_https = data.get("force_https", False)
        candidate.options = data.get("options") or {}
        rows.append(candidate)
    else:
        candidate = None
        for idx, row in enumerate(rows):
            if row.id == listener_id:
                merged = {k: getattr(row, k, None) for k in _LISTENER_ATTRS}
                merged.update(data)
                candidate = rows[idx] = SimpleNamespace(**merged)
                break
    validate_listener_set(rows)
    if candidate is None:
        return
    # Only for the listener being saved: an old row must not block the others.
    others = [(row, bind) for row in rows if row is not candidate for bind in _binds(row)]
    reserved = _reserved_ports(db)
    errors = [reason for bind in _binds(candidate) if (reason := _clash(bind, reserved, others))]
    if errors:
        raise ValueError("; ".join(errors))
