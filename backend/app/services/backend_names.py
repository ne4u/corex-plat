"""Backend names that make Angie refuse the whole generated config.

A backend becomes `upstream <name>`, where `<name>` is
`_safe_name(backend.name)`, and Angie compares the upstreams of one section
ignoring case. The database only keeps the raw names apart, so `a b` and `a_b`,
or `Web` and `web`, can still clash. Every backend whose protocol is not tcp is
in http{}. Any backend is also in http{} while an enabled HTTP listener uses it,
and in stream{} while an enabled TCP listener does.

Stats, `upstream_control`, health checks and the policy agent bundle look an
upstream up by this name. A clash is therefore refused, never renamed.
"""

from __future__ import annotations

import re

from sqlalchemy.orm import Session

from ..models.models import Backend, BackendRule, Listener
from .angie import (
    _safe_name,
    generate_captcha_upstreams,
    generate_mcp_gateway_upstream,
    generate_mcp_upstreams,
)
from .listener_validation import is_tcp_listener, unbindable

# Shared memory zones whose names coreX cannot choose. The ones that
# services/angie.py names itself start with `0cx_` and need no entry here.
# `xngin_peer_marks` exists once any http backend has a server, the other always.
# They clash with http{} upstreams, whose zone has the upstream's name.
_XNGIN_ZONES = {"xngin_stats", "xngin_peer_marks"}
_STATUS_ZONE_PREFIXES = ("angie_http_server_status_zone_", "angie_stream_status_zone_")  # + listener name
# http{} upstreams that coreX adds when a feature needs them. Refused even
# while it is off, or turning it on would break the config.
_BUILTIN_UPSTREAMS = {"mcp_gateway", "cap_api_proxy", "cap_service_proxy"}
_BUILTIN_UPSTREAM_PREFIX = "mcp_up_"  # + namespace of an MCP server with replicas


def _clash(a: str, b: str) -> bool:
    return _safe_name(a).lower() == _safe_name(b).lower()


def _describe_clash(a: str, b: str) -> str:
    left, right = _safe_name(a), _safe_name(b)
    names = f'"{left}"' if left == right else f'"{left}" and "{right}", which differ only in case'
    return f"backends '{a}' and '{b}' both become Angie upstream {names}"


def validate_backend_name(db: Session, name: str | None, backend_id: int | None = None) -> None:
    """Raise ValueError when a backend with this name could break the config.

    Ignores protocols: which section a backend ends up in also depends on its
    listeners, so names kept apart here stay valid however they are used.
    """
    name = name or ""
    safe = _safe_name(name)
    if safe in _XNGIN_ZONES or safe.startswith(_STATUS_ZONE_PREFIXES):
        raise ValueError(f"backend name '{name}' is reserved by Angie. Choose another name.")
    if safe.lower() in _BUILTIN_UPSTREAMS or safe.lower().startswith(_BUILTIN_UPSTREAM_PREFIX):
        raise ValueError(f"backend name '{name}' is reserved by coreX. Choose another name.")
    for other_id, other in db.query(Backend.id, Backend.name).order_by(Backend.id):
        if other_id == backend_id or not _clash(name, other):
            continue
        if other == name:
            raise ValueError(f"a backend named '{name}' already exists")
        raise ValueError(
            f"{_describe_clash(name, other)}. In upstream names every character except letters, digits, "
            "'_', '.' and '-' counts as '_', and case is ignored. Choose another name."
        )


def _builtin_upstreams(db: Session) -> list[str]:
    """Names of the http{} upstreams that the generator adds for these rows."""
    try:
        text = "\n".join([generate_mcp_upstreams(db), generate_mcp_gateway_upstream(db), generate_captcha_upstreams(db)])
    except ValueError:  # an invalid row, which the generator reports itself
        return []
    return re.findall(r"^\s*upstream\s+(\S+)\s*\{", text, re.M)


def _find_clashes(db: Session) -> list[str]:
    """Clashes in the config that the generator makes of the current rows."""
    try:
        left_out = unbindable(db)
    except ValueError:  # an invalid row, which the generator reports itself
        left_out = {}
    listeners = [
        l for l in db.query(Listener).filter(Listener.enabled.is_(True)).order_by(Listener.id)
        if (l.id, False) not in left_out
    ]
    web = [l for l in listeners if l.mode == "http" and not is_tcp_listener(l)]
    tcp = [l for l in listeners if is_tcp_listener(l)]
    routed = {l.default_backend_id for l in web} | {
        backend_id for (backend_id,) in db.query(BackendRule.backend_id).filter(
            BackendRule.enabled.is_(True), BackendRule.listener_id.in_([l.id for l in web]))
    }
    streamed = {l.default_backend_id for l in tcp}

    backends = db.query(Backend.id, Backend.name, Backend.protocol).order_by(Backend.id).all()
    http = [b.name or "" for b in backends if b.protocol != "tcp" or b.id in routed]
    stream = [b.name or "" for b in backends if b.id in streamed]
    zones = _XNGIN_ZONES | {
        prefix + _safe_name(l.name) for prefix, rows in zip(_STATUS_ZONE_PREFIXES, (web, tcp)) for l in rows
    }
    builtin = _builtin_upstreams(db)
    found = [f"backend name '{name}' is reserved by Angie" for name in http if _safe_name(name) in zones]
    found += [f"backend name '{name}' is reserved by coreX" for name in http
              if any(_clash(name, other) for other in builtin)]
    for section in (http, stream):
        found += [_describe_clash(a, b) for i, a in enumerate(section) for b in section[i + 1:] if _clash(a, b)]
    return list(dict.fromkeys(found))


def refuse_restored_name_clashes(db: Session) -> None:
    """Raise ValueError and roll back when the rows of a restore, not committed
    yet, would break the config.

    Looks only at what the config would contain, so a backup or snapshot of a
    working system is never refused.
    """
    db.expire_all()
    clashes = _find_clashes(db)
    if clashes:
        db.rollback()
        raise ValueError(f"Nothing was restored, because Angie would refuse this configuration: {'; '.join(clashes)}.")


def explain_name_conflicts(db: Session) -> str:
    """Say which backends to rename after Angie refused a config, or return "".

    Rows saved before names were checked can still clash, and Angie's own
    error only has the upstream name.
    """
    return "".join(f"{clash}. Rename a backend to fix this.\n" for clash in _find_clashes(db))
