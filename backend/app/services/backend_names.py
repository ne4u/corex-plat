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

from collections.abc import Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models.models import Backend, BackendRule, Listener
from .angie import _safe_name

# Shared memory zones whose names coreX cannot choose. The ones that
# services/angie.py names itself start with `0cx_` and need no entry here.
# `xngin_peer_marks` exists once any http backend has a server, the other always.
# They clash with http{} upstreams, whose zone has the upstream's name.
_XNGIN_ZONES = {"xngin_stats", "xngin_peer_marks"}
_STATUS_ZONE_PREFIXES = ("angie_http_server_status_zone_", "angie_stream_status_zone_")  # + listener name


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
    for other_id, other in db.query(Backend.id, Backend.name).order_by(Backend.id):
        if other_id == backend_id or not _clash(name, other):
            continue
        if other == name:
            raise ValueError(f"a backend named '{name}' already exists")
        raise ValueError(
            f"{_describe_clash(name, other)}. In upstream names every character except letters, digits, "
            "'_', '.' and '-' counts as '_', and case is ignored. Choose another name."
        )


def _find_clashes(tables: Mapping[str, Any]) -> list[str]:
    """Clashes among the upstreams the generator really emits for these rows,
    given as `{table name: [row, ...]}`."""
    listeners = [r for r in tables.get("listeners") or [] if r.get("enabled", True)]
    web = [r for r in listeners if r.get("mode", "http") == "http" and r.get("protocol") != "tcp"]
    web_ids = {r.get("id") for r in web}
    routed = {r.get("default_backend_id") for r in web} | {
        r.get("backend_id")
        for r in tables.get("backend_rules") or []
        if r.get("enabled", True) and r.get("listener_id") in web_ids
    }
    streamed = {r.get("default_backend_id") for r in listeners if "tcp" in (r.get("mode"), r.get("protocol"))}

    backends = tables.get("backends") or []
    http = [r.get("name") or "" for r in backends if r.get("protocol") != "tcp" or r.get("id") in routed]
    stream = [r.get("name") or "" for r in backends if r.get("id") in streamed]
    found = [f"backend name '{name}' is reserved by Angie" for name in http if _safe_name(name) in _XNGIN_ZONES]
    for section in (http, stream):
        found += [_describe_clash(a, b) for i, a in enumerate(section) for b in section[i + 1:] if _clash(a, b)]
    return list(dict.fromkeys(found))


def validate_snapshot_backend_names(snapshot: dict[str, list[dict[str, Any]]]) -> None:
    """Raise ValueError when restoring these tables would break the config.

    Checks only what the restored config would contain, so a backup or
    snapshot of a working system is never refused.
    """
    clashes = _find_clashes(snapshot)
    if clashes:
        raise ValueError(f"Nothing was restored, because Angie would refuse this configuration: {'; '.join(clashes)}.")


def explain_name_conflicts(db: Session) -> str:
    """Say which backends to rename after Angie refused a config, or return "".

    Rows saved before names were checked can still clash, and Angie's own
    error only has the upstream name.
    """
    tables = {
        model.__tablename__: db.execute(select(model.__table__).order_by(model.id)).mappings().all()
        for model in (Backend, BackendRule, Listener)
    }
    return "".join(f"{clash}. Rename a backend to fix this.\n" for clash in _find_clashes(tables))
