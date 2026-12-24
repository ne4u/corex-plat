"""Shared emit helpers — extracted from the removed services/haproxy.py.

Small sanitizers + the listener-binding predicate used by angie.py and
security_rules.py.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

_PATH_NAME_RE = re.compile(r"[^A-Za-z0-9_.-]")
_TOKEN_RE = re.compile(r"[\r\n;#|&`$\\]")


def _safe_path_name(name: str) -> str:
    """Sanitize a value used in a filesystem path."""
    if not isinstance(name, str):
        name = str(name)
    return _PATH_NAME_RE.sub("_", name).strip("_.-").strip() or "unnamed"


def _safe_token(value: str) -> str:
    """Remove characters that could break config syntax or inject shell commands."""
    if not isinstance(value, str):
        value = str(value)
    return _TOKEN_RE.sub("", value).strip()


def hostport(address: str, port: int | str) -> str:
    """`address:port` as Angie wants it: an IPv6 address needs brackets."""
    bare = address.strip("[]")
    try:
        ipaddress.IPv6Address(bare)
    except ValueError:
        return f"{address}:{port}"
    return f"[{bare}]:{port}"


def _matches_listener(entity: Any, listener: Any) -> bool:
    """True if entity is bound to this listener by id list or by frontend name match.

    Entities with no listener binding (listener_id is None, no listener_ids,
    no frontend_match) are considered global and match all listeners.
    """
    listener_ids = getattr(entity, "listener_ids", None)
    if listener_ids:
        return listener.id in listener_ids
    single_id = getattr(entity, "listener_id", None)
    if single_id is not None:
        return single_id == listener.id
    frontend_match = getattr(entity, "frontend_match", None)
    if frontend_match is not None:
        return frontend_match == listener.name
    # No binding at all → global → matches every listener
    return True
