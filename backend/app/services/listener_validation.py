"""Listener bind and force-HTTPS validation shared by the API and Angie emit."""

import ipaddress
import re
from collections.abc import Iterable
from types import SimpleNamespace
from typing import Any

from sqlalchemy.orm import Session

from ..models.proxy import Listener

_LISTENER_ATTRS = (
    "id", "name", "bind_address", "bind_port", "enabled", "ssl_enabled",
    "force_https", "options",
)


def normalize_bind_address(address: str | None) -> str:
    raw = (address or "0.0.0.0").strip().lower()
    try:
        return ipaddress.ip_address(raw).compressed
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
                f"{key[0]}:{key[1]}"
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
                f"force-HTTPS companions for listeners '{names}' all claim {key[0]}:{key[1]}"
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
                f"force-HTTPS companion for listener '{claimant.name}' claims {key[0]}:{key[1]}, "
                "the TLS listener's own bind; choose a distinct plaintext source port"
            )
            continue
        if is_legacy_force_https(occupant):
            # The legacy row is itself the redirect-only server on this bind;
            # generation suppresses the canonical companion rather than
            # emitting a second competing server block.
            continue
        errors.append(
            f"force-HTTPS companion for listener '{claimant.name}' claims {key[0]}:{key[1]}, "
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
        for idx, row in enumerate(rows):
            if row.id == listener_id:
                merged = {k: getattr(row, k, None) for k in _LISTENER_ATTRS}
                merged.update(data)
                rows[idx] = SimpleNamespace(**merged)
                break
    validate_listener_set(rows)
