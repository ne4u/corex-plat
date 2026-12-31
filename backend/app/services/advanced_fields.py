"""Validation for legacy HAProxy-only backend/server advanced fields.

The fields remain in the wire/DB schemas for migration compatibility, but
new non-default writes are rejected when there is no OSS-Angie or
policy-agent consumer. Existing rows stay readable; unchanged legacy values
may round-trip through full-object update clients and can still be cleared
back to defaults.
"""

from typing import Any

_BACKEND_UNSUPPORTED_DEFAULTS: dict[str, Any] = {
    "balance_args": None,
    "redispatch": False,
    "timeout_queue": None,
    "fullconn": None,
    "stick_table": False,
    "stick_table_size": "1m",
    "stick_table_expire": "30m",
    "stick_table_type": "ip",
    "resolvers": None,
}

_SERVER_UNSUPPORTED_DEFAULTS: dict[str, Any] = {
    "protocol": "http",
    "maxqueue": None,
    "init_addr": None,
    "agent_check": False,
    "agent_port": None,
    "track": None,
}

# The columns are 32 bits wide.
_LONGEST_TUNNEL_MS = 2_147_483_647

_UNSUPPORTED_ALGORITHMS = {"first", "hdr", "url_param", "rdp-cookie"}

# Angie has no backup servers and no slow start with these (angie._LB_REFUSES).
# In existing rows, angie.conf leaves both out.
_ALGORITHMS_WITHOUT_STANDBY = {"source", "uri", "random"}


def _normalized(value: Any) -> Any:
    return None if value == "" else value


def _is_default_equivalent(value: Any, default: Any) -> bool:
    value = _normalized(value)
    default = _normalized(default)
    if value == default:
        return True
    # Nullable legacy fields use empty strings and null interchangeably in
    # older UI/import clients. For typed non-null defaults, null is also the
    # clearest way to clear a legacy value on update.
    return value is None


def _current_value(current: Any, field: str) -> Any:
    if current is None:
        return None
    if isinstance(current, dict):
        return current.get(field)
    return getattr(current, field, None)


def _validate_unsupported_defaults(
    data: dict[str, Any],
    defaults: dict[str, Any],
    *,
    surface: str,
    current: Any = None,
) -> None:
    for field, default in defaults.items():
        if field not in data:
            continue
        value = data[field]
        if _is_default_equivalent(value, default):
            continue
        if current is not None and _normalized(_current_value(current, field)) == _normalized(value):
            continue
        raise ValueError(
            f"legacy HAProxy {surface} field '{field}' is deprecated and has no Angie/policy-agent consumer; "
            "new non-default writes are not supported"
        )


def _haproxy_install() -> bool:
    from .proxy_engine import is_haproxy

    return is_haproxy()


def validate_backend_advanced_write(data: dict[str, Any], current: Any = None) -> None:
    """Reject new writes to backend fields with no runtime consumer."""
    if _haproxy_install():
        tunnel = data.get("timeout_tunnel")
        if tunnel is not None and not 0 <= tunnel <= _LONGEST_TUNNEL_MS:
            raise ValueError(f"backend timeout_tunnel must be from 0 to {_LONGEST_TUNNEL_MS} milliseconds")
        return
    _validate_unsupported_defaults(data, _BACKEND_UNSUPPORTED_DEFAULTS, surface="backend", current=current)
    tunnel = data.get("timeout_tunnel")
    if tunnel is not None and not 0 <= tunnel <= _LONGEST_TUNNEL_MS:
        raise ValueError(f"backend timeout_tunnel must be from 0 to {_LONGEST_TUNNEL_MS} milliseconds")
    algorithm = data.get("algorithm")
    if algorithm in _UNSUPPORTED_ALGORITHMS:
        if current is not None and _current_value(current, "algorithm") == algorithm:
            return
        raise ValueError(
            f"backend load-balancing algorithm '{algorithm}' is deprecated and has no Angie consumer; "
            "new writes are not supported"
        )


def _has_no_standby(backend: Any) -> bool:
    algorithm = _current_value(backend, "algorithm")
    if algorithm == "uri" and _current_value(backend, "protocol") == "tcp":
        return False  # TCP has no URI, so this is round robin
    return algorithm in _ALGORITHMS_WITHOUT_STANDBY


def validate_server_standby(server: Any, backend: Any, current: Any = None) -> None:
    """Reject a new backup server or slow start that would have no effect."""
    if not _has_no_standby(backend):
        return
    for field, name in (("backup", "backup servers"), ("slowstart", "slow start")):
        value = _current_value(server, field)
        if not value or (current is not None and _current_value(current, field) == value):
            continue
        raise ValueError(
            f"server '{_current_value(server, 'name') or _current_value(current, 'name')}': "
            f"Angie has no {name} with '{_current_value(backend, 'algorithm')}' balancing"
        )


def validate_backend_standby(backend: Any, servers: Any, current: Any) -> None:
    """Reject a change of the balancing method that would switch either off."""
    if not _has_no_standby(current):
        for server in servers:
            validate_server_standby(server, backend)


def validate_server_advanced_write(
    data: dict[str, Any],
    *,
    backend_protocol: str,
    current: Any = None,
) -> None:
    """Reject new writes to server fields with no runtime consumer.

    PROXY-protocol server flags are implemented only for stream/TCP pools.
    HTTP Angie upstreams have no upstream PROXY-protocol directive.
    """
    if _haproxy_install():
        return
    _validate_unsupported_defaults(data, _SERVER_UNSUPPORTED_DEFAULTS, surface="server", current=current)
    if (backend_protocol or "http") == "tcp":
        return
    for field in ("send_proxy", "send_proxy_v2"):
        if field not in data or not data[field]:
            continue
        if current is not None and _current_value(current, field) == data[field]:
            continue
        raise ValueError(
            f"server field '{field}' is only supported for TCP backend pools; "
            "HTTP Angie upstreams cannot send PROXY protocol"
        )
