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
    "timeout_tunnel": None,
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

_UNSUPPORTED_ALGORITHMS = {"first", "hdr", "url_param", "rdp-cookie"}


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


def validate_backend_advanced_write(data: dict[str, Any], current: Any = None) -> None:
    """Reject new writes to backend fields with no runtime consumer."""
    _validate_unsupported_defaults(data, _BACKEND_UNSUPPORTED_DEFAULTS, surface="backend", current=current)
    algorithm = data.get("algorithm")
    if algorithm in _UNSUPPORTED_ALGORITHMS:
        if current is not None and _current_value(current, "algorithm") == algorithm:
            return
        raise ValueError(
            f"backend load-balancing algorithm '{algorithm}' is deprecated and has no Angie consumer; "
            "new writes are not supported"
        )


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
