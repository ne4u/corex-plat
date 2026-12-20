"""Upstream MCP client used by the backend's catalog refresh / server test.

Vendored out of the deleted ``mcp-gateway`` Python service directory
(``upstream.py``, ``ssrf.py``, ``stdio_proxy.py``). The deployed gateway is
``mcp-gateway-rs`` (Rust); this package only exists so the API can talk to
upstream MCP servers directly when refreshing catalogs.
"""

from .client import (  # noqa: F401
    _circuit_state,
    _clients,
    cancel_inflight,
    close_all_clients,
    close_client,
    fetch_catalog,
    initialize_upstream,
    is_circuit_open,
    send_notification,
    send_request,
    send_request_tracked,
)
