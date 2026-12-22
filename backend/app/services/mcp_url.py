"""Check the URLs of MCP servers and their replicas.

Host and port of servers with replicas are written into angie.conf, where a
`;` in the host would start a new directive. Every URL is reduced to a host
and port that are safe there, or refused.
"""

import ipaddress
import re
from typing import NamedTuple
from urllib.parse import urlparse

from ..models.mcp import McpServer, McpServerReplica

# `_` is not valid in DNS names, but Docker service names may contain it.
_HOST_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")

# The namespace is part of Angie location names, and marketplace installs
# store it unchecked.
_NAMESPACE_RE = re.compile(r"[A-Za-z0-9_.-]+")


class McpEndpoint(NamedTuple):
    scheme: str
    host: str  # IPv6 in brackets, internationalized names in ASCII form
    port: int


def parse_mcp_url(url: str | None) -> McpEndpoint:
    """Return the URL's endpoint, or raise ValueError saying what is wrong."""
    parts = urlparse(url)
    if parts.scheme not in ("http", "https"):
        raise ValueError("must start with http:// or https://")
    port = parts.port  # raises ValueError unless it is a number up to 65535
    if port == 0:
        raise ValueError("port 0 is not allowed")
    return McpEndpoint(
        scheme=parts.scheme,
        host=_safe_host(parts.hostname or ""),
        port=port or (443 if parts.scheme == "https" else 80),
    )


def _safe_host(host: str) -> str:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Match after the conversion: it maps look-alikes such as a full-width
        # semicolon to the ASCII character.
        ascii_host = host.encode("idna").decode("ascii")
        if not _HOST_RE.fullmatch(ascii_host):
            raise ValueError("host is missing or has invalid characters") from None
        return ascii_host
    if ip.version == 4:
        return str(ip)
    # Python accepts any text as a zone ID, and Angie supports none.
    if ip.scope_id is not None:
        raise ValueError("IPv6 zone IDs are not supported")
    return f"[{ip}]"


class McpPoolMember(NamedTuple):
    label: str
    url: str | None
    endpoint: McpEndpoint | None  # None: invalid URL, not used
    verify_tls: bool


def mcp_pool(server: McpServer, replicas: list[McpServerReplica]) -> list[McpPoolMember] | None:
    """Members of the pool Angie runs for this server, or None if it runs none.

    Both the Angie config and the URL given to the gateway follow this, so the
    gateway is never sent to a pool that does not exist.
    """
    if not server.url or not replicas or not _NAMESPACE_RE.fullmatch(server.namespace):
        return None
    pool = []
    for label, row in [("server", server), *((f"replica {r.id}", r) for r in replicas)]:
        try:
            endpoint = parse_mcp_url(row.url)
        except ValueError:  # stored before the API checked URLs
            endpoint = None
        pool.append(McpPoolMember(label, row.url, endpoint, row.verify_tls))
    return pool if any(m.endpoint for m in pool) else None
