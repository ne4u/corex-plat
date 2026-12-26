"""Look up this API host's egress public IP addresses.

DNS providers see the server, not the browser, so the lookup runs here.
"""

from __future__ import annotations

import ipaddress
from typing import Any

import httpx

_TIMEOUT = 5.0
_IPV4_URLS = (
    "https://api.ipify.org?format=json",
    "https://ipv4.icanhazip.com",
)
_IPV6_URLS = (
    "https://api64.ipify.org?format=json",
    "https://ipv6.icanhazip.com",
)


def _parse_ip(value: str, version: int) -> str | None:
    text = (value or "").strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            import json

            data = json.loads(text)
            text = str(data.get("ip") or "")
        except Exception:
            return None
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if addr.version != version:
        return None
    return str(addr)


def _fetch(urls: tuple[str, ...], version: int, client: httpx.Client) -> str | None:
    for url in urls:
        try:
            response = client.get(url)
            response.raise_for_status()
            parsed = _parse_ip(response.text, version)
            if parsed:
                return parsed
        except Exception:
            continue
    return None


def lookup_public_ips(client: httpx.Client | None = None) -> dict[str, Any]:
    """Return the API host egress IPv4 and, when available, IPv6."""
    own = client is None
    http = client or httpx.Client(timeout=_TIMEOUT, follow_redirects=True)
    try:
        ipv4 = _fetch(_IPV4_URLS, 4, http)
        ipv6 = _fetch(_IPV6_URLS, 6, http)
        if ipv6 and ipv6 == ipv4:
            ipv6 = None
        return {"ipv4": ipv4, "ipv6": ipv6}
    finally:
        if own:
            http.close()
