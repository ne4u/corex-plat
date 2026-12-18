"""SSRF and managed-host helpers for the Page Protect hasher.

The hasher fetches third-party script URLs from the inventory. Those URLs can
originate from untrusted beacon POSTs, so every fetch must:

1. Reject non-http(s), userinfo, and dangerous IP ranges (loopback, link-local /
   cloud metadata, multicast, reserved, unspecified).
2. Only attach the internal WAF/rule bypass token when the destination host is
   one of our managed certificate identities (listener front-doors).
3. Pin DNS at connect time (resolve once, refuse unsafe answers) so a rebinding
   race cannot swap in a blocked address after the pre-flight check.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
import time
from contextlib import contextmanager
from urllib.parse import urlparse

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

MAX_HASH_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB of decoded text kept for review
MAX_TRANSFER_BYTES = 10 * 1024 * 1024  # 10 MiB hard transfer ceiling
MAX_REDIRECTS = 3

_MANAGED_HOSTS_TTL_SECONDS = 30.0
_managed_hosts_lock = threading.Lock()
_managed_hosts_cache: tuple[float, frozenset[str]] | None = None


def _is_blocked_ip(ip_str: str) -> bool:
    """Return True for loopback / link-local / multicast / reserved / unspecified."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # Normalize IPv4-mapped IPv6 so ::ffff:127.0.0.1 is treated as loopback.
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _resolve_hostname(hostname: str) -> list[str]:
    try:
        results = socket.getaddrinfo(hostname, None)
        return [r[4][0] for r in results]
    except Exception:
        return []


def is_hasher_url_safe(url: str) -> tuple[bool, str]:
    """Validate a hasher fetch URL against SSRF rules.

    Returns ``(is_safe, reason)``. Unsafe reasons are lowercase-friendly so
    callers / tests can assert substrings like ``"blocked"`` or ``"userinfo"``.
    """
    try:
        parsed = urlparse(url)
    except Exception as exc:
        return False, f"Invalid URL: {exc}"

    if parsed.scheme not in ("http", "https"):
        return False, f"Blocked scheme: {parsed.scheme or '<missing>'}"

    # Reject credential embedding — tokens must never ride along in the URL.
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in (parsed.netloc or "")
    ):
        return False, "URL userinfo is not allowed"

    hostname = parsed.hostname
    if not hostname:
        return False, "No hostname in URL"

    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_blocked_ip(hostname):
            return False, f"Blocked IP: {hostname}"
        return True, ""

    ips = _resolve_hostname(hostname)
    if not ips:
        return False, f"Hostname {hostname} could not be resolved"
    for ip in ips:
        if _is_blocked_ip(ip):
            return False, f"Hostname {hostname} resolves to blocked IP: {ip}"
    return True, ""


def _normalize_host(value: str | None) -> str | None:
    if not value:
        return None
    host = value.strip().lower().rstrip(".")
    if not host:
        return None
    # host_header may include a port — strip it carefully for IPv6 / wildcards.
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif host.count(":") == 1 and not host.startswith("*"):
        host = host.split(":", 1)[0]
    return host or None


def _load_managed_hosts(db: Session) -> set[str]:
    from ..models.models import Certificate

    hosts: set[str] = set()
    for cert in db.query(Certificate).all():
        for raw in (cert.domain, cert.subject_cn):
            normalized = _normalize_host(raw)
            if normalized:
                hosts.add(normalized)
        if cert.sans:
            for part in cert.sans.split(","):
                normalized = _normalize_host(part)
                if normalized:
                    hosts.add(normalized)
    # Intentionally omit Backend.host_header — that field often names an
    # upstream origin (CDN, origin pool) and must not receive the WAF
    # bypass token. Only certificate identities are listener front-doors.
    return hosts


def managed_listener_hosts(db: Session | None = None) -> set[str]:
    """Return hostname patterns for managed listeners (30s process cache).

    Sources: Certificate ``domain`` / ``subject_cn`` / ``sans`` only.
    Patterns may include wildcards like ``*.cdn.example.com``.
    """
    global _managed_hosts_cache
    now = time.monotonic()
    with _managed_hosts_lock:
        cached = _managed_hosts_cache
        if cached is not None and (now - cached[0]) < _MANAGED_HOSTS_TTL_SECONDS:
            return set(cached[1])

    owns_session = db is None
    if owns_session:
        from ..core.database import SessionLocal

        db = SessionLocal()
    try:
        hosts = _load_managed_hosts(db)
    finally:
        if owns_session:
            db.close()

    with _managed_hosts_lock:
        _managed_hosts_cache = (now, frozenset(hosts))
    return hosts


def host_is_managed(hostname: str | None, managed: set[str] | frozenset[str] | None) -> bool:
    """Return True if ``hostname`` matches an exact or ``*.`` wildcard managed host."""
    if not hostname or not managed:
        return False
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    if host in managed:
        return True
    for pattern in managed:
        if not pattern.startswith("*."):
            continue
        # ``*.cdn.example.com`` matches ``assets.cdn.example.com`` (one or more labels).
        suffix = pattern[1:]  # ".cdn.example.com"
        if host.endswith(suffix) and host != suffix.lstrip("."):
            return True
    return False


_pin_tls = threading.local()
_orig_getaddrinfo = socket.getaddrinfo


def _pinned_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    """Resolve ``host`` to a pre-validated IP when a pin is active for this thread."""
    pin = getattr(_pin_tls, "map", None)
    if pin and host in pin:
        host = pin[host]
    return _orig_getaddrinfo(host, port, family, type, proto, flags)


@contextmanager
def dns_pin(hostname: str, ip: str):
    """Force subsequent DNS lookups for ``hostname`` onto ``ip`` in this thread."""
    prev = getattr(_pin_tls, "map", None)
    mapping = dict(prev or {})
    mapping[hostname] = ip
    # Also pin bare/bracketed IPv6 forms used by some resolvers.
    mapping[hostname.strip("[]")] = ip
    _pin_tls.map = mapping
    socket.getaddrinfo = _pinned_getaddrinfo
    try:
        yield
    finally:
        if prev is None:
            if hasattr(_pin_tls, "map"):
                del _pin_tls.map
            socket.getaddrinfo = _orig_getaddrinfo
        else:
            _pin_tls.map = prev


def pinned_connect_host(url: str) -> tuple[str, str]:
    """Resolve ``url``'s hostname and return ``(hostname, safe_ip)``.

    Raises ``ValueError`` when the URL is missing a host, cannot be resolved, or
    every resolved address is blocked. Callers use this as a connect-time pin /
    re-validation before each fetch hop.
    """
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("No hostname in URL")

    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_blocked_ip(hostname):
            raise ValueError(f"Blocked IP: {hostname}")
        return hostname, hostname

    for ip in _resolve_hostname(hostname):
        if not _is_blocked_ip(ip):
            return hostname, ip
    raise ValueError(f"Hostname {hostname} has no safe resolved addresses")
