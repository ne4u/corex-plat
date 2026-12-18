"""SSRF-safe HTTP fetcher for Security List dynamic feeds.

Feed URLs are admin-supplied but still must not reach internal services, so
every hop is validated and DNS-pinned (see ``page_protect_fetch``), redirects
are followed manually with a fresh check per hop, and the decoded body is
streamed against a hard byte ceiling.
"""

from __future__ import annotations

import codecs
import ipaddress
import logging
from dataclasses import dataclass
from email.message import Message
from urllib.parse import urljoin, urlsplit

import requests

from ..core.config import get_settings
from .page_protect_fetch import (
    MAX_REDIRECTS,
    _resolve_hostname,
    dns_pin,
    is_hasher_url_safe,
    pinned_connect_host,
)

logger = logging.getLogger(__name__)
settings = get_settings()

_REDIRECT_CODES = (301, 302, 303, 307, 308)
_SHARED_ADDRESS_SPACE = ipaddress.ip_network("100.64.0.0/10")


class FeedFetchError(Exception):
    """Raised when a feed URL cannot be fetched safely or successfully."""


@dataclass
class FeedFetchResult:
    text: str | None
    not_modified: bool = False
    etag: str | None = None
    last_modified: str | None = None


def _is_private_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if getattr(ip, "ipv4_mapped", None) is not None:
        ip = ip.ipv4_mapped
    return ip.is_private or (ip.version == 4 and ip in _SHARED_ADDRESS_SPACE)


def _check_url(url: str) -> tuple[str, str]:
    safe, reason = is_hasher_url_safe(url)
    if not safe:
        raise FeedFetchError(f"Refusing feed URL {url}: {reason}")
    try:
        hostname, ip = pinned_connect_host(url)
    except ValueError as exc:
        raise FeedFetchError(f"Refusing feed URL {url}: {exc}") from exc
    if not settings.FEED_ALLOW_PRIVATE_URLS:
        addresses = [hostname] if hostname == ip else _resolve_hostname(hostname)
        private = next((a for a in addresses if _is_private_ip(a)), None)
        if private:
            raise FeedFetchError(
                f"Refusing feed URL {url}: {hostname} resolves to private address {private} "
                "(set FEED_ALLOW_PRIVATE_URLS=true to allow internal feeds)"
            )
    return hostname, ip


def _decode(body: bytes, content_type: str | None) -> str:
    """Decode with the declared charset, falling back to UTF-8."""
    charset = None
    if content_type:
        msg = Message()
        msg["content-type"] = content_type
        charset = msg.get_content_charset()
    if charset:
        try:
            codecs.lookup(charset)
        except LookupError:
            charset = None
    return body.decode(charset or "utf-8", errors="replace")


def _read_capped(resp: requests.Response, max_bytes: int) -> bytes:
    declared = resp.headers.get("content-length")
    if declared and resp.headers.get("content-encoding") in (None, "", "identity"):
        try:
            if int(declared) > max_bytes:
                raise FeedFetchError(f"Feed body too large: {declared} bytes exceeds limit of {max_bytes}")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_content(chunk_size=64 * 1024, decode_unicode=False):
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise FeedFetchError(f"Feed body exceeds limit of {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def fetch_feed_url(
    url: str,
    *,
    etag: str | None = None,
    last_modified: str | None = None,
    max_bytes: int | None = None,
    timeout: float | None = None,
    require_https: bool = False,
) -> FeedFetchResult:
    """GET ``url`` with SSRF protection, a byte cap, and conditional headers.

    Returns ``FeedFetchResult(not_modified=True)`` on HTTP 304. Raises
    ``FeedFetchError`` for unsafe URLs, transport errors, non-2xx statuses,
    scheme downgrades on redirect, and oversized bodies.
    """
    max_bytes = max_bytes or settings.FEED_MAX_BYTES
    timeout = timeout or settings.FEED_FETCH_TIMEOUT_SECONDS
    https_only = require_https or urlsplit(url).scheme.lower() == "https"
    headers = {
        "User-Agent": settings.FEED_USER_AGENT,
        "Accept": "text/plain, text/csv, application/json, */*;q=0.5",
        "Accept-Encoding": "gzip, deflate",
    }
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified

    current = url
    for hop in range(MAX_REDIRECTS + 1):
        if https_only and urlsplit(current).scheme.lower() != "https":
            raise FeedFetchError(f"Refusing feed URL {current}: HTTPS is required")
        hostname, ip = _check_url(current)
        try:
            with dns_pin(hostname, ip):
                resp = requests.get(
                    current,
                    headers=headers,
                    timeout=timeout,
                    stream=True,
                    allow_redirects=False,
                )
                try:
                    if resp.status_code in _REDIRECT_CODES:
                        location = resp.headers.get("location")
                        if not location:
                            raise FeedFetchError(f"Redirect without Location from {current}")
                        if hop >= MAX_REDIRECTS:
                            raise FeedFetchError(f"Too many redirects fetching {url}")
                        current = urljoin(current, location)
                        continue
                    if resp.status_code == 304:
                        return FeedFetchResult(
                            text=None,
                            not_modified=True,
                            etag=resp.headers.get("etag") or etag,
                            last_modified=resp.headers.get("last-modified") or last_modified,
                        )
                    if resp.status_code >= 400:
                        raise FeedFetchError(f"HTTP {resp.status_code} fetching {current}")
                    body = _read_capped(resp, max_bytes)
                    return FeedFetchResult(
                        text=_decode(body, resp.headers.get("content-type")),
                        etag=resp.headers.get("etag"),
                        last_modified=resp.headers.get("last-modified"),
                    )
                finally:
                    resp.close()
        except requests.RequestException as exc:
            raise FeedFetchError(str(exc)) from exc
    raise FeedFetchError(f"Too many redirects fetching {url}")
