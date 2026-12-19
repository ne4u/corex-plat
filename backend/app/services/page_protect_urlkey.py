"""Canonical identity ("url key") for Page Protect assets.

Many assets are served from URLs that change without the asset really
changing: cache-busting query strings, bundler content hashes in filenames
(``app-BQ1GWyz6.js``), per-deploy directories, per-event tracking pixels.
Keying the inventory on the exact URL makes each of those a new row.

``normalize_url`` maps a raw URL to a stable key so those variants group into
one inventory row. The rules are deliberately conservative about *identity*:

* The host is never rewritten, so two different CDN distributions or tenants
  never merge.
* Query values that identify an account or container (``?id=GTM-XXXX``) are
  kept; only cache-busters and random-looking values are dropped or masked.
* Random-looking *directories* are only masked for first-party hosts. On a
  third-party host a path segment is usually a tenant/account id, and merging
  tenants would hide exactly the lookalike-asset case this feature must not
  weaken.
* Bundler content-hash filenames are masked on any host: the hash is a digest
  of the file itself, not a tenant identifier.

This module is pure (no database access).
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

MAX_KEY_LEN = 1024

# Resource types whose query string is per-request data, not asset identity.
QUERY_DROPPED_TYPES = frozenset({"img", "connect", "font"})

# Hosts where the first path segment(s) are the tenant, never masked.
MULTI_TENANT_SUFFIXES = (
    "amazonaws.com",
    "cloudfront.net",
    "github.io",
    "githubusercontent.com",
    "jsdelivr.net",
    "unpkg.com",
    "googleapis.com",
    "googleusercontent.com",
    "storage.googleapis.com",
    "azureedge.net",
    "blob.core.windows.net",
    "r2.dev",
    "pages.dev",
    "workers.dev",
    "netlify.app",
    "vercel.app",
    "herokuapp.com",
)

# Query keys that are always cache-busting / tracking noise: dropped.
_DROP_QUERY_KEYS = frozenset(
    {
        "_", "__", "t", "ts", "time", "timestamp", "cb", "cachebust", "cachebuster", "cache", "nocache",
        "buster", "bust", "rnd", "rand", "random", "r", "nonce", "fbclid", "gclid", "dclid", "msclkid",
        "_ga", "_gl", "mc_eid", "mc_cid", "igshid", "_hsenc", "_hsmi",
    }
)  # fmt: skip
_DROP_QUERY_PREFIXES = ("utm_", "__cf_", "_cb")

# Query keys whose *value* is a version, not identity: key kept, value masked.
_VERSION_QUERY_KEYS = frozenset({"v", "ver", "version", "rev", "build", "release", "hash"})

# Query keys that identify an account/container/site: value always kept.
_IDENTITY_QUERY_KEYS = frozenset(
    {
        "id", "ids", "key", "apikey", "api_key", "token", "tag", "tags", "container", "site", "siteid",
        "site_id", "account", "accountid", "account_id", "app", "appid", "app_id", "client", "clientid",
        "client_id", "cid", "tid", "pid", "write_key", "writekey", "src", "url",
    }
)  # fmt: skip

_EXTENSIONS = (
    "js|mjs|cjs|css|map|wasm|woff2?|ttf|otf|eot|png|jpe?g|gif|svg|webp|avif|ico|json|html?"
)

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+$")

# Vite / Rollup / esbuild default: name-<8 base64url>.ext  (also name-<hex>.ext, Next.js chunks)
_DASH_HASH_RE = re.compile(rf"^(?P<name>.+)-(?P<h>[A-Za-z0-9_-]{{8,40}})(?P<tail>(?:\.chunk|\.min)?\.(?:{_EXTENSIONS}))$")
# webpack / Parcel / CRA: name.<hex>.ext, name.<hex>.chunk.ext
_DOT_HASH_RE = re.compile(
    rf"^(?P<name>.+)\.(?P<h>[0-9A-Za-z]{{8,40}})(?P<tail>(?:\.chunk|\.min)?\.(?:{_EXTENSIONS}))$"
)

_NEXT_STATIC_SUBDIRS = frozenset({"chunks", "css", "media", "image", "webpack", "development", "app", "pages"})


@dataclass(frozen=True)
class UrlKey:
    key: str
    rules: tuple[str, ...] = ()

    @property
    def normalized(self) -> bool:
        return bool(self.rules)


def _is_hex_hash(token: str, min_len: int = 8) -> bool:
    return len(token) >= min_len and bool(_HEX_RE.match(token)) and any(c.isdigit() for c in token) and any(
        c.isalpha() for c in token
    )


def looks_like_bundler_hash(token: str) -> bool:
    """True for content-hash tokens as emitted by bundlers (not words or versions)."""
    if not token or not _TOKEN_RE.match(token):
        return False
    if _is_hex_hash(token):
        return True
    if len(token) == 8:  # Rollup/Vite base64url hash: exactly 8 chars
        digits = sum(c.isdigit() for c in token)
        upper = sum(c.isupper() for c in token)
        lower = sum(c.islower() for c in token)
        specials = sum(c in "_-" for c in token)
        if digits or specials:
            return bool(lower or upper)  # contains a digit/_/- plus letters
        return upper >= 2 and lower >= 1  # e.g. DhWqPzKx; a Capitalised word has one capital
    return False


def looks_like_generated_dir(segment: str) -> bool:
    """True for random-looking directory names (build ids, content hashes, UUIDs)."""
    if not segment or len(segment) < 8 or len(segment) > 64:
        return False
    if _UUID_RE.match(segment):
        return True
    if not _TOKEN_RE.match(segment):
        return False
    if _is_hex_hash(segment):
        return True
    if segment.isdigit():
        return len(segment) >= 10  # timestamps; shorter digit runs are usually dates/versions
    digits = sum(c.isdigit() for c in segment)
    upper = sum(c.isupper() for c in segment)
    lower = sum(c.islower() for c in segment)
    return len(segment) >= 10 and digits >= 2 and (upper + lower) >= 2 and (upper >= 1 or lower >= 1)


def _dynamic_value(value: str) -> bool:
    if not value:
        return False
    if value.isdigit():
        return len(value) >= 6
    if _UUID_RE.match(value) or _is_hex_hash(value, 12):
        return True
    return len(value) >= 20 and bool(_TOKEN_RE.match(value)) and any(c.isdigit() for c in value)


def _multi_tenant(host: str) -> bool:
    return any(host == s or host.endswith("." + s) for s in MULTI_TENANT_SUFFIXES)


def _mask_filename(name: str) -> tuple[str, str | None]:
    """Mask a bundler content hash in a filename. Returns (name, rule or None)."""
    m = _DOT_HASH_RE.match(name)
    if m and (_is_hex_hash(m.group("h")) or (m.group("h").isdigit() and len(m.group("h")) >= 10)):
        return f"{m.group('name')}.[hash]{m.group('tail')}", "bundler_filename_hash"
    m = _DASH_HASH_RE.match(name)
    if m and looks_like_bundler_hash(m.group("h")):
        return f"{m.group('name')}-[hash]{m.group('tail')}", "bundler_filename_hash"
    return name, None


def _normalize_query(query: str, resource_type: str | None) -> tuple[str, list[str]]:
    if not query:
        return "", []
    if (resource_type or "") in QUERY_DROPPED_TYPES:
        return "", ["query_dropped"]
    rules: list[str] = []
    out: list[tuple[str, str]] = []
    for k, v in parse_qsl(query, keep_blank_values=True, max_num_fields=64):
        lk = k.lower()
        if lk in _DROP_QUERY_KEYS or lk.startswith(_DROP_QUERY_PREFIXES):
            rules.append("cache_buster_dropped")
            continue
        if lk in _IDENTITY_QUERY_KEYS:
            out.append((k, v))
        elif lk in _VERSION_QUERY_KEYS:
            out.append((k, "*"))
            if v != "*":
                rules.append("version_masked")
        elif _dynamic_value(v):
            out.append((k, "*"))
            rules.append("dynamic_value_masked")
        else:
            out.append((k, v))
    out.sort()
    return "&".join(f"{k}={v}" if v != "" else k for k, v in out), rules


def normalize_url(
    url: str, resource_type: str | None = None, first_party: bool | Callable[[str], bool] = False
) -> UrlKey:
    """Return the grouping key for ``url`` (see module docstring for the rules).

    ``first_party`` may be a callable taking the host; it is only evaluated when a
    random-looking directory is actually present (lets callers defer a DB lookup).
    """
    raw = (url or "").strip()
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return UrlKey(_cap(raw))
    if parts.scheme not in ("http", "https") or not host:
        return UrlKey(_cap(raw))

    rules: list[str] = []
    default_port = 443 if parts.scheme == "https" else 80
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    if ":" in host:  # IPv6 literal
        netloc = f"[{host}]" + ("" if port in (None, default_port) else f":{port}")

    segments = parts.path.split("/")  # leading "" for the root slash
    if segments and segments[-1]:
        masked, rule = _mask_filename(segments[-1])
        if rule:
            segments[-1] = masked
            rules.append(rule)

    lowered = [s.lower() for s in segments]
    # Next.js: /_next/static/<buildId>/_buildManifest.js
    if "_next" in lowered:
        i = lowered.index("_next")
        if (
            len(segments) > i + 3
            and lowered[i + 1] == "static"
            and lowered[i + 2] not in _NEXT_STATIC_SUBDIRS
            and (looks_like_generated_dir(segments[i + 2]) or (len(segments[i + 2]) >= 8 and any(c.isdigit() for c in segments[i + 2])))
        ):
            segments[i + 2] = "[build]"
            rules.append("build_id_dir")

    candidates = [
        idx
        for idx in range(1, len(segments) - 1)
        if segments[idx] != "[build]" and looks_like_generated_dir(segments[idx])
    ]
    if candidates and not _multi_tenant(host):
        is_fp = first_party(host) if callable(first_party) else first_party
        if is_fp:
            for idx in candidates:
                segments[idx] = "[hash]"
            rules.append("hash_dir")

    query, q_rules = _normalize_query(parts.query, resource_type)
    rules.extend(q_rules)
    path = "/".join(segments) or "/"
    key = f"{netloc}{path}" + (f"?{query}" if query else "")
    return UrlKey(_cap(key), tuple(dict.fromkeys(rules)))


def _cap(key: str) -> str:
    if len(key) <= MAX_KEY_LEN:
        return key
    digest = hashlib.sha256(key.encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"{key[: MAX_KEY_LEN - 18]}~{digest}"
