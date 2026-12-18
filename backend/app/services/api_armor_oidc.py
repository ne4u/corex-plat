"""OIDC discovery + JWKS URL validation for API Armor JWT policies.

The policy-agent fetches the JWKS itself (SSRF-guarded, cached); this module
only helps operators fill the form: given an issuer it reads
``/.well-known/openid-configuration`` through the SSRF-safe feed fetcher and
returns the ``jwks_uri`` plus the signing algorithms the IdP advertises.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from .feed_fetch import FeedFetchError, fetch_feed_url

SYMMETRIC_ALGORITHMS = ("hs256", "hs384", "hs512")
# Asymmetric algorithms the policy-agent can verify against a JWKS. ES512 is
# deliberately absent (not supported by the shared verifier).
ASYMMETRIC_ALGORITHMS = (
    "rs256",
    "rs384",
    "rs512",
    "ps256",
    "ps384",
    "ps512",
    "es256",
    "es384",
    "eddsa",
)
JWT_ALGORITHMS = SYMMETRIC_ALGORITHMS + ASYMMETRIC_ALGORITHMS

_DISCOVERY_MAX_BYTES = 256 * 1024


class OidcDiscoveryError(ValueError):
    """Discovery failed; the message is safe to show to the operator."""


def is_asymmetric(algorithm: str | None) -> bool:
    return (algorithm or "").strip().lower() in ASYMMETRIC_ALGORITHMS


def normalize_https_url(value: str, *, field: str = "url") -> str:
    """Validate an operator-supplied https URL (no credentials/fragment).

    JWKS and OIDC discovery documents decide which signing keys are trusted,
    so cleartext http (replaceable by anyone on path) is refused.
    """
    url = (value or "").strip()
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError(f"{field} must be an https URL")
    if parts.username or parts.password:
        raise ValueError(f"{field} must not contain credentials")
    if parts.fragment:
        raise ValueError(f"{field} must not contain a fragment")
    return url


def discovery_url(issuer: str) -> str:
    base = normalize_https_url(issuer, field="issuer").rstrip("/")
    return f"{base}/.well-known/openid-configuration"


def discover(issuer: str) -> dict[str, Any]:
    """Return ``{issuer, jwks_uri, algorithms, suggested_algorithm}``."""
    try:
        url = discovery_url(issuer)
    except ValueError as exc:
        raise OidcDiscoveryError(str(exc)) from exc
    try:
        res = fetch_feed_url(url, max_bytes=_DISCOVERY_MAX_BYTES, require_https=True)
    except FeedFetchError as exc:
        raise OidcDiscoveryError(f"OIDC discovery failed: {exc}") from exc
    try:
        doc = json.loads(res.text or "")
    except ValueError as exc:
        raise OidcDiscoveryError("OIDC discovery document is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise OidcDiscoveryError("OIDC discovery document is not a JSON object")
    jwks_uri = doc.get("jwks_uri")
    if not isinstance(jwks_uri, str) or not jwks_uri:
        raise OidcDiscoveryError("OIDC discovery document has no jwks_uri")
    try:
        jwks_uri = normalize_https_url(jwks_uri, field="jwks_uri")
    except ValueError as exc:
        raise OidcDiscoveryError(str(exc)) from exc
    advertised = [
        a.lower()
        for a in (doc.get("id_token_signing_alg_values_supported") or [])
        if isinstance(a, str)
    ]
    algorithms = [a for a in advertised if a in ASYMMETRIC_ALGORITHMS]
    # RS256 is mandatory for OIDC providers, so prefer it when offered.
    suggested = "rs256" if "rs256" in algorithms or not algorithms else algorithms[0]
    return {
        "issuer": doc.get("issuer") if isinstance(doc.get("issuer"), str) else issuer.strip(),
        "jwks_uri": jwks_uri,
        "algorithms": algorithms,
        "suggested_algorithm": suggested,
    }
