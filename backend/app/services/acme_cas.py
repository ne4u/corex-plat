"""ACME Certificate Authority metadata for acme.sh and certbot."""

from typing import Any
from urllib.parse import urlparse

from ..core.config import get_settings

settings = get_settings()

# CA short names offered in the UI, mapped to their ACME directory URLs. Both
# clients are given the URL: acme.sh only knows a subset of these short names
# (no buypass, sslcom_ecc, or pebble in 3.x) and treats unknown ones as URLs.
ACME_CA_MAP = {
    "zerossl": {
        "name": "ZeroSSL",
        "url": "https://acme.zerossl.com/v2/DV90",
        "help": "Requires an account email (acme.sh fetches EAB credentials with it) or EAB credentials in ACME_EAB.",
    },
    "letsencrypt": {
        "name": "Let's Encrypt",
        "url": "https://acme-v02.api.letsencrypt.org/directory",
    },
    "letsencrypt_test": {
        "name": "Let's Encrypt Staging",
        "url": "https://acme-staging-v02.api.letsencrypt.org/directory",
    },
    "buypass": {
        "name": "BuyPass",
        "url": "https://api.buypass.com/acme/directory",
    },
    "buypass_test": {
        "name": "BuyPass Test",
        "url": "https://api.test4.buypass.no/acme/directory",
    },
    "sslcom": {
        "name": "SSL.com",
        "url": "https://acme.ssl.com/sslcom-dv-rsa",
        "help": "RSA endpoint. Requires EAB credentials (ACME_EAB) for new accounts.",
    },
    "sslcom_ecc": {
        "name": "SSL.com (ECC)",
        "url": "https://acme.ssl.com/sslcom-dv-ecc",
        "help": "ECC endpoint. Requires EAB credentials (ACME_EAB) for new accounts.",
    },
    "google": {
        "name": "Google Public CA",
        "url": "https://dv.acme-v02.api.pki.goog/directory",
        "help": "Requires EAB credentials (ACME_EAB) and Google Cloud project setup.",
    },
    "google_test": {
        "name": "Google Public CA (Test)",
        "url": "https://dv.acme-v02.test-api.pki.goog/directory",
        "help": "Requires EAB credentials (ACME_EAB).",
    },
    "actalis": {
        "name": "Actalis",
        "url": "https://acme-api.actalis.com/acme/directory",
    },
    "pebble": {
        "name": "Pebble (test)",
        "url": "https://pebble:14000/dir",
        "help": "Local Let's Encrypt Pebble test CA.",
        # Pebble serves its directory with a self-signed certificate.
        "insecure": True,
    },
}

# Alternate spellings acme.sh accepts (including historical CA_NAMES entries) for the CAs above.
_CA_ALIASES = {
    "zerossl.com": "zerossl",
    "letsencrypt.org": "letsencrypt",
    "letsencrypt.org_test": "letsencrypt_test",
    "letsencrypttest": "letsencrypt_test",
    "buypass.com": "buypass",
    "buypass.com_test": "buypass_test",
    "buypasstest": "buypass_test",
    "google.com": "google",
    "google.com_test": "google_test",
    "googletest": "google_test",
    "ssl.com": "sslcom",
    "actalis.com": "actalis",
}


def list_acme_cas() -> list[dict[str, Any]]:
    """Return the supported CA list with short names and directory URLs."""
    return [
        {"id": short, "name": meta["name"], "url": meta["url"], "help": meta.get("help")}
        for short, meta in ACME_CA_MAP.items()
    ]


def _ca_meta(ca_value: str | None) -> dict[str, Any] | None:
    if not ca_value:
        return None
    short = _CA_ALIASES.get(ca_value.lower(), ca_value.lower())
    if short in ACME_CA_MAP:
        return ACME_CA_MAP[short]
    url = ca_value.rstrip("/").lower()
    for meta in ACME_CA_MAP.values():
        if meta["url"].rstrip("/").lower() == url:
            return meta
    return None


def ca_id(ca_value: str | None) -> str | None:
    """The short name of a CA from the list, also for its alias or directory URL."""
    meta = _ca_meta(ca_value)
    return next((short for short, other in ACME_CA_MAP.items() if other is meta), None)


def ca_display_name(ca_value: str | None) -> str | None:
    """The name of a CA from the list, or the host of another one's directory URL."""
    meta = _ca_meta(ca_value)
    return meta["name"] if meta else urlparse(ca_value or "").hostname


def validate_ca_value(ca_value: str | None) -> str | None:
    """Return an error message when ``ca_value`` is neither a known CA nor an https directory URL."""
    if not ca_value or _ca_meta(ca_value):
        return None
    parsed = urlparse(ca_value)
    if parsed.scheme != "https" or not parsed.netloc:
        return f"Unknown ACME CA {ca_value!r}: use a CA from the list or an https:// directory URL"
    return None


def resolve_ca_server(ca_value: str | None, client: str) -> str | None:
    """Return the ``--server`` value (an ACME directory URL) for either client."""
    if not ca_value:
        return None
    meta = _ca_meta(ca_value)
    if meta:
        return meta["url"]
    return ca_value


def ca_is_insecure(ca_value: str | None) -> bool:
    """Whether the CA's directory uses a certificate the client must not verify (test CAs only)."""
    meta = _ca_meta(ca_value)
    return bool(meta and meta.get("insecure"))


def eab_for_ca(ca_value: str | None) -> tuple[str, str] | None:
    """External Account Binding (kid, hmac_key) for a CA from ``settings.ACME_EAB``.

    Keys may be a CA short name or a directory URL.
    """
    configured = settings.ACME_EAB or {}
    if not ca_value or not configured:
        return None
    server = resolve_ca_server(ca_value, "acme.sh") or ""
    wanted = {ca_value.lower(), server.rstrip("/").lower()}
    for short, meta in ACME_CA_MAP.items():
        if meta["url"].rstrip("/").lower() == server.rstrip("/").lower():
            wanted.add(short)
    for alias, target in _CA_ALIASES.items():
        if target in wanted:
            wanted.add(alias)
    for key, creds in configured.items():
        if key.rstrip("/").lower() in wanted and isinstance(creds, dict):
            kid = creds.get("kid") or creds.get("eab_kid")
            hmac_key = creds.get("hmac_key") or creds.get("eab_hmac_key")
            if kid and hmac_key:
                return str(kid), str(hmac_key)
    return None


def ca_is_zerossl(ca_value: str | None) -> bool:
    return resolve_ca_server(ca_value, "acme.sh") == ACME_CA_MAP["zerossl"]["url"]
