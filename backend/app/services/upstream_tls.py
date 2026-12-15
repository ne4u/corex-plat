"""Validation and migration helpers for backend-canonical upstream TLS."""

import os
import re
from typing import Any

from sqlalchemy.orm import Session

from ..models.proxy import Backend, Certificate
from .cipher_validation import validate_openssl_cipher_list

_TLS_DEPENDENT_FIELDS = (
    "upstream_tls_verify",
    "upstream_tls_ca_certificate_id",
    "upstream_tls_sni",
    "upstream_tls_client_certificate_id",
    "upstream_tls_ciphers",
    "upstream_tls_alpn",
)

_LEGACY_DEFAULTS = {
    "ssl": False,
    "verify": "none",
    "verifyhost": None,
    "ciphers": None,
    "alpn": None,
    "sni": None,
    "ca_certificate_id": None,
    "client_certificate_id": None,
}

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_ALPN_TOKEN_RE = re.compile(r"^[A-Za-z0-9_+./~-]+$")


def _value(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def normalize_alpn(value: str | None) -> str | None:
    """Normalize comma/whitespace-separated ALPN input to space-separated tokens."""
    if value is None or not str(value).strip():
        return None
    tokens: list[str] = []
    for token in re.split(r"[\s,]+", str(value).strip()):
        if not token or token in tokens:
            continue
        if not _ALPN_TOKEN_RE.fullmatch(token):
            raise ValueError(f"invalid ALPN protocol token '{token}'")
        tokens.append(token)
    return " ".join(tokens) if tokens else None


def validate_upstream_tls_profile(db: Session, backend: Backend | dict[str, Any]) -> None:
    """Validate the canonical backend upstream TLS profile.

    Raises ValueError with operator-actionable messages. Certificate object and
    file checks require the certificate rows/files to exist in the current
    CoreX installation; Angie cannot validate a configuration referencing
    missing files.
    """
    enabled = bool(_value(backend, "upstream_tls_enabled", False))
    verify = (_value(backend, "upstream_tls_verify", "none") or "none").strip() or "none"
    name = _value(backend, "name", "backend")

    if verify not in ("none", "required"):
        raise ValueError(
            f"backend '{name}': upstream TLS verify value '{verify}' is unsupported; use none or required"
        )

    dependent_values = {
        field: _value(backend, field)
        for field in _TLS_DEPENDENT_FIELDS
        if field != "upstream_tls_verify"
    }
    dependent_values["upstream_tls_verify"] = verify if verify != "none" else None
    if not enabled and any(v not in (None, "", False) for v in dependent_values.values()):
        raise ValueError(f"backend '{name}': upstream TLS fields require upstream_tls_enabled")

    if not enabled:
        return

    if _value(backend, "fcgi_app_id") or _value(backend, "protocol", "http") == "fastcgi":
        raise ValueError(f"backend '{name}': upstream TLS is not applicable to FastCGI backends")

    try:
        ciphers = validate_openssl_cipher_list(_value(backend, "upstream_tls_ciphers"))
    except ValueError as exc:
        raise ValueError(f"backend '{name}': upstream TLS ciphers: {exc}") from None
    if ciphers == "":
        ciphers = None

    try:
        alpn = normalize_alpn(_value(backend, "upstream_tls_alpn"))
    except ValueError as exc:
        raise ValueError(f"backend '{name}': {exc}") from None
    if alpn and (_value(backend, "protocol", "http") or "http") != "tcp":
        raise ValueError(f"backend '{name}': upstream TLS ALPN is only supported for TCP backends")

    sni = (_value(backend, "upstream_tls_sni") or "").strip() or None
    if sni and not _HOSTNAME_RE.fullmatch(sni):
        raise ValueError(
            f"backend '{name}': upstream TLS SNI/verification hostname must be a DNS hostname or IP-safe ASCII name"
        )

    ca_id = _value(backend, "upstream_tls_ca_certificate_id")
    client_id = _value(backend, "upstream_tls_client_certificate_id")

    if verify == "required":
        if not ca_id:
            raise ValueError(f"backend '{name}': upstream TLS verification requires a CA certificate")
        if not sni:
            raise ValueError(
                f"backend '{name}': upstream TLS verification requires an explicit SNI/verification hostname"
            )

    if ca_id:
        ca = db.get(Certificate, ca_id)
        if not ca:
            raise ValueError(f"backend '{name}': upstream TLS CA certificate does not exist")
        if (ca.kind or "server") != "ca":
            raise ValueError(f"backend '{name}': upstream TLS CA certificate must have kind 'ca'")
        if not ca.cert_path or not os.path.exists(ca.cert_path):
            raise ValueError(f"backend '{name}': upstream TLS CA certificate file is missing")

    if client_id:
        client = db.get(Certificate, client_id)
        if not client:
            raise ValueError(f"backend '{name}': upstream TLS client certificate does not exist")
        if (client.kind or "server") != "client":
            raise ValueError(f"backend '{name}': upstream TLS client certificate must have kind 'client'")
        cert_path, key_path = upstream_client_certificate_paths(client)
        if not cert_path or not key_path:
            raise ValueError(f"backend '{name}': upstream TLS client certificate/key files are missing")


def upstream_client_certificate_paths(cert: Certificate) -> tuple[str | None, str | None]:
    """Return separate PEM certificate/key paths for a kind=client certificate."""
    key = cert.key_path if cert.key_path and os.path.exists(cert.key_path) else None
    cert_path = None
    if key:
        fullchain = os.path.join(os.path.dirname(key), "fullchain.pem")
        if os.path.exists(fullchain):
            cert_path = fullchain
    if not cert_path and cert.cert_path and os.path.exists(cert.cert_path):
        # Legacy/custom rows may point directly at a certificate PEM. Current
        # rows point at the combined haproxy.pem; nginx can read the first
        # certificate from it, but fullchain.pem is preferred when available.
        cert_path = cert.cert_path
    return cert_path, key


def validate_legacy_server_tls_write(data: dict[str, Any]) -> None:
    """Reject writes that attempt to use legacy per-server upstream TLS fields."""
    for field, default in _LEGACY_DEFAULTS.items():
        if field not in data:
            continue
        value = data[field]
        if field == "verify" and value is None:
            continue
        if value not in (default, None, ""):
            raise ValueError(
                f"legacy per-server upstream TLS field '{field}' is no longer configurable; "
                "use the backend-level upstream_tls_* fields instead"
            )


def collapse_legacy_server_tls(rows: list[dict[str, Any]], protocol: str = "http") -> dict[str, Any]:
    """Best-effort backend profile copied from legacy per-server TLS rows.

    The first TLS-enabled server by id supplies the copied settings. Mixed
    server-specific settings are intentionally not reconciled beyond making
    required verification win across the pool.
    """
    tls_rows = sorted((r for r in rows if r.get("ssl")), key=lambda r: r.get("id") or 0)
    if not tls_rows:
        return {
            "upstream_tls_enabled": False,
            "upstream_tls_verify": "none",
            "upstream_tls_ca_certificate_id": None,
            "upstream_tls_sni": None,
            "upstream_tls_client_certificate_id": None,
            "upstream_tls_ciphers": None,
            "upstream_tls_alpn": None,
        }

    first = tls_rows[0]
    if any((r.get("verify") or "none") == "required" for r in tls_rows):
        verify = "required"
    elif any((r.get("verify") or "none") == "optional" for r in tls_rows):
        verify = "optional"
    else:
        verify = "none"

    return {
        "upstream_tls_enabled": True,
        "upstream_tls_verify": verify,
        "upstream_tls_ca_certificate_id": first.get("ca_certificate_id"),
        "upstream_tls_sni": first.get("sni") or first.get("verifyhost"),
        "upstream_tls_client_certificate_id": first.get("client_certificate_id"),
        "upstream_tls_ciphers": first.get("ciphers"),
        "upstream_tls_alpn": first.get("alpn") if (protocol or "http") == "tcp" else None,
    }
