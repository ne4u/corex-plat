"""Validation for user-supplied OpenSSL cipher-list strings."""

import re

# The UI/API contract is a colon-separated OpenSSL cipher list. Besides cipher
# names, OpenSSL lists may contain aliases and operators such as DEFAULT,
# HIGH, !aNULL, +AESGCM, and @STRENGTH. Whitespace and config syntax characters
# are not part of that contract and must never reach the quoted ssl_ciphers
# directive.
_CIPHER_LIST_RE = re.compile(r"[A-Za-z0-9:+,!@._-]+")
_MAX_CIPHER_LIST_LENGTH = 4096


def validate_openssl_cipher_list(value: str | None) -> str | None:
    """Return *value* or raise ValueError when it is unsafe/unsupported.

    TLS 1.3 suite names intentionally are rejected rather than silently
    accepted: the current Angie/AWS-LC build cannot configure them. This also
    prevents IANA/GnuTLS TLS_* spellings from being misclassified as TLS 1.3
    entries by the config renderer.
    """
    if value is None or value == "":
        return value
    if len(value) > _MAX_CIPHER_LIST_LENGTH:
        raise ValueError("ciphers must not exceed 4096 characters")
    if not _CIPHER_LIST_RE.fullmatch(value):
        raise ValueError(
            "ciphers must be a colon-separated OpenSSL cipher list; "
            "whitespace, quotes, semicolons, braces, and other config syntax are not allowed"
        )
    for token in value.split(":"):
        if not token:
            raise ValueError("ciphers must not contain empty entries")
        bare = token.lstrip("!+-")
        if bare.startswith("TLS_"):
            raise ValueError(
                "TLS_* names are unsupported: TLS 1.3 suites are not configurable on this Angie build, "
                "and IANA/GnuTLS spellings are not accepted; use OpenSSL names for TLS 1.2 and below"
            )
    return value
