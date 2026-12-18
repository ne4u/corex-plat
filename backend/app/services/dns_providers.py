import json
import os
import re
from typing import Any

from ..core.config import get_settings

settings = get_settings()

_dns_providers: dict[str, Any] | None = None


def _load_dns_providers() -> dict[str, Any]:
    global _dns_providers
    if _dns_providers is not None:
        return _dns_providers
    path = os.path.join(os.path.dirname(__file__), "dns_providers.json")
    with open(path, encoding="utf-8") as f:
        _dns_providers = json.load(f)
    return _dns_providers


def get_active_acme_client() -> str:
    """Return 'acme.sh' or 'certbot' based on the current settings."""
    return "acme.sh" if settings.ACME_SH_ENABLED else "certbot"


def _client_key(client: str) -> str:
    """Map the client string to the JSON key used in dns_providers.json.

    The JSON file stores acme.sh metadata under the key ``acme_sh`` (underscore),
    but the rest of the codebase refers to the client as ``acme.sh`` (with a dot).
    This normalizes the lookup so callers can use either form.
    """
    return "acme_sh" if client == "acme.sh" else client


def list_dns_providers() -> list[dict[str, Any]]:
    """Return the configured DNS provider metadata list."""
    data = _load_dns_providers()
    return data.get("providers", [])


def get_dns_provider(provider_id: str) -> dict[str, Any] | None:
    for provider in list_dns_providers():
        if provider.get("id") == provider_id:
            return provider
    return None


def get_provider_code(provider_id: str, client: str | None = None) -> str | None:
    client = client or get_active_acme_client()
    provider = get_dns_provider(provider_id)
    if not provider:
        return None
    client_meta = provider.get(_client_key(client), {})
    return client_meta.get("code") or client_meta.get("plugin")


def get_provider_credentials_config(provider_id: str, client: str | None = None) -> dict[str, Any] | None:
    client = client or get_active_acme_client()
    provider = get_dns_provider(provider_id)
    if not provider:
        return None
    return provider.get(_client_key(client))


def get_provider_credential_keys(provider_id: str, client: str | None = None) -> list[dict[str, Any]]:
    client = client or get_active_acme_client()
    config = get_provider_credentials_config(provider_id, client)
    if not config:
        return []
    if client == "acme.sh":
        return config.get("env", [])
    return config.get("credentials_keys", [])


_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ACME_SH_DNS_CODE_RE = re.compile(r"^dns_[A-Za-z0-9_]+$")
_CERTBOT_PLUGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")

# Custom-provider credential names are exported into the acme.sh environment.
# These would change how the shell, acme.sh, curl, or openssl behave instead
# of configuring a DNS API, so they are refused (compared upper-cased).
_RESERVED_ENV_NAMES = {
    "PATH",
    "HOME",
    "SHELL",
    "ENV",
    "BASH_ENV",
    "IFS",
    "PS4",
    "CDPATH",
    "TMPDIR",
    "USER",
    "PWD",
    "SYS_LOG",
    "DEBUG",
    "FORCE",
    "HTTPS_INSECURE",
    "NOTIFY_HOOK",
    "USER_AGENT",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
}
_RESERVED_ENV_PREFIXES = (
    "LD_",
    "DYLD_",
    "LE_",
    "ACME_",
    "CA_",
    "CERT_",
    "ACCOUNT_",
    "DOMAIN_",
    "SAVED_",
    "CURL_",
    "SSL_",
    "OPENSSL_",
    "PYTHON",
)


def _declared_credential_keys(config: dict[str, Any], client: str) -> list[dict[str, Any]]:
    return config.get("env", []) if client == "acme.sh" else config.get("credentials_keys", [])


def _is_custom(config: dict[str, Any]) -> bool:
    return bool(config.get("custom_code") or config.get("custom_plugin"))


def _reserved_env_name(name: str) -> bool:
    upper = name.upper()
    return upper in _RESERVED_ENV_NAMES or upper.startswith(_RESERVED_ENV_PREFIXES)


def validate_dns_credentials(provider_id: str, credentials: dict[str, Any], client: str | None = None) -> str | None:
    client = client or get_active_acme_client()
    config = get_provider_credentials_config(provider_id, client)
    if not config:
        return f"DNS provider {provider_id} not supported by {client}"
    if credentials is not None and not isinstance(credentials, dict):
        return "DNS credentials must be an object"

    for key, value in (credentials or {}).items():
        if not isinstance(value, (str, int, float, bool)):
            return f"DNS credential {key} must be a string"
        if any(c in str(value) for c in ("\n", "\r", "\x00")):
            return f"DNS credential {key} must be a single line"

    # Custom provider: user supplies their own keys and the provider/plugin code
    if _is_custom(config):
        if not credentials:
            return "DNS credentials are required"
        if config.get("custom_code"):
            code = str(credentials.get("_provider_code") or "")
            if not code:
                return "Custom DNS provider code is required for acme.sh"
            if not _ACME_SH_DNS_CODE_RE.match(code):
                return "acme.sh DNS API code must look like dns_example"
        else:
            plugin = str(credentials.get("_plugin") or "")
            if not plugin:
                return "Custom certbot DNS plugin name is required"
            if not _CERTBOT_PLUGIN_RE.match(plugin):
                return "certbot DNS plugin name may only contain letters, digits, '-' and '_'"
        real_keys = [k for k in credentials if not k.startswith("_")]
        if not real_keys:
            return "At least one DNS credential key is required"
        for key in real_keys:
            if not _ENV_NAME_RE.match(key):
                return f"Invalid DNS credential name {key!r}: use letters, digits and '_'"
            if _reserved_env_name(key):
                return f"DNS credential name {key!r} is reserved"
        return None

    declared = _declared_credential_keys(config, client)
    declared_names = {f["name"] for f in declared}
    unknown = sorted(k for k in (credentials or {}) if not k.startswith("_") and k not in declared_names)
    if unknown:
        return f"Unknown DNS credentials for {provider_id}: {', '.join(unknown)}"

    required = [f["name"] for f in declared if f.get("required")]
    missing = [k for k in required if not credentials or not credentials.get(k)]
    if missing:
        return f"Missing DNS credentials: {', '.join(missing)}"
    return None


def dns_credential_values(provider_id: str, credentials: dict[str, Any] | None, client: str) -> dict[str, str]:
    """Credentials to hand to the ACME client, limited to names the provider accepts.

    Call ``validate_dns_credentials`` first; this only filters, it does not report.
    """
    config = get_provider_credentials_config(provider_id, client)
    if not config or not credentials:
        return {}
    if _is_custom(config):
        allowed = {
            k for k in credentials if not k.startswith("_") and _ENV_NAME_RE.match(k) and not _reserved_env_name(k)
        }
    else:
        allowed = {f["name"] for f in _declared_credential_keys(config, client)}
    return {k: str(v) for k, v in credentials.items() if k in allowed and v is not None and str(v) != ""}
