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


# Legacy credential names stored by earlier coreX releases -> actual hook names.
# When both the legacy key and canonical key are present in stored credentials,
# both are accepted during validation and the explicit canonical value wins.
_LEGACY_KEY_ALIASES: dict[tuple[str, str], dict[str, tuple[str, ...]]] = {
    ("azure", "acme.sh"): {"AZUREDNS_CLIENTID": ("AZUREDNS_APPID",)},
    ("linode", "acme.sh"): {"LINODE_API_KEY": ("LINODE_V4_API_KEY",)},
    ("ns1", "acme.sh"): {"NS1_API_KEY": ("NS1_Key",)},
    ("namecom", "acme.sh"): {
        "NAMECOM_API_TOKEN": ("Namecom_Token",),
        "NAMECOM_USERNAME": ("Namecom_Username",),
    },
    ("hetzner", "acme.sh"): {"HETZNER_API_TOKEN": ("HETZNER_TOKEN",)},
    ("google", "acme.sh"): {
        "GCE_PROJECT": ("CLOUDSDK_CORE_PROJECT",),
        "GCE_SERVICE_ACCOUNT_FILE": ("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE", "GOOGLE_APPLICATION_CREDENTIALS"),
    },
}

# Optional / alternate hook inputs supported by the underlying acme.sh dnsapi
# scripts or certbot plugins beyond the primary UI fields in dns_providers.json.
_EXTRA_PROVIDER_KEYS: dict[tuple[str, str], set[str]] = {
    ("cloudflare", "acme.sh"): {"CF_Key", "CF_Email", "CF_Account_ID", "CF_Zone_ID"},
    ("cloudflare", "certbot"): {"dns_cloudflare_api_key", "dns_cloudflare_email"},
    ("route53", "acme.sh"): {"AWS_SESSION_TOKEN", "AWS_DNS_SLOWRATE"},
    ("route53", "certbot"): {"aws_session_token"},
    ("azure", "acme.sh"): {
        "AZUREDNS_MANAGEDIDENTITY",
        "AZUREDNS_BEARERTOKEN",
        "AZUREDNS_PRIVATEZONE",
        "AZUREDNS_RESOURCEGROUP",
    },
    ("azure", "certbot"): {"dns_azure_resource_group"},
    ("google", "acme.sh"): {"GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_SERVICE_ACCOUNT_JSON"},
    ("google", "certbot"): {"GOOGLE_SERVICE_ACCOUNT_JSON", "dns_google_credentials"},
    ("yandex", "acme.sh"): {"YANDEX_PDD_TOKEN"},
    ("yandex", "certbot"): {"YANDEX_PDD_TOKEN"},
    ("hetzner", "acme.sh"): {"HETZNER_API", "HETZNER_MAX_ATTEMPTS", "HETZNER_TTL"},
    ("namecheap", "certbot"): {"NAMECHEAP_SOURCEIP"},
    ("powerdns", "certbot"): {"PDNS_ServerId", "PDNS_Ttl"},
    ("custom", "acme.sh"): {"_lexicon_provider"},
    ("custom", "certbot"): {"_lexicon_provider"},
}


def _declared_credential_keys(config: dict[str, Any], client: str) -> list[dict[str, Any]]:
    return config.get("env", []) if client == "acme.sh" else config.get("credentials_keys", [])


def _is_custom(config: dict[str, Any]) -> bool:
    return bool(config.get("custom_code") or config.get("custom_plugin"))


def _reserved_env_name(name: str) -> bool:
    upper = name.upper()
    return upper in _RESERVED_ENV_NAMES or upper.startswith(_RESERVED_ENV_PREFIXES)


def _allowed_builtin_keys(provider_id: str, config: dict[str, Any], client: str) -> set[str]:
    declared = {f["name"] for f in _declared_credential_keys(config, client)}
    extra = _EXTRA_PROVIDER_KEYS.get((provider_id, client), set())
    aliases = set(_LEGACY_KEY_ALIASES.get((provider_id, client), {}))
    targets = {t for ts in _LEGACY_KEY_ALIASES.get((provider_id, client), {}).values() for t in ts}
    return declared | extra | aliases | targets


def _normalize_builtin_credentials(provider_id: str, credentials: dict[str, Any] | None, client: str) -> dict[str, str]:
    """Return non-empty credentials with legacy field names mapped to actual hook variables."""
    if not credentials or not isinstance(credentials, dict):
        return {}
    aliases = _LEGACY_KEY_ALIASES.get((provider_id, client), {})
    out: dict[str, str] = {}
    # Apply legacy aliases first so an explicit canonical key always wins.
    for old_key, target_keys in aliases.items():
        val = credentials.get(old_key)
        if val is not None and str(val) != "":
            for target in target_keys:
                out[target] = str(val)
    for key, val in credentials.items():
        if key.startswith("_") or key in aliases:
            continue
        if val is not None and str(val) != "":
            out[key] = str(val)
    return out


def _check_required_builtin_credentials(
    provider_id: str, config: dict[str, Any], normalized: dict[str, str], client: str
) -> str | None:
    if provider_id == "cloudflare" and client == "acme.sh":
        if normalized.get("CF_Token") or (normalized.get("CF_Key") and normalized.get("CF_Email")):
            return None
        return "Missing DNS credentials: CF_Token (or CF_Key and CF_Email)"
    if provider_id == "cloudflare" and client == "certbot":
        if normalized.get("dns_cloudflare_api_token") or (
            normalized.get("dns_cloudflare_api_key") and normalized.get("dns_cloudflare_email")
        ):
            return None
        return "Missing DNS credentials: dns_cloudflare_api_token"
    if provider_id == "azure" and client == "acme.sh":
        if not normalized.get("AZUREDNS_SUBSCRIPTIONID"):
            return "Missing DNS credentials: AZUREDNS_SUBSCRIPTIONID"
        if normalized.get("AZUREDNS_MANAGEDIDENTITY", "").lower() == "true" or normalized.get("AZUREDNS_BEARERTOKEN"):
            return None
        missing = [k for k in ("AZUREDNS_TENANTID", "AZUREDNS_APPID", "AZUREDNS_CLIENTSECRET") if not normalized.get(k)]
        if missing:
            return f"Missing DNS credentials: {', '.join(missing)}"
        return None
    if provider_id == "gandi" and client == "acme.sh":
        if normalized.get("GANDI_LIVEDNS_TOKEN") or normalized.get("GANDI_LIVEDNS_KEY"):
            return None
        return "Missing DNS credentials: GANDI_LIVEDNS_TOKEN or GANDI_LIVEDNS_KEY"
    if provider_id == "cloudns" and client == "acme.sh":
        if not normalized.get("CLOUDNS_AUTH_PASSWORD"):
            return "Missing DNS credentials: CLOUDNS_AUTH_PASSWORD"
        if not (normalized.get("CLOUDNS_SUB_AUTH_ID") or normalized.get("CLOUDNS_AUTH_ID")):
            return "Missing DNS credentials: CLOUDNS_SUB_AUTH_ID or CLOUDNS_AUTH_ID"
        return None

    declared = _declared_credential_keys(config, client)
    required = [f["name"] for f in declared if f.get("required")]
    missing = [k for k in required if not normalized.get(k)]
    if missing:
        return f"Missing DNS credentials: {', '.join(missing)}"
    return None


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

    allowed_names = _allowed_builtin_keys(provider_id, config, client)
    unknown = sorted(k for k in (credentials or {}) if not k.startswith("_") and k not in allowed_names)
    if unknown:
        return f"Unknown DNS credentials for {provider_id}: {', '.join(unknown)}"

    normalized = _normalize_builtin_credentials(provider_id, credentials, client)
    return _check_required_builtin_credentials(provider_id, config, normalized, client)


def dns_credential_values(provider_id: str, credentials: dict[str, Any] | None, client: str) -> dict[str, str]:
    """Credentials to hand to the ACME client, normalized and limited to names the provider accepts.

    Call ``validate_dns_credentials`` first; this only filters, it does not report.
    """
    config = get_provider_credentials_config(provider_id, client)
    if not config or not credentials or not isinstance(credentials, dict):
        return {}
    if _is_custom(config):
        return {
            k: str(v)
            for k, v in credentials.items()
            if not k.startswith("_")
            and _ENV_NAME_RE.match(k)
            and not _reserved_env_name(k)
            and v is not None
            and str(v) != ""
            and not any(c in str(v) for c in ("\n", "\r", "\x00"))
        }
    allowed = _allowed_builtin_keys(provider_id, config, client) - set(
        _LEGACY_KEY_ALIASES.get((provider_id, client), {})
    )
    normalized = _normalize_builtin_credentials(provider_id, credentials, client)
    return {k: v for k, v in normalized.items() if k in allowed and not any(c in v for c in ("\n", "\r", "\x00"))}
