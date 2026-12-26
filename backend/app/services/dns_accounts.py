"""Reusable DNS provider accounts: encryption, canonical keys, and cert binding."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from typing import Any

from sqlalchemy.orm import Session

from ..models.proxy import Certificate, DnsAccount
from .dns_providers import (
    dns_credential_values,
    get_active_acme_client,
    get_dns_provider,
    get_provider_credentials_config,
    validate_dns_credentials,
)
from .dns_secrets import decrypt_credentials, encrypt_credentials

# Canonical storage uses acme.sh env names. Certbot keys map onto those names.
_CERTBOT_TO_CANONICAL: dict[str, dict[str, str]] = {
    "cloudflare": {
        "dns_cloudflare_api_token": "CF_Token",
        "dns_cloudflare_api_key": "CF_Key",
        "dns_cloudflare_email": "CF_Email",
    },
    "route53": {
        "aws_access_key_id": "AWS_ACCESS_KEY_ID",
        "aws_secret_access_key": "AWS_SECRET_ACCESS_KEY",
        "aws_session_token": "AWS_SESSION_TOKEN",
    },
    "digitalocean": {"dns_digitalocean_token": "DO_API_KEY"},
    "google": {"dns_google_credentials": "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE"},
    "linode": {"dns_linode_token": "LINODE_V4_API_KEY"},
    "namecheap": {
        "dns_namecheap_api_key": "NAMECHEAP_API_KEY",
        "dns_namecheap_username": "NAMECHEAP_USERNAME",
    },
    "godaddy": {"dns_godaddy_key": "GD_Key", "dns_godaddy_secret": "GD_Secret"},
    "duckdns": {"dns_duckdns_token": "DuckDNS_Token"},
    "azure": {
        "dns_azure_client_id": "AZUREDNS_APPID",
        "dns_azure_client_secret": "AZUREDNS_CLIENTSECRET",
        "dns_azure_subscription_id": "AZUREDNS_SUBSCRIPTIONID",
        "dns_azure_tenant_id": "AZUREDNS_TENANTID",
        "dns_azure_resource_group": "AZUREDNS_RESOURCEGROUP",
    },
    "ovh": {
        "dns_ovh_application_key": "OVH_AK",
        "dns_ovh_application_secret": "OVH_AS",
        "dns_ovh_consumer_key": "OVH_CK",
        "dns_ovh_endpoint": "OVH_END_POINT",
    },
    "powerdns": {
        "dns_powerdns_api_url": "PDNS_Url",
        "dns_powerdns_api_key": "PDNS_Token",
    },
    "aliyun": {"dns_aliyun_access_key": "Ali_Key", "dns_aliyun_access_key_secret": "Ali_Secret"},
    "dnsimple": {"dns_dnsimple_token": "DNSimple_OAUTH_TOKEN"},
    "ns1": {"dns_nsone_api_key": "NS1_Key"},
    "vultr": {"dns_vultr_api_key": "VULTR_API_KEY"},
    "yandex": {"dns_yandex_token": "YANDEX_PDD_TOKEN"},
    "namecom": {"dns_namecom_token": "Namecom_Token", "dns_namecom_username": "Namecom_Username"},
    "gandi": {"dns_gandi_api_key": "GANDI_LIVEDNS_KEY"},
    "hetzner": {"dns_hetzner_api_token": "HETZNER_TOKEN"},
    "cloudns": {
        "dns_cloudns_auth_id": "CLOUDNS_AUTH_ID",
        "dns_cloudns_sub_auth_id": "CLOUDNS_SUB_AUTH_ID",
        "dns_cloudns_auth_password": "CLOUDNS_AUTH_PASSWORD",
    },
}

_CANONICAL_TO_CERTBOT: dict[str, dict[str, str]] = {
    provider: {canonical: certbot for certbot, canonical in mapping.items()}
    for provider, mapping in _CERTBOT_TO_CANONICAL.items()
}


def canonicalize_credentials(provider: str, credentials: dict[str, Any] | None) -> dict[str, str]:
    """Return credentials keyed by canonical (acme.sh) names, keeping custom/meta keys."""
    if not credentials or not isinstance(credentials, dict):
        return {}
    mapping = _CERTBOT_TO_CANONICAL.get(provider, {})
    out: dict[str, str] = {}
    for key, value in credentials.items():
        if value is None or str(value) == "":
            continue
        canonical = mapping.get(key, key)
        out[canonical] = str(value)
    return out


def credentials_for_client(provider: str, credentials: dict[str, Any] | None, client: str) -> dict[str, str]:
    canonical = canonicalize_credentials(provider, credentials)
    if client == "acme.sh":
        return dns_credential_values(provider, canonical, "acme.sh") | {
            k: v for k, v in canonical.items() if k.startswith("_")
        }
    mapped = dict(canonical)
    for src, dest in _CANONICAL_TO_CERTBOT.get(provider, {}).items():
        if src in canonical:
            mapped[dest] = canonical[src]
    values = dns_credential_values(provider, mapped, "certbot")
    if "_plugin" in canonical:
        values["_plugin"] = canonical["_plugin"]
    return values


def credential_fingerprint(provider: str, credentials: dict[str, Any] | None) -> str:
    canonical = canonicalize_credentials(provider, credentials)
    payload = json.dumps({"provider": provider, "credentials": canonical}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def account_credentials(account: DnsAccount) -> dict[str, str]:
    return decrypt_credentials(account.credentials_enc)


def set_account_credentials(account: DnsAccount, credentials: dict[str, Any] | None) -> None:
    account.credentials_enc = encrypt_credentials(canonicalize_credentials(account.provider, credentials))


def resolve_certificate_dns(cert: Certificate, db: Session | None = None) -> tuple[str | None, dict[str, str]]:
    """Provider id and credentials for issuance. Prefers the linked account."""
    if cert.dns_account_id:
        account = None
        if db is not None:
            account = db.get(DnsAccount, cert.dns_account_id)
        elif getattr(cert, "dns_account", None) is not None:
            account = cert.dns_account
        if account is not None:
            return account.provider, account_credentials(account)
    creds = cert.dns_credentials if isinstance(cert.dns_credentials, dict) else {}
    return cert.dns_provider, canonicalize_credentials(cert.dns_provider or "", creds)


def validate_account_credentials(provider: str, credentials: dict[str, Any] | None) -> str | None:
    canonical = canonicalize_credentials(provider, credentials)
    # Google accounts may store pasted JSON instead of a filesystem path.
    if provider == "google" and canonical.get("GOOGLE_SERVICE_ACCOUNT_JSON"):
        canonical = dict(canonical)
        canonical.setdefault("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE", "inline-json")
    client = get_active_acme_client()
    # Validate against the active ACME client using mapped keys so custom hooks still work.
    mapped = credentials_for_client(provider, canonical, client)
    if client == "acme.sh":
        check = dict(canonical)
        check.update({k: v for k, v in mapped.items() if k.startswith("_")})
        return validate_dns_credentials(provider, check, "acme.sh")
    if provider == "google" and canonical.get("GOOGLE_SERVICE_ACCOUNT_JSON"):
        mapped = dict(mapped)
        mapped.setdefault("dns_google_credentials", "inline-json")
    return validate_dns_credentials(provider, mapped, "certbot")


def find_matching_account(db: Session, provider: str, credentials: dict[str, Any] | None) -> DnsAccount | None:
    fingerprint = credential_fingerprint(provider, credentials)
    for account in db.query(DnsAccount).filter(DnsAccount.provider == provider).all():
        try:
            if credential_fingerprint(provider, account_credentials(account)) == fingerprint:
                return account
        except ValueError:
            continue
    return None


def unique_account_name(db: Session, base: str) -> str:
    name = base
    n = 2
    while db.query(DnsAccount).filter(DnsAccount.name == name).first():
        name = f"{base}-{n}"
        n += 1
    return name


def upsert_account_from_credentials(
    db: Session,
    provider: str,
    credentials: dict[str, Any],
    name: str | None = None,
) -> DnsAccount:
    existing = find_matching_account(db, provider, credentials)
    if existing:
        return existing
    account = DnsAccount(name=unique_account_name(db, name or provider), provider=provider)
    set_account_credentials(account, credentials)
    db.add(account)
    db.flush()
    return account


def bind_certificate_dns(
    cert: Certificate,
    db: Session,
    *,
    dns_account_id: int | None = None,
    dns_provider: str | None = None,
    dns_credentials: dict[str, Any] | None = None,
    account_id_set: bool = False,
) -> str | None:
    """Attach a DNS account to a certificate. Inline secrets become an encrypted account."""
    if account_id_set:
        if dns_account_id is None:
            cert.dns_account_id = None
        else:
            account = db.get(DnsAccount, dns_account_id)
            if not account:
                return "DNS account not found"
            cert.dns_account_id = account.id
            cert.dns_provider = account.provider
            cert.dns_credentials = None
            return None
    if dns_credentials:
        provider = dns_provider or cert.dns_provider
        if not provider:
            return "Select a DNS provider for the DNS-01 challenge"
        error = validate_account_credentials(provider, dns_credentials)
        if error:
            return error
        account = upsert_account_from_credentials(db, provider, dns_credentials)
        cert.dns_account_id = account.id
        cert.dns_provider = provider
        cert.dns_credentials = None
        return None
    if dns_provider:
        cert.dns_provider = dns_provider
    return None


def materialize_google_credentials(credentials: dict[str, str]) -> tuple[dict[str, str], str | None]:
    """Write pasted Google service-account JSON to a temp file for ACME clients."""
    raw = credentials.get("GOOGLE_SERVICE_ACCOUNT_JSON")
    if not raw:
        return credentials, None
    fd, path = tempfile.mkstemp(prefix="corex-gcloud-", suffix=".json")
    with os.fdopen(fd, "w") as handle:
        handle.write(raw)
    os.chmod(path, 0o600)
    out = dict(credentials)
    out["CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE"] = path
    out["GOOGLE_APPLICATION_CREDENTIALS"] = path
    out["dns_google_credentials"] = path
    return out, path


def record_management_available(provider: str, credentials: dict[str, str] | None = None) -> tuple[bool, str | None]:
    meta = get_dns_provider(provider) or {}
    if provider == "custom":
        lexicon = (credentials or {}).get("_lexicon_provider")
        if lexicon:
            return True, None
        return False, "Custom DNS accounts can issue certificates. Record management needs a lexicon provider name."
    if meta.get("record_management"):
        if provider == "yandex" and not (credentials or {}).get("YANDEX_PDD_TOKEN") and not (
            credentials or {}
        ).get("dns_yandex_token"):
            return False, "Yandex record management needs a PDD token on the DNS account."
        if provider == "azure" and not (credentials or {}).get("AZUREDNS_RESOURCEGROUP"):
            return False, "Azure record management needs the DNS zone resource group on the account."
        if provider == "google" and not (
            (credentials or {}).get("GOOGLE_SERVICE_ACCOUNT_JSON")
            or (credentials or {}).get("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE")
        ):
            return False, "Google Cloud DNS record management needs a service-account JSON key."
        return True, None
    return False, f"DNS provider {provider} does not support record management"


def lexicon_provider_name(provider: str, credentials: dict[str, str] | None = None) -> str | None:
    if provider == "custom":
        return (credentials or {}).get("_lexicon_provider") or None
    meta = get_dns_provider(provider) or {}
    return meta.get("lexicon_provider")


def account_form_fields(provider_id: str) -> list[dict[str, Any]]:
    """Credential fields for the account form: ACME fields plus record-management extras."""
    provider = get_dns_provider(provider_id)
    if not provider:
        return []
    # Account storage uses canonical acme.sh names regardless of the active ACME client.
    config = get_provider_credentials_config(provider_id, "acme.sh") or {}
    fields = list(config.get("env") or [])
    extra = provider.get("record_fields") or []
    seen = {f["name"] for f in fields}
    for field in extra:
        if field["name"] not in seen:
            fields.append(field)
            seen.add(field["name"])
    return fields
