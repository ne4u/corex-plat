"""Live DNS zone and record operations via dns-lexicon."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, unquote

import httpx
from lexicon.client import Client
from lexicon.config import ConfigResolver, DictConfigSource

from ..models.proxy import DnsAccount
from .dns_accounts import (
    account_credentials,
    lexicon_provider_name,
    materialize_google_credentials,
    record_management_available,
)
from .dns_providers import get_dns_provider

_TIMEOUT = 20.0
_PROTECTED_DELETE_TYPES = {"NS", "SOA"}
_SHARED_ID_LEXICONS = {"gandi", "nsone"}
# ClouDNS's answer for a zone that the account does not have.
_CLOUDNS_NO_ZONE = "Missing domain-name"


class DnsCapabilityError(ValueError):
    """The account cannot manage records."""


class DnsProviderError(RuntimeError):
    """The provider API rejected the request."""


class DnsRecordNotFound(LookupError):
    """No live record matches the requested id."""


def _http() -> httpx.Client:
    return httpx.Client(timeout=_TIMEOUT, follow_redirects=True)


def _safe_error(exc: Exception, creds: dict[str, str] | None = None) -> str:
    """Return a provider error that does not include request URLs or credential values."""
    if isinstance(exc, httpx.HTTPStatusError):
        host = exc.request.url.host or "provider"
        msg = f"{exc.response.status_code} from {host}"
    else:
        msg = str(exc) or type(exc).__name__
    msg = re.sub(r"(https?://[^\s?]+)\?[^\s]+", r"\1", msg)
    secrets = [value for value in (creds or {}).values() if value and len(value) >= 4]
    secrets.sort(key=len, reverse=True)
    for value in secrets:
        msg = msg.replace(value, "***")
        encoded = quote(value, safe="")
        if encoded != value:
            msg = msg.replace(encoded, "***")
        decoded = unquote(value)
        if decoded != value:
            msg = msg.replace(decoded, "***")
    return msg


def _require_records(account: DnsAccount) -> tuple[str, dict[str, str]]:
    creds = account_credentials(account)
    ok, error = record_management_available(account.provider, creds)
    if not ok:
        raise DnsCapabilityError(error or "Record management is not available for this account")
    lexicon = lexicon_provider_name(account.provider, creds)
    if not lexicon:
        raise DnsCapabilityError("No lexicon provider is configured for this account")
    return lexicon, creds


def lexicon_options(provider: str, lexicon: str, credentials: dict[str, str]) -> dict[str, Any]:
    """Map canonical account credentials onto lexicon provider auth options."""
    c = credentials
    options: dict[str, Any] = {}
    if lexicon == "cloudflare":
        if c.get("CF_Token"):
            options["auth_token"] = c["CF_Token"]
        if c.get("CF_Email"):
            options["auth_username"] = c["CF_Email"]
        if c.get("CF_Key"):
            options["auth_token"] = c.get("CF_Token") or c["CF_Key"]
        if c.get("CF_Zone_ID"):
            options["zone_id"] = c["CF_Zone_ID"]
    elif lexicon == "route53":
        options["auth_access_key"] = c.get("AWS_ACCESS_KEY_ID", "")
        options["auth_access_secret"] = c.get("AWS_SECRET_ACCESS_KEY", "")
    elif lexicon == "digitalocean":
        options["auth_token"] = c.get("DO_API_KEY", "")
    elif lexicon == "googleclouddns":
        raw = c.get("GOOGLE_SERVICE_ACCOUNT_JSON")
        if raw:
            options["auth_service_account_info"] = "base64::" + base64.b64encode(raw.encode("utf-8")).decode("ascii")
        elif c.get("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE"):
            options["auth_service_account_info"] = "file::" + c["CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE"]
    elif lexicon in {"linode", "linode4"}:
        options["auth_token"] = c.get("LINODE_V4_API_KEY", "")
    elif lexicon == "namecheap":
        options["auth_username"] = c.get("NAMECHEAP_USERNAME", "")
        options["auth_token"] = c.get("NAMECHEAP_API_KEY", "")
        if c.get("NAMECHEAP_SOURCEIP"):
            options["auth_client_ip"] = c["NAMECHEAP_SOURCEIP"]
    elif lexicon == "godaddy":
        options["auth_key"] = c.get("GD_Key", "")
        options["auth_secret"] = c.get("GD_Secret", "")
    elif lexicon == "duckdns":
        options["auth_token"] = c.get("DuckDNS_Token", "")
    elif lexicon == "azure":
        options["auth_tenant_id"] = c.get("AZUREDNS_TENANTID", "")
        options["auth_client_id"] = c.get("AZUREDNS_APPID", "")
        options["auth_client_secret"] = c.get("AZUREDNS_CLIENTSECRET", "")
        options["auth_subscription_id"] = c.get("AZUREDNS_SUBSCRIPTIONID", "")
        options["resource_group"] = c.get("AZUREDNS_RESOURCEGROUP", "")
    elif lexicon == "ovh":
        options["auth_application_key"] = c.get("OVH_AK", "")
        options["auth_application_secret"] = c.get("OVH_AS", "")
        options["auth_consumer_key"] = c.get("OVH_CK", "")
        options["auth_entrypoint"] = c.get("OVH_END_POINT", "ovh-eu")
    elif lexicon == "powerdns":
        options["auth_token"] = c.get("PDNS_Token", "")
        options["pdns_server"] = c.get("PDNS_Url", "")
        options["pdns_server_id"] = c.get("PDNS_ServerId", "localhost")
    elif lexicon == "aliyun":
        options["auth_key_id"] = c.get("Ali_Key", "")
        options["auth_secret"] = c.get("Ali_Secret", "")
    elif lexicon == "dnsimple":
        options["auth_token"] = c.get("DNSimple_OAUTH_TOKEN", "")
    elif lexicon == "nsone":
        options["auth_token"] = c.get("NS1_Key", "")
    elif lexicon == "vultr":
        options["auth_token"] = c.get("VULTR_API_KEY", "")
    elif lexicon == "yandex":
        options["auth_token"] = c.get("YANDEX_PDD_TOKEN") or c.get("dns_yandex_token", "")
    elif lexicon == "namecom":
        options["auth_username"] = c.get("Namecom_Username", "")
        options["auth_token"] = c.get("Namecom_Token", "")
    elif lexicon == "gandi":
        options["auth_token"] = c.get("GANDI_LIVEDNS_TOKEN") or c.get("GANDI_LIVEDNS_KEY", "")
    elif lexicon == "hetzner":
        options["auth_token"] = c.get("HETZNER_TOKEN", "")
    elif lexicon == "cloudns":
        options["auth_password"] = c.get("CLOUDNS_AUTH_PASSWORD", "")
        # One of the two, like _cloudns_auth: with both set Lexicon would take the regular user.
        if c.get("CLOUDNS_SUB_AUTH_ID"):
            options["auth_subid"] = c["CLOUDNS_SUB_AUTH_ID"]
        elif c.get("CLOUDNS_AUTH_ID"):
            options["auth_id"] = c["CLOUDNS_AUTH_ID"]
    else:
        # Custom lexicon provider: pass through remaining keys as lexicon options.
        for key, value in c.items():
            if key.startswith("_"):
                continue
            options[key] = value
    return {k: v for k, v in options.items() if v not in (None, "")}


def _client(
    lexicon: str,
    zone: str,
    options: dict[str, Any],
    ttl: Any = None,
    priority: Any = None,
) -> Client:
    domain = zone.strip().rstrip(".")
    payload: dict[str, Any] = {
        "provider_name": lexicon,
        "domain": domain,
        lexicon: options,
    }
    if ttl is not None and str(ttl) != "":
        payload["ttl"] = ttl
    if priority is not None and str(priority) != "":
        payload["priority"] = priority
    config = ConfigResolver().with_dict(payload)
    client = Client(config)
    # Client cuts the domain down to its registered part (sub.example.com -> example.com),
    # which is another zone, or none, at the provider. Put the exact zone back on top.
    config.add_config_source(DictConfigSource({"domain": domain}), 0)
    return client


def _own_ids(lexicon: str, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The provider's records, with an ``id`` only where it means that one record.

    Gandi uses the host as the id of all its records, and NS1 the host and type.
    Acting on such an id would change or delete every record that shares it.
    Without an id a record is addressed by its type, name and content instead.
    """
    if lexicon not in _SHARED_ID_LEXICONS:
        return records
    sets = Counter((r.get("type"), r.get("name")) for r in records)
    return [
        r
        if lexicon == "nsone" and sets[(r.get("type"), r.get("name"))] == 1
        else {k: v for k, v in r.items() if k != "id"}
        for r in records
    ]


def _require_single_answer(lexicon: str, record: dict[str, Any]) -> None:
    """NS1 keeps the parts of an MX or SRV answer apart, so Lexicon does not find it by its content.
    It would then report success without changing anything."""
    if lexicon != "nsone" or _provider_record_id(record):
        return
    rtype = str(record.get("type") or "").upper()
    if rtype not in ("TXT", "SPF") and " " in str(record.get("content") or ""):
        raise DnsCapabilityError(
            f"NS1 keeps all {rtype} records of this name together, and coreX cannot change one of them. Change it at NS1."
        )


def _normalize_record(raw: dict[str, Any]) -> dict[str, Any]:
    record_id = raw.get("id")
    # PowerDNS and NS1 ids contain slashes, which do not fit in the path of a request.
    if record_id is None or str(record_id) == "" or "/" in str(record_id):
        record_id = _synthetic_record_id(raw)
    ttl = raw.get("ttl")
    try:
        ttl = int(ttl) if ttl is not None and str(ttl) != "" else None
    except (TypeError, ValueError):
        ttl = None
    priority = raw.get("priority") or raw.get("mx_priority")
    try:
        priority = int(priority) if priority is not None and str(priority) != "" else None
    except (TypeError, ValueError):
        priority = None
    content = raw.get("content") or ""
    if priority is None and str(raw.get("type") or "").upper() == "MX" and " " in str(content):
        maybe_prio, rest = str(content).split(" ", 1)
        if maybe_prio.isdigit():
            priority = int(maybe_prio)
            content = rest
    return {
        "id": str(record_id),
        "type": str(raw.get("type") or "").upper(),
        # Lexicon puts a dot before the zone when a provider leaves the host of the zone itself empty.
        "name": str(raw.get("name") or "").lstrip("."),
        "content": str(content),
        "ttl": ttl,
        "priority": priority,
    }


def _synthetic_record_id(raw: dict[str, Any]) -> str:
    """Stable path-safe id for providers that do not return a record id."""
    normalized_type = str(raw.get("type") or "").upper()
    priority = raw.get("priority")
    if priority is None or str(priority) == "":
        priority = raw.get("mx_priority")
    if priority is None:
        priority = ""
    payload = f"{normalized_type}\n{raw.get('name') or ''}\n{raw.get('content') or ''}\n{priority}"
    return "corex-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


def _find_record(records: list[dict[str, Any]], record_id: str) -> dict[str, Any] | None:
    wanted = str(record_id)
    for raw in records:
        if _normalize_record(raw)["id"] == wanted:
            return raw
    return None


def _provider_record_id(record: dict[str, Any]) -> str | None:
    record_id = record.get("id")
    if record_id is None or str(record_id) == "":
        return None
    return str(record_id)


def list_zones(account: DnsAccount) -> list[dict[str, str]]:
    lexicon, creds = _require_records(account)
    try:
        zones = _list_zones(account.provider, lexicon, creds)
    except DnsCapabilityError:
        raise
    except Exception as exc:
        raise DnsProviderError(_safe_error(exc, creds)) from exc
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    for zone in zones:
        name = str(zone.get("name") or "").rstrip(".")
        if not name or name in seen:
            continue
        seen.add(name)
        item = {"name": name}
        if zone.get("id"):
            item["id"] = str(zone["id"])
        out.append(item)
    return out


def zone_creation_available(provider: str) -> bool:
    return provider in _ZONE_CREATORS


def create_zone(account: DnsAccount, name: str) -> dict[str, Any]:
    """Create the zone at the provider. A zone the account already holds is left as it is."""
    _, creds = _require_records(account)
    creator = _ZONE_CREATORS.get(account.provider)
    if not creator:
        meta = get_dns_provider(account.provider) or {}
        raise DnsCapabilityError(f"Zones cannot be created at {meta.get('name') or account.provider} from here.")
    try:
        return {"name": name, "created": creator(creds, name)}
    except Exception as exc:
        raise DnsProviderError(_safe_error(exc, creds)) from exc


def list_records(account: DnsAccount, zone: str) -> list[dict[str, Any]]:
    lexicon, creds = _require_records(account)
    options = lexicon_options(account.provider, lexicon, creds)
    try:
        with _client(lexicon, zone, options) as ops:
            return [_normalize_record(r) for r in _own_ids(lexicon, ops.list_records())]
    except Exception as exc:
        if lexicon == "cloudns" and _CLOUDNS_NO_ZONE in str(exc):
            raise DnsProviderError(f"This ClouDNS account has no zone {zone}. Add the zone first.") from exc
        raise DnsProviderError(_safe_error(exc, creds)) from exc


def create_record(account: DnsAccount, zone: str, payload: dict[str, Any]) -> dict[str, Any]:
    lexicon, creds = _require_records(account)
    options = lexicon_options(account.provider, lexicon, creds)
    try:
        with _client(lexicon, zone, options, ttl=payload.get("ttl"), priority=payload.get("priority")) as ops:
            ops.create_record(
                rtype=payload["type"],
                name=payload.get("name"),
                content=payload.get("content"),
            )
            matches = ops.list_records(rtype=payload["type"], name=payload.get("name"), content=payload.get("content"))
            if matches:
                return _normalize_record(_own_ids(lexicon, matches)[0])
            return _normalize_record(payload)
    except Exception as exc:
        raise DnsProviderError(_safe_error(exc, creds)) from exc


def update_record(account: DnsAccount, zone: str, record_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    lexicon, creds = _require_records(account)
    options = lexicon_options(account.provider, lexicon, creds)
    try:
        with _client(lexicon, zone, options) as ops:
            current = _find_record(_own_ids(lexicon, ops.list_records()), record_id)
        if current is None:
            raise DnsRecordNotFound("DNS record not found")
        _require_single_answer(lexicon, current)
        ttl = payload.get("ttl") if payload.get("ttl") is not None else current.get("ttl")
        priority = payload.get("priority") if payload.get("priority") is not None else current.get("priority")
        new_type = payload.get("type") or current.get("type")
        new_name = payload.get("name") or current.get("name")
        new_content = payload.get("content") or current.get("content")
        provider_id = _provider_record_id(current)
        with _client(lexicon, zone, options, ttl=ttl, priority=priority) as ops:
            if provider_id:
                ops.update_record(
                    identifier=provider_id,
                    rtype=new_type,
                    name=new_name,
                    content=new_content,
                )
            else:
                # Lexicon update requires an identifier. Replace the record by its current values.
                current_type = str(current.get("type") or "").upper()
                replacement_type = str(new_type or "").upper()
                if current_type in _PROTECTED_DELETE_TYPES or replacement_type in _PROTECTED_DELETE_TYPES:
                    raise DnsCapabilityError("This provider cannot update NS or SOA records in place")
                ops.delete_record(
                    rtype=current.get("type"),
                    name=current.get("name"),
                    content=current.get("content"),
                )
                try:
                    ops.create_record(rtype=new_type, name=new_name, content=new_content)
                except Exception:
                    try:
                        original_priority = current.get("priority")
                        if original_priority is None:
                            original_priority = current.get("mx_priority")
                        with _client(
                            lexicon,
                            zone,
                            options,
                            ttl=current.get("ttl"),
                            priority=original_priority,
                        ) as restore:
                            restore.create_record(
                                rtype=current.get("type"),
                                name=current.get("name"),
                                content=current.get("content"),
                            )
                    except Exception:
                        pass
                    raise
            listed = _own_ids(lexicon, ops.list_records())
            refreshed = None
            if provider_id:
                refreshed = next((r for r in listed if str(r.get("id")) == provider_id), None)
            if refreshed is None:
                refreshed = next(
                    (
                        r
                        for r in listed
                        if str(r.get("type") or "").upper() == str(new_type or "").upper()
                        and str(r.get("name") or "") == str(new_name or "")
                        and str(r.get("content") or "") == str(new_content or "")
                    ),
                    None,
                )
            if refreshed:
                return _normalize_record(refreshed)
            merged = dict(current)
            merged.update({k: v for k, v in payload.items() if v is not None})
            if provider_id:
                merged["id"] = provider_id
            else:
                merged.pop("id", None)
            return _normalize_record(merged)
    except (DnsCapabilityError, DnsRecordNotFound):
        raise
    except Exception as exc:
        raise DnsProviderError(_safe_error(exc, creds)) from exc


def delete_record(account: DnsAccount, zone: str, record_id: str, confirm: bool = False) -> None:
    lexicon, creds = _require_records(account)
    options = lexicon_options(account.provider, lexicon, creds)
    try:
        with _client(lexicon, zone, options) as ops:
            current = _find_record(_own_ids(lexicon, ops.list_records()), record_id)
            if current is None:
                raise DnsRecordNotFound("DNS record not found")
            rtype = str(current.get("type") or "").upper()
            if rtype in _PROTECTED_DELETE_TYPES and not confirm:
                raise DnsCapabilityError(f"Deleting a {rtype} record requires confirm=true")
            _require_single_answer(lexicon, current)
            provider_id = _provider_record_id(current)
            if provider_id:
                ops.delete_record(identifier=provider_id)
            else:
                ops.delete_record(
                    rtype=current.get("type"),
                    name=current.get("name"),
                    content=current.get("content"),
                )
    except (DnsCapabilityError, DnsRecordNotFound):
        raise
    except Exception as exc:
        raise DnsProviderError(_safe_error(exc, creds)) from exc


def test_account(account: DnsAccount) -> dict[str, Any]:
    creds = account_credentials(account)
    ok, error = record_management_available(account.provider, creds)
    if not ok:
        # ACME-only accounts still count as configured if credentials decrypt.
        if creds:
            return {"ok": True, "detail": error or "Credentials stored. Record management is not available.", "zones": []}
        return {"ok": False, "detail": "No credentials stored", "zones": []}
    try:
        zones = list_zones(account)
        return {"ok": True, "detail": f"Authenticated. {len(zones)} zone(s) visible.", "zones": [z["name"] for z in zones]}
    except Exception as exc:
        return {"ok": False, "detail": _safe_error(exc, creds), "zones": []}


def _list_zones(provider: str, lexicon: str, creds: dict[str, str]) -> list[dict[str, str]]:
    if lexicon == "duckdns" or provider == "duckdns":
        return [{"name": "duckdns.org"}]
    listers = {
        "cloudflare": _zones_cloudflare,
        "route53": _zones_route53,
        "digitalocean": _zones_digitalocean,
        "googleclouddns": _zones_google,
        "linode": _zones_linode,
        "linode4": _zones_linode,
        "namecheap": _zones_namecheap,
        "godaddy": _zones_godaddy,
        "azure": _zones_azure,
        "ovh": _zones_ovh,
        "powerdns": _zones_powerdns,
        "aliyun": _zones_aliyun,
        "dnsimple": _zones_dnsimple,
        "nsone": _zones_nsone,
        "vultr": _zones_vultr,
        "yandex": _zones_yandex,
        "namecom": _zones_namecom,
        "gandi": _zones_gandi,
        "hetzner": _zones_hetzner,
        "cloudns": _zones_cloudns,
    }
    lister = listers.get(lexicon)
    if not lister:
        raise DnsCapabilityError(
            f"Zone listing is not implemented for lexicon provider {lexicon}. Enter the zone name to manage records."
        )
    return lister(creds)


def _cloudflare_headers(creds: dict[str, str]) -> dict[str, str]:
    if creds.get("CF_Token"):
        return {"Authorization": f"Bearer {creds['CF_Token']}"}
    if creds.get("CF_Key") and creds.get("CF_Email"):
        return {"X-Auth-Key": creds["CF_Key"], "X-Auth-Email": creds["CF_Email"]}
    return {}


def cloudflare_nameservers(creds: dict[str, str], zone: str) -> list[str]:
    """Cloudflare assigns name servers per zone and does not list them as records."""
    with _http() as client:
        r = client.get(
            "https://api.cloudflare.com/client/v4/zones", headers=_cloudflare_headers(creds), params={"name": zone}
        )
        r.raise_for_status()
        return [name for item in r.json().get("result") or [] for name in item.get("name_servers") or []]


def _zones_cloudflare(creds: dict[str, str]) -> list[dict[str, str]]:
    headers = _cloudflare_headers(creds)
    zones: list[dict[str, str]] = []
    page = 1
    with _http() as client:
        while True:
            r = client.get("https://api.cloudflare.com/client/v4/zones", headers=headers, params={"page": page, "per_page": 50})
            r.raise_for_status()
            data = r.json()
            if not data.get("success", True):
                raise DnsProviderError(str(data.get("errors") or "Cloudflare zone list failed"))
            for zone in data.get("result") or []:
                zones.append({"name": zone["name"], "id": zone.get("id")})
            info = data.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1):
                break
            page += 1
    return zones


def _zones_route53(creds: dict[str, str]) -> list[dict[str, str]]:
    import boto3

    client = boto3.client(
        "route53",
        aws_access_key_id=creds.get("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=creds.get("AWS_SECRET_ACCESS_KEY"),
        aws_session_token=creds.get("AWS_SESSION_TOKEN") or None,
    )
    zones = []
    paginator = client.get_paginator("list_hosted_zones")
    for page in paginator.paginate():
        for zone in page.get("HostedZones") or []:
            zones.append({"name": zone["Name"].rstrip("."), "id": zone.get("Id")})
    return zones


def _zones_digitalocean(creds: dict[str, str]) -> list[dict[str, str]]:
    headers = {"Authorization": f"Bearer {creds.get('DO_API_KEY', '')}"}
    zones = []
    with _http() as client:
        r = client.get("https://api.digitalocean.com/v2/domains", headers=headers)
        r.raise_for_status()
        for domain in r.json().get("domains") or []:
            zones.append({"name": domain["name"]})
    return zones


def _zones_google(creds: dict[str, str]) -> list[dict[str, str]]:
    from google.auth.transport.requests import Request
    from google.oauth2 import service_account

    raw = creds.get("GOOGLE_SERVICE_ACCOUNT_JSON")
    path = creds.get("CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE")
    tmp = None
    try:
        if raw:
            info = json.loads(raw)
        elif path:
            with open(path, encoding="utf-8") as handle:
                info = json.load(handle)
        else:
            materialized, tmp = materialize_google_credentials(creds)
            path = materialized.get("GOOGLE_APPLICATION_CREDENTIALS")
            with open(path, encoding="utf-8") as handle:
                info = json.load(handle)
        credentials = service_account.Credentials.from_service_account_info(
            info, scopes=["https://www.googleapis.com/auth/ndev.clouddns.readonly"]
        )
        credentials.refresh(Request())
        project = info.get("project_id") or creds.get("CLOUDSDK_CORE_PROJECT")
        headers = {"Authorization": f"Bearer {credentials.token}"}
        zones = []
        with _http() as client:
            r = client.get(f"https://dns.googleapis.com/dns/v1/projects/{project}/managedZones", headers=headers)
            r.raise_for_status()
            for zone in r.json().get("managedZones") or []:
                zones.append({"name": zone["dnsName"].rstrip("."), "id": zone.get("id")})
        return zones
    finally:
        if tmp:
            import os

            try:
                os.unlink(tmp)
            except OSError:
                pass


def _zones_linode(creds: dict[str, str]) -> list[dict[str, str]]:
    headers = {"Authorization": f"Bearer {creds.get('LINODE_V4_API_KEY', '')}"}
    zones = []
    with _http() as client:
        r = client.get("https://api.linode.com/v4/domains", headers=headers)
        r.raise_for_status()
        for domain in r.json().get("data") or []:
            zones.append({"name": domain["domain"], "id": str(domain.get("id"))})
    return zones


def _zones_namecheap(creds: dict[str, str]) -> list[dict[str, str]]:
    params = {
        "ApiUser": creds.get("NAMECHEAP_USERNAME", ""),
        "ApiKey": creds.get("NAMECHEAP_API_KEY", ""),
        "UserName": creds.get("NAMECHEAP_USERNAME", ""),
        "Command": "namecheap.domains.getList",
        "ClientIp": creds.get("NAMECHEAP_SOURCEIP", ""),
        "PageSize": "100",
    }
    with _http() as client:
        r = client.get("https://api.namecheap.com/xml.response", params=params)
        r.raise_for_status()
        text = r.text
    if 'Status="ERROR"' in text or "<Errors>" in text and "<Error " in text:
        raise DnsProviderError("Namecheap domain list failed. Check the API key and whitelisted source IP.")
    import re

    names = re.findall(r'Name="([^"]+)"', text)
    return [{"name": name} for name in names if "." in name]


def _zones_godaddy(creds: dict[str, str]) -> list[dict[str, str]]:
    headers = {"Authorization": f"sso-key {creds.get('GD_Key', '')}:{creds.get('GD_Secret', '')}"}
    with _http() as client:
        r = client.get("https://api.godaddy.com/v1/domains", headers=headers)
        r.raise_for_status()
        return [{"name": d["domain"]} for d in r.json() if d.get("domain")]


def _azure_token(creds: dict[str, str]) -> str:
    tenant = creds.get("AZUREDNS_TENANTID", "")
    with _http() as client:
        r = client.post(
            f"https://login.microsoftonline.com/{tenant}/oauth2/token",
            data={
                "grant_type": "client_credentials",
                "client_id": creds.get("AZUREDNS_APPID", ""),
                "client_secret": creds.get("AZUREDNS_CLIENTSECRET", ""),
                "resource": "https://management.azure.com/",
            },
        )
        r.raise_for_status()
        return r.json()["access_token"]


def _zones_azure(creds: dict[str, str]) -> list[dict[str, str]]:
    token = _azure_token(creds)
    sub = creds.get("AZUREDNS_SUBSCRIPTIONID", "")
    rg = creds.get("AZUREDNS_RESOURCEGROUP", "")
    url = (
        f"https://management.azure.com/subscriptions/{sub}/resourceGroups/{quote(rg)}"
        f"/providers/Microsoft.Network/dnsZones?api-version=2018-05-01"
    )
    with _http() as client:
        r = client.get(url, headers={"Authorization": f"Bearer {token}"})
        r.raise_for_status()
        return [{"name": z["name"], "id": z.get("id")} for z in r.json().get("value") or []]


_OVH_ENDPOINTS = {
    "ovh-eu": "https://eu.api.ovh.com/1.0",
    "ovh-ca": "https://ca.api.ovh.com/1.0",
    "ovh-us": "https://api.us.ovhcloud.com/1.0",
    "kimsufi-eu": "https://eu.api.kimsufi.com/1.0",
    "kimsufi-ca": "https://ca.api.kimsufi.com/1.0",
    "soyoustart-eu": "https://eu.api.soyoustart.com/1.0",
    "soyoustart-ca": "https://ca.api.soyoustart.com/1.0",
    "runabove-ca": "https://api.runabove.com/1.0",
}


def _ovh_request(
    client: httpx.Client, creds: dict[str, str], method: str, path: str, body: dict[str, Any] | None = None
) -> httpx.Response:
    base = _OVH_ENDPOINTS.get(creds.get("OVH_END_POINT", "ovh-eu"), _OVH_ENDPOINTS["ovh-eu"])
    now = int(client.get(f"{base}/auth/time").text)
    url = f"{base}{path}"
    # The signature covers the body, so it is sent exactly as signed.
    content = json.dumps(body) if body is not None else ""
    signed = "+".join([creds.get("OVH_AS", ""), creds.get("OVH_CK", ""), method, url, content, str(now)])
    headers = {
        "X-Ovh-Application": creds.get("OVH_AK", ""),
        "X-Ovh-Consumer": creds.get("OVH_CK", ""),
        "X-Ovh-Timestamp": str(now),
        "X-Ovh-Signature": "$1$" + hashlib.sha1(signed.encode()).hexdigest(),
    }
    if content:
        headers["Content-Type"] = "application/json"
    return client.request(method, url, headers=headers, content=content or None)


def _zones_ovh(creds: dict[str, str]) -> list[dict[str, str]]:
    # OVH request signing is handled by lexicon for records; zone listing uses the same REST API.
    with _http() as client:
        r = _ovh_request(client, creds, "GET", "/domain/zone")
        r.raise_for_status()
        return [{"name": name} for name in r.json()]


def _zones_powerdns(creds: dict[str, str]) -> list[dict[str, str]]:
    base = creds.get("PDNS_Url", "").rstrip("/")
    server = creds.get("PDNS_ServerId", "localhost")
    headers = {"X-API-Key": creds.get("PDNS_Token", "")}
    with _http() as client:
        r = client.get(f"{base}/api/v1/servers/{server}/zones", headers=headers)
        r.raise_for_status()
        return [{"name": z["name"].rstrip("."), "id": z.get("id")} for z in r.json()]


def _zones_aliyun(creds: dict[str, str]) -> list[dict[str, str]]:
    # Aliyun zone listing uses the signed RPC API. Fall back to lexicon Client against a placeholder
    # only after the operator types a zone; try DescribeDomains first via a minimal signed request.
    raise DnsProviderError("Enter an Aliyun domain name to manage its records.")


def _dnsimple_account_id(client: httpx.Client, headers: dict[str, str], creds: dict[str, str]) -> str:
    if creds.get("DNSimple_ACCOUNT_ID"):
        return creds["DNSimple_ACCOUNT_ID"]
    whoami = client.get("https://api.dnsimple.com/v2/whoami", headers=headers)
    whoami.raise_for_status()
    return str(whoami.json()["data"]["account"]["id"])


def _zones_dnsimple(creds: dict[str, str]) -> list[dict[str, str]]:
    headers = {"Authorization": f"Bearer {creds.get('DNSimple_OAUTH_TOKEN', '')}", "Accept": "application/json"}
    with _http() as client:
        account_id = _dnsimple_account_id(client, headers, creds)
        r = client.get(f"https://api.dnsimple.com/v2/{account_id}/zones", headers=headers)
        r.raise_for_status()
        return [{"name": z["name"], "id": str(z.get("id"))} for z in r.json().get("data") or []]


def _zones_nsone(creds: dict[str, str]) -> list[dict[str, str]]:
    headers = {"X-NSONE-Key": creds.get("NS1_Key", "")}
    with _http() as client:
        r = client.get("https://api.nsone.net/v1/zones", headers=headers)
        r.raise_for_status()
        return [{"name": z["zone"], "id": z.get("id")} for z in r.json()]


def _zones_vultr(creds: dict[str, str]) -> list[dict[str, str]]:
    headers = {"Authorization": f"Bearer {creds.get('VULTR_API_KEY', '')}"}
    with _http() as client:
        r = client.get("https://api.vultr.com/v2/domains", headers=headers)
        r.raise_for_status()
        return [{"name": d["domain"]} for d in r.json().get("domains") or []]


def _zones_yandex(creds: dict[str, str]) -> list[dict[str, str]]:
    token = creds.get("YANDEX_PDD_TOKEN") or creds.get("dns_yandex_token", "")
    headers = {"Authorization": f"PddToken {token}"}
    with _http() as client:
        r = client.get("https://pddimp.yandex.ru/api2/admin/dns/list", headers=headers)
        r.raise_for_status()
        data = r.json()
        if data.get("success") == "error":
            raise DnsProviderError(data.get("error") or "Yandex DNS list failed")
        domains = data.get("domains") or []
        if domains:
            return [{"name": d.get("name") or d} for d in domains]
        # Some tokens only work per-domain; surface a typed zone instead of failing closed.
        raise DnsProviderError("Yandex did not return a domain list. Enter the domain name to manage records.")


def _zones_namecom(creds: dict[str, str]) -> list[dict[str, str]]:
    auth = (creds.get("Namecom_Username", ""), creds.get("Namecom_Token", ""))
    with _http() as client:
        r = client.get("https://api.name.com/v4/domains", auth=auth)
        r.raise_for_status()
        return [{"name": d["domainName"]} for d in r.json().get("domains") or []]


def _gandi_headers(creds: dict[str, str]) -> dict[str, str]:
    """Gandi takes its older API keys only under their own scheme."""
    if creds.get("GANDI_LIVEDNS_TOKEN"):
        return {"Authorization": f"Bearer {creds['GANDI_LIVEDNS_TOKEN']}"}
    return {"Authorization": f"Apikey {creds.get('GANDI_LIVEDNS_KEY', '')}"}


def _zones_gandi(creds: dict[str, str]) -> list[dict[str, str]]:
    with _http() as client:
        r = client.get("https://api.gandi.net/v5/livedns/domains", headers=_gandi_headers(creds))
        r.raise_for_status()
        return [{"name": d["fqdn"]} for d in r.json()]


def _zones_hetzner(creds: dict[str, str]) -> list[dict[str, str]]:
    headers = {"Authorization": f"Bearer {creds.get('HETZNER_TOKEN', '')}"}
    with _http() as client:
        r = client.get("https://dns.hetzner.com/api/v1/zones", headers=headers)
        r.raise_for_status()
        return [{"name": z["name"], "id": z.get("id")} for z in r.json().get("zones") or []]


def _cloudns_auth(creds: dict[str, str]) -> dict[str, str]:
    auth = {"auth-password": creds.get("CLOUDNS_AUTH_PASSWORD", "")}
    if creds.get("CLOUDNS_SUB_AUTH_ID"):
        auth["sub-auth-id"] = creds["CLOUDNS_SUB_AUTH_ID"]
    elif creds.get("CLOUDNS_AUTH_ID"):
        auth["auth-id"] = creds["CLOUDNS_AUTH_ID"]
    return auth


def _zones_cloudns(creds: dict[str, str]) -> list[dict[str, str]]:
    params = {**_cloudns_auth(creds), "page": 1, "rows-per-page": 100}
    with _http() as client:
        r = client.get("https://api.cloudns.net/dns/list-zones.json", params=params)
        r.raise_for_status()
        data = r.json()
        if isinstance(data, dict) and data.get("status") == "Failed":
            raise DnsProviderError(data.get("statusDescription") or "ClouDNS zone list failed")
        return [{"name": z["name"]} for z in data]


def _create_zone_cloudns(creds: dict[str, str], name: str) -> bool:
    """Register a primary zone with ClouDNS's own name servers. False when the account already has it."""
    with _http() as client:

        def call(path: str, **params: str) -> str | None:
            """The error text, or None on success. ClouDNS answers errors with HTTP 200."""
            r = client.post(f"https://api.cloudns.net/dns/{path}.json", data={**_cloudns_auth(creds), **params})
            r.raise_for_status()
            data = r.json()
            if "statusDescription" in data and data.get("status") != "Success":
                return str(data["statusDescription"] or "ClouDNS request failed")
            return None

        error = call("get-zone-info", **{"domain-name": name})
        if error is None:
            return False
        if _CLOUDNS_NO_ZONE not in error:
            raise DnsProviderError(error)
        error = call("register", **{"domain-name": name, "zone-type": "master"})
        if error is not None:
            if "already" in error:
                error += " This account cannot see it: check which zones its API user has access to."
            raise DnsProviderError(error)
    return True


# Keyed by provider id. The others can only open zones that exist at the provider.
_ZONE_CREATORS: dict[str, Callable[[dict[str, str], str], bool]] = {"cloudns": _create_zone_cloudns}
