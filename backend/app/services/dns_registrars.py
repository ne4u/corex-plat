"""Name servers of a domain: what its zone needs, what the registrar has, and changing them there."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import lru_cache
from typing import Any
from xml.etree import ElementTree

import dns.exception
import dns.resolver
import httpx
import tldextract
from sqlalchemy.orm import Session

from ..models.proxy import DnsAccount, DnsNameserverChange
from . import dns_records
from .dns_accounts import account_credentials
from .dns_providers import get_dns_provider
from .dns_records import DnsCapabilityError, DnsProviderError

_LOOKUP_SECONDS = 5.0


class DomainNotAtRegistrar(LookupError):
    """The account does not hold the registration of the domain."""


@dataclass(frozen=True)
class Registrar:
    read: Callable[[dict[str, str], str], list[str]]
    write: Callable[[dict[str, str], str, list[str]], None]


def _normalize(names: list[str]) -> list[str]:
    return sorted({str(name).strip().rstrip(".").lower() for name in names if str(name).strip()})


@lru_cache
def _suffixes() -> tldextract.TLDExtract:
    # The list packaged with tldextract, without a download.
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def split_domain(domain: str) -> tuple[str, str]:
    """example.co.uk -> (example, co.uk)"""
    parts = _suffixes()(domain)
    return parts.domain, parts.suffix


def is_registered_domain(zone: str) -> bool:
    """Whether a registrar holds this name. Not so for sub.example.com, reverse and internal zones."""
    name, suffix = split_domain(zone)
    return bool(name and suffix) and f"{name}.{suffix}" == zone


# --- Registrar APIs -------------------------------------------------------------------------------


def _error_text(response: httpx.Response) -> str:
    """The reason from the body. The status alone does not say that a domain is locked, for example."""
    text = ""
    try:
        data = response.json()
        if isinstance(data, dict):
            text = " ".join(str(data[key]) for key in ("message", "details") if isinstance(data.get(key), str))
    except ValueError:
        pass
    return f"{text or 'Request refused'} ({response.status_code} from {response.request.url.host})"


def _api(method: str, url: str, *, not_here: tuple[int, ...] = (404,), **kwargs: Any) -> Any:
    with dns_records._http() as client:
        response = client.request(method, url, **kwargs)
    if response.status_code in not_here:
        raise DomainNotAtRegistrar
    if response.is_error:
        raise DnsProviderError(_error_text(response))
    return response.json() if response.content else None


# "Domain not found" and "Domain is not associated with your account"
_NAMECHEAP_NOT_HERE = {"2019166", "2016166"}
_NAMECHEAP_DEFAULT = {"dns1.registrar-servers.com", "dns2.registrar-servers.com"}


def _namecheap(creds: dict[str, str], command: str, domain: str, **params: str) -> ElementTree.Element:
    sld, tld = split_domain(domain)
    with dns_records._http() as client:
        response = client.get(
            "https://api.namecheap.com/xml.response",
            params={
                "ApiUser": creds.get("NAMECHEAP_USERNAME", ""),
                "ApiKey": creds.get("NAMECHEAP_API_KEY", ""),
                "UserName": creds.get("NAMECHEAP_USERNAME", ""),
                "ClientIp": creds.get("NAMECHEAP_SOURCEIP", ""),
                "Command": f"namecheap.domains.dns.{command}",
                "SLD": sld,
                "TLD": tld,
                **params,
            },
        )
    response.raise_for_status()
    root = ElementTree.fromstring(response.text)
    if root.get("Status") != "OK":
        errors = list(root.iterfind(".//{*}Error"))
        if any(error.get("Number") in _NAMECHEAP_NOT_HERE for error in errors):
            raise DomainNotAtRegistrar
        raise DnsProviderError(" ".join(error.text or "" for error in errors).strip() or "Namecheap refused the request")
    return root


def _namecheap_read(creds: dict[str, str], domain: str) -> list[str]:
    return [item.text or "" for item in _namecheap(creds, "getList", domain).iterfind(".//{*}Nameserver")]


def _namecheap_write(creds: dict[str, str], domain: str, nameservers: list[str]) -> None:
    if set(nameservers) == _NAMECHEAP_DEFAULT:
        # As custom servers they would leave the domain without Namecheap's own DNS.
        root = _namecheap(creds, "setDefault", domain)
    else:
        root = _namecheap(creds, "setCustom", domain, Nameservers=",".join(nameservers))
    if not any(item.get("Updated", "").lower() == "true" for item in root.iterfind(".//{*}CommandResponse/*")):
        raise DnsProviderError("Namecheap did not update the name servers")


def _godaddy(creds: dict[str, str], method: str, domain: str, **kwargs: Any) -> Any:
    headers = {"Authorization": f"sso-key {creds.get('GD_Key', '')}:{creds.get('GD_Secret', '')}"}
    return _api(method, f"https://api.godaddy.com/v1/domains/{domain}", headers=headers, **kwargs)


def _godaddy_read(creds: dict[str, str], domain: str) -> list[str]:
    return _godaddy(creds, "GET", domain).get("nameServers") or []


def _godaddy_write(creds: dict[str, str], domain: str, nameservers: list[str]) -> None:
    _godaddy(creds, "PATCH", domain, json={"nameServers": nameservers})


def _namecom(creds: dict[str, str], method: str, path: str, **kwargs: Any) -> Any:
    auth = (creds.get("Namecom_Username", ""), creds.get("Namecom_Token", ""))
    return _api(method, f"https://api.name.com/core/v1/domains/{path}", auth=auth, **kwargs)


def _namecom_read(creds: dict[str, str], domain: str) -> list[str]:
    return _namecom(creds, "GET", domain).get("nameservers") or []


def _namecom_write(creds: dict[str, str], domain: str, nameservers: list[str]) -> None:
    _namecom(creds, "POST", f"{domain}:setNameservers", json={"nameservers": nameservers})


def _gandi(creds: dict[str, str], method: str, domain: str, **kwargs: Any) -> Any:
    url = f"https://api.gandi.net/v5/domain/domains/{domain}/nameservers"
    return _api(method, url, headers=dns_records._gandi_headers(creds), **kwargs)


def _gandi_read(creds: dict[str, str], domain: str) -> list[str]:
    return _gandi(creds, "GET", domain) or []


def _gandi_write(creds: dict[str, str], domain: str, nameservers: list[str]) -> None:
    _gandi(creds, "PUT", domain, json={"nameservers": nameservers})


def _ovh(creds: dict[str, str], method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    with dns_records._http() as client:
        response = dns_records._ovh_request(client, creds, method, f"/domain/{path}", body)
    if response.status_code == 404:
        raise DomainNotAtRegistrar
    if response.is_error:
        raise DnsProviderError(_error_text(response))
    return response.json() if response.content else None


def _ovh_read(creds: dict[str, str], domain: str) -> list[str]:
    servers = [_ovh(creds, "GET", f"{domain}/nameServer/{item}") for item in _ovh(creds, "GET", f"{domain}/nameServer")]
    return [server["host"] for server in servers if server.get("host") and not server.get("toDelete")]


def _ovh_write(creds: dict[str, str], domain: str, nameservers: list[str]) -> None:
    # OVH only takes other servers for a domain that is not set to its own.
    _ovh(creds, "PUT", domain, {"nameServerType": "external"})
    _ovh(creds, "POST", f"{domain}/nameServers/update", {"nameServers": [{"host": name} for name in nameservers]})


def _dnsimple(creds: dict[str, str], method: str, domain: str, **kwargs: Any) -> Any:
    headers = {"Authorization": f"Bearer {creds.get('DNSimple_OAUTH_TOKEN', '')}", "Accept": "application/json"}
    with dns_records._http() as client:
        account_id = dns_records._dnsimple_account_id(client, headers, creds)
    url = f"https://api.dnsimple.com/v2/{account_id}/registrar/domains/{domain}/delegation"
    return _api(method, url, headers=headers, **kwargs)


def _dnsimple_read(creds: dict[str, str], domain: str) -> list[str]:
    # 400 for a domain that DNSimple hosts but did not register.
    return _dnsimple(creds, "GET", domain, not_here=(400, 404)).get("data") or []


def _dnsimple_write(creds: dict[str, str], domain: str, nameservers: list[str]) -> None:
    _dnsimple(creds, "PUT", domain, json=nameservers)


def _route53(creds: dict[str, str], operation: str, **params: Any) -> dict[str, Any]:
    import boto3
    from botocore.exceptions import ClientError

    client = boto3.client(
        "route53domains",
        region_name="us-east-1",  # the only region with this API
        aws_access_key_id=creds.get("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=creds.get("AWS_SECRET_ACCESS_KEY"),
        aws_session_token=creds.get("AWS_SESSION_TOKEN") or None,
    )
    try:
        return getattr(client, operation)(**params)
    except ClientError as exc:
        if operation == "get_domain_detail" and exc.response["Error"]["Code"] in ("InvalidInput", "UnsupportedTLD"):
            raise DomainNotAtRegistrar from exc
        raise


def _route53_read(creds: dict[str, str], domain: str) -> list[str]:
    detail = _route53(creds, "get_domain_detail", DomainName=domain)
    return [item["Name"] for item in detail.get("Nameservers") or []]


def _route53_write(creds: dict[str, str], domain: str, nameservers: list[str]) -> None:
    servers = [{"Name": name} for name in nameservers]
    _route53(creds, "update_domain_nameservers", DomainName=domain, Nameservers=servers)


# Keyed by the provider id of the DNS account. Cloudflare is also a registrar, but does not allow other name servers.
REGISTRARS: dict[str, Registrar] = {
    "namecheap": Registrar(_namecheap_read, _namecheap_write),
    "godaddy": Registrar(_godaddy_read, _godaddy_write),
    "namecom": Registrar(_namecom_read, _namecom_write),
    "gandi": Registrar(_gandi_read, _gandi_write),
    "ovh": Registrar(_ovh_read, _ovh_write),
    "dnsimple": Registrar(_dnsimple_read, _dnsimple_write),
    "route53": Registrar(_route53_read, _route53_write),
}


def _provider_name(provider: str) -> str:
    return (get_dns_provider(provider) or {}).get("name") or provider


# --- Status and change ----------------------------------------------------------------------------


def _zone_nameservers(account: DnsAccount, zone: str) -> list[str]:
    """The servers that answer for the zone at its DNS provider. Empty when the provider does not tell."""
    if account.provider == "cloudflare":
        return _normalize(dns_records.cloudflare_nameservers(account_credentials(account), zone))
    records = dns_records.list_records(account, zone)
    return _normalize([r["content"] for r in records if r["type"] == "NS" and r["name"].rstrip(".").lower() == zone])


def _public_dns(domain: str, rtype: str) -> list[str] | None:
    """Values in public DNS. None when the lookup itself failed."""
    try:
        return [str(item) for item in dns.resolver.resolve(domain, rtype, lifetime=_LOOKUP_SECONDS)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError):
        return None


def _last_change(db: Session, domain: str) -> DnsNameserverChange | None:
    return (
        db.query(DnsNameserverChange)
        .filter(DnsNameserverChange.domain == domain)
        .order_by(DnsNameserverChange.created_at.desc(), DnsNameserverChange.id.desc())
        .first()
    )


def restore_changes(db: Session, rows: list[dict[str, Any]]) -> None:
    """Add the changes of a backup to the saved ones. The caller commits."""

    def key(domain: str, created_at: Any, previous: list[str], nameservers: list[str]) -> tuple:
        return domain, created_at, tuple(previous), tuple(nameservers)

    saved = {key(c.domain, c.created_at, c.previous, c.nameservers) for c in db.query(DnsNameserverChange)}
    for row in rows:
        values = {name: row.get(name) for name in ("domain", "created_at", "previous", "nameservers")}
        if key(**values) not in saved:
            db.add(DnsNameserverChange(**values))
    db.flush()


def nameserver_status(db: Session, account: DnsAccount, zone: str) -> dict[str, Any]:
    zone = zone.strip().rstrip(".").lower()
    status: dict[str, Any] = {
        "domain": zone,
        "applicable": is_registered_domain(zone),
        "expected": [],
        "live": None,
        "registrar": None,
        "previous": None,
        "dnssec": None,
        "errors": [],
        "supported_registrars": [_provider_name(provider) for provider in REGISTRARS],
    }
    if not status["applicable"]:
        return status

    # The threads get plain values: a database session must stay in its own thread.
    candidates = []
    for other in db.query(DnsAccount).filter(DnsAccount.provider.in_(REGISTRARS)).order_by(DnsAccount.name).all():
        try:
            candidates.append((other.id, other.name, other.provider, account_credentials(other)))
        except ValueError:
            status["errors"].append({"account": other.name, "detail": "The stored credentials cannot be read."})

    with ThreadPoolExecutor(max_workers=8) as pool:
        expected = pool.submit(_zone_nameservers, account, zone)
        live = pool.submit(_public_dns, zone, "NS")
        signed = pool.submit(_public_dns, zone, "DS")
        reads = [(item, pool.submit(REGISTRARS[item[2]].read, item[3], zone)) for item in candidates]

    try:
        status["expected"] = expected.result()
    except Exception as exc:
        # Namecheap, for one, refuses to list the records of a domain that uses other name servers.
        detail = dns_records._safe_error(exc, account_credentials(account))
        status["errors"].append({"account": account.name, "detail": detail})
    live_names = live.result()
    status["live"] = None if live_names is None else _normalize(live_names)
    signatures = signed.result()
    status["dnssec"] = None if signatures is None else bool(signatures)
    for (account_id, name, provider, creds), read in reads:
        try:
            nameservers = _normalize(read.result())
        except DomainNotAtRegistrar:
            continue
        except Exception as exc:
            status["errors"].append({"account": name, "detail": dns_records._safe_error(exc, creds)})
            continue
        if status["registrar"] is None:
            status["registrar"] = {
                "account_id": account_id,
                "account_name": name,
                "provider": _provider_name(provider),
                "nameservers": nameservers,
            }
    if status["registrar"]:
        change = _last_change(db, zone)
        if change and _normalize(change.nameservers) == status["registrar"]["nameservers"]:
            status["previous"] = change.previous
    return status


def change_nameservers(db: Session, account: DnsAccount, domain: str, nameservers: list[str]) -> dict[str, Any]:
    """Replace the name servers at the registrar. The old ones are stored first: no registrar can undo this."""
    registrar = REGISTRARS.get(account.provider)
    if not registrar:
        raise DnsCapabilityError(f"Name servers cannot be changed at {_provider_name(account.provider)} from here.")
    domain = domain.strip().rstrip(".").lower()
    if not is_registered_domain(domain):
        raise DnsCapabilityError(f"{domain} is not a registered domain, so no registrar holds its name servers.")
    creds = account_credentials(account)
    wanted = _normalize(nameservers)
    try:
        previous = _normalize(registrar.read(creds, domain))
        if previous == wanted:
            return {"domain": domain, "nameservers": wanted, "previous": previous, "changed": False}
        db.add(DnsNameserverChange(domain=domain, previous=previous, nameservers=wanted))
        db.commit()
        registrar.write(creds, domain, wanted)
    except DomainNotAtRegistrar as exc:
        raise DnsProviderError(f"{account.name} does not hold the registration of {domain}.") from exc
    except Exception as exc:
        raise DnsProviderError(dns_records._safe_error(exc, creds)) from exc
    return {"domain": domain, "nameservers": wanted, "previous": previous, "changed": True}
