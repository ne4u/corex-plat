from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from ...core.valkey_client import check_rate_limit
from ...models.models import Certificate, DnsAccount
from ...schemas.dns import (
    DnsAccountCreate,
    DnsAccountResponse,
    DnsAccountTestResult,
    DnsAccountUpdate,
    DnsLookupResult,
    DnsLookupType,
    DnsNameserverChanged,
    DnsNameserverStatus,
    DnsNameserverUpdate,
    DnsPublicIpResponse,
    DnsRecord,
    DnsRecordCreate,
    DnsRecordUpdate,
    DnsTrace,
    DnsZone,
    DnsZoneCreate,
    DnsZoneCreated,
)
from ...services.dns_accounts import (
    account_credentials,
    record_management_available,
    set_account_credentials,
    validate_account_credentials,
)
from ...services.dns_lookup import Options, lookup, trace
from ...services.dns_providers import get_dns_provider
from ...services.dns_public_ip import lookup_public_ips
from ...services.dns_records import (
    DnsCapabilityError,
    DnsProviderError,
    DnsRecordNotFound,
    create_record,
    create_zone,
    delete_record,
    list_records,
    list_zones,
    test_account,
    update_record,
    zone_creation_available,
)
from ...services.dns_registrars import change_nameservers, nameserver_status
from ...services.settings import get_setting
from ..deps import get_current_user, get_db, rate_limit, require_write


def _require_dns_management(user=Depends(get_current_user), db: Session = Depends(get_db)) -> None:
    """Abort with 403 when Global Options → Features has DNS management off."""
    if (get_setting(db, "dns_management_enabled", "false") or "").strip().lower() not in ("true", "1", "yes"):
        raise HTTPException(
            status_code=403,
            detail="DNS management is not enabled. Enable it under Global Options → Features.",
        )


# Saved accounts and the public IP work without the feature: certificates need them for DNS-01.
router = APIRouter()
# Zones, records, name servers and lookups.
management = APIRouter(dependencies=[Depends(_require_dns_management)])


def _certificate_counts(db: Session, account_ids: list[int]) -> dict[int, int]:
    if not account_ids:
        return {}
    rows = (
        db.query(Certificate.dns_account_id, func.count(Certificate.id))
        .filter(Certificate.dns_account_id.in_(account_ids))
        .group_by(Certificate.dns_account_id)
        .all()
    )
    return {account_id: count for account_id, count in rows}


def _account_response(account: DnsAccount, db: Session, certificate_count: int | None = None) -> DnsAccountResponse:
    creds = {}
    try:
        creds = account_credentials(account)
    except ValueError:
        creds = {}
    ok, error = record_management_available(account.provider, creds)
    count = (
        certificate_count
        if certificate_count is not None
        else db.query(Certificate).filter(Certificate.dns_account_id == account.id).count()
    )
    return DnsAccountResponse(
        id=account.id,
        name=account.name,
        provider=account.provider,
        credentials_set=bool(account.credentials_enc),
        certificate_count=count,
        record_management=ok,
        record_management_error=None if ok else error,
        zone_creation=ok and zone_creation_available(account.provider),
        created_at=account.created_at,
        updated_at=account.updated_at,
    )


def _get_account(db: Session, account_id: int) -> DnsAccount:
    account = db.get(DnsAccount, account_id)
    if not account:
        raise HTTPException(status_code=404, detail="DNS account not found")
    return account


def _raise_dns(exc: Exception) -> None:
    if isinstance(exc, DnsCapabilityError):
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if isinstance(exc, DnsRecordNotFound):
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if isinstance(exc, DnsProviderError):
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    raise exc


@router.get("/dns/public-ip", response_model=DnsPublicIpResponse)
def get_dns_public_ip(user=Depends(get_current_user), _=Depends(rate_limit)):
    return DnsPublicIpResponse(**lookup_public_ips())


def _limit_lookups(user=Depends(get_current_user)) -> None:
    """These are reads, which are not limited otherwise, but each one sends many queries."""
    if not check_rate_limit(f"dns-lookup:{user.username}", 30, 60):
        raise HTTPException(status_code=429, detail="Too many lookups. Try again in a minute.")


@management.get("/dns/lookup", response_model=list[DnsLookupResult], dependencies=[Depends(_limit_lookups)])
def lookup_dns(
    name: Annotated[list[str], Query(min_length=1, max_length=30, description="Host names or IP addresses")],
    type: Annotated[
        list[DnsLookupType], Query(min_length=1, description="Record types. IP addresses are always looked up in reverse")
    ] = ["A"],
    server: Annotated[
        list[str],
        Query(
            min_length=1,
            max_length=20,
            description="Servers to ask: system (the resolver of coreX), authoritative (the name servers of the domain), "
            "cloudflare, google, quad9, opendns, adguard, dns4eu, yandex, hinet, or the address of any DNS server",
        ),
    ] = ["system"],
    dnssec: Annotated[bool, Query(description="Also ask for DNSSEC signatures")] = False,
    recurse: Annotated[bool, Query(description="Let the server ask others for what it does not know")] = True,
    tcp: bool = False,
    nsid: Annotated[bool, Query(description="Ask which machine of the server answered")] = False,
    raw: Annotated[bool, Query(description="Include the full answer in the layout of dig")] = False,
):
    """Look up live DNS records like dig, at one or more servers. Changes nothing."""
    try:
        return lookup(name, type, server, Options(dnssec, recurse, tcp, nsid), raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@management.get("/dns/trace", response_model=DnsTrace, dependencies=[Depends(_limit_lookups)])
def trace_dns(name: str, type: DnsLookupType = "A"):
    """Follow a name from the root servers down to the server that answers, like dig +trace. Changes nothing."""
    try:
        return trace(name, type)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/dns/accounts", response_model=list[DnsAccountResponse])
def list_dns_accounts(
    provider: str | None = None,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    q = db.query(DnsAccount)
    if provider:
        q = q.filter(DnsAccount.provider == provider)
    accounts = q.order_by(DnsAccount.name).all()
    counts = _certificate_counts(db, [account.id for account in accounts])
    return [_account_response(account, db, counts.get(account.id, 0)) for account in accounts]


@router.post("/dns/accounts", response_model=DnsAccountResponse)
def create_dns_account(
    body: DnsAccountCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    if not get_dns_provider(body.provider):
        raise HTTPException(status_code=400, detail=f"Unknown DNS provider {body.provider}")
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="DNS account name is required")
    if db.query(DnsAccount).filter(DnsAccount.name == name).first():
        raise HTTPException(status_code=409, detail="A DNS account with that name already exists")
    error = validate_account_credentials(body.provider, body.credentials)
    if error:
        raise HTTPException(status_code=400, detail=error)
    account = DnsAccount(name=name, provider=body.provider)
    set_account_credentials(account, body.credentials)
    db.add(account)
    db.commit()
    db.refresh(account)
    return _account_response(account, db)


@router.get("/dns/accounts/{account_id}", response_model=DnsAccountResponse)
def get_dns_account(
    account_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    return _account_response(_get_account(db, account_id), db)


@router.put("/dns/accounts/{account_id}", response_model=DnsAccountResponse)
def update_dns_account(
    account_id: int,
    body: DnsAccountUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    account = _get_account(db, account_id)
    data = body.model_dump(exclude_unset=True)
    new_name = None
    if "name" in data and data["name"]:
        new_name = data["name"].strip()
        if not new_name:
            raise HTTPException(status_code=400, detail="DNS account name is required")
        clash = db.query(DnsAccount).filter(DnsAccount.name == new_name, DnsAccount.id != account.id).first()
        if clash:
            raise HTTPException(status_code=409, detail="A DNS account with that name already exists")
    new_provider = account.provider
    provider_changed = False
    if "provider" in data and data["provider"]:
        if not get_dns_provider(data["provider"]):
            raise HTTPException(status_code=400, detail=f"Unknown DNS provider {data['provider']}")
        provider_changed = data["provider"] != account.provider
        if provider_changed and account.certificates:
            raise HTTPException(status_code=400, detail="Cannot change the provider while certificates use this account")
        new_provider = data["provider"]
    if provider_changed and not data.get("credentials"):
        raise HTTPException(status_code=400, detail="New credentials are required when changing the DNS provider")
    new_credentials = None
    if "credentials" in data and data["credentials"] is not None:
        if provider_changed:
            merged = {}
        else:
            try:
                merged = account_credentials(account)
            except ValueError:
                merged = {}
        merged.update({k: str(v) for k, v in data["credentials"].items() if v is not None and str(v) != ""})
        error = validate_account_credentials(new_provider, merged)
        if error:
            raise HTTPException(status_code=400, detail=error)
        new_credentials = merged
    if new_name is not None:
        account.name = new_name
    account.provider = new_provider
    if new_credentials is not None:
        set_account_credentials(account, new_credentials)
    db.commit()
    db.refresh(account)
    return _account_response(account, db)


@router.delete("/dns/accounts/{account_id}")
def delete_dns_account(
    account_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    account = _get_account(db, account_id)
    in_use = db.query(Certificate).filter(Certificate.dns_account_id == account.id).count()
    if in_use:
        raise HTTPException(status_code=409, detail="DNS account is in use by certificates")
    db.delete(account)
    db.commit()
    return {"status": "ok"}


@router.post("/dns/accounts/{account_id}/test", response_model=DnsAccountTestResult)
def test_dns_account(
    account_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    return DnsAccountTestResult(**test_account(_get_account(db, account_id)))


@management.get("/dns/accounts/{account_id}/zones", response_model=list[DnsZone])
def list_dns_zones(
    account_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    try:
        return list_zones(_get_account(db, account_id))
    except Exception as exc:
        _raise_dns(exc)


@management.post("/dns/accounts/{account_id}/zones", response_model=DnsZoneCreated)
def create_dns_zone(
    account_id: int,
    body: DnsZoneCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    try:
        return create_zone(_get_account(db, account_id), body.name)
    except Exception as exc:
        _raise_dns(exc)


@management.get("/dns/accounts/{account_id}/zones/{zone}/nameservers", response_model=DnsNameserverStatus)
def get_dns_nameservers(
    account_id: int,
    zone: str,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Name servers of the zone, of the domain at its registrar, and in public DNS."""
    try:
        return nameserver_status(db, _get_account(db, account_id), zone)
    except Exception as exc:
        _raise_dns(exc)


@management.put("/dns/accounts/{account_id}/domains/{domain}/nameservers", response_model=DnsNameserverChanged)
def update_dns_nameservers(
    account_id: int,
    domain: str,
    body: DnsNameserverUpdate,
    confirm: bool = Query(False, description="Must be true, otherwise the change is refused."),
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Replace the name servers of a domain at its registrar. The account is the one at the registrar.
    Needs ``confirm=true``."""
    account = _get_account(db, account_id)
    if not confirm:
        raise HTTPException(status_code=400, detail="Changing the name servers of a domain requires confirm=true")
    try:
        return change_nameservers(db, account, domain, body.nameservers)
    except Exception as exc:
        _raise_dns(exc)


@management.get("/dns/accounts/{account_id}/zones/{zone}/records", response_model=list[DnsRecord])
def list_dns_records(
    account_id: int,
    zone: str,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    try:
        return list_records(_get_account(db, account_id), zone)
    except Exception as exc:
        _raise_dns(exc)


@management.post("/dns/accounts/{account_id}/zones/{zone}/records", response_model=DnsRecord)
def create_dns_record(
    account_id: int,
    zone: str,
    body: DnsRecordCreate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    try:
        return create_record(_get_account(db, account_id), zone, body.model_dump())
    except Exception as exc:
        _raise_dns(exc)


@management.put("/dns/accounts/{account_id}/zones/{zone}/records/{record_id}", response_model=DnsRecord)
def update_dns_record(
    account_id: int,
    zone: str,
    record_id: str,
    body: DnsRecordUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    try:
        return update_record(_get_account(db, account_id), zone, record_id, body.model_dump(exclude_unset=True))
    except Exception as exc:
        _raise_dns(exc)


@management.delete("/dns/accounts/{account_id}/zones/{zone}/records/{record_id}")
def delete_dns_record(
    account_id: int,
    zone: str,
    record_id: str,
    confirm: bool = Query(False, description="Must be true to delete an NS or SOA record. Not needed for others."),
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    """Delete one DNS record. An NS or SOA record needs ``confirm=true``."""
    try:
        delete_record(_get_account(db, account_id), zone, record_id, confirm=confirm)
    except Exception as exc:
        _raise_dns(exc)
    return {"status": "ok"}


router.include_router(management)
