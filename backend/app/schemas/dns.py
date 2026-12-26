import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

_ZONE_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")


def _domain_name(value: str) -> str:
    name = value.strip().removesuffix(".").lower()
    if len(name) > 253 or not _ZONE_NAME.fullmatch(name):
        raise ValueError("Enter a domain name such as example.com")
    return name


class DnsAccountCreate(BaseModel):
    name: str
    provider: str
    credentials: dict[str, Any] = Field(default_factory=dict)


class DnsAccountUpdate(BaseModel):
    name: str | None = None
    provider: str | None = None
    credentials: dict[str, Any] | None = None


class DnsAccountResponse(BaseModel):
    id: int
    name: str
    provider: str
    credentials_set: bool = False
    certificate_count: int = 0
    record_management: bool = False
    record_management_error: str | None = None
    zone_creation: bool = False
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class DnsAccountTestResult(BaseModel):
    ok: bool
    detail: str
    zones: list[str] = Field(default_factory=list)


class DnsPublicIpResponse(BaseModel):
    ipv4: str | None = None
    ipv6: str | None = None


class DnsZone(BaseModel):
    name: str
    id: str | None = None


class DnsZoneCreate(BaseModel):
    name: str

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return _domain_name(value)


class DnsZoneCreated(BaseModel):
    name: str
    # False when the account already had the zone.
    created: bool


class DnsRegistrar(BaseModel):
    account_id: int
    account_name: str
    provider: str
    nameservers: list[str]


class DnsAccountError(BaseModel):
    account: str
    detail: str


class DnsNameserverStatus(BaseModel):
    domain: str
    # False for zones that no registrar holds, such as sub.example.com.
    applicable: bool
    # The servers of the zone at its DNS provider.
    expected: list[str]
    # The servers in public DNS. None when the lookup failed.
    live: list[str] | None
    # The saved account that holds the registration, with the servers set there.
    registrar: DnsRegistrar | None
    # The servers before the last change made here, while that change is in place.
    previous: list[str] | None
    # The domain is signed: other servers break it until DNSSEC is turned off at the registrar.
    # None when the lookup failed, so it may be signed.
    dnssec: bool | None
    errors: list[DnsAccountError]
    supported_registrars: list[str]


class DnsNameserverUpdate(BaseModel):
    nameservers: list[str]

    @field_validator("nameservers")
    @classmethod
    def _servers(cls, value: list[str]) -> list[str]:
        names = list(dict.fromkeys(_domain_name(name) for name in value))
        if not 2 <= len(names) <= 13:
            raise ValueError("Enter 2 to 13 name servers")
        return names


class DnsNameserverChanged(BaseModel):
    domain: str
    nameservers: list[str]
    previous: list[str]
    changed: bool


class DnsRecord(BaseModel):
    id: str
    type: str
    name: str
    content: str
    ttl: int | None = None
    priority: int | None = None


class DnsRecordCreate(BaseModel):
    type: str
    name: str
    content: str
    ttl: int | None = None
    priority: int | None = None


class DnsRecordUpdate(BaseModel):
    type: str | None = None
    name: str | None = None
    content: str | None = None
    ttl: int | None = None
    priority: int | None = None


# Zone transfers (AXFR) are left out: they copy a whole zone instead of looking something up.
DnsLookupType = Literal[
    "A", "AAAA", "ANY", "CAA", "CDNSKEY", "CDS", "CERT", "CNAME", "DNAME", "DNSKEY", "DS", "HINFO", "HTTPS", "LOC",
    "MX", "NAPTR", "NS", "NSEC", "NSEC3PARAM", "OPENPGPKEY", "PTR", "RP", "RRSIG", "SMIMEA", "SOA", "SRV", "SSHFP",
    "SVCB", "TLSA", "TXT", "URI",
]  # fmt: skip


class DnsLookupServer(BaseModel):
    id: str
    name: str
    address: str | None = None


class DnsLookupRecord(BaseModel):
    name: str
    type: str
    ttl: int
    value: str
    follow: str | None = Field(None, description="Host name or address in the value that can be looked up next")


class DnsLookupResult(BaseModel):
    """What one server says about one name and type."""

    name: str
    type: str
    server: DnsLookupServer
    command: str = Field(description="The same lookup as a dig command")
    error: str | None = Field(None, description="Why there is no answer from this server")
    status: str | None = Field(None, description="Response code, such as NOERROR or NXDOMAIN (no such name)")
    flags: list[str] = Field(default_factory=list, description="aa = authoritative, ad = DNSSEC checked by the server")
    ms: int | None = None
    nsid: str | None = None
    notes: list[str] = Field(default_factory=list)
    records: list[DnsLookupRecord] = Field(default_factory=list)
    raw: str | None = None


class DnsTraceFailure(BaseModel):
    server: str
    error: str


class DnsTraceStep(BaseModel):
    zone: str
    server: DnsLookupServer | None = None
    ms: int | None = None
    status: str | None = None
    next_zone: str | None = Field(None, description="Zone that this step points to; none in the last step")
    nameservers: list[str] = Field(default_factory=list)
    records: list[DnsLookupRecord] = Field(default_factory=list)
    failed: list[DnsTraceFailure] = Field(default_factory=list)


class DnsTrace(BaseModel):
    name: str
    type: str
    steps: list[DnsTraceStep]
    error: str | None = None
