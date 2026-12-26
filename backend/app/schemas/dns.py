from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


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
