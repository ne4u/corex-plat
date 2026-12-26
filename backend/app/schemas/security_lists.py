import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ._base import _optional_update

# ─── Network Lists ──────────────────────────────────────────────────────────


class NetworkListEntryInline(BaseModel):
    value: str
    note: str | None = None


class ListEntriesAdd(BaseModel):
    entries: list[NetworkListEntryInline] = Field(min_length=1, max_length=10_000)


class ListEntriesAdded(BaseModel):
    added: int
    # Already on the list, or more than once in the request.
    skipped: int
    entry_count: int


class NetworkListBase(BaseModel):
    name: str
    description: str | None = None


class NetworkListCreate(NetworkListBase):
    entries: list[NetworkListEntryInline] | None = None


NetworkListUpdate = _optional_update(NetworkListCreate)


class NetworkListEntryBase(BaseModel):
    value: str
    note: str | None = None


class NetworkListEntryCreate(NetworkListEntryBase):
    pass


NetworkListEntryUpdate = _optional_update(NetworkListEntryBase)


class NetworkListEntryResponse(NetworkListEntryBase):
    id: int
    list_id: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class NetworkListResponse(NetworkListBase):
    id: int
    entry_count: int = 0
    entries: list[NetworkListEntryResponse] = []
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ─── ASN Lists ──────────────────────────────────────────────────────────────


class AsnListEntryInline(BaseModel):
    value: str
    note: str | None = None


class AsnListBase(BaseModel):
    name: str
    description: str | None = None


class AsnListCreate(AsnListBase):
    entries: list[AsnListEntryInline] | None = None


AsnListUpdate = _optional_update(AsnListCreate)


class AsnListEntryBase(BaseModel):
    value: str
    note: str | None = None


class AsnListEntryCreate(AsnListEntryBase):
    pass


AsnListEntryUpdate = _optional_update(AsnListEntryBase)


class AsnListEntryResponse(AsnListEntryBase):
    id: int
    list_id: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AsnListResponse(AsnListBase):
    id: int
    entry_count: int = 0
    entries: list[AsnListEntryResponse] = []
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ─── Geo Lists ─────────────────────────────────────────────────────────────


class GeoListEntryInline(BaseModel):
    value: str
    note: str | None = None


class GeoListBase(BaseModel):
    name: str
    description: str | None = None


class GeoListCreate(GeoListBase):
    entries: list[GeoListEntryInline] | None = None


GeoListUpdate = _optional_update(GeoListCreate)


class GeoListEntryBase(BaseModel):
    value: str
    note: str | None = None


class GeoListEntryCreate(GeoListEntryBase):
    pass


GeoListEntryUpdate = _optional_update(GeoListEntryBase)


class GeoListEntryResponse(GeoListEntryBase):
    id: int
    list_id: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class GeoListResponse(GeoListBase):
    id: int
    entry_count: int = 0
    entries: list[GeoListEntryResponse] = []
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ─── JA4 Lists ──────────────────────────────────────────────────────────────


class Ja4ListEntryInline(BaseModel):
    value: str
    note: str | None = None


class Ja4ListBase(BaseModel):
    name: str
    description: str | None = None


class Ja4ListCreate(Ja4ListBase):
    entries: list[Ja4ListEntryInline] | None = None


Ja4ListUpdate = _optional_update(Ja4ListCreate)


class Ja4ListEntryBase(BaseModel):
    value: str
    note: str | None = None


class Ja4ListEntryCreate(Ja4ListEntryBase):
    pass


Ja4ListEntryUpdate = _optional_update(Ja4ListEntryBase)


class Ja4ListEntryResponse(Ja4ListEntryBase):
    id: int
    list_id: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class Ja4ListResponse(Ja4ListBase):
    id: int
    entry_count: int = 0
    entries: list[Ja4ListEntryResponse] = []
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ─── Pattern Lists ─────────────────────────────────────────────────────────


class PatternListEntryInline(BaseModel):
    value: str
    note: str | None = None


class PatternListBase(BaseModel):
    name: str
    description: str | None = None


class PatternListCreate(PatternListBase):
    entries: list[PatternListEntryInline] | None = None


PatternListUpdate = _optional_update(PatternListCreate)


class PatternListEntryBase(BaseModel):
    value: str
    note: str | None = None


class PatternListEntryCreate(PatternListEntryBase):
    pass


PatternListEntryUpdate = _optional_update(PatternListEntryBase)


class PatternListEntryResponse(PatternListEntryBase):
    id: int
    list_id: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class PatternListResponse(PatternListBase):
    id: int
    entry_count: int = 0
    entries: list[PatternListEntryResponse] = []
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# ─── Shared ────────────────────────────────────────────────────────────────


class GeoCountryOption(BaseModel):
    code: str
    name: str


class FeedRowFilter(BaseModel):
    column: str = Field(..., min_length=1, max_length=128)
    regex: str = Field(..., min_length=1, max_length=512)

    @field_validator("regex")
    @classmethod
    def _compiles(cls, v: str) -> str:
        try:
            re.compile(v)
        except re.error as exc:
            raise ValueError(f"Invalid regex: {exc}") from exc
        return v


class FeedParserConfig(BaseModel):
    """How to extract values from a feed body. Omit for plain text/CSV feeds."""

    format: Literal["text", "csv", "jsonl", "json"] = "text"
    field: str | None = Field(None, max_length=128)
    json_paths: list[str] | None = Field(None, max_length=16)
    csv_column: str | None = Field(None, max_length=128)
    row_filter: FeedRowFilter | None = None
    note_fields: list[str] | None = Field(None, max_length=8)


_FEED_URL_RE = re.compile(r"^(https?://\S+|builtin:[a-z0-9_]+)$")


def _check_feed_url(v: str | None) -> str | None:
    if v is None:
        return v
    v = v.strip()
    if not _FEED_URL_RE.match(v):
        raise ValueError("Feed URL must be an http:// or https:// URL")
    return v


class DynamicFeedBase(BaseModel):
    name: str
    list_type: str = Field(..., pattern="^(network|asn|ja4)$")
    url: str
    update_interval_hours: int = Field(24, ge=1, le=24 * 30)
    description: str | None = None
    enabled: bool = True
    auto_apply: bool = True
    target_list_id: int | None = None
    parser: FeedParserConfig | None = None
    extra_urls: list[str] | None = Field(None, max_length=8)
    max_shrink_pct: int | None = Field(None, ge=0, le=100)

    @field_validator("url")
    @classmethod
    def _url(cls, v: str) -> str:
        return _check_feed_url(v)

    @field_validator("extra_urls")
    @classmethod
    def _extra_urls(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        return [_check_feed_url(u) for u in v]


class DynamicFeedCreate(DynamicFeedBase):
    pass


DynamicFeedUpdate = _optional_update(DynamicFeedBase)


class DynamicFeedResponse(DynamicFeedBase):
    id: int
    target_list_id: int
    # Write-side bounds are not enforced on output: rows saved before they
    # existed must still list.
    update_interval_hours: int = 24
    extra_urls: list[str] | None = None
    max_shrink_pct: int | None = None
    last_updated_at: datetime | None = None
    last_error: str | None = None
    last_entry_count: int | None = None
    catalog_id: str | None = None
    catalog_version: int | None = None
    last_attempt_at: datetime | None = None
    next_attempt_at: datetime | None = None
    consecutive_failures: int = 0
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_validator("url", mode="before")
    @classmethod
    def _url(cls, v: str) -> str:
        # Responses echo stored values verbatim (rows predating validation).
        return v

    @field_validator("extra_urls", mode="before")
    @classmethod
    def _extra_urls(cls, v: list[str] | None) -> list[str] | None:
        return v

    @field_validator("consecutive_failures", mode="before")
    @classmethod
    def _failures(cls, v: int | None) -> int:
        return v or 0


class CatalogSubscribeRequest(BaseModel):
    interval_hours: int | None = Field(None, ge=1, le=24 * 30)
    auto_apply: bool = True
    starter_rule: Literal["none", "score", "challenge", "block", "allow"] = "none"


__all__ = [
    "AsnListBase",
    "AsnListCreate",
    "AsnListEntryBase",
    "AsnListEntryCreate",
    "AsnListEntryInline",
    "AsnListEntryResponse",
    "AsnListEntryUpdate",
    "AsnListResponse",
    "AsnListUpdate",
    "CatalogSubscribeRequest",
    "DynamicFeedBase",
    "DynamicFeedCreate",
    "DynamicFeedResponse",
    "DynamicFeedUpdate",
    "FeedParserConfig",
    "FeedRowFilter",
    "GeoCountryOption",
    "GeoListBase",
    "GeoListCreate",
    "GeoListEntryBase",
    "GeoListEntryCreate",
    "GeoListEntryInline",
    "GeoListEntryResponse",
    "GeoListEntryUpdate",
    "GeoListResponse",
    "GeoListUpdate",
    "Ja4ListBase",
    "Ja4ListCreate",
    "Ja4ListEntryBase",
    "Ja4ListEntryCreate",
    "Ja4ListEntryInline",
    "Ja4ListEntryResponse",
    "Ja4ListEntryUpdate",
    "Ja4ListResponse",
    "Ja4ListUpdate",
    "ListEntriesAdd",
    "ListEntriesAdded",
    "NetworkListBase",
    "NetworkListCreate",
    "NetworkListEntryBase",
    "NetworkListEntryCreate",
    "NetworkListEntryInline",
    "NetworkListEntryResponse",
    "NetworkListEntryUpdate",
    "NetworkListResponse",
    "NetworkListUpdate",
    "PatternListBase",
    "PatternListCreate",
    "PatternListEntryBase",
    "PatternListEntryCreate",
    "PatternListEntryInline",
    "PatternListEntryResponse",
    "PatternListEntryUpdate",
    "PatternListResponse",
    "PatternListUpdate",
]
