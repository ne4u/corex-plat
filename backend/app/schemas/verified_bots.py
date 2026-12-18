from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_CATEGORY = "^(search|ai_crawler|ai_agent|monitoring|custom)$"


class VerifiedBotBase(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    category: str = Field(default="custom", pattern=_CATEGORY)
    enabled: bool = False
    user_agent_patterns: list[str] = Field(default_factory=list, max_length=32)
    rdns_suffixes: list[str] = Field(default_factory=list, max_length=32)
    feed_catalog_ids: list[str] = Field(default_factory=list, max_length=16)
    signature_agents: list[str] = Field(default_factory=list, max_length=8)
    notes: str | None = Field(default=None, max_length=2000)


class VerifiedBotCreate(VerifiedBotBase):
    slug: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")


class VerifiedBotUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    category: str | None = Field(default=None, pattern=_CATEGORY)
    enabled: bool | None = None
    user_agent_patterns: list[str] | None = Field(default=None, max_length=32)
    rdns_suffixes: list[str] | None = Field(default=None, max_length=32)
    feed_catalog_ids: list[str] | None = Field(default=None, max_length=16)
    signature_agents: list[str] | None = Field(default=None, max_length=8)
    notes: str | None = Field(default=None, max_length=2000)


class VerifiedBotResponse(VerifiedBotBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    slug: str
    source: str
    created_at: datetime | None = None
    updated_at: datetime | None = None


class VerifiedBotSaveResponse(VerifiedBotResponse):
    feeds: list[dict[str, Any]] = Field(default_factory=list)


class VerifiedBotTestRequest(BaseModel):
    user_agent: str = Field(default="", max_length=2048)
    ip: str = Field(min_length=1, max_length=64)
    headers: dict[str, str] = Field(default_factory=dict)
    include_disabled: bool = False
