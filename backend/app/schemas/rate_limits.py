from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from ._base import _optional_update

# What the columns hold. The agent takes no negative number, and would refuse
# everything else that it gets with one.
_Count = Annotated[int, Field(ge=0, le=2**31 - 1)]
_AtLeastOne = Annotated[int, Field(ge=1, le=2**31 - 1)]


class _RateLimitFields(BaseModel):
    listener_id: int | None = None
    name: str
    enabled: bool | None = True
    limit_type: str = Field(..., pattern="^(basic|advanced|waf|security_rule|waf_or_security_rule|response_code)$")
    events: int | None = 100
    window_seconds: int | None = 60
    burst: int | None = 20
    action: str | None = Field(default="block", pattern="^(allow|block|log|tarpit|challenge)$")
    duration_seconds: int | None = 300
    consistency: str = Field(default="strict", pattern="^(strict|local)$")
    algorithm: str = Field(default="sliding", pattern="^(sliding|gcra)$")
    expression: str | None = None
    response_code: int | None = None
    match_status_code: int | None = None
    url_path: str | None = None
    user_agent: str | None = None
    # Only for the type `waf`. The others go by events, window_seconds, burst and duration_seconds.
    waf_event_threshold: int | None = None
    waf_window_seconds: int | None = None
    waf_block_duration: int | None = None
    rate_key: str | None = "src"
    rate_header: str | None = None
    log: bool | None = True
    no_log: bool | None = False
    # Only requests whose path starts with this, and with this method.
    path_pattern: str | None = None
    method: str | None = None
    api_armor_scoped: bool | None = False


class RateLimitBase(_RateLimitFields):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
    # Not null: an update would store it, the agent gets 0 for it, and a limit
    # of 0 refuses everybody.
    events: _Count = 100
    window_seconds: _AtLeastOne = 60
    burst: _Count = 20
    duration_seconds: _Count | None = 300
    response_code: int | None = Field(default=None, ge=200, le=599)
    match_status_code: int | None = Field(default=None, ge=100, le=599)
    waf_event_threshold: _AtLeastOne | None = None
    waf_window_seconds: _AtLeastOne | None = None
    waf_block_duration: _Count | None = None


class RateLimitCreate(RateLimitBase):
    pass


RateLimitUpdate = _optional_update(RateLimitBase)


# Also shows rows from before there were bounds.
class RateLimitResponse(_RateLimitFields):
    id: int
    priority: int
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class RateLimitReorder(BaseModel):
    ordered_ids: list[int]


__all__ = ["RateLimitBase", "RateLimitCreate", "RateLimitReorder", "RateLimitResponse", "RateLimitUpdate"]
