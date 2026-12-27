from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ._base import _optional_update

_ACTION = (
    "^(block|allow|redirect|custom_response|challenge|log|skip_rules|skip_rules_ratelimit|skip_rules_waf|skip_all)$"
)


class SecurityRuleBase(BaseModel):
    name: str
    enabled: bool = True
    listener_ids: list[int] | None = []
    expression: str
    action: str = Field(default="block", pattern=_ACTION)
    log: bool = True
    no_log: bool = False
    status_code: int | None = Field(default=None, ge=100, le=599)
    redirect_url: str | None = None
    redirect_code: int | None = Field(default=None, ge=300, le=399)
    error_page_id: int | None = None
    challenge_mode: str = Field(default="captcha", pattern="^(captcha|pow)$")


class SecurityRuleCreate(SecurityRuleBase):
    pass


SecurityRuleUpdate = _optional_update(SecurityRuleBase)


class SecurityRuleResponse(SecurityRuleBase):
    id: int
    priority: int
    expression_ast: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SecurityRuleReorder(BaseModel):
    ordered_ids: list[int]


class SecurityRuleValidateRequest(BaseModel):
    expression: str


class SecurityRuleCheckRequest(SecurityRuleValidateRequest):
    # With it, the answer also says whether a rule with this action can be saved.
    action: str | None = Field(default=None, pattern=_ACTION)


class SecurityRuleValidateResponse(BaseModel):
    ok: bool
    ast: dict[str, Any] | None = None
    error: str | None = None


# ---------------------------------------------------------------------------
# Risk Rules
# ---------------------------------------------------------------------------


class RiskRuleBase(BaseModel):
    name: str
    enabled: bool = True
    listener_ids: list[int] | None = []
    expression: str
    points: int = Field(default=0, ge=-99, le=99)
    category: str | None = None
    log: bool = True
    ruleset_id: int = 1  # default ruleset


class RiskRuleCreate(RiskRuleBase):
    pass


RiskRuleUpdate = _optional_update(RiskRuleBase)


class RiskRuleResponse(RiskRuleBase):
    id: int
    priority: int
    expression_ast: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class RiskRuleReorder(BaseModel):
    ordered_ids: list[int]


class RiskRuleValidateRequest(BaseModel):
    expression: str


class RiskRuleValidateResponse(BaseModel):
    ok: bool
    ast: dict[str, Any] | None = None
    error: str | None = None
    suggested_category: str | None = None


class RiskSeedBaselineResponse(BaseModel):
    created_rules: int
    created_lists: int
    created_rulesets: int
    # Items that already existed: the total, then per kind.
    skipped: int
    skipped_rules: int = 0
    skipped_lists: int = 0
    skipped_rulesets: int = 0
    # Newly created rules that start disabled (never among the skipped).
    disabled: int = 0
    disabled_rules: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Risk Ruleset schemas
# ---------------------------------------------------------------------------


class RiskRulesetBase(BaseModel):
    name: str
    description: str | None = None
    enabled: bool = True


class RiskRulesetCreate(RiskRulesetBase):
    pass


RiskRulesetUpdate = _optional_update(RiskRulesetBase)


class RiskRulesetResponse(RiskRulesetBase):
    id: int
    slug: str
    priority: int
    rule_count: int = 0
    created_at: datetime | None = None
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


__all__ = [
    "RiskRuleBase",
    "RiskRuleCreate",
    "RiskRuleReorder",
    "RiskRuleResponse",
    "RiskRuleUpdate",
    "RiskRuleValidateRequest",
    "RiskRuleValidateResponse",
    "RiskRulesetBase",
    "RiskRulesetCreate",
    "RiskRulesetResponse",
    "RiskRulesetUpdate",
    "RiskSeedBaselineResponse",
    "SecurityRuleBase",
    "SecurityRuleCheckRequest",
    "SecurityRuleCreate",
    "SecurityRuleReorder",
    "SecurityRuleResponse",
    "SecurityRuleUpdate",
    "SecurityRuleValidateRequest",
    "SecurityRuleValidateResponse",
]
