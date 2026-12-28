from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    computed_field,
    field_validator,
    model_validator,
)

from ._base import _optional_update

# WAF response actions. "challenge" presents a CAPTCHA interstitial; the
# former "captcha" alias is normalized to "challenge" for backwards compat.
WAF_ACTIONS = ("block", "allow", "log", "redirect", "challenge")
# Rate-limit only produces a deny, so "block" (429) is the meaningful value;
# "challenge" is accepted for compat but behaves as a 403 deny in generation.
WAF_RATE_ACTIONS = ("block", "challenge")

# What the columns hold. The agent takes no negative number, and would refuse
# everything else that it gets with one.
_Count = Annotated[int, Field(ge=0, le=2**31 - 1)]
_AtLeastOne = Annotated[int, Field(ge=1, le=2**31 - 1)]
_Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class _WafRuleFields(BaseModel):
    listener_id: int | None = None
    backend_id: int | None = None
    name: str
    enabled: bool = True
    rule_set: str = "crs"
    rule_set_version: str | None = None
    rule_set_url: str | None = None
    rule_set_sha256: str | None = None
    rule_set_auto_update: bool = False
    rule_set_update_interval_hours: int = 24
    rule_set_last_updated_at: datetime | None = None
    rule_set_last_error: str | None = None
    rule_set_plugins: list[str] | None = []
    engine: str = Field(default="On", pattern="^(On|DetectionOnly|Off)$")
    paranoia_level: int = Field(default=1, ge=1, le=4)
    inbound_anomaly_threshold: int = 5
    outbound_anomaly_threshold: int = 4
    sec_rules: str | None = None
    action: str = "block"
    redirect_url: str | None = None
    status_code: int | None = Field(default=None, ge=100, le=599)
    captcha_valid_seconds: int = Field(default=3600, ge=0)
    path_pattern: str | None = None
    http_methods: str | None = None
    content_types: str | None = None
    export_rule_ids: bool = False
    rate_enabled: bool = False
    rate_events: int = 100
    rate_window_seconds: int = 60
    rate_key: str = "src"
    rate_header: str | None = None
    rate_action: str = "block"
    rate_duration_seconds: int = 0
    rate_consistency: str = Field(default="strict", pattern="^(strict|local)$")
    rate_algorithm: str = Field(default="sliding", pattern="^(sliding|gcra)$")
    fail_open: bool = False
    allow_large_bodies: bool = False

    @field_validator("rule_set")
    @classmethod
    def _normalize_rule_set(cls, v: str) -> str:
        if v is None:
            return v
        v = v.lower()
        # Backwards compat: the coraza-spoa-era names both meant OWASP CRS.
        if v in ("coraza", "owasp-crs"):
            v = "crs"
        return v

    @field_validator("action")
    @classmethod
    def _normalize_action(cls, v: str) -> str:
        if v is None:
            return v
        v = v.lower()
        # Backwards compat: the former "captcha" action is now "challenge".
        if v == "captcha":
            v = "challenge"
        if v not in WAF_ACTIONS:
            raise ValueError(f"action must be one of {WAF_ACTIONS}")
        return v

    @field_validator("rate_action")
    @classmethod
    def _normalize_rate_action(cls, v: str) -> str:
        if v is None:
            return v
        v = v.lower()
        if v == "captcha":
            v = "challenge"
        if v not in WAF_RATE_ACTIONS:
            raise ValueError(f"rate_action must be one of {WAF_RATE_ACTIONS}")
        return v


class WafRuleImport(_WafRuleFields):
    """What was saved before. A limit from then that cannot work is kept: it
    limits nothing, and the page says so."""

    name: _Name
    inbound_anomaly_threshold: _Count = 5
    outbound_anomaly_threshold: _Count = 4
    rule_set_update_interval_hours: _AtLeastOne = 24
    rate_events: _AtLeastOne = 100
    rate_window_seconds: _AtLeastOne = 60
    rate_duration_seconds: _Count = 0

    @model_validator(mode="after")
    def _check_rate_enabled_action(self):
        # Rate-based WAF counting only runs in the generator's non-allow branch
        # (it increments counters on WAF deny/drop verdicts). The "allow"
        # action short-circuits before counters, so rate limiting is a no-op.
        action = getattr(self, "action", None)
        rate_enabled = getattr(self, "rate_enabled", False)
        if action == "allow" and rate_enabled:
            raise ValueError("rate_enabled is not supported with action='allow'")
        return self


class WafRuleBase(WafRuleImport):
    @field_validator("path_pattern")
    @classmethod
    def _check_path(cls, v: str | None) -> str | None:
        from ..services.waf_directives import scope_path

        if v and v.strip() and not scope_path(v):
            raise ValueError("Enter the start of a path, such as /api. Patterns are not supported here")
        return v

    @field_validator("content_types")
    @classmethod
    def _check_types(cls, v: str | None) -> str | None:
        from ..services.waf_directives import scope_types

        if v and v.strip(" ,") and not scope_types(v):
            raise ValueError("Enter content types such as application/json")
        return v


class WafRuleCreate(WafRuleBase):
    pass


WafRuleUpdate = _optional_update(WafRuleBase)
WafRuleRestore = _optional_update(WafRuleImport)


# Also shows rows from before there were bounds.
class WafRuleResponse(_WafRuleFields):
    id: int
    priority: int
    created_at: datetime
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)

    @computed_field
    @property
    def signature_problem(self) -> str | None:
        """Why one of its own or downloaded signatures does nothing."""
        from ..services.waf_signatures import policy_signature_problem

        return policy_signature_problem(self)


class WafRuleReorder(BaseModel):
    ordered_ids: list[int]


class _WafExceptionFields(BaseModel):
    waf_rule_id: int | None = None
    name: str
    rule_id: str | None = None
    rule_tag: str | None = None
    rule_msg: str | None = None
    zone: str | None = None
    variable: str | None = None
    matcher: str = "equals"
    value: str | None = None
    description: str | None = None
    action: str = Field(default="remove", pattern="^(remove|allow|comment|update)$")
    update_action: str | None = None
    update_target: str | None = None
    condition_variable: str | None = None
    condition_operator: str = "equals"
    condition_value: str | None = None


class WafExceptionBase(_WafExceptionFields):
    name: _Name


class WafExceptionCreate(WafExceptionBase):
    pass


WafExceptionUpdate = _optional_update(WafExceptionBase)


class WafExceptionResponse(_WafExceptionFields):
    id: int
    priority: int
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)

    @computed_field
    @property
    def problem(self) -> str | None:
        """Why one from before there were checks does nothing, or not what it says."""
        from ..services.waf_directives import saved_exception_problem

        return saved_exception_problem(self)


class WafExceptionReorder(BaseModel):
    ordered_ids: list[int]


class WafExceptionPreviewRequest(_WafExceptionFields):
    name: str = ""


class WafExceptionPreviewResponse(BaseModel):
    conditional: list[str]
    unconditional: list[str]
    # Why it cannot be saved like this.
    problem: str | None = None


class WafExceptionRuleOption(BaseModel):
    id: str
    msg: str | None = None
    tags: list[str] = []
    hits: int = 0


class WafExceptionMsgOption(BaseModel):
    msg: str
    rule_id: str | None = None
    hits: int = 0


class WafExceptionVariableOption(BaseModel):
    zone: str
    key: str = ""


class WafExceptionOptionsResponse(BaseModel):
    rules: list[WafExceptionRuleOption]
    tags: list[str]
    msgs: list[WafExceptionMsgOption]
    zones: list[str]
    variables: list[WafExceptionVariableOption]
    condition_variables: list[str]


class WafRuleVersionBase(BaseModel):
    waf_rule_id: int
    version: str
    snapshot: dict[str, Any]
    created_by: str | None = None


class WafRuleVersionCreate(WafRuleVersionBase):
    pass


WafRuleVersionUpdate = _optional_update(WafRuleVersionBase)


class WafRuleVersionResponse(WafRuleVersionBase):
    id: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


VpatchMode = Literal["block", "detect"]
VpatchSeverity = Literal["critical", "high", "medium", "low"]


class VpatchStateUpdate(BaseModel):
    enabled: bool | None = None
    mode: VpatchMode | None = None
    excluded_listener_ids: list[int] | None = Field(default=None, max_length=1000)


class VpatchBulkRequest(BaseModel):
    """Apply one change to many packs, e.g. "enable all critical in detect mode".

    Packs are selected by ``pack_ids`` and/or ``severities``; with neither,
    every pack is selected.
    """

    pack_ids: list[str] | None = Field(default=None, max_length=500)
    severities: list[VpatchSeverity] | None = None
    only_new: bool = False
    # Leave those that are on as they are: one that blocks goes on blocking.
    only_off: bool = False
    enabled: bool | None = None
    mode: VpatchMode | None = None


class VpatchSeenRequest(BaseModel):
    """Mark packs as seen at their current revision (all packs when omitted)."""

    pack_ids: list[str] | None = Field(default=None, max_length=500)


__all__ = [
    "VpatchBulkRequest",
    "VpatchMode",
    "VpatchSeenRequest",
    "VpatchSeverity",
    "VpatchStateUpdate",
    "WafExceptionBase",
    "WafExceptionCreate",
    "WafExceptionMsgOption",
    "WafExceptionOptionsResponse",
    "WafExceptionPreviewRequest",
    "WafExceptionPreviewResponse",
    "WafExceptionReorder",
    "WafExceptionResponse",
    "WafExceptionRuleOption",
    "WafExceptionUpdate",
    "WafExceptionVariableOption",
    "WafRuleBase",
    "WafRuleCreate",
    "WafRuleImport",
    "WafRuleReorder",
    "WafRuleResponse",
    "WafRuleRestore",
    "WafRuleUpdate",
    "WafRuleVersionBase",
    "WafRuleVersionCreate",
    "WafRuleVersionResponse",
    "WafRuleVersionUpdate",
]
