"""Unified agent governance API schemas (scopes, bindings, policies, settings)."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ._base import _optional_update

_SCOPE_NAME = r"^[A-Za-z0-9_.:\-/]+$"

# --- Scopes ---


class AgentScopeBase(BaseModel):
    team_id: int | None = None
    name: str = Field(min_length=1, max_length=128, pattern=_SCOPE_NAME)
    description: str | None = None


class AgentScopeCreate(AgentScopeBase):
    pass


AgentScopeUpdate = _optional_update(AgentScopeBase)


class AgentScopeResponse(AgentScopeBase):
    id: int
    binding_count: int = 0
    created_at: datetime | None = None
    model_config = ConfigDict(from_attributes=True)


# --- Scope bindings ---


class ScopeBindingBase(BaseModel):
    scope_id: int
    team_id: int | None = None
    target_kind: str = Field(pattern="^(http|mcp)$")
    backend_id: int | None = None
    methods: list[str] = Field(default_factory=list)
    path_pattern: str | None = None
    mcp_server_id: int | None = None
    tool_glob: str | None = None
    resource_glob: str | None = None
    prompt_glob: str | None = None
    requires_approval: bool = False
    cost_units: int = Field(default=0, ge=0, le=1_000_000_000)
    enabled: bool = True
    source: str = Field(default="manual", pattern="^(manual|openapi|mcp_annotations)$")
    description: str | None = None


class ScopeBindingCreate(ScopeBindingBase):
    pass


ScopeBindingUpdate = _optional_update(ScopeBindingBase)


class ScopeBindingResponse(ScopeBindingBase):
    id: int
    scope: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    model_config = ConfigDict(from_attributes=True)


class BindingSuggestion(BaseModel):
    """A binding proposed from an OpenAPI spec or MCP tool annotations."""

    source: str
    scope: str
    target_kind: str
    backend_id: int | None = None
    methods: list[str] = Field(default_factory=list)
    path_pattern: str | None = None
    mcp_server_id: int | None = None
    tool_glob: str | None = None
    requires_approval: bool = False
    cost_units: int = Field(default=0, ge=0)
    description: str | None = None
    exists: bool = False


class BindingImportRequest(BaseModel):
    team_id: int | None = None
    suggestions: list[BindingSuggestion] = Field(min_length=1, max_length=2000)


class BindingImportResponse(BaseModel):
    created: int
    skipped: int
    scopes_created: list[str]


# --- Agent policies ---


class AgentPolicyBase(BaseModel):
    team_id: int | None = None
    name: str = Field(min_length=1, max_length=200)
    enabled: bool = True
    expression: str
    action: str = Field(default="allow", pattern="^(allow|deny|require_approval|skip_dlp|skip_ratelimit)$")
    applies_to: str = Field(default="mcp", pattern="^(mcp|http|both)$")
    log: bool = True
    no_log: bool = False


class AgentPolicyCreate(AgentPolicyBase):
    priority: int | None = None


AgentPolicyUpdate = _optional_update(AgentPolicyCreate)


class AgentPolicyResponse(AgentPolicyBase):
    id: int
    priority: int
    expression_ast: dict[str, Any] | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    model_config = ConfigDict(from_attributes=True)


class AgentPolicyValidateRequest(BaseModel):
    expression: str
    applies_to: str = Field(default="mcp", pattern="^(mcp|http|both)$")
    action: str = Field(default="allow", pattern="^(allow|deny|require_approval|skip_dlp|skip_ratelimit)$")


class AgentPolicyValidateResponse(BaseModel):
    ok: bool
    ast: dict[str, Any] | None = None
    error: str | None = None
    fields: list[str] = Field(default_factory=list)


# --- Settings ---


class IssuerKey(BaseModel):
    kid: str
    active: bool
    created_at: str | None = None


class IssuerResponse(BaseModel):
    iss: str
    audience: str
    jwks_url: str
    keys: list[IssuerKey]


class AgentGovernanceSettings(BaseModel):
    enabled: bool = False
    http_listener_ids: list[int] = Field(default_factory=list)
    http_backend_ids: list[int] = Field(default_factory=list)
    anonymous: str = Field(default="deny", pattern="^(allow|deny)$")
    wba_pending_fail_closed: bool = True
    revocation_fail_closed: bool = True
    propagate_principal: bool = True
    approval_ttl_secs: int = Field(default=900, ge=30, le=7 * 86400)
    approval_uses: int = Field(default=1, ge=1, le=100)
    approval_webhook_url: str | None = None
    approval_link_base_url: str | None = None


class AgentGovernanceSettingsResponse(AgentGovernanceSettings):
    version: str | None = None
    has_webhook_secret: bool = False
    issuer_kid: str | None = None


AgentGovernanceSettingsUpdate = _optional_update(AgentGovernanceSettings)


# --- Approvals ---


class ApprovalResponse(BaseModel):
    id: str
    team_id: int | None = None
    identity_id: int | None = None
    principal_chain: str | None = None
    plane: str | None = None
    target: str | None = None
    args_preview: str | None = None
    reason: str | None = None
    status: str
    approver: str | None = None
    decision_note: str | None = None
    uses: int | None = None
    created_at: str | None = None
    decided_at: str | None = None
    expires_at: str | None = None


class AgentApprovalStatus(BaseModel):
    """What the requesting agent sees when it polls ``status_url``."""

    id: str
    status: str
    reason: str | None = None
    expires_at: str | None = None


class ApprovalDecision(BaseModel):
    note: str | None = Field(default=None, max_length=1000)


class ApprovalLinkDecision(BaseModel):
    token: str = Field(min_length=10, max_length=4096)


# --- Budgets ---


class AgentBudgetBase(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9_]{1,48}$")
    name: str = Field(min_length=1, max_length=120)
    team_id: int | None = None
    identity_id: int | None = None
    applies_to: str = Field(default="both", pattern="^(http|mcp|both)$")
    scope: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.:\-/*]+$")
    metric: str = Field(default="requests", pattern="^(requests|tokens|cost_micros)$")
    window: str = Field(default="day", pattern="^(hour|day|month)$")
    limit_value: int = Field(gt=0, le=10**15)
    per: str = Field(default="identity", pattern="^(identity|team|root)$")
    on_exceed: str = Field(default="block", pattern="^(block|require_approval|log)$")
    reserve_estimate: int = Field(default=0, ge=0, le=10**12)
    usage_header: str | None = Field(default=None, pattern=r"^[A-Za-z0-9\-]{1,64}$")
    usage_path: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_.]{1,128}$")
    fail_open: bool = False
    enabled: bool = True


class AgentBudgetCreate(AgentBudgetBase):
    pass


AgentBudgetUpdate = _optional_update(AgentBudgetBase)


class AgentBudgetResponse(AgentBudgetBase):
    id: int
    model_config = ConfigDict(from_attributes=True)


class BudgetUsage(BaseModel):
    budget_id: int
    slug: str
    subject: str
    used: int
    limit: int
    remaining_pct: int
    period_start: int


class AgentEventResponse(BaseModel):
    id: int
    captured_at: str | None = None
    plane: str | None = None
    unique_id: str | None = None
    trace_id: str | None = None
    identity_id: int | None = None
    identity_name: str | None = None
    team_id: int | None = None
    cred_kind: str | None = None
    key_id: str | None = None
    root_subject: str | None = None
    chain: list[dict[str, Any]] | None = None
    target: str | None = None
    scope: str | None = None
    decision: str | None = None
    approval_id: str | None = None
    budget: list[dict[str, Any]] | None = None
    status: int | None = None
    detail: dict[str, Any] | None = None
