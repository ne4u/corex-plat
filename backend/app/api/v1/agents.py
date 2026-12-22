"""Unified agent governance API.

One identity/policy model for HTTP APIs (policy agent) and MCP tools (gateway):
scopes, scope bindings, agent policies and governance settings. Team-less
(global) objects are admin-only; team objects need team membership.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from ...models.agent_governance import AgentBudget, AgentEvent, AgentScope, ApprovalRequest, ScopeBinding
from ...models.api_armor import OpenApiSpec
from ...models.mcp import AgentIdentity, AgentPolicy, McpServer
from ...models.models import Backend, User
from ...schemas.agents import (
    AgentApprovalStatus,
    AgentBudgetCreate,
    AgentBudgetResponse,
    AgentBudgetUpdate,
    AgentEventResponse,
    AgentGovernanceSettingsResponse,
    AgentGovernanceSettingsUpdate,
    AgentPolicyCreate,
    AgentPolicyResponse,
    AgentPolicyUpdate,
    AgentPolicyValidateRequest,
    AgentPolicyValidateResponse,
    AgentScopeCreate,
    AgentScopeResponse,
    AgentScopeUpdate,
    ApprovalDecision,
    ApprovalLinkDecision,
    ApprovalResponse,
    BindingImportRequest,
    BindingImportResponse,
    BindingSuggestion,
    BudgetUsage,
    IssuerKey,
    IssuerResponse,
    ScopeBindingCreate,
    ScopeBindingResponse,
    ScopeBindingUpdate,
)
from ...services import agent_scopes
from ...services.settings import get_setting, set_setting
from ..deps import (
    get_current_user,
    get_db,
    get_user_team_ids,
    oauth2_scheme,
    rate_limit,
    rate_limit_by_ip,
    require_admin,
    require_write,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/agents", tags=["agents"])


def _is_admin(user: User) -> bool:
    return bool(user.is_admin or user.role == "admin")


def _check_team(db: Session, user: User, team_id: int | None) -> None:
    if team_id is None:
        if not _is_admin(user):
            raise HTTPException(status_code=403, detail="Global (team-less) governance objects require admin")
        return
    if team_id not in get_user_team_ids(db, user):
        raise HTTPException(status_code=403, detail="Not a member of this team")


def _visible(db: Session, user: User, team_id: int | None) -> bool:
    return team_id is None or _is_admin(user) or team_id in get_user_team_ids(db, user)


def _push(db: Session) -> None:
    """Regenerate the MCP gateway bundle; the HTTP plane picks changes up on apply."""
    from ...services.mcp_config import write_config_bundle

    try:
        write_config_bundle(db)
    except Exception as exc:
        logger.error("Failed to write MCP config bundle after governance change: %s", exc)


# ==================== Settings ====================

def _flag(v: bool) -> str:
    return "true" if v else "false"


def _settings_response(db: Session) -> AgentGovernanceSettingsResponse:
    from ...services.agent_governance import (
        approval_settings,
        build_governance_section,
        governance_enabled,
        http_settings,
    )
    from ...services.agent_tokens import _load_keys

    http = http_settings(db)
    approval = approval_settings(db)
    active = next((k for k in _load_keys(db) if k.get("active")), None)
    return AgentGovernanceSettingsResponse(
        enabled=governance_enabled(db),
        http_listener_ids=http["governed_listener_ids"],
        http_backend_ids=http["governed_backend_ids"],
        anonymous=http["anonymous"],
        wba_pending_fail_closed=http["wba_pending_fail_closed"],
        revocation_fail_closed=http["revocation_fail_closed"],
        propagate_principal=http["propagate_principal"],
        approval_ttl_secs=approval["ttl_secs"],
        approval_uses=approval["uses"],
        approval_webhook_url=get_setting(db, "agent_approval_webhook_url", None) or None,
        approval_link_base_url=get_setting(db, "agent_approval_link_base_url", None) or None,
        has_webhook_secret=bool(get_setting(db, "agent_approval_webhook_secret", None)),
        version=build_governance_section(db, "http")["version"],
        issuer_kid=active["kid"] if active else None,
    )


@router.get("/settings", response_model=AgentGovernanceSettingsResponse)
def get_governance_settings(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    return _settings_response(db)


@router.put("/settings", response_model=AgentGovernanceSettingsResponse)
def update_governance_settings(
    body: AgentGovernanceSettingsUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_admin),
    _=Depends(rate_limit),
):
    import json

    data = body.model_dump(exclude_unset=True)
    for url_field in ("approval_webhook_url", "approval_link_base_url"):
        if data.get(url_field):
            parsed = urlparse(data[url_field])
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise HTTPException(status_code=422, detail=f"{url_field} must be an http(s) URL")
    mapping: dict[str, tuple[str, Any]] = {
        "enabled": ("agent_governance_enabled", _flag),
        "http_listener_ids": ("agent_governance_http_listeners", lambda v: json.dumps(sorted(set(v)))),
        "http_backend_ids": ("agent_governance_http_backends", lambda v: json.dumps(sorted(set(v)))),
        "anonymous": ("agent_governance_anonymous", str),
        "wba_pending_fail_closed": ("agent_governance_wba_pending_fail_closed", _flag),
        "revocation_fail_closed": ("agent_governance_revocation_fail_closed", _flag),
        "propagate_principal": ("agent_governance_propagate_principal", _flag),
        "approval_ttl_secs": ("agent_approval_ttl_secs", str),
        "approval_uses": ("agent_approval_uses", str),
        "approval_webhook_url": ("agent_approval_webhook_url", lambda v: v or ""),
        "approval_link_base_url": ("agent_approval_link_base_url", lambda v: v or ""),
    }
    for field, value in data.items():
        if value is None and field not in ("approval_webhook_url", "approval_link_base_url"):
            continue
        key, conv = mapping[field]
        set_setting(db, key, conv(value))
    if data.get("approval_webhook_url") and not get_setting(db, "agent_approval_webhook_secret", None):
        import secrets

        from ...services.agent_tokens import store_secret

        set_setting(db, "agent_approval_webhook_secret", store_secret(secrets.token_urlsafe(32)))
    if data.get("enabled"):
        from ...services.agent_tokens import ensure_issuer_key

        ensure_issuer_key(db)
    db.commit()
    _push(db)
    return _settings_response(db)


# ==================== Issuer & token exchange ====================


def issuer_jwks(db: Session = Depends(get_db)) -> JSONResponse:
    """Public CoreX issuer keys (also served at ``/.well-known/jwks.json``)."""
    from ...services.agent_tokens import public_jwks

    return JSONResponse(public_jwks(db), headers={"Cache-Control": "public, max-age=300"})


router.add_api_route("/jwks.json", issuer_jwks, methods=["GET"], include_in_schema=False)


@router.get("/issuer", response_model=IssuerResponse)
def get_issuer(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    from ...services.agent_tokens import AGENT_AUDIENCE, _load_keys, issuer_url

    return IssuerResponse(
        iss=issuer_url(db),
        audience=AGENT_AUDIENCE,
        jwks_url="/.well-known/jwks.json",
        keys=[
            IssuerKey(kid=k["kid"], active=bool(k.get("active")), created_at=k.get("created_at"))
            for k in _load_keys(db)
        ],
    )


@router.post("/issuer/rotate", response_model=IssuerResponse)
def rotate_issuer(db: Session = Depends(get_db), user: User = Depends(require_admin), _=Depends(rate_limit)):
    """New active signing key; the previous key stays published so tokens
    issued in the last few minutes keep verifying."""
    from ...services.agent_tokens import rotate_issuer_key

    rotate_issuer_key(db)
    db.commit()
    _push(db)
    return get_issuer(db, user)


async def _exchange_params(request: Request) -> dict[str, str]:
    ctype = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
    if ctype == "application/json":
        try:
            body = await request.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return {}
        out: dict[str, str] = {}
        for k, v in body.items():
            if isinstance(v, bool) or v is None:
                continue
            if isinstance(v, (str, int)):
                out[k] = str(v)
            elif k == "scope" and isinstance(v, list) and all(isinstance(s, str) for s in v):
                out[k] = " ".join(v)
            else:
                # Dropping a field such as scope would silently widen the grant.
                raise ValueError(f"unsupported value for {k}")
        return out
    form = await request.form()
    return {k: v for k, v in form.items() if isinstance(v, str)}


def _oauth_error(error: str, description: str, status: int = 400) -> JSONResponse:
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status,
        headers={"Cache-Control": "no-store"},
    )


@router.post("/token", dependencies=[Depends(rate_limit_by_ip)])
async def token_exchange(request: Request, db: Session = Depends(get_db)):
    """RFC 8693 token exchange. Credentials are in the body (form or JSON):
    ``subject_token`` (user session, agent PAT or CoreX delegation token),
    optional ``actor_token`` (agent PAT), ``scope`` and ``audience``."""
    from ...services.agent_governance import governance_enabled
    from ...services.agent_tokens import GRANT_TYPE, TokenExchangeError, exchange

    try:
        params = await _exchange_params(request)
    except ValueError as exc:
        return _oauth_error("invalid_request", str(exc))
    if params.get("grant_type") != GRANT_TYPE:
        return _oauth_error("unsupported_grant_type", f"grant_type must be {GRANT_TYPE}")
    if not params.get("subject_token"):
        return _oauth_error("invalid_request", "subject_token is required")
    if not governance_enabled(db):
        return _oauth_error("invalid_request", "agent governance is disabled")
    try:
        out = exchange(
            db,
            subject_token=params["subject_token"],
            actor_token=params.get("actor_token") or None,
            scope=params.get("scope") or None,
            audience=params.get("audience") or None,
            ttl_secs=int(params["expires_in"]) if params.get("expires_in", "").isdigit() else None,
        )
    except TokenExchangeError as exc:
        return _oauth_error(exc.error, exc.description, exc.status)
    db.commit()
    return JSONResponse(out, headers={"Cache-Control": "no-store"})


# ==================== Scopes ====================


def _scope_response(db: Session, s: AgentScope) -> AgentScopeResponse:
    count = db.query(ScopeBinding).filter(ScopeBinding.scope_id == s.id).count()
    return AgentScopeResponse(
        id=s.id, team_id=s.team_id, name=s.name, description=s.description, binding_count=count,
        created_at=s.created_at,
    )


def _valid_scope_name(name: str) -> str:
    if "*" in name:
        raise HTTPException(status_code=422, detail="Scope names cannot contain wildcards; grants can")
    return name


@router.get("/scopes", response_model=list[AgentScopeResponse])
def list_scopes(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = db.query(AgentScope).order_by(AgentScope.name).all()
    return [_scope_response(db, s) for s in rows if _visible(db, user, s.team_id)]


@router.post("/scopes", response_model=AgentScopeResponse)
def create_scope(
    body: AgentScopeCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    _check_team(db, user, body.team_id)
    name = _valid_scope_name(body.name)
    if db.query(AgentScope).filter(AgentScope.name == name).first():
        raise HTTPException(status_code=409, detail=f"Scope '{name}' already exists")
    obj = AgentScope(team_id=body.team_id, name=name, description=body.description)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    _push(db)
    return _scope_response(db, obj)


@router.put("/scopes/{sid}", response_model=AgentScopeResponse)
def update_scope(
    sid: int,
    body: AgentScopeUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(AgentScope, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Scope not found")
    _check_team(db, user, obj.team_id)
    data = body.model_dump(exclude_unset=True)
    if "team_id" in data:
        _check_team(db, user, data["team_id"])
    renamed: tuple[str, str] | None = None
    if data.get("name") and data["name"] != obj.name:
        from ...services.agent_tokens import scope_covers

        old_name = obj.name
        name = _valid_scope_name(data["name"])
        if db.query(AgentScope).filter(AgentScope.name == name, AgentScope.id != sid).first():
            raise HTTPException(status_code=409, detail=f"Scope '{name}' already exists")
        identities = db.query(AgentIdentity).all()
        holders = [
            i.name
            for i in identities
            if any(scope_covers(s, name) for s in (i.scopes or []))
            and not any(scope_covers(s, old_name) for s in (i.scopes or []))
        ]
        if holders:
            raise HTTPException(
                status_code=409,
                detail=f"Identities already hold '{name}' ({', '.join(sorted(holders)[:5])}); renaming would grant them this scope",
            )
        budgets = db.query(AgentBudget).filter(AgentBudget.scope.isnot(None)).all()
        escaped = [
            b.slug
            for b in budgets
            if b.scope and b.scope != old_name and scope_covers(b.scope, old_name) and not scope_covers(b.scope, name)
        ]
        if escaped:
            raise HTTPException(
                status_code=409,
                detail=f"Budgets match '{old_name}' via a prefix ({', '.join(sorted(escaped)[:5])}); update them before renaming out of that prefix",
            )
        renamed = (old_name, name)
        data["name"] = name
    for k, v in data.items():
        if k == "name" and not v:
            continue
        setattr(obj, k, v)
    if renamed:
        from ...services.agent_tokens import scope_covers

        old, new = renamed
        for ident in identities:
            grants = list(ident.scopes or [])
            if old in grants:
                ident.scopes = sorted({new if s == old else s for s in grants})
            elif any(scope_covers(s, old) for s in grants) and not any(scope_covers(s, new) for s in grants):
                ident.scopes = sorted({*grants, new})
        for budget in budgets:
            if budget.scope == old:
                budget.scope = new
    db.commit()
    db.refresh(obj)
    _push(db)
    return _scope_response(db, obj)


@router.delete("/scopes/{sid}")
def delete_scope(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(AgentScope, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Scope not found")
    _check_team(db, user, obj.team_id)
    if (
        not _is_admin(user)
        and db.query(ScopeBinding.id).filter(ScopeBinding.scope_id == sid, ScopeBinding.target_kind == "http").first()
        is not None
    ):
        raise HTTPException(status_code=403, detail="Scope has HTTP bindings; only admins can delete it")
    db.query(ScopeBinding).filter(ScopeBinding.scope_id == sid).delete(synchronize_session=False)
    db.delete(obj)
    db.commit()
    _push(db)
    return {"ok": True}


# ==================== Scope bindings ====================


def _binding_response(db: Session, b: ScopeBinding) -> ScopeBindingResponse:
    scope = db.get(AgentScope, b.scope_id)
    out = ScopeBindingResponse.model_validate(b)
    out.methods = list(b.methods or [])
    out.scope = scope.name if scope else None
    return out


def _check_binding_refs(db: Session, user: User, b: ScopeBinding) -> None:
    if b.target_kind == "http" and not _is_admin(user):
        # HTTP backends/listeners are shared across teams and default-deny
        # when unbound; only admins may open or modify HTTP scope bindings.
        raise HTTPException(status_code=403, detail="Only admins can manage HTTP scope bindings")
    scope = db.get(AgentScope, b.scope_id)
    if scope is None:
        raise HTTPException(status_code=422, detail="Unknown scope_id")
    if scope.team_id is not None and b.team_id != scope.team_id:
        raise HTTPException(status_code=422, detail="A team scope can only be bound for its own team")
    if scope.team_id is None and b.team_id is not None and not _is_admin(user):
        # Otherwise a team could extend an admin-granted global scope to
        # targets the admin never bound.
        raise HTTPException(status_code=403, detail="Only admins can bind global scopes")
    if b.backend_id is not None and db.get(Backend, b.backend_id) is None:
        raise HTTPException(status_code=422, detail="Unknown backend_id")
    if b.mcp_server_id is not None:
        server = db.get(McpServer, b.mcp_server_id)
        if server is None:
            raise HTTPException(status_code=422, detail="Unknown mcp_server_id")
        if not _visible(db, user, server.team_id):
            raise HTTPException(status_code=403, detail="Not a member of the MCP server's team")
        if b.team_id is not None and server.team_id != b.team_id:
            raise HTTPException(status_code=422, detail="MCP server belongs to a different team")
    try:
        agent_scopes.validate_binding(b)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/bindings", response_model=list[ScopeBindingResponse])
def list_bindings(
    scope_id: int | None = None,
    target_kind: str | None = Query(None, pattern="^(http|mcp)$"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    q = db.query(ScopeBinding)
    if scope_id is not None:
        q = q.filter(ScopeBinding.scope_id == scope_id)
    if target_kind:
        q = q.filter(ScopeBinding.target_kind == target_kind)
    return [_binding_response(db, b) for b in q.order_by(ScopeBinding.id).all() if _visible(db, user, b.team_id)]


@router.post("/bindings", response_model=ScopeBindingResponse)
def create_binding(
    body: ScopeBindingCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    _check_team(db, user, body.team_id)
    obj = ScopeBinding(**body.model_dump())
    _check_binding_refs(db, user, obj)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    _push(db)
    return _binding_response(db, obj)


@router.put("/bindings/{bid}", response_model=ScopeBindingResponse)
def update_binding(
    bid: int,
    body: ScopeBindingUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(ScopeBinding, bid)
    if not obj:
        raise HTTPException(status_code=404, detail="Binding not found")
    _check_team(db, user, obj.team_id)
    if obj.target_kind == "http" and not _is_admin(user):
        raise HTTPException(status_code=403, detail="Only admins can manage HTTP scope bindings")
    data = body.model_dump(exclude_unset=True)
    if "team_id" in data:
        _check_team(db, user, data["team_id"])
    for k, v in data.items():
        if v is None and k in ("scope_id", "target_kind", "methods", "requires_approval", "cost_units", "enabled"):
            continue
        setattr(obj, k, v)
    _check_binding_refs(db, user, obj)
    db.commit()
    db.refresh(obj)
    _push(db)
    return _binding_response(db, obj)


@router.delete("/bindings/{bid}")
def delete_binding(
    bid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(ScopeBinding, bid)
    if not obj:
        raise HTTPException(status_code=404, detail="Binding not found")
    _check_team(db, user, obj.team_id)
    if obj.target_kind == "http" and not _is_admin(user):
        raise HTTPException(status_code=403, detail="Only admins can manage HTTP scope bindings")
    db.delete(obj)
    db.commit()
    _push(db)
    return {"ok": True}


@router.get("/bindings/suggestions", response_model=list[BindingSuggestion])
def binding_suggestions(
    openapi_spec_id: int | None = None,
    mcp_server_id: int | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Bindings proposed from an OpenAPI spec's ``security`` or an MCP server's
    tool annotations. Nothing is written until ``POST /bindings/import``."""
    if (openapi_spec_id is None) == (mcp_server_id is None):
        raise HTTPException(status_code=422, detail="Pass exactly one of openapi_spec_id or mcp_server_id")
    if openapi_spec_id is not None:
        spec = db.get(OpenApiSpec, openapi_spec_id)
        if spec is None:
            raise HTTPException(status_code=404, detail="OpenAPI spec not found")
        try:
            return agent_scopes.openapi_suggestions(db, spec)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    server = db.get(McpServer, mcp_server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="MCP server not found")
    if not _visible(db, user, server.team_id):
        raise HTTPException(status_code=403, detail="Not a member of this team")
    return agent_scopes.mcp_suggestions(db, server)


@router.post("/bindings/import", response_model=BindingImportResponse)
def import_bindings(
    body: BindingImportRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    _check_team(db, user, body.team_id)
    for s in body.suggestions:
        if s.target_kind == "http" and not _is_admin(user):
            raise HTTPException(status_code=403, detail="Only admins can manage HTTP scope bindings")
        if s.backend_id is not None and db.get(Backend, s.backend_id) is None:
            raise HTTPException(status_code=422, detail=f"Unknown backend_id {s.backend_id}")
        if s.mcp_server_id is not None:
            server = db.get(McpServer, s.mcp_server_id)
            if server is None or not _visible(db, user, server.team_id):
                raise HTTPException(status_code=403, detail=f"MCP server {s.mcp_server_id} is not accessible")
            if body.team_id is not None and server.team_id != body.team_id:
                raise HTTPException(status_code=422, detail="MCP server belongs to a different team")
    try:
        result = agent_scopes.import_suggestions(
            db, [s.model_dump() for s in body.suggestions], body.team_id, allow_global_scopes=_is_admin(user)
        )
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _push(db)
    return result


# ==================== Agent policies ====================


def _parse_policy(expression: str, applies_to: str, action: str) -> dict:
    try:
        ast, _fields = agent_scopes.parse_policy_expression(expression, applies_to, action)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return ast


@router.get("/policies", response_model=list[AgentPolicyResponse])
def list_agent_policies(
    applies_to: str | None = Query(None, pattern="^(mcp|http|both)$"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    q = db.query(AgentPolicy)
    if applies_to:
        q = q.filter(AgentPolicy.applies_to == applies_to)
    rows = q.order_by(AgentPolicy.priority, AgentPolicy.id).all()
    return [p for p in rows if _visible(db, user, p.team_id)]


@router.post("/policies", response_model=AgentPolicyResponse)
def create_agent_policy(
    body: AgentPolicyCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    _check_team(db, user, body.team_id)
    if db.query(AgentPolicy).filter(AgentPolicy.name == body.name).first():
        raise HTTPException(status_code=409, detail=f"Policy '{body.name}' already exists")
    ast = _parse_policy(body.expression, body.applies_to, body.action)
    priority = body.priority
    if priority is None:
        top = db.query(AgentPolicy).order_by(AgentPolicy.priority.desc()).first()
        priority = (top.priority + 1) if top else 0
    obj = AgentPolicy(
        **body.model_dump(exclude={"priority"}),
        priority=priority,
        expression_ast=ast,
    )
    db.add(obj)
    db.commit()
    db.refresh(obj)
    _push(db)
    return obj


@router.put("/policies/{pid}", response_model=AgentPolicyResponse)
def update_agent_policy(
    pid: int,
    body: AgentPolicyUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(AgentPolicy, pid)
    if not obj:
        raise HTTPException(status_code=404, detail="Policy not found")
    _check_team(db, user, obj.team_id)
    data = {k: v for k, v in body.model_dump(exclude_unset=True).items() if v is not None or k == "team_id"}
    if "team_id" in data:
        _check_team(db, user, data["team_id"])
    if data.get("name") and data["name"] != obj.name:
        if db.query(AgentPolicy).filter(AgentPolicy.name == data["name"], AgentPolicy.id != pid).first():
            raise HTTPException(status_code=409, detail=f"Policy '{data['name']}' already exists")
    expression = data.get("expression", obj.expression)
    applies_to = data.get("applies_to", obj.applies_to or "mcp")
    action = data.get("action", obj.action or "allow")
    data["expression_ast"] = _parse_policy(expression, applies_to, action)
    for k, v in data.items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    _push(db)
    return obj


@router.delete("/policies/{pid}")
def delete_agent_policy(
    pid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(AgentPolicy, pid)
    if not obj:
        raise HTTPException(status_code=404, detail="Policy not found")
    _check_team(db, user, obj.team_id)
    db.delete(obj)
    db.commit()
    _push(db)
    return {"ok": True}


@router.post("/policies/validate", response_model=AgentPolicyValidateResponse)
def validate_agent_policy(body: AgentPolicyValidateRequest, user: User = Depends(get_current_user)):
    try:
        ast, fields = agent_scopes.parse_policy_expression(body.expression, body.applies_to, body.action)
    except ValueError as exc:
        return AgentPolicyValidateResponse(ok=False, error=str(exc))
    return AgentPolicyValidateResponse(ok=True, ast=ast, fields=fields)


# ==================== Approvals ====================


async def optional_user(
    request: Request,
    token: str | None = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User | None:
    """The CoreX user, or None when the caller is an agent (or anonymous)."""
    if token and token.startswith("mcp_"):
        return None
    try:
        return await get_current_user(request, token, db)
    except HTTPException:
        return None


def _agent_caller(db: Session, token: str | None) -> int | None:
    """Acting identity id for an agent PAT or CoreX delegation token."""
    from ...services.agent_tokens import (
        AGENT_AUDIENCE,
        TokenExchangeError,
        _pat_identity,
        parse_chain,
        verify_corex_token,
    )

    if not token:
        return None
    if token.startswith("mcp_"):
        ident = _pat_identity(db, token)
        return ident.id if ident is not None and ident.enabled else None
    claims = verify_corex_token(token, AGENT_AUDIENCE)
    if not claims:
        return None
    try:
        return parse_chain(claims)[-1].iid
    except TokenExchangeError:
        return None


def _load_approval(db: Session, aid: str) -> ApprovalRequest | None:
    from ...services import agent_approvals

    if not agent_approvals.valid_id(aid):
        return None
    row = db.get(ApprovalRequest, aid)
    if row is None or row.status in agent_approvals.OPEN_STATUSES:
        try:
            row, _ = agent_approvals.mirror(db, agent_approvals._client(), aid)
            db.commit()
        except Exception as exc:
            logger.debug("approval mirror failed for %s: %s", aid, exc)
            db.rollback()
            row = db.get(ApprovalRequest, aid)
    return row


@router.get("/approvals", response_model=list[ApprovalResponse])
def list_approvals(
    status: str | None = Query(None, pattern="^(pending|approved|denied|expired|consumed)$"),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    from ...services import agent_approvals

    try:
        agent_approvals.sync(db)
    except Exception as exc:
        logger.debug("approval sync before list failed: %s", exc)
        db.rollback()
    q = db.query(ApprovalRequest)
    if status:
        q = q.filter(ApprovalRequest.status == status)
    if not _is_admin(user):
        q = q.filter(ApprovalRequest.team_id.in_(get_user_team_ids(db, user)))
    rows = q.order_by(ApprovalRequest.created_at.desc()).limit(limit).all()
    return [ApprovalResponse(**agent_approvals.view(r)) for r in rows]


@router.get("/approvals/{aid}", response_model=ApprovalResponse | AgentApprovalStatus)
def get_approval(
    aid: str,
    db: Session = Depends(get_db),
    user: User | None = Depends(optional_user),
    token: str | None = Depends(oauth2_scheme),
):
    """Status for approvers (full record) and for the requesting agent, which
    polls this ``status_url`` with its own credential (status only)."""
    from ...services import agent_approvals

    if user is None:
        agent_id = _agent_caller(db, token)
        if agent_id is None:
            raise HTTPException(status_code=401, detail="Not authenticated")
        row = _load_approval(db, aid)
        if row is None or row.identity_id != agent_id:
            raise HTTPException(status_code=404, detail="Approval request not found")
        v = agent_approvals.view(row)
        return AgentApprovalStatus(id=v["id"], status=v["status"], reason=v["reason"], expires_at=v["expires_at"])
    row = _load_approval(db, aid)
    if row is None or not (_is_admin(user) or row.team_id in get_user_team_ids(db, user)):
        raise HTTPException(status_code=404, detail="Approval request not found")
    return ApprovalResponse(**agent_approvals.view(row))


def _decide(db: Session, user: User, aid: str, approve: bool, note: str | None) -> ApprovalResponse:
    from ...services import agent_approvals

    row = _load_approval(db, aid)
    if row is None or not (_is_admin(user) or row.team_id in get_user_team_ids(db, user)):
        raise HTTPException(status_code=404, detail="Approval request not found")
    try:
        row = agent_approvals.decide(db, aid, approve=approve, approver=user.username, note=note)
    except agent_approvals.ApprovalError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc
    logger.info("approval %s %s by %s", aid, "approved" if approve else "denied", user.username)
    return ApprovalResponse(**agent_approvals.view(row))


@router.post("/approvals/decide", response_model=ApprovalResponse, dependencies=[Depends(rate_limit_by_ip)])
def decide_by_link(
    body: ApprovalLinkDecision,
    db: Session = Depends(get_db),
):
    """Decision from a webhook link: a signed, single-use, short-lived token
    naming the request and the action. POST only, so link unfurlers that
    prefetch URLs cannot decide; body only, so the token never lands in
    access logs as part of a URL."""
    from ...services import agent_approvals

    try:
        aid, action, link = agent_approvals.verify_link(body.token)
        row = agent_approvals.decide(db, aid, approve=action == "approve", approver="webhook-link")
        agent_approvals.spend_link(link)
    except agent_approvals.ApprovalError as exc:
        raise HTTPException(status_code=exc.status, detail=exc.message) from exc
    logger.info("approval %s %s via webhook link", aid, action)
    return ApprovalResponse(**agent_approvals.view(row))


@router.post("/approvals/{aid}/approve", response_model=ApprovalResponse)
def approve_request(
    aid: str,
    body: ApprovalDecision | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    return _decide(db, user, aid, True, body.note if body else None)


@router.post("/approvals/{aid}/deny", response_model=ApprovalResponse)
def deny_request(
    aid: str,
    body: ApprovalDecision | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    return _decide(db, user, aid, False, body.note if body else None)


# ==================== Budgets ====================


def _budget_period_start(window: str, now: datetime | None = None) -> int:
    """UTC window start, matching ``corex_identity::budget::period_bounds``."""
    now = now or datetime.now(UTC)
    if window == "hour":
        start = now.replace(minute=0, second=0, microsecond=0)
    elif window == "month":
        start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    else:
        start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    return int(start.timestamp())


def _validate_budget(db: Session, data: dict[str, Any], budget_id: int | None = None) -> None:
    from ...models.mcp import AgentIdentity

    slug = data.get("slug")
    if slug:
        dup = db.query(AgentBudget).filter(AgentBudget.slug == slug)
        if budget_id is not None:
            dup = dup.filter(AgentBudget.id != budget_id)
        if dup.first():
            raise HTTPException(status_code=409, detail="Budget slug already in use")
    iid = data.get("identity_id")
    if iid is not None:
        ident = db.get(AgentIdentity, iid)
        if ident is None:
            raise HTTPException(status_code=422, detail="identity_id not found")
        if data.get("team_id") is not None and ident.team_id != data["team_id"]:
            raise HTTPException(status_code=422, detail="identity belongs to another team")
    if data.get("metric") == "requests" and (data.get("usage_header") or data.get("usage_path")):
        raise HTTPException(status_code=422, detail="request-count budgets do not settle from usage")


@router.get("/budgets", response_model=list[AgentBudgetResponse])
def list_budgets(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = db.query(AgentBudget).order_by(AgentBudget.id).all()
    return [b for b in rows if _visible(db, user, b.team_id)]


@router.post("/budgets", response_model=AgentBudgetResponse)
def create_budget(
    body: AgentBudgetCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    data = body.model_dump()
    _check_team(db, user, data["team_id"])
    _validate_budget(db, data)
    b = AgentBudget(**data)
    db.add(b)
    db.commit()
    db.refresh(b)
    _push(db)
    return b


@router.put("/budgets/{bid}", response_model=AgentBudgetResponse)
def update_budget(
    bid: int,
    body: AgentBudgetUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    b = db.get(AgentBudget, bid)
    if b is None:
        raise HTTPException(status_code=404, detail="Budget not found")
    _check_team(db, user, b.team_id)
    nullable = ("team_id", "identity_id", "scope", "usage_header", "usage_path")
    data = {k: v for k, v in body.model_dump(exclude_unset=True).items() if v is not None or k in nullable}
    if "team_id" in data:
        _check_team(db, user, data["team_id"])
    merged = {c: getattr(b, c) for c in ("slug", "team_id", "identity_id", "metric", "usage_header", "usage_path")}
    merged.update(data)
    _validate_budget(db, merged, budget_id=bid)
    for k, v in data.items():
        setattr(b, k, v)
    db.commit()
    db.refresh(b)
    _push(db)
    return b


@router.delete("/budgets/{bid}")
def delete_budget(
    bid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    b = db.get(AgentBudget, bid)
    if b is None:
        raise HTTPException(status_code=404, detail="Budget not found")
    _check_team(db, user, b.team_id)
    db.delete(b)
    db.commit()
    _push(db)
    return {"ok": True}


@router.get("/budgets/usage", response_model=list[BudgetUsage])
def budget_usage(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Current-window counters per budget subject, read from Valkey."""
    from ...services.agent_approvals import _client

    client = _client()
    if client is None:
        raise HTTPException(status_code=503, detail="budget store (Valkey) is unavailable")
    out: list[BudgetUsage] = []
    for b in db.query(AgentBudget).filter(AgentBudget.enabled == True).order_by(AgentBudget.id).all():  # noqa: E712
        if not _visible(db, user, b.team_id):
            continue
        start = _budget_period_start(b.window or "day")
        prefix = f"cx:gov:bud:{b.id}:"
        keys = [k for k in client.scan_iter(match=f"{prefix}*:{start}", count=200)][:500]
        values = client.mget(keys) if keys else []
        limit = int(b.limit_value or 0)
        for key, raw in zip(keys, values, strict=False):
            used = int(raw or 0)
            remaining = max(limit - used, 0)
            out.append(
                BudgetUsage(
                    budget_id=b.id,
                    slug=b.slug,
                    subject=key[len(prefix) : -(len(str(start)) + 1)],
                    used=used,
                    limit=limit,
                    remaining_pct=(remaining * 100 // limit) if limit else 0,
                    period_start=start,
                )
            )
    return out


# ---------------------------------------------------------------------------
# Unified audit trail
# ---------------------------------------------------------------------------


@router.get("/events", response_model=list[AgentEventResponse])
def list_events(
    plane: str | None = Query(None, pattern="^(http|mcp)$"),
    identity_id: int | None = None,
    team_id: int | None = None,
    decision: str | None = Query(None, max_length=64, description="Decision or category: `deny` also matches `deny:*`"),
    trace_id: str | None = Query(None, max_length=64),
    approval_id: str | None = Query(None, max_length=64),
    since: datetime | None = None,
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Governance decisions from both planes, newest first."""
    from ...services import agent_events

    q = db.query(AgentEvent)
    if not _is_admin(user):
        q = q.filter(AgentEvent.team_id.in_(get_user_team_ids(db, user)))
    if plane:
        q = q.filter(AgentEvent.plane == plane)
    if identity_id is not None:
        q = q.filter(AgentEvent.identity_id == identity_id)
    if team_id is not None:
        q = q.filter(AgentEvent.team_id == team_id)
    if decision:
        decision = decision.rstrip(":")
        q = q.filter(
            or_(AgentEvent.decision == decision, AgentEvent.decision.startswith(decision + ":", autoescape=True))
        )
    if trace_id:
        q = q.filter(AgentEvent.trace_id == trace_id)
    if approval_id:
        q = q.filter(AgentEvent.approval_id == approval_id)
    if since is not None:
        if since.tzinfo is not None:
            since = since.astimezone(UTC).replace(tzinfo=None)
        q = q.filter(AgentEvent.captured_at >= since)
    rows = q.order_by(AgentEvent.captured_at.desc(), AgentEvent.id.desc()).limit(limit).all()
    return [AgentEventResponse(**agent_events.view(r)) for r in rows]
