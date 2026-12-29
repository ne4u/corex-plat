"""MCP Gateway CRUD router — Phase 0.

Endpoints for teams, servers (+replicas), identities, policies, DLP rules,
guardrails, and skills. All write operations require operator role + team
membership (admin bypasses). Secrets are write-only (never returned).
"""

import base64
import os
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ...core.valkey_client import _get_client as get_valkey_client
from ...models.mcp import (
    McpDlpRule,
    McpEvent,
    McpGuardrail,
    McpIdentity,
    McpPolicy,
    McpServer,
    McpServerReplica,
    McpSkill,
    McpSkillVersion,
    Team,
    UserTeam,
)
from ...models.models import User
from ...schemas.mcp import (
    AlertConfigResponse,
    AlertConfigUpdate,
    AlertHistoryItem,
    AlertTestRequest,
    ConfigStatusResponse,
    DiscoverEnvVarsRequest,
    DiscoverEnvVarsResponse,
    GatewayAlertState,
    GatewayCatalogFreshness,
    GatewayCircuitState,
    GatewayMetricsSnapshot,
    GatewayStatusResponse,
    MarketplaceInstallRequest,
    MarketplacePackageDetails,
    MarketplaceSearchResult,
    MarketplaceUninstallRequest,
    McpAuth0SyncRequest,
    McpAuth0SyncResponse,
    McpDlpRuleCreate,
    McpDlpRuleResponse,
    McpDlpRuleUpdate,
    McpEventListResponse,
    McpEventResponse,
    McpGuardrailCreate,
    McpGuardrailResponse,
    McpGuardrailUpdate,
    McpIdentityCreate,
    McpIdentityResponse,
    McpIdentityUpdate,
    McpInstallationResponse,
    McpPolicyBuilderMetadataResponse,
    McpPolicyCreate,
    McpPolicyReorder,
    McpPolicyResponse,
    McpPolicyUpdate,
    McpPolicyValidateRequest,
    McpPolicyValidateResponse,
    McpRegexValidateRequest,
    McpRegexValidateResponse,
    McpServerCreate,
    McpServerReplicaCreate,
    McpServerReplicaResponse,
    McpServerReplicaUpdate,
    McpServerResponse,
    McpServerTestRequest,
    McpServerTestResponse,
    McpServerUpdate,
    McpSkillCreate,
    McpSkillImportRequest,
    McpSkillResponse,
    McpSkillUpdate,
    McpSkillVersionCreate,
    McpSkillVersionResponse,
    OAuthAuthorizeResponse,
    OAuthConfigureRequest,
    OAuthDiscoverRequest,
    OAuthDiscoverResponse,
    OAuthStatusResponse,
    PatCreateResponse,
    ServerCatalogResponse,
    ServerHealthResponse,
    SessionInfo,
    SessionListResponse,
    TeamCreate,
    TeamResponse,
    TeamUpdate,
    UserTeamCreate,
    UserTeamResponse,
    skill_files,
)
from ...services import mcp_alerts
from ...services.agent_scopes import parse_policy_expression, updated_policy_ast
from ...services.listener_validation import validate_mcp_upstream_port
from ...services.mcp_auth0 import sync_auth0_identities
from ...services.mcp_config import write_config_bundle
from ...services.mcp_policies import (
    _refreshing_server_ids,
    build_policy_builder_metadata,
    fetch_server_catalog,
    refresh_server_catalog,
    trigger_background_catalog_refresh,
    validate_mcp_expression,
)
from ...services.mcp_regex import validate_rust_compatible_regex as _validate_rust_compatible_regex
from ...services.mcp_secrets import encrypt_secret, has_secrets_key
from ...services.mcp_url import McpEndpoint, parse_mcp_url
from ...services.mcp_valkey_keys import catalog_keys
from ...services.revocations import publish_identity, save_identity
from ..deps import get_current_user, get_db, get_user_team_ids, rate_limit, require_write

router = APIRouter(prefix="/mcp", tags=["mcp"])

_NamespaceRe = re.compile(r"^[a-z0-9_-]+$")

# Rust gateway keys are namespaced under mcp:gw:. The legacy unprefixed
# mcp:sess/mcp:rev keys are still read/deleted during the migration window, but
# revocation must always be written to the Rust namespace or token revocation
# silently fails open in production.
MCP_GW_SESSION_PREFIX = "mcp:gw:sess:"
MCP_LEGACY_SESSION_PREFIX = "mcp:sess:"
MCP_SESSION_PREFIXES = (MCP_GW_SESSION_PREFIX, MCP_LEGACY_SESSION_PREFIX)
MCP_GW_REVOCATION_PREFIX = "mcp:gw:rev:"
MCP_LEGACY_REVOCATION_PREFIX = "mcp:rev:"
MCP_REVOCATION_PREFIXES = (MCP_GW_REVOCATION_PREFIX, MCP_LEGACY_REVOCATION_PREFIX)


def _push_identities(db: Session, action: str) -> None:
    """The gateway knows identities and tokens only from its bundle, so every change is pushed at once."""
    try:
        write_config_bundle(db)
    except Exception as e:
        logger.error("Failed to write MCP config bundle after %s: %s", action, e)


def _commit_unique(db: Session, taken: str) -> None:
    """Commit, and say so if another one has the name."""
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail=taken) from None


def _encrypt_env(values: dict[str, str], stored: str | None = None) -> str | None:
    """Encrypted environment variables. Without a value, the stored one stays; what is left out goes."""
    try:
        old = _json.loads(stored) if stored else {}
    except ValueError:
        old = {}
    encrypted = {}
    for name, value in values.items():
        if value:
            if not has_secrets_key():
                raise HTTPException(status_code=500, detail="MCP_SECRETS_KEY not configured")
            encrypted[name] = encrypt_secret(value)
        elif name in old:
            encrypted[name] = old[name]
    return _json.dumps(encrypted) if encrypted else None


def _auth_header(auth_type: str, name: str | None) -> str | None:
    return name or ("Authorization" if auth_type == "bearer" else None)


def _file_bytes(file: dict) -> bytes:
    """An attached file. Versions from before the check of `content_b64` can have anything there."""
    content = str(file.get("content_b64") or "")
    try:
        return base64.b64decode(content, validate=True)
    except ValueError:
        return content.encode()


def _enable_when_ast(expression: str | None) -> dict | None:
    """The gateway refuses its whole configuration if one skill has an expression that it cannot read."""
    if not expression or not expression.strip():
        return None
    ok, ast, error = validate_mcp_expression(expression)
    if not ok:
        raise HTTPException(status_code=400, detail=f"Invalid expression: {error}")
    return ast


def _publish_revocation(db: Session, iid: int) -> bool:
    """Tell the data planes about a saved revocation. If this fails, the
    revocation sync publishes it once Valkey is back."""
    client = get_valkey_client()
    if client:
        try:
            publish_identity(db, client, iid)
            return True
        except Exception as e:
            logger.warning("Publishing the revocation of identity %s failed: %s", iid, e)
    else:
        logger.warning("Valkey is not reachable; the revocation of identity %s is published later", iid)
    return False


def _apply_governance_fields(
    db: Session, user: User, obj: McpIdentity, scopes: list[str] | None, held: list[str] | None = None
) -> None:
    from ...services.agent_governance import authorize_scope_grants, normalize_scopes, normalize_wba

    try:
        requested = normalize_scopes(scopes)
        if not (user.is_admin or user.role == "admin"):
            requested = authorize_scope_grants(db, obj.team_id, requested, list(held or []))
        obj.scopes = requested
        normalize_wba(obj)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _session_timestamp(value: Any) -> str:
    """Normalize old ISO-string and new epoch-second session timestamps."""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), UTC).isoformat()
    return str(value or "")


def _slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-")


import json as _json
import logging

logger = logging.getLogger(__name__)


def _read_server_health_from_valkey(server_id: int) -> str | None:
    """Read live health status from Valkey (written by the gateway health checker).

    Tries the Rust gateway key (mcp:gw:health:{id}) first, then the Python
    gateway key (mcp:health:{id}).  Returns the status string or None.
    """
    client = get_valkey_client()
    if not client:
        return None
    for prefix in ("mcp:gw:health:", "mcp:health:"):
        try:
            raw = client.get(f"{prefix}{server_id}")
            if raw:
                data = _json.loads(raw)
                return data.get("status")
        except Exception:
            pass
    return None


def _server_to_response(obj: McpServer) -> McpServerResponse:
    args = []
    if obj.args_json:
        try:
            args = _json.loads(obj.args_json)
        except Exception:
            pass
    # Read live health from Valkey (written by the gateway health checker).
    live_health = _read_server_health_from_valkey(obj.id)
    health_status = live_health or obj.health_status or "unknown"
    return McpServerResponse(
        id=obj.id,
        team_id=obj.team_id,
        name=obj.name,
        display_name=obj.display_name,
        description=obj.description,
        url=obj.url,
        enabled=obj.enabled,
        verify_tls=obj.verify_tls,
        auth_type=obj.auth_type,
        auth_header=obj.auth_header,
        has_secret=bool(obj.auth_secret_enc),
        timeout_ms=obj.timeout_ms,
        max_body_bytes=obj.max_body_bytes,
        namespace=obj.namespace,
        health_status=health_status,
        last_seen_at=obj.last_seen_at,
        last_error=obj.last_error,
        last_catalog_at=obj.last_catalog_at,
        transport_type=obj.transport_type or "streamable_http",
        command=obj.command,
        args=args,
        has_env_vars=bool(obj.env_vars_json),
        env_var_names=list(_json.loads(obj.env_vars_json).keys()) if obj.env_vars_json else None,
        package_manager=obj.package_manager,
        source_package_name=obj.source_package_name,
        installed_version=obj.installed_version,
        oauth_enabled=obj.oauth_enabled or False,
        oauth_auth_status=obj.oauth_auth_status or "not_configured",
        oauth_client_id=obj.oauth_client_id,
        oauth_scopes=obj.oauth_scopes,
        oauth_auth_server_metadata_url=obj.oauth_auth_server_metadata_url,
        oauth_protected_resource_metadata_url=obj.oauth_protected_resource_metadata_url,
        identity_propagation=obj.identity_propagation or "none",
        created_at=obj.created_at,
        updated_at=obj.updated_at,
    )


def _identity_to_response(obj: McpIdentity) -> McpIdentityResponse:
    return McpIdentityResponse(
        id=obj.id,
        team_id=obj.team_id,
        name=obj.name,
        description=obj.description,
        subject=obj.subject,
        kind=obj.kind,
        pat_prefix=obj.pat_prefix,
        jwt_issuer=obj.jwt_issuer,
        jwt_audience=obj.jwt_audience,
        jwt_jwks_url=obj.jwt_jwks_url,
        wba_signature_agent=obj.wba_signature_agent,
        wba_key_thumbprints=obj.wba_key_thumbprints or [],
        wba_jwks=obj.wba_jwks,
        scopes=obj.scopes or [],
        max_delegation_depth=obj.max_delegation_depth or 0,
        enabled=obj.enabled,
        expires_at=obj.expires_at,
        idp_source=obj.idp_source,
        idp_external_id=obj.idp_external_id,
        idp_user_info=obj.idp_user_info,
        created_at=obj.created_at,
        last_used_at=obj.last_used_at,
    )


def _validate_mcp_url(url: str | None, label: str = "URL") -> McpEndpoint:
    try:
        return parse_mcp_url(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"{label} is invalid: {exc}")


def _validate_replica_url(primary_url: str | None, replica_url: str) -> None:
    """Reject an invalid URL, or one whose scheme or path differs from the primary server's.

    Angie sends the whole pool over one scheme, so a mixed one would leave
    the http endpoints without traffic.
    """
    replica_scheme = _validate_mcp_url(replica_url, "Replica URL").scheme
    primary_scheme = _validate_mcp_url(primary_url, "Server URL").scheme
    if primary_scheme != replica_scheme:
        raise HTTPException(
            status_code=400,
            detail=f"Replica URL scheme '{replica_scheme}' must match primary scheme '{primary_scheme}'",
        )
    primary_path = urlparse(primary_url).path or "/"
    replica_path = urlparse(replica_url).path or "/"
    if primary_path != replica_path:
        raise HTTPException(
            status_code=400,
            detail=f"Replica URL path '{replica_path}' must match primary path '{primary_path}'",
        )


# ==================== Teams ====================


@router.get("/teams", response_model=list[TeamResponse])
def list_teams(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if not team_ids:
        return []
    return db.query(Team).filter(Team.id.in_(team_ids)).order_by(Team.name).all()


@router.post("/teams", response_model=TeamResponse)
def create_team(
    t: TeamCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    if not user.is_admin and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only admins can create teams")
    obj = Team(**t.model_dump())
    db.add(obj)
    _commit_unique(db, "A team with this name or slug already exists")
    db.refresh(obj)
    return obj


@router.put("/teams/{tid}", response_model=TeamResponse)
def update_team(
    tid: int,
    t_in: TeamUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(Team, tid)
    if not obj:
        raise HTTPException(status_code=404, detail="Team not found")
    if not user.is_admin and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only admins can edit teams")
    for k, v in t_in.model_dump(exclude_unset=True).items():
        setattr(obj, k, v)
    _commit_unique(db, "A team with this name or slug already exists")
    db.refresh(obj)
    return obj


@router.delete("/teams/{tid}")
def delete_team(
    tid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(Team, tid)
    if not obj:
        raise HTTPException(status_code=404, detail="Team not found")
    if not user.is_admin and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only admins can delete teams")
    # Everything of the team goes with it, so its tokens must stop working too.
    identities = db.query(McpIdentity).filter(McpIdentity.team_id == tid).all()
    ids = [identity.id for identity in identities]
    for identity in identities:
        save_identity(db, identity.id, identity.pat_prefix)
        db.delete(identity)
    db.delete(obj)
    db.commit()
    for iid in ids:
        _publish_revocation(db, iid)
    _push_identities(db, "team delete")
    return {"ok": True}


@router.post("/teams/{tid}/members", response_model=UserTeamResponse)
def add_team_member(
    tid: int,
    m: UserTeamCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    if not user.is_admin and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only admins can add team members")
    team = db.get(Team, tid)
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    target_user = db.query(User).filter(User.id == m.user_id).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")
    existing = db.query(UserTeam).filter(UserTeam.user_id == m.user_id, UserTeam.team_id == tid).first()
    if existing:
        raise HTTPException(status_code=409, detail="User already in team")
    obj = UserTeam(user_id=m.user_id, team_id=tid)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/teams/{tid}/members/{uid}")
def remove_team_member(
    tid: int,
    uid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    if not user.is_admin and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only admins can remove team members")
    obj = db.query(UserTeam).filter(UserTeam.user_id == uid, UserTeam.team_id == tid).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Membership not found")
    db.delete(obj)
    db.commit()
    return {"ok": True}


@router.get("/teams/{tid}/members", response_model=list[UserTeamResponse])
def list_team_members(
    tid: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List members of a team."""
    team = db.get(Team, tid)
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    team_ids = get_user_team_ids(db, user)
    if tid not in team_ids and not (user.is_admin or user.role == "admin"):
        raise HTTPException(status_code=403, detail="Not a member of this team")
    return db.query(UserTeam).filter(UserTeam.team_id == tid).all()


# ==================== Servers ====================


@router.get("/servers", response_model=list[McpServerResponse])
def list_servers(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if not team_ids:
        return []
    servers = db.query(McpServer).filter(McpServer.team_id.in_(team_ids)).order_by(McpServer.name).all()
    return [_server_to_response(s) for s in servers]


@router.post("/servers", response_model=McpServerResponse)
def create_server(
    s: McpServerCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if s.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    namespace = s.namespace or _slugify(s.name)
    if not _NamespaceRe.match(namespace):
        raise HTTPException(status_code=400, detail="Namespace must match [a-z0-9_-]+")
    if "__" in namespace:
        raise HTTPException(status_code=400, detail="Namespace cannot contain double underscore")
    existing = db.query(McpServer).filter(McpServer.namespace == namespace).first()
    if existing:
        raise HTTPException(status_code=409, detail="Namespace already in use")

    auth_secret_enc = None
    if s.auth_secret and s.auth_type != "none":
        if not has_secrets_key():
            raise HTTPException(status_code=500, detail="MCP_SECRETS_KEY not configured")
        auth_secret_enc = encrypt_secret(s.auth_secret)

    # stdio transport fields
    args_json = None
    if s.args:
        args_json = _json.dumps(s.args)

    env_vars_json = _encrypt_env(s.env_vars) if s.env_vars else None

    # OAuth client secret encryption
    oauth_client_secret_enc = None
    if s.oauth_client_secret:
        if not has_secrets_key():
            raise HTTPException(status_code=500, detail="MCP_SECRETS_KEY not configured")
        oauth_client_secret_enc = encrypt_secret(s.oauth_client_secret)

    # Validate: stdio servers need command; HTTP servers need url
    if s.transport_type == "stdio" and not s.command:
        raise HTTPException(status_code=400, detail="command is required for stdio transport")
    if s.transport_type != "stdio" and not s.url:
        raise HTTPException(status_code=400, detail="url is required for non-stdio transport")
    if s.url:
        _validate_mcp_url(s.url)

    obj = McpServer(
        team_id=s.team_id,
        name=s.name,
        display_name=s.display_name,
        description=s.description,
        url=s.url,
        enabled=s.enabled,
        verify_tls=s.verify_tls,
        auth_type=s.auth_type,
        auth_header=s.auth_header or ("Authorization" if s.auth_type == "bearer" else None),
        auth_secret_enc=auth_secret_enc,
        timeout_ms=s.timeout_ms,
        max_body_bytes=s.max_body_bytes,
        namespace=namespace,
        transport_type=s.transport_type,
        command=s.command,
        args_json=args_json,
        env_vars_json=env_vars_json,
        package_manager=s.package_manager,
        source_package_name=s.source_package_name,
        oauth_enabled=s.oauth_enabled,
        oauth_client_id=s.oauth_client_id,
        oauth_client_secret_enc=oauth_client_secret_enc,
        oauth_scopes=s.oauth_scopes,
        oauth_auth_status="not_configured" if s.oauth_enabled else None,
        oauth_auth_server_metadata_url=s.oauth_auth_server_metadata_url,
        oauth_protected_resource_metadata_url=s.oauth_protected_resource_metadata_url,
        identity_propagation=s.identity_propagation,
    )
    db.add(obj)
    _commit_unique(db, "A server with this name already exists")
    db.refresh(obj)

    # Regenerate config so the gateway sees the new server, then fetch its catalog.
    try:
        write_config_bundle(db)
    except Exception as e:
        logger.error("Failed to write MCP config bundle after create: %s", e)
    if obj.enabled:
        trigger_background_catalog_refresh([obj.id])

    return _server_to_response(obj)


@router.put("/servers/{sid}", response_model=McpServerResponse)
def update_server(
    sid: int,
    s_in: McpServerUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpServer, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")

    data = s_in.model_dump(exclude_unset=True)
    if data.get("url"):
        _validate_mcp_url(data["url"])
        if data["url"] != obj.url:
            for r in db.query(McpServerReplica).filter_by(server_id=sid, enabled=True):
                try:
                    _validate_replica_url(data["url"], r.url)
                except HTTPException as exc:
                    # A replica cannot change first, as it is checked against
                    # the current server URL.
                    raise HTTPException(
                        status_code=400,
                        detail=f"{exc.detail}. Disable or delete replica {r.id} ({r.url}) first.",
                    )
    # Handle secret update
    auth_secret = data.pop("auth_secret", None)
    if auth_secret is not None:
        if not has_secrets_key():
            raise HTTPException(status_code=500, detail="MCP_SECRETS_KEY not configured")
        obj.auth_secret_enc = encrypt_secret(auth_secret)

    # Handle OAuth client secret update
    oauth_client_secret = data.pop("oauth_client_secret", None)
    if oauth_client_secret is not None:
        if not has_secrets_key():
            raise HTTPException(status_code=500, detail="MCP_SECRETS_KEY not configured")
        obj.oauth_client_secret_enc = encrypt_secret(oauth_client_secret)

    # Handle args -> args_json
    args = data.pop("args", None)
    if args is not None:
        obj.args_json = _json.dumps(args) if args else None

    # Handle env_vars -> env_vars_json (encrypt values)
    env_vars = data.pop("env_vars", None)
    if env_vars is not None:
        obj.env_vars_json = _encrypt_env(env_vars, obj.env_vars_json)

    # Namespace change validation
    if "namespace" in data and data["namespace"] is not None:
        ns = data["namespace"]
        if not _NamespaceRe.match(ns):
            raise HTTPException(status_code=400, detail="Namespace must match [a-z0-9_-]+")
        if "__" in ns:
            raise HTTPException(status_code=400, detail="Namespace cannot contain double underscore")
        existing = db.query(McpServer).filter(McpServer.namespace == ns, McpServer.id != sid).first()
        if existing:
            raise HTTPException(status_code=409, detail="Namespace already in use")
    enabling = data.get("enabled") and not obj.enabled
    for k, v in data.items():
        setattr(obj, k, v)
    if enabling:
        _check_replica_port(db)
    _commit_unique(db, "A server with this name already exists")
    db.refresh(obj)

    # Regenerate config and refresh catalog if the server is enabled.
    try:
        write_config_bundle(db)
    except Exception as e:
        logger.error("Failed to write MCP config bundle after update: %s", e)
    if obj.enabled:
        trigger_background_catalog_refresh([obj.id])

    return _server_to_response(obj)


@router.delete("/servers/{sid}")
def delete_server(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpServer, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    db.delete(obj)
    db.commit()
    try:
        write_config_bundle(db)
    except Exception as e:
        logger.error("Failed to write MCP config bundle after delete: %s", e)
    return {"ok": True}


# ==================== Server Replicas ====================


def _check_replica_port(db: Session) -> None:
    """400 if a listener has the port Angie needs for servers with replicas."""
    db.flush()
    try:
        validate_mcp_upstream_port(db)
    except ValueError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/servers/{sid}/replicas", response_model=list[McpServerReplicaResponse])
def list_replicas(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    return db.query(McpServerReplica).filter(McpServerReplica.server_id == sid).order_by(McpServerReplica.id).all()


@router.post("/servers/{sid}/replicas", response_model=McpServerReplicaResponse)
def create_replica(
    sid: int,
    r: McpServerReplicaCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    _validate_replica_url(server.url, r.url)
    obj = McpServerReplica(
        server_id=sid,
        url=r.url,
        enabled=r.enabled,
        verify_tls=r.verify_tls,
    )
    db.add(obj)
    if r.enabled:
        _check_replica_port(db)
    db.commit()
    db.refresh(obj)
    try:
        write_config_bundle(db)
    except Exception as e:
        logger.error("Failed to write MCP config bundle after replica create: %s", e)
    if server.enabled:
        trigger_background_catalog_refresh([server.id])
    return obj


@router.put("/servers/{sid}/replicas/{rid}", response_model=McpServerReplicaResponse)
def update_replica(
    sid: int,
    rid: int,
    r_in: McpServerReplicaUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    obj = db.get(McpServerReplica, rid)
    if not obj or obj.server_id != sid:
        raise HTTPException(status_code=404, detail="Replica not found")
    data = r_in.model_dump(exclude_unset=True)
    enabling = data.get("enabled") and not obj.enabled
    if data.get("url") is not None:
        _validate_replica_url(server.url, data["url"])
    elif enabling:
        # the server URL may have changed while the replica was disabled
        _validate_replica_url(server.url, obj.url)
    for k, v in data.items():
        setattr(obj, k, v)
    if enabling:
        _check_replica_port(db)
    db.commit()
    db.refresh(obj)
    try:
        write_config_bundle(db)
    except Exception as e:
        logger.error("Failed to write MCP config bundle after replica update: %s", e)
    if server.enabled:
        trigger_background_catalog_refresh([server.id])
    return obj


@router.delete("/servers/{sid}/replicas/{rid}")
def delete_replica(
    sid: int,
    rid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    obj = db.get(McpServerReplica, rid)
    if not obj or obj.server_id != sid:
        raise HTTPException(status_code=404, detail="Replica not found")
    db.delete(obj)
    db.commit()
    try:
        write_config_bundle(db)
    except Exception as e:
        logger.error("Failed to write MCP config bundle after replica delete: %s", e)
    if server.enabled:
        trigger_background_catalog_refresh([server.id])
    return {"ok": True}


# ==================== Identities ====================


@router.get("/identities", response_model=list[McpIdentityResponse])
def list_identities(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if not team_ids:
        return []
    identities = db.query(McpIdentity).filter(McpIdentity.team_id.in_(team_ids)).order_by(McpIdentity.name).all()
    return [_identity_to_response(i) for i in identities]


@router.post("/identities", response_model=McpIdentityResponse)
def create_identity(
    i: McpIdentityCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if i.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    obj = McpIdentity(
        team_id=i.team_id,
        name=i.name,
        description=i.description,
        subject=i.subject or i.name,
        kind=i.kind,
        jwt_issuer=i.jwt_issuer,
        jwt_audience=i.jwt_audience,
        jwt_jwks_url=i.jwt_jwks_url,
        wba_signature_agent=i.wba_signature_agent,
        wba_key_thumbprints=i.wba_key_thumbprints,
        wba_jwks=i.wba_jwks,
        max_delegation_depth=i.max_delegation_depth,
        enabled=i.enabled,
        expires_at=i.expires_at,
        idp_source=i.idp_source,
        idp_external_id=i.idp_external_id,
        idp_user_info=i.idp_user_info,
    )
    _apply_governance_fields(db, user, obj, i.scopes)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    _push_identities(db, "identity create")
    return _identity_to_response(obj)


@router.put("/identities/{iid}", response_model=McpIdentityResponse)
def update_identity(
    iid: int,
    i_in: McpIdentityUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpIdentity, iid)
    if not obj:
        raise HTTPException(status_code=404, detail="Identity not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    was_enabled = obj.enabled
    held = list(obj.scopes or [])
    updates = i_in.model_dump(exclude_unset=True)
    if "team_id" in updates and updates["team_id"] is None:
        updates.pop("team_id")
    team_changed = "team_id" in updates and updates["team_id"] != obj.team_id
    if team_changed:
        if not (user.is_admin or user.role == "admin"):
            raise HTTPException(status_code=403, detail="Only admins can move an identity to another team")
        if updates["team_id"] not in team_ids:
            raise HTTPException(status_code=422, detail="Target team not found")
        held = []
    scopes = updates.pop("scopes", None)
    if "subject" in updates and not updates["subject"]:
        updates["subject"] = updates.get("name") or obj.name
    for k, v in updates.items():
        setattr(obj, k, v)
    _apply_governance_fields(db, user, obj, scopes if "scopes" in i_in.model_fields_set else held, held)
    # If identity was disabled or moved to another team, revoke existing tokens
    revoke = (was_enabled and not obj.enabled) or team_changed
    if revoke:
        save_identity(db, iid, obj.pat_prefix)
    db.commit()
    if revoke:
        _publish_revocation(db, iid)
    db.refresh(obj)
    _push_identities(db, "identity update")
    return _identity_to_response(obj)


@router.delete("/identities/{iid}")
def delete_identity(
    iid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpIdentity, iid)
    if not obj:
        raise HTTPException(status_code=404, detail="Identity not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    save_identity(db, iid, obj.pat_prefix)
    db.delete(obj)
    db.commit()
    _publish_revocation(db, iid)
    _push_identities(db, "identity delete")
    return {"ok": True}


@router.post("/identities/{iid}/tokens", response_model=PatCreateResponse)
def issue_pat(
    iid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Issue a PAT for a PAT-kind identity, revoking the previous one. Plaintext is shown once."""
    from ..deps import get_current_user as _gcu  # noqa

    obj = db.get(McpIdentity, iid)
    if not obj:
        raise HTTPException(status_code=404, detail="Identity not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    if obj.kind != "pat":
        raise HTTPException(status_code=400, detail="PAT can only be issued for pat-kind identities")
    # Generate token: mcp_<prefix>.<secret>
    prefix = secrets.token_hex(4)  # 8 chars
    secret = secrets.token_urlsafe(32)
    pat = f"mcp_{prefix}.{secret}"
    # Hash the full PAT for storage
    from ...core.security import get_password_hash

    replaced = obj.pat_prefix
    obj.pat_hash = get_password_hash(pat)
    obj.pat_prefix = f"mcp_{prefix}"
    if replaced:
        # The HTTP plane keeps accepting the token of the last Apply otherwise.
        save_identity(db, iid, replaced)
    db.commit()
    if replaced:
        _publish_revocation(db, iid)
    _push_identities(db, "token issue")
    return PatCreateResponse(identity_id=iid, pat=pat, prefix=obj.pat_prefix)


# ==================== Policies ====================


@router.get("/policies", response_model=list[McpPolicyResponse])
def list_policies(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if not team_ids:
        return []
    return db.query(McpPolicy).filter(McpPolicy.team_id.in_(team_ids)).order_by(McpPolicy.priority).all()


@router.post("/policies", response_model=McpPolicyResponse)
def create_policy(
    p: McpPolicyCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if p.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    try:
        expression_ast, _ = parse_policy_expression(p.expression, p.applies_to, p.action)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    max_priority = db.query(McpPolicy).order_by(McpPolicy.priority.desc()).first()
    priority = (max_priority.priority + 1) if max_priority else 0
    obj = McpPolicy(
        team_id=p.team_id,
        name=p.name,
        enabled=p.enabled,
        priority=priority,
        expression=p.expression,
        expression_ast=expression_ast,
        action=p.action,
        applies_to=p.applies_to,
        log=p.log,
        no_log=p.no_log,
    )
    db.add(obj)
    _commit_unique(db, "A policy with this name already exists")
    db.refresh(obj)
    return obj


@router.put("/policies/reorder")
def reorder_policies(
    payload: McpPolicyReorder,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Put policies in this order. The first that matches a call decides.

    Policies that the user cannot see, such as those of other teams, keep their
    place among all policies.
    """
    team_ids = set(get_user_team_ids(db, user))
    ids = list(dict.fromkeys(payload.ordered_ids))
    everything = db.query(McpPolicy).order_by(McpPolicy.priority, McpPolicy.id).all()
    mine = {p.id: p for p in everything if p.team_id in team_ids}
    if not set(ids) <= set(mine):
        raise HTTPException(status_code=404, detail="Policy not found")
    moved = iter([mine[pid] for pid in ids])
    chosen = set(ids)
    for priority, policy in enumerate([next(moved) if p.id in chosen else p for p in everything]):
        policy.priority = priority
    db.commit()
    return {"ok": True}


@router.put("/policies/{pid}", response_model=McpPolicyResponse)
def update_policy(
    pid: int,
    p_in: McpPolicyUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpPolicy, pid)
    if not obj:
        raise HTTPException(status_code=404, detail="Policy not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    data = {k: v for k, v in p_in.model_dump(exclude_unset=True).items() if v is not None}
    if "team_id" in data and data["team_id"] != obj.team_id and data["team_id"] not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of the target team")
    try:
        data["expression_ast"] = updated_policy_ast(obj, data)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    for k, v in data.items():
        setattr(obj, k, v)
    _commit_unique(db, "A policy with this name already exists")
    db.refresh(obj)
    return obj


@router.delete("/policies/{pid}")
def delete_policy(
    pid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpPolicy, pid)
    if not obj:
        raise HTTPException(status_code=404, detail="Policy not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    db.delete(obj)
    db.commit()
    return {"ok": True}


@router.post("/policies/validate", response_model=McpPolicyValidateResponse)
def validate_policy(
    payload: McpPolicyValidateRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Validate an MCP policy expression without creating it."""
    if not payload.expression.strip():
        return McpPolicyValidateResponse(ok=True)
    try:
        ast, _ = parse_policy_expression(payload.expression, "mcp")
    except ValueError as e:
        return McpPolicyValidateResponse(ok=False, error=str(e))
    return McpPolicyValidateResponse(ok=True, ast=ast)


def _custom_regex_error(pattern: str | None, flags: str) -> str | None:
    """Validation error for a custom pattern using the gateway's flags."""
    error, _ = _validate_rust_compatible_regex(pattern or "", flags)
    return error


@router.post("/validate-regex", response_model=McpRegexValidateResponse)
def validate_regex(
    payload: McpRegexValidateRequest,
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Validate a custom regex pattern for DLP/guardrail rules.

    Rejects invalid syntax and patterns using features Rust's `regex` crate
    does not support (so rules behave identically in the Rust gateway). Rust's
    regex engine is linear-time, so no ReDoS pattern heuristic is applied.
    """
    error, rust_compatible = _validate_rust_compatible_regex(payload.pattern, payload.flags)
    if error:
        return McpRegexValidateResponse(
            ok=False,
            error=error,
            rust_compatible=rust_compatible,
        )
    return McpRegexValidateResponse(ok=True)


@router.get("/policies/builder-metadata", response_model=McpPolicyBuilderMetadataResponse)
def get_policy_builder_metadata(
    team_id: int | None = None,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Return what conditions can be about (servers, tools, etc.), of one team or of all teams of the user."""
    team_ids = [tid for tid in get_user_team_ids(db, user) or [] if team_id is None or tid == team_id]
    data = build_policy_builder_metadata(db, team_ids)
    if data.get("stale_servers"):
        stale_ids = [s["id"] for s in data["stale_servers"]]
        triggered = trigger_background_catalog_refresh(stale_ids)
        # Keep the spinner going if any stale server is still being refreshed.
        in_flight = any(sid in _refreshing_server_ids for sid in stale_ids)
        data["refreshing"] = bool(triggered) or in_flight
    return data


@router.post("/servers/{sid}/catalog/refresh", response_model=ServerCatalogResponse)
def refresh_server_catalog_endpoint(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Fetch a fresh catalog from an upstream MCP server and update the cache."""
    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    if not server.enabled:
        raise HTTPException(status_code=400, detail="Server is disabled")

    catalog = refresh_server_catalog(server, db)
    if not catalog:
        raise HTTPException(status_code=502, detail=server.last_error or "Failed to refresh server catalog")

    return ServerCatalogResponse(
        server_id=server.id,
        tools=catalog.get("tools", []),
        resources=catalog.get("resources", []),
        prompts=catalog.get("prompts", []),
        last_refresh=server.last_catalog_at.isoformat() if server.last_catalog_at else None,
    )


@router.post("/servers/test", response_model=McpServerTestResponse)
def test_mcp_server_draft(
    s: McpServerTestRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Connect to a server as it is in the form, without saving anything."""
    team_ids = get_user_team_ids(db, user)
    if s.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    if s.transport_type == "stdio" or not s.url:
        raise HTTPException(status_code=400, detail="Only servers with a URL can be tested before they are saved")
    _validate_mcp_url(s.url)
    auth_header = _auth_header(s.auth_type, s.auth_header)
    secret = None
    if s.auth_secret:
        if not has_secrets_key():
            raise HTTPException(status_code=500, detail="MCP_SECRETS_KEY not configured")
        secret = encrypt_secret(s.auth_secret)
    elif s.server_id and s.auth_type != "none":
        saved = db.get(McpServer, s.server_id)
        if not saved or saved.team_id not in team_ids:
            raise HTTPException(status_code=404, detail="Server not found")
        # Nobody can read a saved secret, so it must not go anywhere else either.
        where = (saved.url, saved.auth_type, _auth_header(saved.auth_type, saved.auth_header))
        if saved.auth_secret_enc and where != (s.url, s.auth_type, auth_header):
            return McpServerTestResponse(
                ok=False,
                error="The saved secret is only sent the way it was saved. Enter it again to test this address.",
            )
        secret = saved.auth_secret_enc
    draft = McpServer(
        id=0,
        team_id=s.team_id,
        name=s.name,
        namespace="draft",
        url=s.url,
        enabled=True,
        verify_tls=s.verify_tls,
        auth_type=s.auth_type,
        auth_header=auth_header,
        auth_secret_enc=secret,
        timeout_ms=min(s.timeout_ms, 30000),
        max_body_bytes=s.max_body_bytes,
        transport_type="streamable_http",
    )
    catalog, error = fetch_server_catalog(draft, db)
    if not catalog:
        return McpServerTestResponse(ok=False, error=error)
    return McpServerTestResponse(
        ok=True,
        tools=catalog.get("tools", []),
        resources=catalog.get("resources", []),
        prompts=catalog.get("prompts", []),
    )


@router.post("/servers/{sid}/test", response_model=McpServerTestResponse)
def test_mcp_server(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Test that an MCP server is reachable and can return a catalog."""
    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    if not server.enabled:
        raise HTTPException(status_code=400, detail="Server is disabled")

    catalog = refresh_server_catalog(server, db)
    if not catalog:
        return McpServerTestResponse(ok=False, error=server.last_error or "Failed to fetch server catalog")

    return McpServerTestResponse(
        ok=True,
        tools=catalog.get("tools", []),
        resources=catalog.get("resources", []),
        prompts=catalog.get("prompts", []),
    )


# ==================== DLP Rules ====================


@router.get("/dlp-rules", response_model=list[McpDlpRuleResponse])
def list_dlp_rules(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if not team_ids:
        return []
    return db.query(McpDlpRule).filter(McpDlpRule.team_id.in_(team_ids)).order_by(McpDlpRule.priority).all()


@router.post("/dlp-rules", response_model=McpDlpRuleResponse)
def create_dlp_rule(
    r: McpDlpRuleCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if r.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    if r.detector == "custom":
        error = _custom_regex_error(r.find_regex, "i")
        if error:
            detail = "find_regex required when detector=custom" if not r.find_regex else error
            raise HTTPException(status_code=400, detail=detail)
    max_priority = db.query(McpDlpRule).order_by(McpDlpRule.priority.desc()).first()
    priority = (max_priority.priority + 1) if max_priority else 0
    obj = McpDlpRule(
        team_id=r.team_id,
        name=r.name,
        enabled=r.enabled,
        priority=priority,
        direction=r.direction,
        detector=r.detector,
        find_regex=r.find_regex,
        action=r.action,
        token_prefix=r.token_prefix,
        token_ttl=r.token_ttl,
        apply_to=r.apply_to,
    )
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


@router.put("/dlp-rules/{rid}", response_model=McpDlpRuleResponse)
def update_dlp_rule(
    rid: int,
    r_in: McpDlpRuleUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpDlpRule, rid)
    if not obj:
        raise HTTPException(status_code=404, detail="DLP rule not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    updates = r_in.model_dump(exclude_unset=True)
    detector = updates.get("detector", obj.detector)
    find_regex = updates.get("find_regex", obj.find_regex)
    if detector == "custom":
        error = _custom_regex_error(find_regex, "i")
        if error:
            detail = "find_regex required when detector=custom" if not find_regex else error
            raise HTTPException(status_code=400, detail=detail)
    for k, v in updates.items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/dlp-rules/{rid}")
def delete_dlp_rule(
    rid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpDlpRule, rid)
    if not obj:
        raise HTTPException(status_code=404, detail="DLP rule not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    db.delete(obj)
    db.commit()
    return {"ok": True}


# ==================== Guardrails ====================


@router.get("/guardrails", response_model=list[McpGuardrailResponse])
def list_guardrails(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if not team_ids:
        return []
    return db.query(McpGuardrail).filter(McpGuardrail.team_id.in_(team_ids)).order_by(McpGuardrail.priority).all()


@router.post("/guardrails", response_model=McpGuardrailResponse)
def create_guardrail(
    g: McpGuardrailCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if g.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    if g.pack == "custom":
        error = _custom_regex_error(g.find_regex, "im")
        if error:
            detail = "find_regex required when pack=custom" if not g.find_regex else error
            raise HTTPException(status_code=400, detail=detail)
    max_priority = db.query(McpGuardrail).order_by(McpGuardrail.priority.desc()).first()
    priority = (max_priority.priority + 1) if max_priority else 0
    obj = McpGuardrail(
        team_id=g.team_id,
        name=g.name,
        enabled=g.enabled,
        priority=priority,
        direction=g.direction,
        pack=g.pack,
        find_regex=g.find_regex,
        action=g.action,
    )
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


@router.put("/guardrails/{gid}", response_model=McpGuardrailResponse)
def update_guardrail(
    gid: int,
    g_in: McpGuardrailUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpGuardrail, gid)
    if not obj:
        raise HTTPException(status_code=404, detail="Guardrail not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    updates = g_in.model_dump(exclude_unset=True)
    pack = updates.get("pack", obj.pack)
    find_regex = updates.get("find_regex", obj.find_regex)
    if pack == "custom":
        error = _custom_regex_error(find_regex, "im")
        if error:
            detail = "find_regex required when pack=custom" if not find_regex else error
            raise HTTPException(status_code=400, detail=detail)
    for k, v in updates.items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/guardrails/{gid}")
def delete_guardrail(
    gid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpGuardrail, gid)
    if not obj:
        raise HTTPException(status_code=404, detail="Guardrail not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    db.delete(obj)
    db.commit()
    return {"ok": True}


# ==================== Skills ====================


@router.get("/skills", response_model=list[McpSkillResponse])
def list_skills(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if not team_ids:
        return []
    return db.query(McpSkill).filter(McpSkill.team_id.in_(team_ids)).order_by(McpSkill.name).all()


@router.post("/skills", response_model=McpSkillResponse)
def create_skill(
    s: McpSkillCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    team_ids = get_user_team_ids(db, user)
    if s.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    obj = McpSkill(
        team_id=s.team_id,
        name=s.name,
        description=s.description,
        enabled=s.enabled,
        enable_when=s.enable_when or None,
        enable_when_ast=_enable_when_ast(s.enable_when),
        tags=s.tags,
    )
    db.add(obj)
    _commit_unique(db, "A skill with this name already exists")
    db.refresh(obj)
    return obj


@router.put("/skills/{sid}", response_model=McpSkillResponse)
def update_skill(
    sid: int,
    s_in: McpSkillUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpSkill, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Skill not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    data = s_in.model_dump(exclude_unset=True)
    if "enable_when" in data:
        data["enable_when"] = data["enable_when"] or None
        data["enable_when_ast"] = _enable_when_ast(data["enable_when"])
    if data.get("team_id") not in (None, obj.team_id, *team_ids):
        raise HTTPException(status_code=403, detail="Not a member of the target team")
    for k, v in data.items():
        setattr(obj, k, v)
    _commit_unique(db, "A skill with this name already exists")
    db.refresh(obj)
    return obj


@router.delete("/skills/{sid}")
def delete_skill(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(McpSkill, sid)
    if not obj:
        raise HTTPException(status_code=404, detail="Skill not found")
    team_ids = get_user_team_ids(db, user)
    if obj.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    db.delete(obj)
    db.commit()
    return {"ok": True}


@router.get("/skills/{sid}/versions", response_model=list[McpSkillVersionResponse])
def list_skill_versions(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    skill = db.get(McpSkill, sid)
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")
    team_ids = get_user_team_ids(db, user)
    if skill.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    return (
        db.query(McpSkillVersion).filter(McpSkillVersion.skill_id == sid).order_by(McpSkillVersion.version.desc()).all()
    )


@router.post("/skills/{sid}/versions", response_model=McpSkillVersionResponse)
def create_skill_version(
    sid: int,
    v: McpSkillVersionCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    skill = db.get(McpSkill, sid)
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")
    team_ids = get_user_team_ids(db, user)
    if skill.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    last = (
        db.query(McpSkillVersion)
        .filter(McpSkillVersion.skill_id == sid)
        .order_by(McpSkillVersion.version.desc())
        .first()
    )
    version = (last.version + 1) if last else 1
    obj = McpSkillVersion(
        skill_id=sid,
        version=version,
        frontmatter=v.frontmatter,
        body=v.body,
        files=[f.model_dump() for f in v.files] if v.files else None,
        created_by=user.username,
    )
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


@router.post("/skills/{sid}/publish", response_model=McpSkillResponse)
def publish_skill(
    sid: int,
    version: int | None = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    skill = db.get(McpSkill, sid)
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")
    team_ids = get_user_team_ids(db, user)
    if skill.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    versions = db.query(McpSkillVersion).filter(McpSkillVersion.skill_id == sid)
    if version is not None:
        versions = versions.filter(McpSkillVersion.version == version)
    chosen = versions.order_by(McpSkillVersion.version.desc()).first()
    if not chosen:
        if version is not None:
            raise HTTPException(status_code=404, detail="Version not found")
        raise HTTPException(status_code=400, detail="No versions to publish")
    skill.published_version_id = chosen.id
    db.commit()
    db.refresh(skill)
    return skill


@router.post("/skills/{sid}/rollback", response_model=McpSkillResponse)
def rollback_skill(
    sid: int,
    version: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    skill = db.get(McpSkill, sid)
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")
    team_ids = get_user_team_ids(db, user)
    if skill.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    target = (
        db.query(McpSkillVersion).filter(McpSkillVersion.skill_id == sid, McpSkillVersion.version == version).first()
    )
    if not target:
        raise HTTPException(status_code=404, detail="Version not found")
    skill.published_version_id = target.id
    db.commit()
    db.refresh(skill)
    return skill


# ==================== Metrics ====================


@router.get("/metrics")
def get_mcp_metrics(
    from_: datetime | None = Query(None, alias="from"),
    to: datetime | None = Query(None),
    step: int | None = Query(None, ge=1, le=86400),
    breakdown: str = Query("action"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get time-series MCP gateway event metrics with breakdown."""
    from ...services.mcp_metrics import get_mcp_metrics as _get_metrics

    end = to or datetime.now(UTC)
    start = from_ or (end - timedelta(minutes=5))
    # The same events as in the list, see `_visible_events`.
    team_ids = None if user.is_admin or user.role == "admin" else get_user_team_ids(db, user)
    return _get_metrics(db, start, end, step, breakdown, team_ids)


# ==================== Marketplace ====================


@router.get("/marketplace/search", response_model=list[MarketplaceSearchResult])
async def marketplace_search(
    q: str = Query(..., min_length=1),
    manager: str = Query("npm", pattern="^(npm|pypi|all)$"),
    limit: int = Query(20, ge=1, le=50),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Search npm/PyPI for MCP server packages."""
    from ...services.mcp_marketplace import search_marketplace

    results = await search_marketplace(q, manager, limit)
    return results


@router.get("/marketplace/packages", response_model=MarketplacePackageDetails)
async def marketplace_package_details(
    manager: str = Query(..., pattern="^(npm|pypi|all)$"),
    name: str = Query(...),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get detailed package information including README and discovered env vars."""
    from ...services.mcp_marketplace import get_package_details

    details = await get_package_details(manager, name)
    if not details:
        raise HTTPException(status_code=404, detail="Package not found")
    return details


@router.post("/marketplace/install", response_model=McpServerResponse)
async def marketplace_install(
    req: MarketplaceInstallRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Install a package as a new stdio MCP server."""
    from ...services.mcp_marketplace import install_package

    team_ids = get_user_team_ids(db, user)
    if req.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    try:
        server = await install_package(
            db=db,
            manager=req.package_manager,
            package_name=req.package_name,
            team_id=req.team_id,
            name=req.name,
            namespace=req.namespace,
            display_name=req.display_name,
            env_vars=req.env_vars,
            custom_args=req.custom_args,
            version=req.version,
            user_id=user.id,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Install failed: {e}")
    return _server_to_response(server)


@router.post("/marketplace/uninstall")
async def marketplace_uninstall(
    req: MarketplaceUninstallRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Uninstall an MCP server package."""
    from ...services.mcp_marketplace import uninstall_package

    server = db.get(McpServer, req.server_id)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    ok = uninstall_package(db, req.server_id)
    if not ok:
        raise HTTPException(status_code=400, detail="Cannot uninstall: server is not a marketplace package")
    return {"ok": True}


@router.post("/marketplace/discover-env-vars", response_model=DiscoverEnvVarsResponse)
async def marketplace_discover_env_vars(
    req: DiscoverEnvVarsRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Discover required environment variables for a package."""
    from ...services.mcp_marketplace import discover_env_vars

    env_vars = await discover_env_vars(req.package_manager, req.package_name)
    return DiscoverEnvVarsResponse(env_vars=env_vars)


@router.get("/installations/{sid}", response_model=list[McpInstallationResponse])
def list_installations(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get installation history for a server."""
    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    from ...services.mcp_marketplace import get_server_installations

    return get_server_installations(db, sid)


# ==================== Upstream OAuth ====================


@router.post("/servers/{sid}/oauth/discover", response_model=OAuthDiscoverResponse)
async def oauth_discover(
    sid: int,
    req: OAuthDiscoverRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Discover OAuth endpoints for an upstream MCP server."""
    import httpx

    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")

    # Try Protected Resource Metadata (RFC 9728)
    base_url = req.url.rstrip("/")
    result: dict = {}
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            # Try .well-known/oauth-protected-resource
            resp = await client.get(f"{base_url}/.well-known/oauth-protected-resource")
            if resp.status_code == 200:
                data = resp.json()
                result["authorization_servers"] = data.get("authorization_servers", [])

                # If authorization_servers found, fetch AS metadata from first one
                auth_servers = data.get("authorization_servers", [])
                if auth_servers:
                    for as_url in auth_servers:
                        as_base = as_url.rstrip("/")
                        as_resp = await client.get(f"{as_base}/.well-known/oauth-authorization-server")
                        if as_resp.status_code == 200:
                            as_data = as_resp.json()
                            result["authorization_endpoint"] = as_data.get("authorization_endpoint")
                            result["token_endpoint"] = as_data.get("token_endpoint")
                            result["registration_endpoint"] = as_data.get("registration_endpoint")
                            result["scopes_supported"] = as_data.get("scopes_supported")
                            result["grant_types_supported"] = as_data.get("grant_types_supported")
                            break

            # Fallback: try .well-known/oauth-authorization-server directly
            if not result.get("authorization_endpoint"):
                resp = await client.get(f"{base_url}/.well-known/oauth-authorization-server")
                if resp.status_code == 200:
                    data = resp.json()
                    result["authorization_endpoint"] = data.get("authorization_endpoint")
                    result["token_endpoint"] = data.get("token_endpoint")
                    result["registration_endpoint"] = data.get("registration_endpoint")
                    result["scopes_supported"] = data.get("scopes_supported")
                    result["grant_types_supported"] = data.get("grant_types_supported")
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"OAuth discovery failed: {e}")

    return OAuthDiscoverResponse(**result)


@router.post("/servers/{sid}/oauth/configure", response_model=OAuthStatusResponse)
def oauth_configure(
    sid: int,
    req: OAuthConfigureRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Configure OAuth credentials for an upstream MCP server."""
    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")

    server.oauth_enabled = True
    server.oauth_client_id = req.client_id
    if req.client_secret:
        if not has_secrets_key():
            raise HTTPException(status_code=500, detail="MCP_SECRETS_KEY not configured")
        server.oauth_client_secret_enc = encrypt_secret(req.client_secret)
    server.oauth_scopes = req.scopes
    server.oauth_auth_status = "pending"
    if req.auth_server_metadata_url:
        server.oauth_auth_server_metadata_url = req.auth_server_metadata_url
    if req.protected_resource_metadata_url:
        server.oauth_protected_resource_metadata_url = req.protected_resource_metadata_url
    db.commit()
    db.refresh(server)

    # Regenerate config bundle
    from ...services.mcp_config import write_config_bundle

    try:
        write_config_bundle(db)
    except Exception:
        pass

    return OAuthStatusResponse(
        enabled=True,
        auth_status="pending",
        client_id=server.oauth_client_id,
        scopes=server.oauth_scopes,
    )


@router.get("/servers/{sid}/oauth/status", response_model=OAuthStatusResponse)
def oauth_status(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get OAuth status for an upstream MCP server."""
    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")

    # Build authorization URL if pending
    auth_url = None
    if server.oauth_auth_status == "pending" and server.oauth_auth_server_metadata_url:
        import httpx as _httpx

        try:
            resp = _httpx.get(server.oauth_auth_server_metadata_url, timeout=10.0, follow_redirects=True)
            if resp.status_code == 200:
                data = resp.json()
                auth_ep = data.get("authorization_endpoint", "")
                if auth_ep:
                    from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

                    params = {
                        "response_type": "code",
                        "client_id": server.oauth_client_id or "",
                        "redirect_uri": f"/api/v1/mcp/servers/{sid}/oauth/callback",
                    }
                    if server.oauth_scopes:
                        params["scope"] = server.oauth_scopes
                    parsed = urlparse(auth_ep)
                    existing_params = parse_qs(parsed.query)
                    for k, v in existing_params.items():
                        if k not in params:
                            params[k] = v[0]
                    auth_url = urlunparse(parsed._replace(query=urlencode(params)))
        except Exception:
            pass

    return OAuthStatusResponse(
        enabled=server.oauth_enabled or False,
        auth_status=server.oauth_auth_status,
        client_id=server.oauth_client_id,
        scopes=server.oauth_scopes,
        token_expires_at=server.oauth_token_expires_at,
        authorization_url=auth_url,
    )


@router.post("/servers/{sid}/oauth/authorize", response_model=OAuthAuthorizeResponse)
def oauth_authorize(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Get the authorization URL to redirect the user to."""
    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    if not server.oauth_enabled or not server.oauth_client_id:
        raise HTTPException(status_code=400, detail="OAuth not configured")

    # Get status which builds the auth URL
    status = oauth_status(sid, db, user)
    if not status.authorization_url:
        raise HTTPException(
            status_code=400, detail="Could not build authorization URL. Ensure auth_server_metadata_url is set."
        )
    return OAuthAuthorizeResponse(authorization_url=status.authorization_url)


@router.get("/servers/{sid}/oauth/callback")
async def oauth_callback(
    sid: int,
    code: str = Query(...),
    state: str | None = Query(None),
    db: Session = Depends(get_db),
    _=Depends(rate_limit),
):
    """OAuth callback — exchanges authorization code for access token."""
    import httpx

    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")

    if not server.oauth_auth_server_metadata_url:
        raise HTTPException(status_code=400, detail="OAuth not configured")

    # Fetch token endpoint from AS metadata
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            resp = await client.get(server.oauth_auth_server_metadata_url)
            if resp.status_code != 200:
                raise HTTPException(status_code=502, detail="Failed to fetch AS metadata")
            as_data = resp.json()
            token_endpoint = as_data.get("token_endpoint")
            if not token_endpoint:
                raise HTTPException(status_code=400, detail="No token_endpoint in AS metadata")

            # Decrypt client secret
            from ...services.mcp_secrets import decrypt_secret

            client_secret = None
            if server.oauth_client_secret_enc:
                client_secret = decrypt_secret(server.oauth_client_secret_enc)

            # Exchange code for token
            token_resp = await client.post(
                token_endpoint,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "client_id": server.oauth_client_id or "",
                    "client_secret": client_secret or "",
                    "redirect_uri": f"/api/v1/mcp/servers/{sid}/oauth/callback",
                },
            )
            if token_resp.status_code != 200:
                server.oauth_auth_status = "error"
                db.commit()
                raise HTTPException(status_code=502, detail=f"Token exchange failed: {token_resp.text}")

            token_data = token_resp.json()
            access_token = token_data.get("access_token")
            refresh_token = token_data.get("refresh_token")
            expires_in = token_data.get("expires_in")

            # Encrypt and store tokens
            if access_token:
                server.oauth_token_enc = encrypt_secret(access_token)
            if refresh_token:
                server.oauth_refresh_token_enc = encrypt_secret(refresh_token)
            if expires_in:
                from datetime import timedelta

                server.oauth_token_expires_at = datetime.now(UTC) + timedelta(seconds=int(expires_in))
            server.oauth_auth_status = "authorized"
            db.commit()

            # Regenerate config bundle
            from ...services.mcp_config import write_config_bundle

            try:
                write_config_bundle(db)
            except Exception:
                pass

            return {"ok": True, "status": "authorized"}
    except HTTPException:
        raise
    except Exception as e:
        server.oauth_auth_status = "error"
        db.commit()
        raise HTTPException(status_code=500, detail=f"OAuth callback failed: {e}")


@router.post("/servers/{sid}/oauth/disable")
def oauth_disable(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Disable OAuth for an upstream MCP server."""
    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")

    server.oauth_enabled = False
    server.oauth_auth_status = "not_configured"
    server.oauth_token_enc = None
    server.oauth_refresh_token_enc = None
    server.oauth_token_expires_at = None
    db.commit()

    from ...services.mcp_config import write_config_bundle

    try:
        write_config_bundle(db)
    except Exception:
        pass

    return {"ok": True}


# ==================== Skill Import ====================


@router.post("/skills/import", response_model=McpSkillResponse)
def import_skill_from_url(
    req: McpSkillImportRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Import a skill from a URL.

    Fetches a SKILL.md file (or a ZIP archive containing one) from a URL,
    parses the YAML frontmatter and markdown body, creates a new skill
    with an initial version, and optionally auto-publishes it.

    Supported URL formats:
    - Raw SKILL.md URL (e.g. https://raw.githubusercontent.com/owner/repo/main/skills/foo/SKILL.md)
    - GitHub shorthand: owner/repo, owner/repo/skills/my-skill, or full github.com URL
    - URL to a .zip archive containing SKILL.md
    """
    import io
    import zipfile

    import httpx

    team_ids = get_user_team_ids(db, user)
    if req.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")

    url = req.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL is required")

    # Resolve GitHub shorthand to a raw SKILL.md URL
    raw_url = _resolve_skill_url(url)
    if not raw_url:
        raise HTTPException(
            status_code=400,
            detail="Could not resolve URL. Provide a direct SKILL.md URL, "
            "GitHub owner/repo shorthand, or a ZIP archive URL.",
        )

    # Fetch the content
    try:
        resp = httpx.get(raw_url, follow_redirects=True, timeout=30.0)
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Failed to fetch URL: {exc}")

    content_bytes = resp.content
    content_type = resp.headers.get("content-type", "")

    # Determine if we got a ZIP or a raw markdown file
    frontmatter: dict[str, Any] = {}
    body: str = ""
    files: list[dict[str, Any]] | None = None

    if content_bytes[:4] == b"PK\x03\x04" or "zip" in content_type:
        # ZIP archive — find SKILL.md inside
        try:
            zf = zipfile.ZipFile(io.BytesIO(content_bytes))
        except zipfile.BadZipFile:
            raise HTTPException(status_code=400, detail="Downloaded file is not a valid ZIP archive")

        skill_md_name = None
        for name in zf.namelist():
            if name.endswith("SKILL.md") and not name.startswith("__MACOSX"):
                skill_md_name = name
                break
        if not skill_md_name:
            raise HTTPException(status_code=400, detail="No SKILL.md found in the ZIP archive")

        skill_content = zf.read(skill_md_name).decode("utf-8", errors="replace")
        frontmatter, body = _parse_skill_md(skill_content)

        # Collect other files (skip manifest.json and SKILL.md itself)
        attached: dict[str, str] = {}
        for name in zf.namelist():
            if name == skill_md_name or name.endswith("/") or name.startswith("__MACOSX"):
                continue
            if name.endswith("manifest.json"):
                continue
            try:
                attached[name] = zf.read(name).decode("utf-8", errors="replace")
            except Exception:
                pass
        if attached:
            files = skill_files(attached)
    else:
        # Raw markdown file
        skill_content = content_bytes.decode("utf-8", errors="replace")
        frontmatter, body = _parse_skill_md(skill_content)

    if not body.strip():
        raise HTTPException(status_code=400, detail="SKILL.md has no body content")

    # Determine skill name
    skill_name = req.name or frontmatter.get("name") or _derive_name_from_url(raw_url)
    # Sanitize: lowercase, replace non-alphanumeric with hyphens
    skill_name = re.sub(r"[^a-z0-9-]", "-", skill_name.lower()).strip("-")
    skill_name = re.sub(r"-+", "-", skill_name)
    if not skill_name or not re.match(r"^[a-z0-9-]+$", skill_name):
        raise HTTPException(
            status_code=400, detail=f"Invalid skill name derived: '{skill_name}'. Provide a name explicitly."
        )

    # Check for duplicate name
    existing = db.query(McpSkill).filter(McpSkill.name == skill_name).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"A skill named '{skill_name}' already exists")

    # Use frontmatter description if no explicit description
    description = req.description or frontmatter.get("description")

    # Create the skill
    skill = McpSkill(
        team_id=req.team_id,
        name=skill_name,
        description=description,
        enabled=True,
        tags=req.tags or (frontmatter.get("tags") if isinstance(frontmatter.get("tags"), list) else None),
    )
    db.add(skill)
    db.commit()
    db.refresh(skill)

    # Create version 1
    version = McpSkillVersion(
        skill_id=skill.id,
        version=1,
        frontmatter=frontmatter if frontmatter else None,
        body=body,
        files=files,
        created_by=user.username,
    )
    db.add(version)
    db.commit()
    db.refresh(version)

    # Auto-publish if requested
    if req.auto_publish:
        skill.published_version_id = version.id
        db.commit()
        db.refresh(skill)

    return skill


def _resolve_skill_url(url: str) -> str | None:
    """Resolve various URL formats to a fetchable URL.

    Returns a URL that can be fetched with httpx.get(), or None if the URL
    cannot be resolved.
    """
    # Already a direct URL to a raw file or ZIP
    if url.startswith("http://") or url.startswith("https://"):
        # Raw GitHub URL — convert blob to raw
        if "github.com" in url and "/blob/" in url:
            return url.replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/")
        return url

    # GitHub shorthand: owner/repo or owner/repo/path
    if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", url):
        parts = url.split("/")
        owner = parts[0]
        repo = parts[1]
        # If it's owner/repo with no path, try common skill locations
        if len(parts) == 2:
            # Try skills/<repo-name>/SKILL.md, then SKILL.md at root, then skills/SKILL.md
            candidates = [
                f"https://raw.githubusercontent.com/{owner}/{repo}/main/SKILL.md",
                f"https://raw.githubusercontent.com/{owner}/{repo}/main/skills/SKILL.md",
                f"https://raw.githubusercontent.com/{owner}/{repo}/master/SKILL.md",
                f"https://raw.githubusercontent.com/{owner}/{repo}/main/skills/{repo}/SKILL.md",
            ]
            import httpx

            for candidate in candidates:
                try:
                    r = httpx.head(candidate, follow_redirects=True, timeout=10.0)
                    if r.status_code == 200:
                        return candidate
                except httpx.HTTPError:
                    continue
            return None
        # owner/repo/path/to/skill → raw URL
        path = "/".join(parts[2:])
        # Try main branch first, then master
        for branch in ("main", "master"):
            candidate = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}/SKILL.md"
            if not path.endswith("SKILL.md"):
                candidate = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
            import httpx

            try:
                r = httpx.head(candidate, follow_redirects=True, timeout=10.0)
                if r.status_code == 200:
                    return candidate
            except httpx.HTTPError:
                continue
        return None

    return None


def _parse_skill_md(content: str) -> tuple:
    """Parse a SKILL.md file into (frontmatter_dict, body_string).

    SKILL.md files use YAML frontmatter delimited by --- lines:
    ---
    name: my-skill
    description: Does stuff
    ---
    # Markdown body...
    """
    frontmatter: dict[str, Any] = {}
    body = content

    if content.startswith("---"):
        parts = content[3:].split("---", 1)
        if len(parts) == 2:
            yaml_text = parts[0].strip()
            body = parts[1].lstrip("\n")
            try:
                parsed = yaml.safe_load(yaml_text)
                if isinstance(parsed, dict):
                    frontmatter = parsed
            except yaml.YAMLError:
                pass

    return frontmatter, body


def _derive_name_from_url(url: str) -> str:
    """Derive a skill name from a URL path."""
    from urllib.parse import unquote, urlparse

    parsed = urlparse(url)
    path = unquote(parsed.path)
    # Get the last meaningful path segment
    segments = [s for s in path.split("/") if s]
    if not segments:
        return "imported-skill"
    # If last segment is SKILL.md, use the parent directory
    if segments[-1] == "SKILL.md":
        segments = segments[:-1]
    if segments:
        return segments[-1]
    return "imported-skill"


# ==================== Skill Export ====================


@router.post("/skills/{sid}/export")
def export_skill(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Export a skill as a downloadable ZIP package (Anthropic Skill format)."""
    import io
    import zipfile

    skill = db.get(McpSkill, sid)
    if not skill:
        raise HTTPException(status_code=404, detail="Skill not found")
    team_ids = get_user_team_ids(db, user)
    if skill.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")

    # Get published version
    pv = None
    if skill.published_version_id:
        pv = db.get(McpSkillVersion, skill.published_version_id)
    if not pv:
        raise HTTPException(status_code=400, detail="No published version to export")

    # Build SKILL.md content
    frontmatter = pv.frontmatter or {}
    if not frontmatter.get("name"):
        frontmatter["name"] = skill.name
    if not frontmatter.get("description") and skill.description:
        frontmatter["description"] = skill.description

    skill_md = f"---\n{yaml.dump(frontmatter, default_flow_style=False)}---\n\n{pv.body}\n"

    # Build ZIP
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("SKILL.md", skill_md)
        # Include attached files
        for file in skill_files(pv.files):
            zf.writestr(str(file.get("path") or "file"), _file_bytes(file))
        # Include a manifest
        zf.writestr(
            "manifest.json",
            _json.dumps(
                {
                    "skill_name": skill.name,
                    "version": pv.version,
                    "exported_at": datetime.now(UTC).isoformat(),
                    "exported_by": user.username,
                },
                indent=2,
            ),
        )

    buf.seek(0)
    filename = f"{skill.name}-v{pv.version}.zip"
    from fastapi import Response

    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ==================== Events ====================

# What did not get to a server, or whose answer did not get back.
REFUSED_ACTIONS = (
    "auth_failed",
    "blocked",
    "deny",
    "dlp_blocked",
    "gateway_disabled",
    "guardrail_blocked",
    "invalid_origin",
    "invalid_request",
    "ip_rate_limited",
    "rate_limited",
)


def _visible_events(q, db: Session, user: User):
    """Limit a query on McpEvent to the events that the user may see.

    Admins see all of them. Events from before authentication (`auth_failed`,
    `ip_rate_limited`, ...) have no team, so a team filter would hide them.
    Others see their teams' events only, so without a team they see none.
    """
    if user.is_admin or user.role == "admin":
        return q
    return q.filter(McpEvent.team_id.in_(get_user_team_ids(db, user)))


@router.get("/events", response_model=McpEventListResponse)
def list_events(
    from_ts: str | None = Query(None, alias="from"),
    to_ts: str | None = Query(None, alias="to"),
    action: str | None = Query(None),
    method: str | None = Query(None, alias="method"),
    identity_id: int | None = Query(None),
    server_id: int | None = Query(None),
    search: str | None = Query(None, max_length=200),
    blocked: bool = Query(False),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List MCP gateway events with optional filters.

    Identity, team, and server names are resolved via outer joins so the UI
    can display human-readable labels instead of numeric IDs.  The stored
    name (written by the gateway into the NDJSON) is preferred; the joined
    name is a fallback for old events that predate the name columns.
    """
    q = (
        db.query(
            McpEvent,
            McpIdentity.name.label("joined_identity_name"),
            Team.name.label("joined_team_name"),
            McpServer.name.label("joined_server_name"),
        )
        .outerjoin(McpIdentity, McpEvent.identity_id == McpIdentity.id)
        .outerjoin(Team, McpEvent.team_id == Team.id)
        .outerjoin(McpServer, McpEvent.server_id == McpServer.id)
    )
    q = _visible_events(q, db, user)
    if from_ts:
        try:
            q = q.filter(McpEvent.captured_at >= datetime.fromisoformat(from_ts.replace("Z", "+00:00")))
        except Exception:
            pass
    if to_ts:
        try:
            q = q.filter(McpEvent.captured_at <= datetime.fromisoformat(to_ts.replace("Z", "+00:00")))
        except Exception:
            pass
    if action:
        q = q.filter(McpEvent.action == action)
    if method:
        q = q.filter(McpEvent.jsonrpc_method == method)
    if identity_id:
        q = q.filter(McpEvent.identity_id == identity_id)
    if server_id:
        q = q.filter(McpEvent.server_id == server_id)
    if blocked:
        q = q.filter(McpEvent.action.in_(REFUSED_ACTIONS))
    if search and search.strip():
        text = search.strip()
        q = q.filter(
            or_(
                *(
                    column.icontains(text, autoescape=True)
                    for column in (
                        McpEvent.request_id,
                        McpEvent.tool,
                        McpEvent.prompt,
                        McpEvent.resource_uri,
                        McpEvent.identity_name,
                        McpEvent.server_name,
                        McpEvent.error,
                    )
                )
            )
        )
    total = q.count()
    rows = q.order_by(McpEvent.captured_at.desc()).offset(offset).limit(limit).all()
    events = [
        McpEventResponse(
            id=row[0].id,
            captured_at=row[0].captured_at,
            request_id=row[0].request_id,
            session_id=row[0].session_id,
            identity_id=row[0].identity_id,
            identity_name=row[0].identity_name or row[1],
            team_id=row[0].team_id,
            team_name=row[0].team_name or row[2],
            server_id=row[0].server_id,
            server_name=row[0].server_name or row[3],
            jsonrpc_method=row[0].jsonrpc_method,
            tool=row[0].tool,
            resource_uri=row[0].resource_uri,
            prompt=row[0].prompt,
            action=row[0].action,
            status=row[0].status,
            latency_ms=row[0].latency_ms,
            error=row[0].error,
            bytes_in=row[0].bytes_in,
            bytes_out=row[0].bytes_out,
            dlp_hits=row[0].dlp_hits,
            guardrail_hits=row[0].guardrail_hits,
        )
        for row in rows
    ]
    return McpEventListResponse(events=events, total=total)


# ==================== Sessions ====================


@router.get("/sessions", response_model=SessionListResponse)
def list_sessions(
    identity_id: int | None = Query(None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """List active MCP gateway sessions from Valkey."""
    import json

    client = get_valkey_client()
    if not client:
        return SessionListResponse(sessions=[], total=0)
    sessions = []
    seen_session_ids = set()
    try:
        for prefix in MCP_SESSION_PREFIXES:
            for key in client.scan_iter(match=f"{prefix}*", count=200):
                raw = client.get(key)
                if not raw:
                    continue
                data = json.loads(raw)
                if identity_id and data.get("identity_id") != identity_id:
                    continue
                session_id = key[len(prefix) :] if key.startswith(prefix) else key.rsplit(":", 1)[-1]
                if session_id in seen_session_ids:
                    continue
                seen_session_ids.add(session_id)
                sessions.append(
                    SessionInfo(
                        session_id=session_id,
                        identity_id=data.get("identity_id", 0),
                        team_id=data.get("team_id"),
                        created_at=_session_timestamp(data.get("created_at")),
                        last_activity=_session_timestamp(data.get("last_activity") or data.get("last_seen")) or None,
                        server_sessions=data.get("server_sessions") or data.get("upstreams"),
                    )
                )
    except Exception:
        pass
    return SessionListResponse(sessions=sessions, total=len(sessions))


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Revoke a specific MCP gateway session."""
    client = get_valkey_client()
    if not client:
        raise HTTPException(status_code=503, detail="Session store unavailable")
    keys = [f"{prefix}{session_id}" for prefix in MCP_SESSION_PREFIXES]
    raw_values = {key: client.get(key) for key in keys}
    if not any(raw_values.values()):
        raise HTTPException(status_code=404, detail="Session not found")

    # Keep the Rust per-identity sorted-set index in sync with authoritative
    # session deletion. Otherwise stale entries count toward the session cap
    # and can evict unrelated live sessions.
    identity_id = None
    rust_raw = raw_values.get(f"{MCP_GW_SESSION_PREFIX}{session_id}")
    if rust_raw:
        try:
            import json

            identity_id = json.loads(rust_raw).get("identity_id")
        except Exception:
            identity_id = None
    client.delete(*keys)
    if identity_id is not None:
        try:
            client.zrem(f"mcp:gw:sess_by_identity:{identity_id}", session_id)
        except Exception:
            # The authoritative session is already gone; Rust cap enforcement
            # also prunes stale members before counting or evicting.
            pass
    return {"ok": True}


@router.post("/identities/{iid}/revoke")
def revoke_identity_tokens(
    iid: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Revoke all tokens and sessions for an identity. Answers 503 while the
    data planes cannot be told; the revocation is saved then, too."""
    identity = db.get(McpIdentity, iid)
    if not identity:
        raise HTTPException(status_code=404, detail="Identity not found")
    team_ids = get_user_team_ids(db, user)
    if identity.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")

    save_identity(db, iid, identity.pat_prefix)
    db.commit()
    if not _publish_revocation(db, iid):
        raise HTTPException(
            status_code=503,
            detail="The revocation is saved, but Valkey cannot be reached. "
            "Tokens may keep working until it is back; coreX keeps trying.",
        )

    # The marker already stops these sessions, so this only tidies up.
    try:
        client = get_valkey_client()
        for prefix in MCP_SESSION_PREFIXES:
            for key in list(client.scan_iter(match=f"{prefix}*", count=200)):
                raw = client.get(key)
                if raw and _json.loads(raw).get("identity_id") == iid:
                    client.delete(key)
        # Every session for this identity is gone, so the Rust cap index
        # must not retain members that no longer represent live sessions.
        client.delete(f"mcp:gw:sess_by_identity:{iid}")
    except Exception as e:
        logger.warning("Deleting the sessions of identity %s failed: %s", iid, e)

    return {"ok": True}


@router.post("/auth0/sync", response_model=McpAuth0SyncResponse)
def sync_auth0(
    req: McpAuth0SyncRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Fetch users from the configured Auth0 tenant and provision them as
    JWT McpIdentity rows under the requested team.

    Requires the Auth0 application to be granted the Auth0 Management API
    with scope `read:users`.
    """
    team_ids = get_user_team_ids(db, user)
    if req.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")
    try:
        result = sync_auth0_identities(
            db,
            team_id=req.team_id,
            dry_run=req.dry_run,
            require_verified_email=req.require_verified_email,
        )
        if not req.dry_run:
            write_config_bundle(db)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=502, detail=str(e))
    return McpAuth0SyncResponse(
        created=result["created"],
        updated=result["updated"],
        skipped=result["skipped"],
        total_users=result["total_users"],
        errors=result["errors"],
        dry_run=result["dry_run"],
        team_id=result["team_id"],
    )


# ==================== Config Status ====================


@router.get("/config/status", response_model=ConfigStatusResponse)
def config_status(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get MCP config bundle status."""
    config_path = os.environ.get("MCP_CONFIG_PATH", "/app/data/mcp/config.json")
    last_generated = None
    bundle_size = None
    try:
        if os.path.exists(config_path):
            stat = os.stat(config_path)
            last_generated = datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat()
            bundle_size = stat.st_size
    except Exception:
        pass
    return ConfigStatusResponse(
        last_generated=last_generated,
        bundle_size=bundle_size,
        config_path=config_path,
    )


@router.post("/config/regenerate")
def regenerate_config(
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Manually regenerate the MCP config bundle."""
    from ...services.mcp_config import write_config_bundle

    try:
        write_config_bundle(db)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Config regeneration failed: {e}")
    return {"ok": True}


# ==================== Alerts ====================

# Event actions, as the gateway writes them (protocol.rs), that the alert
# history shows. `deny` is what the gateway's alerter counts as `policy_denied`,
# and `blocked` is a DLP or guardrail block of completion/complete.
# Not here: `approval_pending`, because the call is waiting and not refused, and
# `ip_rate_limited`, because the gateway does not alert on it and one address
# could push everything else out of the list.
ALERT_ACTIONS = ("guardrail_blocked", "dlp_blocked", "blocked", "deny", "auth_failed", "rate_limited")


def _alert_config(db: Session, user: User) -> AlertConfigResponse:
    url = mcp_alerts.webhook_url(db)
    return AlertConfigResponse(
        webhook_url=url or None if user.is_admin or user.role == "admin" else None,
        webhook_host=mcp_alerts.webhook_host(url),
        thresholds=mcp_alerts.thresholds(db),
        defaults=mcp_alerts.DEFAULT_THRESHOLDS,
    )


@router.get("/alerts/config", response_model=AlertConfigResponse)
def get_alert_config(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get alerting configuration."""
    return _alert_config(db, user)


@router.put("/alerts/config", response_model=AlertConfigResponse)
def update_alert_config(
    cfg: AlertConfigUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Update alerting configuration. The gateway gets it with the next Apply."""
    if not (user.is_admin or user.role == "admin"):
        raise HTTPException(status_code=403, detail="Only admins can change alerts, as they are for all teams")
    sets_url = "webhook_url" in cfg.model_fields_set
    try:
        mcp_alerts.save(db, thresholds=cfg.thresholds, url=(cfg.webhook_url or "") if sets_url else None)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from None
    return _alert_config(db, user)


@router.post("/alerts/test")
def test_alerts(
    body: AlertTestRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_write),
    _=Depends(rate_limit),
):
    """Send a test alert to a webhook, saved or not."""
    if not (user.is_admin or user.role == "admin"):
        raise HTTPException(status_code=403, detail="Only admins can send a test alert")
    error = mcp_alerts.send_test(db, body.webhook_url)
    if error:
        raise HTTPException(status_code=502, detail=error)
    return {"ok": True}


@router.get("/alerts/history", response_model=list[AlertHistoryItem])
def alert_history(
    limit: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get recent alert history."""
    # Alerts are logged as McpEvent entries with specific actions
    q = _visible_events(db.query(McpEvent).filter(McpEvent.action.in_(ALERT_ACTIONS)), db, user)
    events = q.order_by(McpEvent.captured_at.desc()).limit(limit).all()
    return [
        AlertHistoryItem(
            id=e.id,
            event_type=e.action or "unknown",
            message=e.error or f"{e.action} on {e.jsonrpc_method or 'unknown'}",
            created_at=e.captured_at,
            webhook_sent=False,
            webhook_status=None,
        )
        for e in events
    ]


# ==================== Server Catalog ====================


@router.get("/servers/{sid}/catalog", response_model=ServerCatalogResponse)
def get_server_catalog(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get cached catalog (tools/resources/prompts) for a server."""
    import json

    server = db.get(McpServer, sid)
    if not server:
        raise HTTPException(status_code=404, detail="Server not found")
    team_ids = get_user_team_ids(db, user)
    if server.team_id not in team_ids:
        raise HTTPException(status_code=403, detail="Not a member of this team")

    tools: list = []
    resources: list = []
    prompts: list = []
    last_refresh = None

    # Try Valkey first
    client = get_valkey_client()
    if client:
        try:
            raw = None
            for key in catalog_keys(sid):
                raw = client.get(key)
                if raw:
                    break
            if raw:
                catalog = json.loads(raw)
                tools = catalog.get("tools", [])
                resources = catalog.get("resources", [])
                prompts = catalog.get("prompts", [])
        except Exception:
            pass

    # Fallback: use last_catalog_at from server
    if server.last_catalog_at:
        last_refresh = (
            server.last_catalog_at.isoformat()
            if hasattr(server.last_catalog_at, "isoformat")
            else str(server.last_catalog_at)
        )

    return ServerCatalogResponse(
        server_id=sid,
        tools=tools,
        resources=resources,
        prompts=prompts,
        last_refresh=last_refresh,
    )


# ==================== Gateway Status ====================


class GatewayUnavailable(Exception):
    """The MCP gateway did not answer /status. The message says why."""


def fetch_gateway_status() -> dict[str, Any]:
    """The MCP gateway's /status. Everything that shows whether the gateway is
    up asks here, so that two pages cannot disagree."""
    import httpx

    from ...core.config import get_settings

    settings = get_settings()
    host = settings.MCP_GATEWAY_RS_INTERNAL_HOST.strip()
    headers = {}
    if settings.MCP_ADMIN_TOKEN:
        headers["authorization"] = f"Bearer {settings.MCP_ADMIN_TOKEN}"
    try:
        resp = httpx.get(f"http://{host}:{settings.MCP_GATEWAY_RS_INTERNAL_PORT}/status", headers=headers, timeout=5.0)
        status = resp.json() if resp.status_code == 200 else None
    except httpx.TimeoutException as exc:
        raise GatewayUnavailable("Gateway did not answer in time") from exc
    except httpx.ConnectError as exc:
        raise GatewayUnavailable("Could not connect to gateway") from exc
    except Exception as exc:
        raise GatewayUnavailable(str(exc) or type(exc).__name__) from exc
    if status is None:
        raise GatewayUnavailable(f"Gateway returned HTTP {resp.status_code}")
    return status


def rejected_config(status: dict, user: User) -> dict[str, Any]:
    """Whether the gateway rejected the config file, from its /status. The
    reason can name rules of any team, so only admins get it."""
    reloads = status.get("reloads") or {}  # not there in older gateways
    rejected = reloads.get("pending_bad_sha256") is not None
    reason = reloads.get("last_error") if rejected and (user.is_admin or user.role == "admin") else None
    return {"config_rejected": rejected, "config_error": reason}


@router.get("/gateway/status", response_model=GatewayStatusResponse)
def gateway_status(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get live status from the MCP gateway: metrics counters, latency
    histogram, active session count, open circuit breakers, catalog freshness
    and alert state.
    """
    backend = "rust"  # the only gateway there is
    try:
        data = fetch_gateway_status()
        metrics = None
        if isinstance(data.get("metrics"), dict):
            m = data["metrics"]
            # Convert latency_buckets from list of tuples to list of dicts.
            buckets = []
            for item in m.get("latency_buckets", []):
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    buckets.append({"le": item[0], "count": item[1]})
            metrics = GatewayMetricsSnapshot(
                requests_total=m.get("requests_total", 0),
                auth_success_total=m.get("auth_success_total", 0),
                auth_failure_total=m.get("auth_failure_total", 0),
                policy_denied_total=m.get("policy_denied_total", 0),
                rate_limited_total=m.get("rate_limited_total", 0),
                dlp_blocked_total=m.get("dlp_blocked_total", 0),
                guardrail_blocked_total=m.get("guardrail_blocked_total", 0),
                upstream_errors_total=m.get("upstream_errors_total", 0),
                tools_listed_total=m.get("tools_listed_total", 0),
                tools_called_total=m.get("tools_called_total", 0),
                events_dropped_total=m.get("events_dropped_total", 0),
                auth_cache_hits_total=m.get("auth_cache_hits_total", 0),
                auth_cache_misses_total=m.get("auth_cache_misses_total", 0),
                latency_sum_ms=m.get("latency_sum_ms", 0),
                latency_count=m.get("latency_count", 0),
                latency_buckets=buckets,
                latency_inf_bucket=m.get("latency_inf_bucket", 0),
            )
        return GatewayStatusResponse(
            status=data.get("status", "ok"),
            configured=data.get("configured", False),
            backend=backend,
            reachable=True,
            metrics=metrics,
            active_sessions=data.get("active_sessions", 0),
            open_circuits=[GatewayCircuitState(**c) for c in data.get("open_circuits", [])],
            catalog_freshness=[GatewayCatalogFreshness(**c) for c in data.get("catalog_freshness", [])],
            alerts=[GatewayAlertState(**a) for a in data.get("alerts", [])],
            **rejected_config(data, user),
        )
    except Exception as e:
        return GatewayStatusResponse(
            backend=backend,
            reachable=False,
            error=str(e),
        )


# ==================== Server Health ====================


@router.get("/servers/{sid}/health", response_model=ServerHealthResponse)
def server_health(
    sid: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Get cached health status for an MCP server from Valkey.

    The Rust gateway's health checker writes to `mcp:gw:health:{id}`;
    the Python gateway writes to `mcp:health:{id}`.  Both are tried.
    """
    client = get_valkey_client()
    if not client:
        return ServerHealthResponse(server_id=sid, status="unknown")

    # Try Rust gateway key first, then Python gateway key.
    for prefix in ("mcp:gw:health:", "mcp:health:"):
        try:
            raw = client.get(f"{prefix}{sid}")
            if raw:
                data = _json.loads(raw)
                return ServerHealthResponse(
                    server_id=sid,
                    status=data.get("status", "unknown"),
                    error=data.get("error"),
                    checked_at=data.get("checked_at"),
                )
        except Exception:
            pass

    return ServerHealthResponse(server_id=sid, status="unknown")
