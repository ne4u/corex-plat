"""Unified agent governance bundle section.

One section (`build_governance_section`) feeds both data planes so an agent
identity, its scopes, the agent policies, budgets and approval settings are
enforced identically on HTTP APIs (policy agent) and MCP tools (gateway).
The Rust side deserializes it as ``corex_identity::GovernanceConfig``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from datetime import UTC
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.agent_governance import AgentBudget, AgentScope, ScopeBinding
from ..models.mcp import AgentIdentity, AgentPolicy, McpServer, Team
from .settings import get_setting

logger = logging.getLogger(__name__)
settings = get_settings()

GOV_PREFIX = "cx:gov:"
REVOCATION_PREFIX = f"{GOV_PREFIX}rev:"
LEGACY_MCP_REVOCATION_PREFIX = "mcp:gw:rev:"
LEGACY_REVOCATION_PREFIX = "mcp:rev:"

PLANES = ("http", "mcp")
POLICY_ACTIONS = ("allow", "deny", "require_approval", "skip_dlp", "skip_ratelimit")
APPLIES_TO = ("mcp", "http", "both")


def _truthy(v: Any) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _json_ids(v: Any) -> list[int]:
    if isinstance(v, list):
        raw = v
    else:
        try:
            raw = json.loads(v or "[]")
        except (TypeError, ValueError):
            return []
    out: list[int] = []
    for item in raw if isinstance(raw, list) else []:
        try:
            out.append(int(item))
        except (TypeError, ValueError):
            continue
    return sorted(set(out))


def governance_enabled(db: Session) -> bool:
    return _truthy(get_setting(db, "agent_governance_enabled", "false"))


def assertion_secret() -> str:
    """HMAC key for `X-Corex-Principal` assertions, derived from SECRET_KEY so
    every backend replica agrees without storing another secret."""
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"corex-agent-governance", info=b"principal-assertion")
    return hkdf.derive(settings.SECRET_KEY.encode("utf-8")).hex()


def _dt(value) -> str | None:
    """RFC 3339; DB-naive values are UTC."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.isoformat()


def identity_record(identity: AgentIdentity) -> dict[str, Any]:
    """Serialize an identity as ``corex_identity::IdentityRecord``.

    A null where that has no ``Option`` makes the engines refuse the whole
    bundle. A missing subject becomes the name, as on creation, and not "":
    for a JWT identity that matches every login of its issuer.
    """
    return {
        "id": identity.id,
        "team_id": identity.team_id,
        "name": identity.name,
        "description": identity.description,
        "subject": identity.name if identity.subject is None else identity.subject,
        "kind": identity.kind or "pat",
        "pat_hash": identity.pat_hash,
        "pat_prefix": identity.pat_prefix,
        "jwt_issuer": identity.jwt_issuer,
        "jwt_audience": identity.jwt_audience,
        "jwt_jwks_url": identity.jwt_jwks_url,
        "wba_signature_agent": identity.wba_signature_agent,
        "wba_key_thumbprints": sorted(identity.wba_key_thumbprints or []),
        "wba_jwks": identity.wba_jwks,
        "scopes": sorted(identity.scopes or []),
        "max_delegation_depth": int(identity.max_delegation_depth or 0),
        "enabled": identity.enabled,
        "expires_at": _dt(identity.expires_at),
        "idp_source": identity.idp_source,
        "idp_external_id": identity.idp_external_id,
        "idp_user_info": identity.idp_user_info,
    }


def policy_record(policy: AgentPolicy) -> dict[str, Any]:
    return {
        "id": policy.id,
        "team_id": policy.team_id,
        "name": policy.name,
        "enabled": bool(policy.enabled),
        "priority": int(policy.priority or 0),
        "expression": policy.expression,
        "expression_ast": policy.expression_ast,
        "action": policy.action or "allow",
        "applies_to": policy.applies_to or "mcp",
        "log": bool(policy.log) and not bool(policy.no_log),
    }


def binding_records(db: Session) -> list[dict[str, Any]]:
    scopes = {s.id: s.name for s in db.query(AgentScope).all()}
    servers = {s.id: s.namespace or s.name for s in db.query(McpServer).all()}
    out: list[dict[str, Any]] = []
    rows = db.query(ScopeBinding).filter(ScopeBinding.enabled == True).order_by(ScopeBinding.id).all()  # noqa: E712
    for b in rows:
        scope = scopes.get(b.scope_id)
        if not scope:
            continue
        out.append(
            {
                "id": b.id,
                "team_id": b.team_id,
                "scope": scope,
                "target_kind": b.target_kind,
                "backend_id": b.backend_id,
                "methods": sorted(m.upper() for m in (b.methods or [])),
                "path_pattern": b.path_pattern or None,
                "mcp_server": servers.get(b.mcp_server_id) if b.mcp_server_id else None,
                "tool_glob": b.tool_glob or None,
                "resource_glob": b.resource_glob or None,
                "prompt_glob": b.prompt_glob or None,
                "requires_approval": bool(b.requires_approval),
                "cost_units": max(0, int(b.cost_units or 0)),
            }
        )
    return out


def budget_record(b: AgentBudget) -> dict[str, Any]:
    return {
        "id": b.id,
        "slug": b.slug,
        "team_id": b.team_id,
        "identity_id": b.identity_id,
        "applies_to": b.applies_to or "both",
        "scope": b.scope or None,
        "metric": b.metric or "requests",
        "window": b.window or "day",
        "limit": int(b.limit_value or 0),
        "per": b.per or "identity",
        "on_exceed": b.on_exceed or "block",
        "reserve_estimate": int(b.reserve_estimate or 0),
        "usage_header": b.usage_header or None,
        "usage_path": b.usage_path or None,
        "fail_open": bool(b.fail_open),
        "enabled": bool(b.enabled),
    }


def _issuer(db: Session) -> dict[str, Any] | None:
    from .agent_tokens import issuer_section

    return issuer_section(db)


def _policies_for_plane(db: Session, plane: str) -> list[AgentPolicy]:
    q = db.query(AgentPolicy).filter(AgentPolicy.enabled == True)  # noqa: E712
    rows = q.order_by(AgentPolicy.priority, AgentPolicy.id).all()
    if plane == "http":
        return [p for p in rows if (p.applies_to or "mcp") in ("http", "both")]
    # The gateway evaluates team-bound mcp/both policies from its top-level
    # `policies`; only team-less (global) ones travel in the governance section.
    return [p for p in rows if (p.applies_to or "mcp") in ("mcp", "both") and p.team_id is None]


def mcp_team_policies(db: Session) -> list[AgentPolicy]:
    rows = (
        db.query(AgentPolicy)
        .filter(AgentPolicy.enabled == True, AgentPolicy.team_id.isnot(None))  # noqa: E712
        .order_by(AgentPolicy.id)
        .all()
    )
    return [p for p in rows if (p.applies_to or "mcp") in ("mcp", "both")]


def http_settings(db: Session) -> dict[str, Any]:
    return {
        "governed_backend_ids": _json_ids(get_setting(db, "agent_governance_http_backends", "[]")),
        "governed_listener_ids": _json_ids(get_setting(db, "agent_governance_http_listeners", "[]")),
        "wba_pending_fail_closed": _truthy(get_setting(db, "agent_governance_wba_pending_fail_closed", "true")),
        "revocation_fail_closed": _truthy(get_setting(db, "agent_governance_revocation_fail_closed", "true")),
        "propagate_principal": _truthy(get_setting(db, "agent_governance_propagate_principal", "true")),
        "anonymous": "allow"
        if str(get_setting(db, "agent_governance_anonymous", "deny")).lower() == "allow"
        else "deny",
    }


def http_gates(db: Session) -> dict[str, Any]:
    """What the HTTP data plane needs from Angie for governed routes.

    Governed listeners/backends need the request body (approvals bind to a
    body digest) and, when HTTP budgets settle from responses, the held
    response (usage header / JSON path).
    """
    if not governance_enabled(db):
        return {"listener_ids": set(), "backend_ids": set(), "response": False}
    http = http_settings(db)
    settle = (
        db.query(AgentBudget)
        .filter(AgentBudget.enabled == True)  # noqa: E712
        .filter(AgentBudget.applies_to.in_(("http", "both")))
        .filter(AgentBudget.metric != "requests")
        .first()
        is not None
    )
    return {
        "listener_ids": set(http["governed_listener_ids"]),
        "backend_ids": set(http["governed_backend_ids"]),
        "response": settle,
    }


def approval_settings(db: Session) -> dict[str, int]:
    def _int(key: str, default: int, lo: int, hi: int) -> int:
        try:
            return max(lo, min(hi, int(get_setting(db, key, str(default)))))
        except (TypeError, ValueError):
            return default

    return {
        "ttl_secs": _int("agent_approval_ttl_secs", 900, 30, 7 * 86400),
        "uses": _int("agent_approval_uses", 1, 1, 100),
    }


def _jwt_defaults(db: Session) -> dict[str, str | None]:
    from .mcp_config import _auth0_audience, _auth0_issuer, _auth0_jwks_url

    return {
        "jwt_issuer": get_setting(db, "mcp_jwt_issuer", settings.MCP_JWT_ISSUER or _auth0_issuer()) or None,
        "jwt_audience": get_setting(db, "mcp_jwt_audience", settings.MCP_JWT_AUDIENCE or _auth0_audience()) or None,
        "jwt_jwks_url": get_setting(db, "mcp_jwt_jwks_url", settings.MCP_JWT_JWKS_URL or _auth0_jwks_url()) or None,
    }


def section_version(section: dict[str, Any]) -> str:
    body = {k: v for k, v in section.items() if k not in ("version", "assertion_secret")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()[
        :16
    ]


def build_governance_section(db: Session, plane: str) -> dict[str, Any]:
    """The ``governance`` bundle section for one data plane.

    ``plane="http"`` carries identities (the policy agent has no other copy);
    ``plane="mcp"`` omits them because the gateway reads its top-level
    ``identities`` (identical records). ``version`` hashes the shared parts so
    operators can confirm both planes run the same governance.
    """
    if plane not in PLANES:
        raise ValueError(f"unknown plane {plane!r}")
    enabled = governance_enabled(db)
    identities = (
        db.query(AgentIdentity).filter(AgentIdentity.enabled == True).order_by(AgentIdentity.id).all()  # noqa: E712
    )
    teams = db.query(Team).order_by(Team.id).all()
    scopes = db.query(AgentScope).order_by(AgentScope.id).all()
    budgets = db.query(AgentBudget).filter(AgentBudget.enabled == True).order_by(AgentBudget.id).all()  # noqa: E712
    policies = [policy_record(p) for p in _policies_for_plane(db, plane)]

    shared: dict[str, Any] = {
        "enabled": enabled,
        "teams": [{"id": t.id, "slug": t.slug} for t in teams],
        **_jwt_defaults(db),
        "issuer": _issuer(db),
        "scopes": [{"id": s.id, "team_id": s.team_id, "name": s.name} for s in scopes],
        "bindings": binding_records(db),
        "budgets": [budget_record(b) for b in budgets if b.applies_to in (plane, "both", None)],
        "http": http_settings(db),
        "approval": approval_settings(db),
    }
    version = section_version({**shared, "identities": [identity_record(i) for i in identities]})
    section = {
        "version": version,
        **shared,
        "identities": [identity_record(i) for i in identities] if plane == "http" else [],
        "policies": policies,
        "policies_use_budget": any("budget." in (p.get("expression") or "") for p in policies),
        "assertion_secret": assertion_secret() if enabled else None,
    }
    return section


def redact_section(section: dict[str, Any]) -> dict[str, Any]:
    out = dict(section)
    if out.get("assertion_secret"):
        out["assertion_secret"] = "********"
    out["identities"] = [
        {**i, "pat_hash": "********" if i.get("pat_hash") else None} for i in out.get("identities") or []
    ]
    return out


_THUMBPRINT_MEMBERS = {"OKP": ("crv", "kty", "x"), "EC": ("crv", "kty", "x", "y"), "RSA": ("e", "kty", "n")}


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """RFC 7638 SHA-256 thumbprint (the Web Bot Auth ``keyid``)."""
    import base64

    members = _THUMBPRINT_MEMBERS.get(str(jwk.get("kty")))
    if not members or any(not isinstance(jwk.get(m), str) for m in members):
        raise ValueError("unsupported or incomplete JWK")
    canonical = json.dumps({m: jwk[m] for m in members}, sort_keys=True, separators=(",", ":"))
    return base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b"=").decode()


def normalize_wba(identity: AgentIdentity) -> None:
    """Validate Web Bot Auth fields; derive thumbprints from inline keys."""
    from urllib.parse import urlparse

    if identity.kind != "wba":
        return
    if identity.wba_signature_agent:
        parsed = urlparse(identity.wba_signature_agent)
        if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/") or parsed.query:
            raise ValueError("wba_signature_agent must be an https origin")
        identity.wba_signature_agent = f"https://{parsed.netloc}"
    jwks = identity.wba_jwks
    if jwks is not None:
        keys = jwks.get("keys") if isinstance(jwks, dict) else None
        if not isinstance(keys, list) or not keys:
            raise ValueError('wba_jwks must be a JWK Set: {"keys": [...]}')
        derived = [jwk_thumbprint(k) for k in keys if isinstance(k, dict)]
        if not identity.wba_key_thumbprints:
            identity.wba_key_thumbprints = derived
    if not identity.wba_signature_agent and jwks is None:
        raise ValueError("wba identities need wba_signature_agent or wba_jwks")
    if not identity.wba_key_thumbprints:
        raise ValueError("wba identities need at least one key thumbprint")
    identity.wba_key_thumbprints = sorted({str(t).strip() for t in identity.wba_key_thumbprints if str(t).strip()})


def normalize_scopes(values: list[str] | None) -> list[str]:
    import re

    out: list[str] = []
    for v in values or []:
        v = str(v).strip()
        if not v:
            continue
        if not re.fullmatch(r"\*|[A-Za-z0-9_.:\-/]+\*?", v):
            raise ValueError(f"invalid scope {v!r}")
        if v not in out:
            out.append(v)
    return sorted(out)


def authorize_scope_grants(db: Session, team_id: int, scopes: list[str], held: list[str]) -> list[str]:
    """Scopes a non-admin may grant to an identity of ``team_id``.

    Only the team's own catalog scopes can be granted; ``prefix*`` expands to
    the team scopes it matches now, so it never picks up global or other
    teams' scopes created later. ``*`` is refused. Scopes the identity already
    holds (granted by an admin) may be kept.
    """
    owned = {name for (name,) in db.query(AgentScope.name).filter(AgentScope.team_id == team_id).all()}
    out: set[str] = set()
    for s in scopes:
        if s in held:
            out.add(s)
        elif s == "*":
            raise ValueError("only admins can grant every scope (*)")
        elif s.endswith("*"):
            matched = {n for n in owned if n.startswith(s[:-1])}
            if not matched:
                raise ValueError(f"scope {s!r} matches none of this team's scopes")
            out |= matched
        elif s in owned:
            out.add(s)
        else:
            raise ValueError(f"scope {s!r} is not one of this team's scopes; ask an admin to grant it")
    return sorted(out)


# Revoked PATs remembered per identity; only those since the last Apply matter.
MAX_REVOKED_PATS = 100


def _revoked_pat_prefixes(marker) -> list[str]:
    """PATs an existing marker revokes; empty for numeric and unreadable ones."""
    try:
        value = json.loads(marker)
    except (TypeError, ValueError):
        return []
    if not isinstance(value, dict):
        return []
    listed = value.get("pat_prefixes")
    prefixes = [*(listed if isinstance(listed, list) else []), value.get("pat_prefix")]
    return list(dict.fromkeys(p for p in prefixes if isinstance(p, str)))


def write_identity_revocation(client, iid: int, pat_prefix: str | None = None) -> None:
    """Revocation marker read by both planes (`corex_identity::revocation`).

    ``ts`` is the issuance cutoff; ``pat_prefix`` names the revoked PAT
    generation so a rotated PAT stays valid. ``pat_prefixes`` keeps the earlier
    ones: the HTTP plane knows the PAT of the last Apply, which may be several
    rotations old. The MCP-gateway and legacy namespaces keep being written for
    readers on older images.
    """
    ts = time.time()
    revoked = _revoked_pat_prefixes(client.get(f"{REVOCATION_PREFIX}identity:{iid}"))
    if pat_prefix:
        revoked = [*(p for p in revoked if p != pat_prefix), pat_prefix]
    marker = json.dumps(
        {"ts": ts, "pat_prefix": pat_prefix, "pat_prefixes": revoked[-MAX_REVOKED_PATS:]}, separators=(",", ":")
    )
    client.set(f"{REVOCATION_PREFIX}identity:{iid}", marker)
    client.set(f"{LEGACY_MCP_REVOCATION_PREFIX}identity:{iid}", marker)
    client.set(f"{LEGACY_REVOCATION_PREFIX}identity:{iid}", str(ts))


def _marker_revokes(marker: str, token_iat: float | None, pat_prefix: str | None) -> bool:
    """Mirror of ``corex_identity::revocation::marker_revokes``."""
    try:
        ts = float(marker)
    except ValueError:
        pass
    else:
        return token_iat is None or token_iat <= ts
    try:
        value = json.loads(marker)
    except ValueError:
        return True
    if not isinstance(value, dict):
        return True
    if pat_prefix is not None:
        return pat_prefix in _revoked_pat_prefixes(marker)
    try:
        cutoff = float(value["ts"])
    except (KeyError, TypeError, ValueError):
        return True
    return token_iat is None or token_iat <= cutoff


def credential_revoked(
    client,
    identity_ids: list[int],
    *,
    pat_prefix: str | None = None,
    jti: str | None = None,
    token_iat: float | None = None,
) -> bool:
    """Mirror of ``corex_identity::revocation::is_revoked``: identity markers
    for every identity (``pat_prefix`` applies to the first one only) plus the
    token's ``jti``. Valkey errors propagate so callers can fail closed."""
    ids = list(dict.fromkeys(identity_ids))
    keys: list[str] = []
    for iid in ids:
        keys += [f"{REVOCATION_PREFIX}identity:{iid}", f"{LEGACY_MCP_REVOCATION_PREFIX}identity:{iid}"]
    if jti:
        keys += [f"{REVOCATION_PREFIX}jti:{jti}", f"{LEGACY_MCP_REVOCATION_PREFIX}jti:{jti}"]
    if not keys:
        return False
    values = client.mget(keys)
    id_markers = len(ids) * 2
    for i, raw in enumerate(values):
        if raw is None:
            continue
        if i >= id_markers:
            return True
        marker = raw.decode() if isinstance(raw, bytes) else str(raw)
        if _marker_revokes(marker, token_iat, pat_prefix if i < 2 else None):
            return True
    return False


def write_jti_revocation(client, jti: str, ttl_secs: int) -> None:
    client.set(f"{REVOCATION_PREFIX}jti:{jti}", "1", ex=max(1, int(ttl_secs)))
