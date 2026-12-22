"""CoreX as a delegation-token issuer (RFC 8693 token exchange).

A subject (CoreX user session, agent PAT, or an earlier CoreX delegation
token) delegates to an actor (agent PAT). The result is a short-lived ES256
JWT with a nested ``act`` chain that both data planes verify with
``corex_identity::delegation::resolve`` — the chain rules below mirror it and
are checked against the same fixtures.
"""

from __future__ import annotations

import base64
import json
import logging
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import bcrypt
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.mcp import AgentIdentity
from ..models.models import Setting, User
from .ai_secrets import load_secret, store_secret
from .settings import get_setting, set_setting

logger = logging.getLogger(__name__)
settings = get_settings()

KEYS_SETTING = "agent_issuer_keys"
ISSUER_SETTING = "agent_issuer_url"
DEFAULT_ISSUER = "urn:corex:agents"
AGENT_AUDIENCE = "corex-agents"
API_AUDIENCE = "corex-api"
MAX_TTL_SECS = 300
MAX_CHAIN_LEN = 16
GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
TOKEN_TYPE_JWT = "urn:ietf:params:oauth:token-type:jwt"
TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token"
CHAT_ACTOR = "corex-ai-chat"
_RETAINED_KEYS = 2


class TokenExchangeError(Exception):
    def __init__(self, error: str, description: str, status: int = 400):
        super().__init__(description)
        self.error = error
        self.description = description
        self.status = status


# --- Scopes (mirror corex_identity::principal) ---


def scope_covers(granted: str, required: str) -> bool:
    if granted == "*" or granted == required:
        return True
    if granted.endswith("*"):
        return required.startswith(granted[:-1])
    return False


def intersect_scopes(requested: list[str], grants: list[list[str]]) -> list[str]:
    out: list[str] = []
    for r in requested:
        if all(any(scope_covers(s, r) for s in g) for g in grants) and r not in out:
            out.append(r)
    return out


def token_scopes(claims: dict[str, Any]) -> list[str]:
    raw = claims.get("scope", claims.get("scp"))
    if isinstance(raw, str):
        return raw.split()
    if isinstance(raw, list):
        return [s for s in raw if isinstance(s, str)]
    return []


# --- Chains (mirror corex_identity::delegation) ---


@dataclass
class Member:
    sub: str
    iid: int | None = None


@dataclass
class Resolved:
    acting: dict[str, Any]
    chain: list[Member]
    scopes: list[str] = field(default_factory=list)


def _is_active(ident: dict[str, Any]) -> bool:
    if not ident.get("enabled", True):
        return False
    exp = ident.get("expires_at")
    if not exp:
        return True
    try:
        when = datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
    except ValueError:
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when > datetime.now(UTC)


def _actor_of(v: Any) -> Member:
    if not isinstance(v, dict):
        raise TokenExchangeError("invalid_grant", "malformed act claim")
    sub = v.get("sub")
    if not isinstance(sub, str) or not sub:
        raise TokenExchangeError("invalid_grant", "delegation actor without sub")
    iid = v.get("cx_iid")
    return Member(sub=sub, iid=iid if isinstance(iid, int) and not isinstance(iid, bool) else None)


def parse_chain(claims: dict[str, Any]) -> list[Member]:
    root = _actor_of(claims)
    actors: list[Member] = []
    cur = claims.get("act")
    while cur is not None:
        if len(actors) + 1 >= MAX_CHAIN_LEN:
            raise TokenExchangeError("invalid_grant", "delegation chain too long")
        actors.append(_actor_of(cur))
        cur = cur.get("act")
    return [root, *reversed(actors)]


def resolve_chain(claims: dict[str, Any], identities: list[dict[str, Any]]) -> Resolved:
    chain = parse_chain(claims)
    declared = claims.get("cx_chain_depth")
    if isinstance(declared, int) and declared != len(chain) - 1:
        raise TokenExchangeError("invalid_grant", "cx_chain_depth does not match act chain")
    by_id = {i["id"]: i for i in identities}
    last = chain[-1]
    acting = by_id.get(last.iid) if last.iid is not None else None
    if acting is None:
        raise TokenExchangeError("invalid_grant", "acting identity unknown")
    if not _is_active(acting):
        raise TokenExchangeError("invalid_grant", "acting identity disabled or expired")
    hops = len(chain) - 1
    grants: list[list[str]] = []
    for i, member in enumerate(chain):
        if member.iid is None:
            if i == 0:
                continue
            raise TokenExchangeError("invalid_grant", "delegated actor without identity")
        ident = by_id.get(member.iid)
        if ident is None:
            raise TokenExchangeError("invalid_grant", f"unknown identity {member.iid}")
        if not _is_active(ident):
            raise TokenExchangeError("invalid_grant", f"identity {member.iid} disabled or expired")
        if ident["team_id"] != acting["team_id"]:
            raise TokenExchangeError("invalid_grant", "delegation chain crosses teams")
        after = hops - i
        depth = int(ident.get("max_delegation_depth") or 0)
        if after > 0 and depth < after:
            raise TokenExchangeError(
                "invalid_grant", f"identity {member.iid} allows {depth} delegation hops, chain needs {after}"
            )
        grants.append(list(ident.get("scopes") or []))
    return Resolved(acting=acting, chain=chain, scopes=intersect_scopes(token_scopes(claims), grants))


def act_claim(chain: list[Member]) -> dict[str, Any] | None:
    """Nest actors so the outermost ``act`` is the current actor."""
    act: dict[str, Any] | None = None
    for member in chain[1:]:
        node: dict[str, Any] = {"sub": member.sub}
        if member.iid is not None:
            node["cx_iid"] = member.iid
        if act is not None:
            node["act"] = act
        act = node
    return act


# --- Issuer keys ---


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _public_jwk(private_key: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, str]:
    nums = private_key.public_key().public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64u(nums.x.to_bytes(32, "big")),
        "y": _b64u(nums.y.to_bytes(32, "big")),
        "alg": "ES256",
        "use": "sig",
        "kid": kid,
    }


def _load_keys(db: Session) -> list[dict[str, Any]]:
    raw = get_setting(db, KEYS_SETTING, "[]")
    try:
        keys = json.loads(raw or "[]")
    except ValueError:
        return []
    return [k for k in keys if isinstance(k, dict) and k.get("kid") and k.get("public_jwk")]


def _save_keys(db: Session, keys: list[dict[str, Any]]) -> None:
    set_setting(db, KEYS_SETTING, json.dumps(keys, separators=(",", ":"), sort_keys=True))
    _cache.clear()


def _new_key() -> dict[str, Any]:
    priv = ec.generate_private_key(ec.SECP256R1())
    kid = f"cx-{int(time.time())}-{secrets.token_hex(4)}"
    pem = priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    return {
        "kid": kid,
        "private_enc": store_secret(pem),
        "public_jwk": _public_jwk(priv, kid),
        "created_at": datetime.now(UTC).isoformat(),
        "active": True,
    }


def ensure_issuer_key(db: Session) -> dict[str, Any]:
    keys = _load_keys(db)
    active = next((k for k in keys if k.get("active")), None)
    if active:
        return active
    key = _new_key()
    _save_keys(db, [key, *keys][:_RETAINED_KEYS])
    return key


def rotate_issuer_key(db: Session) -> dict[str, Any]:
    keys = [{**k, "active": False} for k in _load_keys(db)]
    key = _new_key()
    _save_keys(db, [key, *keys][:_RETAINED_KEYS])
    return key


def public_jwks(db: Session) -> dict[str, Any]:
    return {"keys": [k["public_jwk"] for k in _load_keys(db)]}


def issuer_url(db: Session) -> str:
    return (get_setting(db, ISSUER_SETTING, DEFAULT_ISSUER) or DEFAULT_ISSUER).strip()


def issuer_section(db: Session) -> dict[str, Any] | None:
    """Bundle entry trusting the CoreX issuer, or None before a key exists."""
    jwks = public_jwks(db)
    if not jwks["keys"]:
        return None
    return {"iss": issuer_url(db), "audience": AGENT_AUDIENCE, "jwks": jwks}


def _signing_key(db: Session) -> tuple[str, Any]:
    key = ensure_issuer_key(db)
    pem = load_secret(key["private_enc"])
    if not pem:
        raise TokenExchangeError("server_error", "issuer key unavailable", 500)
    return key["kid"], serialization.load_pem_private_key(pem.encode(), password=None)


def sign(db: Session, claims: dict[str, Any]) -> str:
    kid, key = _signing_key(db)
    return jwt.encode(claims, key, algorithm="ES256", headers={"kid": kid})


# Verification keys cached briefly so per-request API auth does not hit the DB.
_cache: dict[str, Any] = {}
_cache_lock = threading.Lock()
_CACHE_TTL = 60.0
# A token signed by a key this worker has not seen yet (rotation in another
# worker) forces a reload, at most this often so forged kids cannot hammer the DB.
_MISS_REFRESH_SECS = 5.0


def _verification_material(force: bool = False) -> tuple[str, dict[str, Any]] | None:
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get("v")
        # A failed load is retried as soon as a forced miss would be, so a
        # DB blip does not reject every delegation token for a full TTL.
        ttl = _CACHE_TTL if hit and hit[1] is not None else _MISS_REFRESH_SECS
        if hit and now - hit[0] < ttl and not (force and now - hit[0] >= _MISS_REFRESH_SECS):
            return hit[1]
    try:
        from ..core.database import SessionLocal

        db = SessionLocal()
        try:
            material = (issuer_url(db), {k["kid"]: k["public_jwk"] for k in _load_keys(db)})
        finally:
            db.close()
    except Exception:
        logger.debug("agent issuer keys unavailable", exc_info=True)
        material = None
    with _cache_lock:
        _cache["v"] = (now, material)
    return material


def verify_corex_token(
    token: str, audience: str, *, keys: dict[str, Any] | None = None, iss: str | None = None
) -> dict[str, Any] | None:
    """Verify a CoreX-issued ES256 token; None when it is not one of ours."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        return None
    if header.get("alg") != "ES256":
        return None
    kid = header.get("kid") or ""
    if keys is None or iss is None:
        material = _verification_material()
        if not material or kid not in material[1]:
            material = _verification_material(force=True)
        if not material:
            return None
        iss, keys = material
    jwk = keys.get(kid)
    if not jwk:
        return None
    try:
        public = jwt.PyJWK.from_dict(jwk).key
        return jwt.decode(token, public, algorithms=["ES256"], audience=audience, issuer=iss, leeway=30)
    except jwt.InvalidTokenError:
        return None


# --- Token exchange ---


def _identities(db: Session) -> list[dict[str, Any]]:
    from .agent_governance import identity_record

    return [identity_record(i) for i in db.query(AgentIdentity).order_by(AgentIdentity.id).all()]


def _pat_identity(db: Session, token: str) -> AgentIdentity | None:
    if not token.startswith("mcp_") or "." not in token:
        return None
    prefix = token.split(".", 1)[0]
    ident = (
        db.query(AgentIdentity)
        .filter(AgentIdentity.kind == "pat", AgentIdentity.pat_prefix == prefix)
        .first()
    )
    if ident is None or not ident.pat_hash:
        return None
    try:
        ok = bcrypt.checkpw(token.encode(), ident.pat_hash.encode())
    except ValueError:
        ok = False
    return ident if ok else None


def _revocation_fail_closed(db: Session) -> bool:
    from .agent_governance import _truthy
    from .settings import get_setting

    return _truthy(get_setting(db, "agent_governance_revocation_fail_closed", "true"))


def _ensure_not_revoked(db: Session, identity_ids: list[int], **kw: Any) -> None:
    """Revocation markers the data planes enforce also stop an exchange, so a
    revoked credential cannot be swapped for a fresh token with a newer
    ``iat``. Fails closed when Valkey is unreachable unless
    ``revocation_fail_closed`` is disabled."""
    from ..core.valkey_client import _get_client, _reset_client
    from .agent_governance import credential_revoked

    client = _get_client()
    if client is None:
        if _revocation_fail_closed(db):
            raise TokenExchangeError(
                "temporarily_unavailable", "credential revocation could not be checked", 503
            )
        return
    try:
        revoked = credential_revoked(client, identity_ids, **kw)
    except Exception as exc:
        _reset_client()
        if _revocation_fail_closed(db):
            raise TokenExchangeError(
                "temporarily_unavailable", "credential revocation could not be checked", 503
            ) from exc
        return
    if revoked:
        raise TokenExchangeError("invalid_grant", "credential has been revoked")


def _subject_of(db: Session, token: str) -> dict[str, Any]:
    """Claims-shaped description of the subject: ``sub``, optional ``cx_iid``,
    ``scope`` and an existing ``act`` chain."""
    ident = _pat_identity(db, token)
    if ident is not None:
        _ensure_not_revoked(db, [ident.id], pat_prefix=ident.pat_prefix)
        return {
            "sub": ident.subject or ident.name,
            "cx_iid": ident.id,
            "scope": " ".join(ident.scopes or []),
        }
    keys = {k["kid"]: k["public_jwk"] for k in _load_keys(db)}
    prior = verify_corex_token(token, AGENT_AUDIENCE, keys=keys, iss=issuer_url(db))
    if prior is not None:
        out: dict[str, Any] = {"sub": prior["sub"], "scope": " ".join(token_scopes(prior))}
        if "cx_iid" in prior:
            out["cx_iid"] = prior["cx_iid"]
        if "act" in prior:
            out["act"] = prior["act"]
        if "exp" in prior:
            out["_exp"] = int(prior["exp"])
        chain = parse_chain(out)
        ids = [m.iid for m in chain if m.iid is not None]
        _ensure_not_revoked(db, ids, jti=prior.get("jti"), token_iat=prior.get("iat"))
        if chain and chain[0].iid is None:
            user = db.query(User).filter(User.username == chain[0].sub).first()
            if user is None or not getattr(user, "is_active", True):
                raise TokenExchangeError("invalid_grant", "subject user is not active")
        return out
    from ..core.security import decode_access_token
    from ..core.valkey_client import _get_client, _reset_client, is_token_revoked

    session = decode_access_token(token)
    if session and session.get("sub") and not session.get("chat"):
        if is_token_revoked(token):
            raise TokenExchangeError("invalid_grant", "subject session has been revoked")
        client = _get_client()
        if client is None:
            if _revocation_fail_closed(db):
                raise TokenExchangeError(
                    "temporarily_unavailable", "credential revocation could not be checked", 503
                )
        else:
            try:
                if client.exists(f"revoked:token:{token}") > 0:
                    raise TokenExchangeError("invalid_grant", "subject session has been revoked")
            except TokenExchangeError:
                raise
            except Exception as exc:
                _reset_client()
                if _revocation_fail_closed(db):
                    raise TokenExchangeError(
                        "temporarily_unavailable", "credential revocation could not be checked", 503
                    ) from exc
        user = db.query(User).filter(User.username == session["sub"]).first()
        if user is None or not getattr(user, "is_active", True):
            raise TokenExchangeError("invalid_grant", "subject user is not active")
        # A CoreX user holds no agent grants of its own; the actor's grants
        # bound the delegation.
        res: dict[str, Any] = {"sub": user.username, "scope": "*"}
        if "exp" in session:
            res["_exp"] = int(session["exp"])
        return res
    raise TokenExchangeError("invalid_grant", "subject_token is not a recognised CoreX credential")


def exchange(
    db: Session,
    *,
    subject_token: str,
    actor_token: str | None = None,
    scope: str | None = None,
    audience: str | None = None,
    ttl_secs: int | None = None,
) -> dict[str, Any]:
    if audience and audience != AGENT_AUDIENCE:
        raise TokenExchangeError("invalid_target", f"audience must be {AGENT_AUDIENCE}")
    subject = _subject_of(db, subject_token)
    chain = parse_chain(subject)
    if actor_token:
        actor = _pat_identity(db, actor_token)
        if actor is None:
            raise TokenExchangeError("invalid_grant", "actor_token must be an agent PAT")
        _ensure_not_revoked(db, [actor.id], pat_prefix=actor.pat_prefix)
        chain.append(Member(sub=actor.subject or actor.name, iid=actor.id))
    elif chain[-1].iid is None:
        raise TokenExchangeError("invalid_request", "a user subject needs an actor_token")

    identities = _identities(db)
    by_id = {i["id"]: i for i in identities}
    member_grants = [
        list(by_id[m.iid].get("scopes") or []) for m in chain if m.iid is not None and m.iid in by_id
    ]
    if scope:
        requested = scope.split()
    else:
        requested = sorted({s for g in member_grants for s in g})
    narrowed = intersect_scopes(requested, [token_scopes(subject), *member_grants])

    now = int(time.time())
    ttl = max(30, min(MAX_TTL_SECS, int(ttl_secs or MAX_TTL_SECS)))
    exp = now + ttl
    if subject.get("_exp") is not None:
        exp = min(exp, int(subject["_exp"]))
    if exp <= now:
        raise TokenExchangeError("invalid_grant", "subject_token has expired")
    claims: dict[str, Any] = {
        "iss": issuer_url(db),
        "aud": AGENT_AUDIENCE,
        "sub": chain[0].sub,
        "iat": now,
        "nbf": now,
        "exp": exp,
        "jti": uuid.uuid4().hex,
        "scope": " ".join(narrowed),
        "cx_chain_depth": len(chain) - 1,
    }
    if chain[0].iid is not None:
        claims["cx_iid"] = chain[0].iid
    act = act_claim(chain)
    if act is not None:
        claims["act"] = act
    # Same validation the data planes run, so a token we issue is one they accept.
    resolved = resolve_chain(claims, identities)
    claims["scope"] = " ".join(resolved.scopes)
    token = sign(db, claims)
    return {
        "access_token": token,
        "issued_token_type": TOKEN_TYPE_JWT,
        "token_type": "Bearer",
        "expires_in": exp - now,
        "scope": claims["scope"],
        "chain": [m.sub for m in resolved.chain],
    }


def mint_chat_token(db: Session, username: str, role: str, pwd_exp: bool, ttl_secs: int) -> str | None:
    """The built-in AI chat acting for a CoreX user, as a delegation token
    (``sub`` = user, ``act`` = the chat agent) for the CoreX API. None until
    governance has an issuer key, so callers fall back to the legacy token."""
    if not any(k.get("active") for k in _load_keys(db)):
        return None
    now = int(time.time())
    claims = {
        "iss": issuer_url(db),
        "aud": API_AUDIENCE,
        "sub": username,
        "iat": now,
        "exp": now + max(30, int(ttl_secs)),
        "jti": uuid.uuid4().hex,
        "role": role,
        "pwd_exp": pwd_exp,
        "chat": True,
        "cx_chain_depth": 1,
        "act": {"sub": CHAT_ACTOR},
    }
    return sign(db, claims)


def issuer_initialized(db: Session) -> bool:
    return db.query(Setting).filter(Setting.key == KEYS_SETTING).first() is not None and bool(_load_keys(db))
