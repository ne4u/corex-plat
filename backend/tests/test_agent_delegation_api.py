"""Delegation: CoreX issuer JWKS, RFC 8693 token exchange, key rotation,
and per-server MCP identity propagation."""

import json

import bcrypt
import jwt
import pytest

GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"


class _MarkerValkey:
    def __init__(self):
        self.data: dict[str, str] = {}
        self.down = False

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, ex=None):
        self.data[key] = value

    def exists(self, key):
        if self.down:
            raise ConnectionError("valkey down")
        return int(key in self.data)

    def mget(self, keys):
        if self.down:
            raise ConnectionError("valkey down")
        return [self.data.get(k) for k in keys]


@pytest.fixture(autouse=True)
def _no_bundle_write(monkeypatch):
    fake = _MarkerValkey()
    monkeypatch.setattr("app.services.mcp_config.write_config_bundle", lambda db: "")
    monkeypatch.setattr("app.core.valkey_client._get_client", lambda: fake)
    return fake


def _team(db, slug="deleg"):
    from app.models.models import Team

    team = Team(name=slug, slug=slug)
    db.add(team)
    db.commit()
    return team


def _pat(db, team, name, scopes, depth=0, secret="s3cret"):
    from app.models.mcp import AgentIdentity

    prefix = f"mcp_{name}"
    token = f"{prefix}.{secret}"
    ident = AgentIdentity(
        team_id=team.id,
        name=name,
        subject=name,
        kind="pat",
        pat_prefix=prefix,
        pat_hash=bcrypt.hashpw(token.encode(), bcrypt.gensalt(4)).decode(),
        scopes=scopes,
        max_delegation_depth=depth,
        enabled=True,
    )
    db.add(ident)
    db.commit()
    return ident, token


def _enable(client):
    r = client.put("/api/v1/agents/settings", json={"enabled": True})
    assert r.status_code == 200, r.text
    return r.json()


def _decode(client, token):
    keys = client.get("/.well-known/jwks.json").json()["keys"]
    kid = jwt.get_unverified_header(token)["kid"]
    jwk = next(k for k in keys if k["kid"] == kid)
    key = jwt.PyJWK.from_dict(jwk).key
    return jwt.decode(token, key, algorithms=["ES256"], audience="corex-agents")


def test_jwks_published_once_governance_enabled(client, db):
    assert client.get("/.well-known/jwks.json").json() == {"keys": []}
    settings = _enable(client)
    keys = client.get("/.well-known/jwks.json").json()["keys"]
    assert [k["kid"] for k in keys] == [settings["issuer_kid"]]
    assert keys[0]["kty"] == "EC" and keys[0]["alg"] == "ES256"
    assert "d" not in keys[0]
    assert client.get("/api/v1/agents/jwks.json").json()["keys"] == keys


def test_token_exchange_narrows_scopes_and_nests_act(client, db):
    team = _team(db)
    root, root_tok = _pat(db, team, "root", ["billing:*"], depth=1)
    actor, actor_tok = _pat(db, team, "helper", ["billing:read", "crm:read"])
    _enable(client)

    r = client.post(
        "/api/v1/agents/token",
        data={
            "grant_type": GRANT,
            "subject_token": root_tok,
            "actor_token": actor_tok,
            "scope": "billing:read billing:write crm:read",
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] <= 300
    assert body["scope"] == "billing:read"
    assert body["chain"] == ["root", "helper"]
    assert r.headers["cache-control"] == "no-store"

    claims = _decode(client, body["access_token"])
    assert claims["sub"] == "root"
    assert claims["cx_iid"] == root.id
    assert claims["act"] == {"sub": "helper", "cx_iid": actor.id}
    assert claims["cx_chain_depth"] == 1
    assert claims["exp"] - claims["iat"] <= 300

    # JSON bodies work too, and the issued token can be exchanged again
    # (re-delegation needs depth on every upstream member).
    r = client.post(
        "/api/v1/agents/token",
        json={"grant_type": GRANT, "subject_token": body["access_token"], "actor_token": actor_tok},
    )
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


def test_token_exchange_rejects_excess_depth_and_bad_requests(client, db):
    team = _team(db)
    _, root_tok = _pat(db, team, "nodepth", ["a:*"], depth=0)
    _, actor_tok = _pat(db, team, "sub", ["a:read"])

    r = client.post("/api/v1/agents/token", data={"grant_type": GRANT, "subject_token": root_tok})
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"  # governance off

    _enable(client)
    r = client.post(
        "/api/v1/agents/token",
        data={"grant_type": GRANT, "subject_token": root_tok, "actor_token": actor_tok},
    )
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"
    assert "delegation hops" in r.json()["error_description"]

    r = client.post("/api/v1/agents/token", data={"grant_type": "password", "subject_token": root_tok})
    assert r.json()["error"] == "unsupported_grant_type"
    r = client.post("/api/v1/agents/token", data={"grant_type": GRANT})
    assert r.json()["error"] == "invalid_request"
    r = client.post("/api/v1/agents/token", data={"grant_type": GRANT, "subject_token": "mcp_x.nope"})
    assert r.json()["error"] == "invalid_grant"
    r = client.post(
        "/api/v1/agents/token",
        data={"grant_type": GRANT, "subject_token": root_tok, "actor_token": actor_tok, "audience": "other"},
    )
    assert r.json()["error"] == "invalid_target"


def test_json_scope_arrays_narrow_and_bad_types_are_refused(client, db):
    team = _team(db)
    _, root_tok = _pat(db, team, "jroot", ["billing:*"], depth=1)
    _, actor_tok = _pat(db, team, "jhelper", ["billing:read", "billing:write"])
    _enable(client)
    base = {"grant_type": GRANT, "subject_token": root_tok, "actor_token": actor_tok}
    r = client.post("/api/v1/agents/token", json={**base, "scope": ["billing:read"]})
    assert r.status_code == 200, r.text
    assert r.json()["scope"] == "billing:read"
    r = client.post("/api/v1/agents/token", json={**base, "scope": {"billing:read": True}})
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"


def test_revoked_session_cannot_be_exchanged(client, db, monkeypatch):
    from app.core.security import create_access_token
    from app.models.models import User

    db.add(User(username="alice", role="operator", hashed_password="x"))
    team = _team(db)
    _, actor_tok = _pat(db, team, "chatbot", ["billing:read"])
    _enable(client)
    session = create_access_token({"sub": "alice"})
    body = {"grant_type": GRANT, "subject_token": session, "actor_token": actor_tok}
    r = client.post("/api/v1/agents/token", data=body)
    assert r.status_code == 200, r.text
    monkeypatch.setattr("app.core.valkey_client.is_token_revoked", lambda token: token == session)
    r = client.post("/api/v1/agents/token", data=body)
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    assert "revoked" in r.json()["error_description"]


def test_revoked_credentials_cannot_be_exchanged(client, db, monkeypatch):
    from app.services.agent_governance import write_jti_revocation
    from app.services.revocations import save_identity

    team = _team(db)
    root, root_tok = _pat(db, team, "rroot", ["billing:*"], depth=2)
    actor, actor_tok = _pat(db, team, "rhelper", ["billing:read"], depth=1)
    _enable(client)
    fake = _MarkerValkey()
    monkeypatch.setattr("app.core.valkey_client._get_client", lambda: fake)
    body = {"grant_type": GRANT, "subject_token": root_tok, "actor_token": actor_tok}
    r = client.post("/api/v1/agents/token", data=body)
    assert r.status_code == 200, r.text
    issued = r.json()["access_token"]

    # Command error fails closed, and a missing/reset client (_get_client() -> None) also fails closed.
    fake.down = True
    r = client.post("/api/v1/agents/token", data=body)
    assert r.status_code == 503 and r.json()["error"] == "temporarily_unavailable"
    fake.down = False

    monkeypatch.setattr("app.core.valkey_client._get_client", lambda: None)
    r = client.post("/api/v1/agents/token", data=body)
    assert r.status_code == 503 and r.json()["error"] == "temporarily_unavailable"
    # Opting out of fail-closed allows exchange when Valkey is down.
    client.put("/api/v1/agents/settings", json={"revocation_fail_closed": False})
    assert client.post("/api/v1/agents/token", data=body).status_code == 200
    client.put("/api/v1/agents/settings", json={"revocation_fail_closed": True})
    monkeypatch.setattr("app.core.valkey_client._get_client", lambda: fake)

    # A revoked delegation token cannot be re-exchanged for a fresh one.
    write_jti_revocation(fake, _decode(client, issued)["jti"], 300)
    r = client.post("/api/v1/agents/token", data={**body, "subject_token": issued})
    assert r.status_code == 400 and "revoked" in r.json()["error_description"]

    # Neither can a revoked identity, also while Valkey does not know of it.
    save_identity(db, actor.id, actor.pat_prefix)
    db.commit()
    assert not [k for k in fake.data if "identity:" in k]
    r = client.post("/api/v1/agents/token", data=body)
    assert r.status_code == 400 and "revoked" in r.json()["error_description"]

    save_identity(db, root.id, root.pat_prefix)
    db.commit()
    r = client.post("/api/v1/agents/token", data={"grant_type": GRANT, "subject_token": root_tok})
    assert r.status_code == 400 and "revoked" in r.json()["error_description"]


def test_failed_key_load_is_retried_quickly(monkeypatch):
    from app.core import database
    from app.services import agent_tokens as at

    clock = [1000.0]
    monkeypatch.setattr(at.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(at, "_cache", {})
    monkeypatch.setattr(database, "SessionLocal", lambda: (_ for _ in ()).throw(RuntimeError("db down")))
    assert at._verification_material() is None

    class _Db:
        def close(self):
            pass

    monkeypatch.setattr(database, "SessionLocal", _Db)
    monkeypatch.setattr(at, "issuer_url", lambda db: "iss")
    monkeypatch.setattr(at, "_load_keys", lambda db: [{"kid": "k1", "public_jwk": {}}])
    clock[0] += at._MISS_REFRESH_SECS + 1
    assert at._verification_material() == ("iss", {"k1": {}})


def test_unknown_kid_reloads_verification_keys(monkeypatch):
    from app.services import agent_tokens as at

    loads = []

    def material(force=False):
        loads.append(force)
        return ("iss", {"new": {}} if force else {"old": {}})

    monkeypatch.setattr(at, "_verification_material", material)
    monkeypatch.setattr(jwt, "get_unverified_header", lambda t: {"alg": "ES256", "kid": "new"})
    monkeypatch.setattr(jwt.PyJWK, "from_dict", lambda d: (_ for _ in ()).throw(jwt.InvalidTokenError()))
    assert at.verify_corex_token("x.y.z", "corex-agents") is None
    assert loads == [False, True]


def test_issuer_rotation_keeps_previous_key_published(client, db):
    first = _enable(client)["issuer_kid"]
    r = client.post("/api/v1/agents/issuer/rotate")
    assert r.status_code == 200, r.text
    keys = r.json()["keys"]
    active = [k["kid"] for k in keys if k["active"]]
    assert len(active) == 1 and active[0] != first
    assert {k["kid"] for k in keys} == {first, active[0]}
    published = {k["kid"] for k in client.get("/.well-known/jwks.json").json()["keys"]}
    assert published == {first, active[0]}

    # Only the two newest keys are retained.
    client.post("/api/v1/agents/issuer/rotate")
    published = {k["kid"] for k in client.get("/.well-known/jwks.json").json()["keys"]}
    assert first not in published and len(published) == 2

    info = client.get("/api/v1/agents/issuer").json()
    assert info["audience"] == "corex-agents"
    assert info["jwks_url"] == "/.well-known/jwks.json"


def test_server_identity_propagation_round_trips_into_bundle(client, db):
    from app.models.mcp import McpServer
    from app.services.mcp_config import _build_server_dict

    team = _team(db)
    base = {"team_id": team.id, "name": "billing-mcp", "url": "https://mcp.example.com/mcp"}
    r = client.post("/api/v1/mcp/servers", json={**base, "identity_propagation": "token_passthrough"})
    assert r.status_code == 422
    r = client.post("/api/v1/mcp/servers", json={**base, "identity_propagation": "signed_assertion"})
    assert r.status_code in (200, 201), r.text
    sid = r.json()["id"]
    assert r.json()["identity_propagation"] == "signed_assertion"

    server = db.get(McpServer, sid)
    assert _build_server_dict(server, [])["identity_propagation"] == "signed_assertion"

    r = client.put(f"/api/v1/mcp/servers/{sid}", json={"identity_propagation": "none"})
    assert r.status_code == 200
    assert r.json()["identity_propagation"] == "none"
    assert json.loads(json.dumps(_build_server_dict(db.get(McpServer, sid), [])))["identity_propagation"] == "none"


def test_credential_bearing_agent_routes_are_not_audited():
    from app.services.audit import should_capture_payload

    for path in ("/api/v1/agents/token", "/api/v1/agents/approvals/decide"):
        assert not should_capture_payload(path, "application/json")
    assert should_capture_payload("/api/v1/agents/scopes", "application/json")


def test_delegation_reexchange_caps_expiry_and_rechecks_root_user(client, db, monkeypatch):
    import time as real_time

    from app.core.security import create_access_token
    from app.models.models import User
    from app.services import agent_tokens as at

    alice = User(username="alice", role="operator", hashed_password="x")
    db.add(alice)
    team = _team(db)
    _, actor_tok = _pat(db, team, "chatbot", ["billing:read", "billing:write"], depth=1)
    _enable(client)
    session = create_access_token({"sub": "alice"})

    base_now = int(real_time.time())
    clock = [base_now - 40]
    monkeypatch.setattr(at.time, "time", lambda: clock[0])

    r = client.post(
        "/api/v1/agents/token",
        data={"grant_type": GRANT, "subject_token": session, "actor_token": actor_tok, "expires_in": 60},
    )
    assert r.status_code == 200, r.text
    first_tok = r.json()["access_token"]
    first_exp = _decode(client, first_tok)["exp"]
    assert first_exp == base_now + 20

    # Re-exchanging 40s later cannot extend expiry past the original token's exp.
    clock[0] = base_now
    r = client.post(
        "/api/v1/agents/token",
        data={"grant_type": GRANT, "subject_token": first_tok, "scope": "billing:read", "expires_in": 300},
    )
    assert r.status_code == 200, r.text
    assert r.json()["expires_in"] == 20
    second_claims = _decode(client, r.json()["access_token"])
    assert second_claims["exp"] == first_exp
    assert second_claims["scope"] == "billing:read"

    # Once the original expiry is reached, re-exchange fails even inside JWT leeway.
    clock[0] = first_exp
    r = client.post("/api/v1/agents/token", data={"grant_type": GRANT, "subject_token": first_tok})
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    assert "expired" in r.json()["error_description"]

    # Removing the root user also stops re-exchange before expiry.
    clock[0] = base_now
    db.delete(alice)
    db.commit()
    r = client.post("/api/v1/agents/token", data={"grant_type": GRANT, "subject_token": first_tok})
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    assert "not active" in r.json()["error_description"]

