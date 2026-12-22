"""Delegation: CoreX issuer JWKS, RFC 8693 token exchange, key rotation,
and per-server MCP identity propagation."""

import json

import bcrypt
import jwt
import pytest

GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"


@pytest.fixture(autouse=True)
def _no_bundle_write(monkeypatch):
    monkeypatch.setattr("app.services.mcp_config.write_config_bundle", lambda db: "")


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
