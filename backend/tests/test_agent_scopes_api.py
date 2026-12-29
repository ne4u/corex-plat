"""Agent governance API: scopes, bindings, imports, plane-aware policies."""

import json

import pytest


@pytest.fixture(autouse=True)
def _no_bundle_write(monkeypatch):
    monkeypatch.setattr("app.services.mcp_config.write_config_bundle", lambda db: "")


def _team(db, slug="gov"):
    from app.models.models import Team

    team = Team(name=slug, slug=slug)
    db.add(team)
    db.commit()
    return team


SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "billing", "version": "1"},
    "components": {
        "securitySchemes": {
            "oauth": {"type": "oauth2", "flows": {}},
            "key": {"type": "apiKey", "in": "header", "name": "X-Key"},
        }
    },
    "security": [{"oauth": ["billing:read"]}],
    "paths": {
        "/v1/invoices": {
            "get": {"operationId": "listInvoices"},
            "post": {
                "operationId": "createInvoice",
                "security": [{"oauth": ["billing:write"]}],
                "x-corex-cost-units": 5,
            },
        },
        "/v1/invoices/{id}": {
            "delete": {"operationId": "deleteInvoice", "security": [{"oauth": ["billing:write", "billing:admin"]}]},
        },
        "/v1/health": {"get": {"security": []}},
        "/v1/public": {"get": {"security": [{}, {"oauth": ["billing:read"]}]}},
        "/v2/reports/{rid}": {"get": {"tags": ["Reports"], "security": [{"key": []}]}},
    },
}


def test_extract_security_bindings_from_openapi():
    from app.services.api_armor_schemas import extract_security_bindings

    rows = {(r["method"], r["path"]): r for r in extract_security_bindings(SPEC)}
    assert rows[("GET", "/v1/invoices")]["scopes"] == ["billing:read"]
    assert rows[("POST", "/v1/invoices")]["scopes"] == ["billing:write"]
    assert rows[("POST", "/v1/invoices")]["cost_units"] == 5
    delete = rows[("DELETE", "/v1/invoices/:id")]
    assert delete["scopes"] == ["billing:write", "billing:admin"] and delete["requires_all"]
    # Public operations are not bound.
    assert ("GET", "/v1/health") not in rows
    assert ("GET", "/v1/public") not in rows
    # Scope-less schemes get a derived resource scope.
    assert rows[("GET", "/v2/reports/:rid")]["scopes"] == ["reports:read"]


def test_openapi_suggestions_and_import_are_idempotent(client, db):
    from app.models.agent_governance import AgentScope, ScopeBinding
    from app.models.api_armor import OpenApiSpec
    from app.models.models import Backend

    backend = Backend(name="billing", mode="http")
    db.add(backend)
    db.commit()
    spec = OpenApiSpec(name="billing", spec=json.dumps(SPEC), spec_json=SPEC, backend_ids=[backend.id])
    db.add(spec)
    db.commit()

    r = client.get(f"/api/v1/agents/bindings/suggestions?openapi_spec_id={spec.id}")
    assert r.status_code == 200, r.text
    rows = r.json()
    assert {(s["scope"], s["methods"][0], s["path_pattern"]) for s in rows} >= {
        ("billing:read", "GET", "/v1/invoices"),
        ("billing:write", "POST", "/v1/invoices"),
    }
    assert all(s["backend_id"] == backend.id and s["source"] == "openapi" and not s["exists"] for s in rows)

    r = client.post("/api/v1/agents/bindings/import", json={"suggestions": rows})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["created"] == len(rows) and body["skipped"] == 0
    assert "billing:write" in body["scopes_created"]
    assert db.query(ScopeBinding).filter(ScopeBinding.source == "openapi").count() == len(rows)
    assert db.query(AgentScope).filter(AgentScope.name == "billing:admin").count() == 1

    again = client.get(f"/api/v1/agents/bindings/suggestions?openapi_spec_id={spec.id}").json()
    assert all(s["exists"] for s in again)
    r = client.post("/api/v1/agents/bindings/import", json={"suggestions": again})
    assert r.json() == {"created": 0, "skipped": len(rows), "scopes_created": []}


def test_mcp_annotation_suggestions(db, monkeypatch):
    from app.models.mcp import McpServer
    from app.services import agent_scopes

    team = _team(db)
    server = McpServer(team_id=team.id, name="files", namespace="files", url="http://files", enabled=True)
    db.add(server)
    db.commit()
    catalog = {
        "tools": [
            {"name": "read_file", "annotations": {"readOnlyHint": True}},
            {"name": "delete_file", "annotations": {"destructiveHint": True, "title": "Delete"}},
            {"name": "write_file"},
            {"name": "odd", "annotations": {"readOnlyHint": True, "destructiveHint": True}},
        ]
    }
    monkeypatch.setattr("app.services.mcp_policies._get_server_catalog", lambda s, c: catalog)
    rows = {r["tool_glob"]: r for r in agent_scopes.mcp_suggestions(db, server)}
    assert rows["read_file"]["scope"] == "files:read" and not rows["read_file"]["requires_approval"]
    assert rows["delete_file"]["scope"] == "files:write" and rows["delete_file"]["requires_approval"]
    assert rows["delete_file"]["description"].startswith("Delete")
    assert rows["write_file"]["scope"] == "files:write" and not rows["write_file"]["requires_approval"]
    # readOnlyHint wins: the MCP spec only honours destructiveHint for non-read-only tools.
    assert not rows["odd"]["requires_approval"]
    assert all(r["mcp_server_id"] == server.id and r["source"] == "mcp_annotations" for r in rows.values())


def test_imported_bindings_reach_governance_section(client, db, monkeypatch):
    from app.models.mcp import McpServer
    from app.services.agent_governance import build_governance_section

    team = _team(db)
    server = McpServer(team_id=team.id, name="files", namespace="files", url="http://files", enabled=True)
    db.add(server)
    db.commit()
    monkeypatch.setattr(
        "app.services.mcp_policies._get_server_catalog",
        lambda s, c: {"tools": [{"name": "rm", "annotations": {"destructiveHint": True}}]},
    )
    rows = client.get(f"/api/v1/agents/bindings/suggestions?mcp_server_id={server.id}").json()
    r = client.post("/api/v1/agents/bindings/import", json={"team_id": team.id, "suggestions": rows})
    assert r.status_code == 200, r.text
    bindings = build_governance_section(db, "mcp")["bindings"]
    assert bindings == [
        {
            "id": bindings[0]["id"],
            "team_id": team.id,
            "scope": "files:write",
            "target_kind": "mcp",
            "backend_id": None,
            "methods": [],
            "path_pattern": None,
            "mcp_server": "files",
            "tool_glob": "rm",
            "resource_glob": None,
            "prompt_glob": None,
            "requires_approval": True,
            "cost_units": 0,
        }
    ]


def test_scope_and_binding_crud(client, db):
    r = client.post("/api/v1/agents/scopes", json={"name": "billing:write", "description": "Write invoices"})
    assert r.status_code == 200, r.text
    sid = r.json()["id"]
    assert client.post("/api/v1/agents/scopes", json={"name": "billing:write"}).status_code == 409
    assert client.post("/api/v1/agents/scopes", json={"name": "billing:*"}).status_code == 422

    r = client.post(
        "/api/v1/agents/bindings",
        json={"scope_id": sid, "target_kind": "http", "methods": ["post", "delete"], "path_pattern": "/v1/inv/**"},
    )
    assert r.status_code == 200, r.text
    bid = r.json()["id"]
    assert r.json()["methods"] == ["DELETE", "POST"] and r.json()["scope"] == "billing:write"

    bad = client.post(
        "/api/v1/agents/bindings", json={"scope_id": sid, "target_kind": "http", "tool_glob": "x", "path_pattern": "/"}
    )
    assert bad.status_code == 422
    bad = client.post("/api/v1/agents/bindings", json={"scope_id": sid, "target_kind": "mcp"})
    assert bad.status_code == 422
    bad = client.post("/api/v1/agents/bindings", json={"scope_id": sid, "target_kind": "http", "path_pattern": "v1"})
    assert bad.status_code == 422

    r = client.put(f"/api/v1/agents/bindings/{bid}", json={"requires_approval": True, "cost_units": 3})
    assert r.status_code == 200 and r.json()["requires_approval"] and r.json()["cost_units"] == 3
    assert client.get("/api/v1/agents/scopes").json()[0]["binding_count"] == 1
    assert client.delete(f"/api/v1/agents/scopes/{sid}").status_code == 200
    assert client.get("/api/v1/agents/bindings").json() == []


@pytest.mark.parametrize(
    "applies_to,expression,ok",
    [
        ("both", 'principal.kind = "pat" and target.scope = "billing:write"', True),
        ("both", "budget.daily.remaining_pct < 10", True),
        ("both", 'mcp.tool = "fs__rm"', False),
        ("both", 'http.request.uri.path = "/x"', False),
        ("http", 'http.request.method = "DELETE" and principal.id = 4', True),
        ("http", 'mcp.server = "fs"', False),
        ("mcp", "mcp.tool.destructive and principal.chain_depth > 0", True),
        ("mcp", 'http.request.method = "GET"', False),
        ("mcp", 'mcp.arg["path"] contains ".." or not auth.claim["email"] exists', True),
        ("mcp", 'mcp.tool = "fs__rm" and mcp.tool.name = "rm"', False),
        ("mcp", 'mcp.tool["name"] = "rm"', False),
        ("mcp", 'not (mcp.server = "fs" or mcp.args["path"] exists)', False),
        ("mcp", 'auth.claim.email = "a@example.com"', False),
        ("mcp", 'auth.claim.sub = "ci"', True),
    ],
)
def test_policy_fields_must_exist_on_their_plane(client, applies_to, expression, ok):
    r = client.post(
        "/api/v1/agents/policies/validate", json={"expression": expression, "applies_to": applies_to}
    )
    assert r.status_code == 200
    assert r.json()["ok"] is ok, r.json()


def test_policy_crud_stores_ast_for_policy_agent(client, db):
    from app.services.agent_governance import build_governance_section

    r = client.post(
        "/api/v1/agents/policies",
        json={
            "name": "approve-deletes",
            "expression": 'http.request.method = "DELETE" and principal.kind = "wba"',
            "action": "require_approval",
            "applies_to": "http",
        },
    )
    assert r.status_code == 200, r.text
    pid = r.json()["id"]
    assert r.json()["team_id"] is None
    assert r.json()["expression_ast"]["type"] == "and"
    assert client.post(
        "/api/v1/agents/policies",
        json={"name": "x", "expression": 'mcp.tool = "a"', "applies_to": "both"},
    ).status_code == 400
    assert client.post(
        "/api/v1/agents/policies",
        json={"name": "y", "expression": "true", "applies_to": "http", "action": "skip_dlp"},
    ).status_code == 400

    r = client.put(f"/api/v1/agents/policies/{pid}", json={"applies_to": "both"})
    assert r.status_code == 400  # http.* is not shared
    r = client.put(
        f"/api/v1/agents/policies/{pid}",
        json={"applies_to": "both", "expression": 'principal.kind = "wba"'},
    )
    assert r.status_code == 200, r.text
    assert r.json()["expression_ast"] == {"type": "compare", "field": "principal.kind", "op": "=", "value": "wba"}

    section = build_governance_section(db, "http")
    assert [p["name"] for p in section["policies"]] == ["approve-deletes"]
    assert section["policies"][0]["expression_ast"]["field"] == "principal.kind"
    assert client.delete(f"/api/v1/agents/policies/{pid}").status_code == 200


def test_non_admin_cannot_write_global_or_foreign_team_objects(client, db):
    from app.api.deps import get_current_user, require_write
    from app.main import app
    from app.models.models import User, UserTeam

    mine, other = _team(db, "mine"), _team(db, "other")
    op = User(username="op", role="operator", is_admin=False, hashed_password="x")
    db.add(op)
    db.commit()
    db.add(UserTeam(user_id=op.id, team_id=mine.id))
    db.commit()
    app.dependency_overrides[get_current_user] = lambda: op
    app.dependency_overrides[require_write] = lambda: op

    assert client.post("/api/v1/agents/scopes", json={"name": "a:read"}).status_code == 403
    assert client.post("/api/v1/agents/scopes", json={"name": "a:read", "team_id": other.id}).status_code == 403
    r = client.post("/api/v1/agents/scopes", json={"name": "a:read", "team_id": mine.id})
    assert r.status_code == 200, r.text
    assert (
        client.post(
            "/api/v1/agents/policies", json={"name": "g", "expression": "true", "applies_to": "http"}
        ).status_code
        == 403
    )


def test_settings_roundtrip_creates_issuer_key(client, db):
    from app.services.agent_governance import http_settings

    r = client.get("/api/v1/agents/settings")
    assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["issuer_kid"] is None
    r = client.put(
        "/api/v1/agents/settings",
        json={
            "enabled": True,
            "http_backend_ids": [3, 1, 3],
            "anonymous": "allow",
            "approval_ttl_secs": 600,
            "approval_webhook_url": "https://hooks.example.com/corex",
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] and body["http_backend_ids"] == [1, 3] and body["anonymous"] == "allow"
    assert body["approval_ttl_secs"] == 600 and body["issuer_kid"] and body["has_webhook_secret"]
    assert http_settings(db)["governed_backend_ids"] == [1, 3]
    assert client.put("/api/v1/agents/settings", json={"approval_webhook_url": "ftp://x"}).status_code == 422
    assert client.put("/api/v1/agents/settings", json={"anonymous": "maybe"}).status_code == 422


def _as_operator(db, team):
    from app.api.deps import get_current_user, require_write
    from app.main import app
    from app.models.models import User, UserTeam

    op = User(username="op", role="operator", is_admin=False, hashed_password="x")
    db.add(op)
    db.commit()
    db.add(UserTeam(user_id=op.id, team_id=team.id))
    db.commit()
    app.dependency_overrides[get_current_user] = lambda: op
    app.dependency_overrides[require_write] = lambda: op
    return op


def test_non_admin_scope_grants_stay_within_their_team(client, db):
    from app.models.agent_governance import AgentScope
    from app.models.mcp import AgentIdentity

    mine, other = _team(db, "mine"), _team(db, "other")
    db.add_all(
        [
            AgentScope(name="payments:refund", team_id=None),
            AgentScope(name="m:read", team_id=mine.id),
            AgentScope(name="m:write", team_id=mine.id),
            AgentScope(name="o:read", team_id=other.id),
        ]
    )
    held = AgentIdentity(team_id=mine.id, name="legacy", kind="pat", scopes=["payments:refund"], enabled=True)
    db.add(held)
    db.commit()
    _as_operator(db, mine)

    def create(scopes):
        return client.post("/api/v1/mcp/identities", json={"team_id": mine.id, "name": "bot", "kind": "pat", "scopes": scopes})

    for refused in (["*"], ["payments:refund"], ["o:read"], ["x:*"]):
        assert create(refused).status_code == 422, refused
    r = create(["m:*"])
    assert r.status_code == 200, r.text
    assert r.json()["scopes"] == ["m:read", "m:write"]

    # An admin-granted scope can be kept, but not added back once dropped.
    r = client.put(f"/api/v1/mcp/identities/{held.id}", json={"scopes": ["payments:refund", "m:read"]})
    assert r.status_code == 200, r.text
    assert r.json()["scopes"] == ["m:read", "payments:refund"]
    assert client.put(f"/api/v1/mcp/identities/{held.id}", json={"scopes": ["m:read"]}).status_code == 200
    assert client.put(f"/api/v1/mcp/identities/{held.id}", json={"scopes": ["payments:refund"]}).status_code == 422


def test_scope_rename_moves_identity_grants(client, db):
    from app.models.agent_governance import AgentBudget
    from app.models.mcp import AgentIdentity

    team = _team(db)
    sid = client.post("/api/v1/agents/scopes", json={"name": "a:read", "team_id": team.id}).json()["id"]
    holder = AgentIdentity(team_id=team.id, name="h", kind="pat", scopes=["a:read", "b:read"], enabled=True)
    wild_holder = AgentIdentity(team_id=team.id, name="wh", kind="pat", scopes=["a:*"], enabled=True)
    squatter = AgentIdentity(team_id=team.id, name="s", kind="pat", scopes=["c:read"], enabled=True)
    wild_squatter = AgentIdentity(team_id=team.id, name="ws", kind="pat", scopes=["billing:*"], enabled=True)
    exact_budget = AgentBudget(
        slug="a-read-cap", name="A read", team_id=team.id, scope="a:read", limit_value=10, enabled=True
    )
    prefix_budget = AgentBudget(
        slug="a-prefix-cap", name="A prefix", team_id=team.id, scope="a:*", limit_value=50, enabled=True
    )
    db.add_all([holder, wild_holder, squatter, wild_squatter, exact_budget, prefix_budget])
    db.commit()

    # Refused when another identity already covers the target name via exact or wildcard grant.
    assert client.put(f"/api/v1/agents/scopes/{sid}", json={"name": "c:read"}).status_code == 409
    assert client.put(f"/api/v1/agents/scopes/{sid}", json={"name": "billing:read"}).status_code == 409
    # Refused when renaming out of a prefix budget would drop that budget's coverage.
    assert client.put(f"/api/v1/agents/scopes/{sid}", json={"name": "z:view"}).status_code == 409

    # Renaming within a:* updates exact identity grants and exact budget selectors; wild_holder still covers a:view.
    r = client.put(f"/api/v1/agents/scopes/{sid}", json={"name": "a:view"})
    assert r.status_code == 200, r.text
    db.refresh(holder)
    db.refresh(wild_holder)
    db.refresh(exact_budget)
    assert holder.scopes == ["a:view", "b:read"]
    assert wild_holder.scopes == ["a:*"]
    assert exact_budget.scope == "a:view"

    # Once the prefix budget is removed, renaming out of a:* also preserves wild_holder's grant.
    db.delete(prefix_budget)
    db.commit()
    r = client.put(f"/api/v1/agents/scopes/{sid}", json={"name": "z:view"})
    assert r.status_code == 200, r.text
    db.refresh(wild_holder)
    db.refresh(exact_budget)
    assert wild_holder.scopes == ["a:*", "z:view"]
    assert exact_budget.scope == "z:view"


def test_binding_import_cannot_reuse_another_teams_scope(client, db):
    from app.models.agent_governance import AgentScope, ScopeBinding

    mine, other = _team(db, "mine"), _team(db, "other")
    db.add(AgentScope(name="o:write", team_id=other.id))
    db.commit()
    rows = [{"source": "openapi", "scope": "o:write", "target_kind": "http", "methods": ["POST"], "path_pattern": "/v1/x"}]
    r = client.post("/api/v1/agents/bindings/import", json={"team_id": mine.id, "suggestions": rows})
    assert r.status_code == 422, r.text
    assert "belongs to another team" in r.json()["detail"]
    assert db.query(ScopeBinding).count() == 0


def test_governance_settings_are_admin_only(client, db):
    assert client.get("/api/v1/agents/settings").json()["revocation_fail_closed"] is True
    _as_operator(db, _team(db))
    assert client.get("/api/v1/agents/settings").status_code == 403


def test_non_admins_cannot_bind_global_scopes(client, db):
    from app.models.agent_governance import AgentScope, ScopeBinding
    from app.models.mcp import McpServer

    mine = _team(db, "mine")
    server = McpServer(team_id=mine.id, name="files", namespace="files", url="http://files", enabled=True)
    scope = AgentScope(name="payments:refund", team_id=None)
    db.add_all([server, scope])
    db.commit()
    binding = {
        "scope_id": scope.id,
        "team_id": mine.id,
        "target_kind": "mcp",
        "mcp_server_id": server.id,
        "tool_glob": "charge_*",
    }
    _as_operator(db, mine)
    assert client.post("/api/v1/agents/bindings", json=binding).status_code == 403
    rows = [
        {
            "source": "mcp_annotations",
            "scope": "payments:refund",
            "target_kind": "mcp",
            "mcp_server_id": server.id,
            "tool_glob": "charge_*",
        }
    ]
    r = client.post("/api/v1/agents/bindings/import", json={"team_id": mine.id, "suggestions": rows})
    assert r.status_code == 422, r.text
    assert "global scope" in r.json()["detail"]
    assert db.query(ScopeBinding).count() == 0


def test_non_admins_cannot_manage_http_bindings(client, db):
    from app.models.agent_governance import AgentScope
    from app.models.mcp import McpServer

    mine = _team(db, "mine")
    server = McpServer(team_id=mine.id, name="files", namespace="files", url="http://files", enabled=True)
    team_scope = AgentScope(name="m:api", team_id=mine.id)
    db.add_all([server, team_scope])
    db.commit()

    # Admin can create a team-scoped HTTP binding on a governed backend; unknown backend_id is rejected.
    assert (
        client.post(
            "/api/v1/agents/bindings",
            json={"scope_id": team_scope.id, "team_id": mine.id, "target_kind": "http", "backend_id": 999999},
        ).status_code
        == 422
    )
    admin_http = client.post(
        "/api/v1/agents/bindings",
        json={"scope_id": team_scope.id, "team_id": mine.id, "target_kind": "http", "path_pattern": "/v1/orders"},
    )
    assert admin_http.status_code == 200, admin_http.text
    http_bid = admin_http.json()["id"]

    _as_operator(db, mine)

    # Team operator cannot create, import, modify, or delete HTTP bindings (nor cascade-delete via scope).
    assert (
        client.post(
            "/api/v1/agents/bindings",
            json={"scope_id": team_scope.id, "team_id": mine.id, "target_kind": "http"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/agents/bindings/import",
            json={
                "team_id": mine.id,
                "suggestions": [{"source": "openapi", "scope": "m:api", "target_kind": "http", "path_pattern": "/"}],
            },
        ).status_code
        == 403
    )
    assert client.put(f"/api/v1/agents/bindings/{http_bid}", json={"path_pattern": "/**"}).status_code == 403
    assert client.delete(f"/api/v1/agents/bindings/{http_bid}").status_code == 403
    assert client.delete(f"/api/v1/agents/scopes/{team_scope.id}").status_code == 403

    # Team operator can still create MCP bindings on their own team's server, and cannot flip them to HTTP.
    mcp_r = client.post(
        "/api/v1/agents/bindings",
        json={
            "scope_id": team_scope.id,
            "team_id": mine.id,
            "target_kind": "mcp",
            "mcp_server_id": server.id,
            "tool_glob": "read_*",
        },
    )
    assert mcp_r.status_code == 200, mcp_r.text
    mcp_bid = mcp_r.json()["id"]
    assert client.put(f"/api/v1/agents/bindings/{mcp_bid}", json={"target_kind": "http"}).status_code == 403


def test_identity_team_move_requires_admin_and_revokes_prior_tokens(client, db):
    from app.models.agent_governance import AgentScope, CredentialRevocation
    from app.models.mcp import AgentIdentity
    from app.models.models import UserTeam

    mine, other = _team(db, "mine"), _team(db, "other")
    db.add_all([AgentScope(name="m:read", team_id=mine.id), AgentScope(name="o:payments", team_id=other.id)])
    admin_moved = AgentIdentity(
        team_id=mine.id, name="movable", kind="pat", pat_prefix="mcp_move0001", scopes=["m:read"], enabled=True
    )
    op_ident = AgentIdentity(
        team_id=mine.id, name="op-bot", kind="pat", pat_prefix="mcp_op000001", scopes=["m:read"], enabled=True
    )
    db.add_all([admin_moved, op_ident])
    db.commit()

    # Admin moving an identity without explicit scopes drops old team grants and writes revocation.
    r = client.put(f"/api/v1/mcp/identities/{admin_moved.id}", json={"team_id": other.id})
    assert r.status_code == 200, r.text
    assert r.json()["team_id"] == other.id
    assert r.json()["scopes"] == []
    revoked = db.query(CredentialRevocation).one()
    assert revoked.identity_id == admin_moved.id
    assert json.loads(revoked.marker)["pat_prefix"] == "mcp_move0001"

    # Non-admin cannot move an identity to another team (even if added to both teams) to acquire its scopes.
    op = _as_operator(db, mine)
    r = client.put(
        f"/api/v1/mcp/identities/{op_ident.id}",
        json={"team_id": other.id, "scopes": ["o:payments"]},
    )
    assert r.status_code == 403
    db.add(UserTeam(user_id=op.id, team_id=other.id))
    db.commit()
    r = client.put(
        f"/api/v1/mcp/identities/{op_ident.id}",
        json={"team_id": other.id, "scopes": ["o:payments"]},
    )
    assert r.status_code == 403
    db.refresh(op_ident)
    assert op_ident.team_id == mine.id and op_ident.scopes == ["m:read"]

