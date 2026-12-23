"""Unified agent governance: bundle section, identities, chains, fixtures."""

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parents[2] / "crates" / "corex-identity" / "tests" / "fixtures"


def _team(db, slug="gov"):
    from app.models.models import Team

    team = Team(name=slug, slug=slug)
    db.add(team)
    db.commit()
    return team


def _enable(db):
    from app.services.settings import set_setting

    set_setting(db, "agent_governance_enabled", "true")


class FakeValkey:
    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, ex=None):
        self.data[key] = value


# ---- bundle section ----


def test_governance_section_in_both_bundles(db):
    from app.models.mcp import AgentIdentity, AgentPolicy
    from app.services.mcp_config import build_config_bundle
    from app.services.policy_agent import generate_bundle

    team = _team(db)
    _enable(db)
    db.add(AgentIdentity(team_id=team.id, name="bot", kind="pat", scopes=["billing:read"], max_delegation_depth=1))
    db.add(AgentPolicy(team_id=team.id, name="mcp-only", expression="true", action="allow", applies_to="mcp"))
    db.add(AgentPolicy(team_id=team.id, name="both", expression="true", action="deny", applies_to="both"))
    db.add(AgentPolicy(team_id=None, name="http-global", expression="true", action="deny", applies_to="http"))
    db.add(AgentPolicy(team_id=None, name="both-global", expression="true", action="deny", applies_to="both"))
    db.commit()

    mcp = build_config_bundle(db)
    agent = json.loads(generate_bundle(db))
    mg, hg = mcp["governance"], agent["governance"]

    assert mg["version"] == hg["version"] and len(mg["version"]) == 16
    assert mg["enabled"] and hg["enabled"]
    # The gateway reads top-level identities; the policy agent has only the section.
    assert mg["identities"] == []
    assert [i["name"] for i in hg["identities"]] == ["bot"]
    assert hg["identities"][0]["scopes"] == ["billing:read"]
    assert hg["identities"][0]["max_delegation_depth"] == 1
    assert mcp["identities"][0]["scopes"] == ["billing:read"]

    assert sorted(p["name"] for p in mcp["policies"]) == ["both", "mcp-only"]
    assert [p["name"] for p in mg["policies"]] == ["both-global"]
    assert sorted(p["name"] for p in hg["policies"]) == ["both", "both-global", "http-global"]
    assert hg["assertion_secret"] and len(hg["assertion_secret"]) == 64


def test_governance_disabled_has_no_secret(db):
    from app.services.agent_governance import build_governance_section

    section = build_governance_section(db, "http")
    assert section["enabled"] is False
    assert section["assertion_secret"] is None
    assert section["http"]["anonymous"] == "deny"
    assert section["approval"] == {"ttl_secs": 900, "uses": 1}


def test_bundle_previews_redact_governance_secrets(db):
    from app.models.mcp import AgentIdentity
    from app.services.policy_agent import generate_bundle, redact_bundle_text

    team = _team(db)
    _enable(db)
    db.add(AgentIdentity(team_id=team.id, name="bot", kind="pat", pat_hash="$2b$12$secret", pat_prefix="mcp_ab"))
    db.commit()
    text = redact_bundle_text(generate_bundle(db))
    assert "$2b$12$secret" not in text
    gov = json.loads(text)["governance"]
    assert gov["assertion_secret"] == "********"


def test_revocation_written_to_all_namespaces(db):
    from app.services.revocations import publish_identity, save_identity

    fake = FakeValkey()
    save_identity(db, 7, "mcp_abcd")
    db.commit()
    publish_identity(db, fake, 7)
    assert json.loads(fake.data["cx:gov:rev:identity:7"])["pat_prefix"] == "mcp_abcd"
    assert fake.data["mcp:gw:rev:identity:7"] == fake.data["cx:gov:rev:identity:7"]
    assert float(fake.data["mcp:rev:identity:7"]) == json.loads(fake.data["cx:gov:rev:identity:7"])["ts"]


# ---- identities ----


def test_jwk_thumbprint_rfc7638():
    from app.services.agent_governance import jwk_thumbprint

    jwk = {
        "kty": "RSA",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        "e": "AQAB",
        "alg": "RS256",
        "kid": "2011-04-29",
    }
    assert jwk_thumbprint(jwk) == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


def test_wba_identity_api_derives_thumbprints(client, db):
    from app.services.agent_governance import jwk_thumbprint

    team = _team(db)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}
    resp = client.post(
        "/api/v1/mcp/identities",
        json={"team_id": team.id, "name": "crawler", "kind": "wba", "wba_jwks": {"keys": [jwk]},
              "scopes": ["docs:read", "docs:read"]},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["wba_key_thumbprints"] == [jwk_thumbprint(jwk)]
    assert body["scopes"] == ["docs:read"]

    bad = client.post(
        "/api/v1/mcp/identities",
        json={"team_id": team.id, "name": "c2", "kind": "wba", "wba_signature_agent": "http://insecure.example"},
    )
    assert bad.status_code == 422


# ---- parity with corex-identity fixtures ----


def test_section_shape_matches_rust_fixture(db):
    from app.models.agent_governance import AgentBudget, AgentScope, ScopeBinding
    from app.models.mcp import AgentIdentity, AgentPolicy
    from app.services.agent_governance import build_governance_section
    from app.services.agent_tokens import ensure_issuer_key

    fixture = json.loads((FIXTURES / "governance_section.json").read_text())
    team = _team(db)
    _enable(db)
    ensure_issuer_key(db)
    scope = AgentScope(team_id=team.id, name="billing:write")
    db.add(scope)
    db.flush()
    db.add(ScopeBinding(scope_id=scope.id, team_id=team.id, target_kind="http", methods=["post"]))
    db.add(AgentBudget(slug="b", name="b", limit_value=10))
    db.add(AgentIdentity(team_id=team.id, name="bot", kind="pat"))
    db.add(AgentPolicy(team_id=None, name="p", expression="true", action="deny", applies_to="http"))
    db.commit()

    section = build_governance_section(db, "http")
    assert set(section) == set(fixture)
    for key in ("identities", "policies", "bindings", "budgets", "teams", "scopes"):
        assert set(section[key][0]) == set(fixture[key][0]), key
    assert set(section["issuer"]) == set(fixture["issuer"])
    assert set(section["http"]) == set(fixture["http"])
    assert section["bindings"][0]["methods"] == ["POST"]


# Fields the engines read as `Option`: any other null makes them refuse the whole bundle.
_OPTIONAL = {
    "identities": {
        "description", "pat_hash", "pat_prefix", "jwt_issuer", "jwt_audience", "jwt_jwks_url", "wba_signature_agent",
        "wba_jwks", "expires_at", "idp_source", "idp_external_id", "idp_user_info",
    },
    "policies": {"team_id", "expression_ast"},
    "bindings": {
        "team_id", "backend_id", "path_pattern", "mcp_server", "tool_glob", "resource_glob", "prompt_glob",
    },
    "budgets": {"team_id", "identity_id", "scope", "usage_header", "usage_path"},
    "teams": set(),
    "scopes": {"team_id"},
}


def test_empty_columns_never_reach_the_engines_as_null(db):
    from app.models.agent_governance import AgentBudget, AgentScope, ScopeBinding
    from app.models.mcp import AgentIdentity, AgentPolicy
    from app.services.agent_governance import build_governance_section
    from app.services.mcp_config import build_config_bundle

    team = _team(db)
    _enable(db)
    scope = AgentScope(team_id=team.id, name="billing:write")
    db.add(scope)
    db.flush()
    rows = [
        AgentIdentity(team_id=team.id, name="bot"),
        ScopeBinding(scope_id=scope.id, target_kind="http"),
        AgentBudget(slug="b", name="b", limit_value=10),
        AgentPolicy(name="p", expression="true", applies_to="http"),
    ]
    db.add_all(rows)
    db.commit()
    for row in rows:
        for col in row.__table__.columns:
            if col.nullable and col.name not in ("enabled", "applies_to"):
                setattr(row, col.name, None)
    db.commit()

    section = build_governance_section(db, "http")
    section["identities"] += build_config_bundle(db)["identities"]
    for key, optional in _OPTIONAL.items():
        assert section[key], key
        for record in section[key]:
            assert {k for k, v in record.items() if v is None} <= optional, key
    assert [i["subject"] for i in section["identities"]] == ["bot", "bot"]


@pytest.mark.parametrize("empty", [None, ""])
@pytest.mark.parametrize("kind", ["pat", "jwt"])
def test_clearing_the_subject_falls_back_to_the_name(client, db, kind, empty):
    """As on creation. For a JWT identity an empty subject would let every login of its issuer in."""
    from app.services.mcp_config import build_config_bundle
    from app.services.policy_agent import generate_bundle

    team = _team(db)
    body = {"team_id": team.id, "name": "bot", "kind": kind, "subject": "auth0|1", "jwt_issuer": "https://idp.example.com/"}
    iid = client.post("/api/v1/mcp/identities", json=body).json()["id"]

    def subjects():
        db.expire_all()
        agent = json.loads(generate_bundle(db))["governance"]["identities"]
        return {i["subject"] for i in [*agent, *build_config_bundle(db)["identities"]]}

    assert subjects() == {"auth0|1"}
    # The UI sends null for an empty field.
    r = client.put(f"/api/v1/mcp/identities/{iid}", json={**body, "subject": empty})
    assert r.status_code == 200 and r.json()["subject"] == "bot"
    assert subjects() == {"bot"}
    r = client.put(f"/api/v1/mcp/identities/{iid}", json={"name": "renamed", "subject": empty})
    assert r.json()["subject"] == "renamed" and subjects() == {"renamed"}
    # Leaving the field out changes nothing.
    assert client.put(f"/api/v1/mcp/identities/{iid}", json={"name": "bot"}).json()["subject"] == "renamed"


def test_negative_cost_units_cannot_be_imported_or_reach_the_engines(client, db):
    from app.models.agent_governance import AgentScope, ScopeBinding
    from app.services.agent_governance import binding_records

    from tests.factories import make_backend

    backend = make_backend(db, name="api")
    db.commit()
    suggestion = {
        "source": "openapi", "scope": "billing:read", "target_kind": "http", "backend_id": backend.id,
        "methods": ["GET"], "path_pattern": "/v1", "cost_units": -1,
    }
    r = client.post("/api/v1/agents/bindings/import", json={"suggestions": [suggestion]})
    assert r.status_code == 422, r.text
    scope = AgentScope(name="billing:write")
    db.add(scope)
    db.flush()
    db.add(ScopeBinding(scope_id=scope.id, target_kind="http", cost_units=-1))
    db.commit()
    assert [b["cost_units"] for b in binding_records(db)] == [0]


def test_canonical_json_fixtures():
    cases = json.loads((FIXTURES / "hash_cases.json").read_text())["canonical"]
    for case in cases:
        got = json.dumps(case["value"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        assert got == case["expect"]


# ---- delegation parity with corex-identity ----


@pytest.mark.parametrize("case", json.loads((FIXTURES / "delegation_cases.json").read_text())["cases"],
                         ids=lambda c: c["name"])
def test_delegation_fixtures(case):
    from app.services.agent_tokens import TokenExchangeError, resolve_chain

    identities = json.loads((FIXTURES / "delegation_cases.json").read_text())["identities"]
    expect = case["expect"]
    if expect.get("error"):
        with pytest.raises(TokenExchangeError):
            resolve_chain(case["claims"], identities)
        return
    r = resolve_chain(case["claims"], identities)
    assert r.acting["id"] == expect["acting"]
    assert [m.sub for m in r.chain] == expect["chain"]
    assert r.scopes == expect["scopes"]


# ---- HTTP data plane wiring ----


def test_log_format_exports_principal_vars_only_when_enabled(db):
    from app.services import angie

    assert "principal_id" not in angie._json_log_fields(db)
    _enable(db)
    fields = angie._json_log_fields(db)
    assert fields["principal_id"] == "$xngin_principal_id"
    assert fields["gov_decision"] == "$xngin_gov_decision"
    assert fields["bot_key_id"] == "$xngin_bot_key_id"


def test_http_gates_follow_governed_targets_and_budgets(db):
    from app.models.agent_governance import AgentBudget
    from app.services.agent_governance import http_gates
    from app.services.settings import set_setting

    set_setting(db, "agent_governance_http_listeners", "[3]")
    set_setting(db, "agent_governance_http_backends", "[4, 5]")
    assert http_gates(db)["listener_ids"] == set()
    _enable(db)
    gates = http_gates(db)
    assert gates["listener_ids"] == {3} and gates["backend_ids"] == {4, 5}
    assert gates["response"] is False
    db.add(AgentBudget(slug="req", name="req", metric="requests", window="day", limit_value=10, applies_to="http"))
    db.commit()
    assert http_gates(db)["response"] is False
    db.add(AgentBudget(slug="tok", name="tok", metric="tokens", window="day", limit_value=10, applies_to="both"))
    db.commit()
    assert http_gates(db)["response"] is True


# ---- expression parity ----


def _expr_cases():
    doc = json.loads((FIXTURES / "expr_governance.json").read_text())
    return [(doc, c) for c in doc["cases"]]


@pytest.mark.parametrize("doc,case", _expr_cases(), ids=lambda v: v.get("name", "") if isinstance(v, dict) else "")
def test_expression_fixtures_python(doc, case):
    from app.services import mcp_policies  # noqa: F401  (shared/ on sys.path)

    from shared.expression_core import evaluate, parse_expression

    ast = parse_expression(case["expression"], bool_fields=set(doc["bool_fields"]))
    # The policy agent evaluates the stored AST; it must be what the backend emits.
    assert ast == case["ast"], f"{case['name']}: regenerate the fixture AST"
    ctx = dict(doc["contexts"][case["context"]])
    assert evaluate(ast, ctx) is case["expect"], case["name"]


def test_policy_validation_rejects_unknown_governance_fields():
    from app.services.agent_scopes import parse_policy_expression

    parse_policy_expression("budget.llm.remaining_pct < 5", "both")
    for bad in ("principal.idd = 1", "budget.llm = 1", "target.server = \"x\""):
        with pytest.raises(ValueError, match="unknown governance field"):
            parse_policy_expression(bad, "both")
