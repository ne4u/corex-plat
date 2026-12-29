"""Policies may only use fields that the MCP gateway fills in: it treats any other
as one without a value, so a `deny` policy with a typo would never match."""

import re
from pathlib import Path

import pytest
from app.models.mcp import McpPolicy
from app.services import mcp_config

from shared.expression_core import GOVERNANCE_FIELDS, MCP_FIELDS, mcp_field_error

GATEWAY = Path(__file__).resolve().parents[2] / "mcp-gateway-rs/crates"
BAD = 'mcp.tool.name = "fs__rm"'


@pytest.fixture
def team_id(client):
    return client.post("/api/v1/mcp/teams", json={"name": "Fields", "slug": "fields"}).json()["id"]


def _policy(client, team_id, expression, **kw):
    body = {"team_id": team_id, "name": "no-rm", "expression": expression, "action": "deny", **kw}
    return client.post("/api/v1/mcp/policies", json=body)


@pytest.fixture
def old_policy(db, team_id):
    """One that was saved before the fields were checked."""
    ast = {"type": "compare", "field": "mcp.tool.name", "op": "=", "value": "fs__rm"}
    policy = McpPolicy(
        team_id=team_id, name="old", enabled=True, priority=0, expression=BAD, expression_ast=ast,
        action="deny", applies_to="mcp", log=True, no_log=False,
    )
    db.add(policy)
    db.commit()
    return policy


def test_the_list_of_fields_is_the_one_of_the_gateway():
    def inserted(path, start):
        body = re.search(rf"^(?:pub )?fn {start}\(.*?^}}", (GATEWAY / path).read_text(), re.S | re.M)[0]
        return set(re.findall(r'insert\(\s*"([^"]+)"\.into\(\)', body))

    known = inserted("scan/src/expression.rs", "build_mcp_context") | inserted("policy/src/policy.rs", "build_context")
    assert known - set(GOVERNANCE_FIELDS) == MCP_FIELDS


@pytest.mark.parametrize(
    "field,hint",
    [
        ("mcp.tool.name", "mcp.tool,"),
        ("mcp.arg.path", 'write mcp.arg["path"]'),
        ('mcp.args["path"]', 'write mcp.arg["path"]'),
        ("auth.claims.email", 'write auth.claim["email"]'),
    ],
)
def test_the_error_helps(field, hint):
    assert mcp_field_error(field).startswith(f"unknown field {field!r}")
    assert hint in mcp_field_error(field)


def test_create_and_validate_refuse_an_unknown_field(client, team_id):
    r = _policy(client, team_id, BAD)
    assert r.status_code == 400
    assert "unknown field 'mcp.tool.name'" in r.json()["detail"]
    assert client.get("/api/v1/mcp/policies").json() == []

    checked = client.post("/api/v1/mcp/policies/validate", json={"expression": BAD}).json()
    assert (checked["ok"], checked["error"]) == (False, r.json()["detail"])
    # What can be saved is valid here too, such as a field that is true or false.
    for expression in ('mcp.tool = "fs__rm"', "mcp.tool.destructive"):
        assert client.post("/api/v1/mcp/policies/validate", json={"expression": expression}).json()["ok"] is True
        assert _policy(client, team_id, expression, name=expression).status_code == 200


def test_an_old_policy_can_be_turned_off_but_not_on(client, old_policy):
    url = f"/api/v1/mcp/policies/{old_policy.id}"
    # The dialog sends all of it.
    off = {"name": "renamed", "enabled": False, "expression": BAD, "action": "deny"}
    r = client.put(url, json=off)
    assert r.status_code == 200, r.text
    assert (r.json()["name"], r.json()["enabled"]) == ("renamed", False)
    assert r.json()["expression_ast"]["field"] == "mcp.tool.name"

    assert client.put(url, json={"enabled": True}).status_code == 400
    assert client.put(url, json={"expression": 'mcp.tool.nam = "x"'}).status_code == 400
    r = client.put(url, json={"enabled": True, "expression": 'mcp.tool = "fs__rm"'})
    assert r.status_code == 200
    assert r.json()["expression_ast"]["field"] == "mcp.tool"


def test_an_old_policy_does_not_break_apply(db, old_policy, caplog, monkeypatch, tmp_path):
    monkeypatch.setattr(mcp_config.settings, "MCP_CONFIG_PATH", str(tmp_path / "mcp" / "config.json"))
    path = mcp_config.write_config_bundle(db)
    assert Path(path).with_name("config.bundle.json").exists()
    assert [p["expression"] for p in mcp_config.build_config_bundle(db)["policies"]] == [BAD]
    assert "MCP policy 'old' does not work as written: unknown field 'mcp.tool.name'" in caplog.text
