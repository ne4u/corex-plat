"""Agent budgets: CRUD validation, bundle sections on both planes, and the
current-window usage view."""

import json
from datetime import UTC, datetime

import pytest


@pytest.fixture(autouse=True)
def _no_bundle_write(monkeypatch):
    monkeypatch.setattr("app.services.mcp_config.write_config_bundle", lambda db: "")


def _team(db, slug="budg"):
    from app.models.models import Team

    team = Team(name=slug, slug=slug)
    db.add(team)
    db.commit()
    return team


def _budget(team_id, **kw):
    return {"slug": "llm_tokens", "name": "LLM tokens", "team_id": team_id, "metric": "tokens",
            "limit_value": 1000, "usage_path": "usage.total_tokens", **kw}


def test_budget_crud_and_validation(client, db):
    from app.models.mcp import AgentIdentity

    team = _team(db)
    other = _team(db, "other")
    ident = AgentIdentity(team_id=other.id, name="bot", kind="pat")
    db.add(ident)
    db.commit()

    r = client.post("/api/v1/agents/budgets", json=_budget(team.id))
    assert r.status_code == 200, r.text
    bid = r.json()["id"]
    assert r.json()["on_exceed"] == "block" and r.json()["window"] == "day"

    assert client.post("/api/v1/agents/budgets", json=_budget(team.id)).status_code == 409
    assert client.post("/api/v1/agents/budgets", json=_budget(team.id, slug="Bad.Slug")).status_code == 422
    assert client.post("/api/v1/agents/budgets", json=_budget(team.id, slug="x", limit_value=0)).status_code == 422
    r = client.post("/api/v1/agents/budgets", json=_budget(team.id, slug="x", identity_id=ident.id))
    assert r.status_code == 422 and "another team" in r.text
    r = client.post("/api/v1/agents/budgets", json=_budget(team.id, slug="x", metric="requests"))
    assert r.status_code == 422

    r = client.put(f"/api/v1/agents/budgets/{bid}", json={"on_exceed": "require_approval", "usage_path": None})
    assert r.status_code == 200
    assert r.json()["on_exceed"] == "require_approval" and r.json()["usage_path"] is None
    assert [b["slug"] for b in client.get("/api/v1/agents/budgets").json()] == ["llm_tokens"]
    assert client.delete(f"/api/v1/agents/budgets/{bid}").status_code == 200
    assert client.get("/api/v1/agents/budgets").json() == []


def test_budgets_reach_both_bundles_by_plane(client, db):
    from app.services.mcp_config import build_config_bundle
    from app.services.policy_agent import generate_bundle

    team = _team(db)
    client.put("/api/v1/agents/settings", json={"enabled": True})
    client.post("/api/v1/agents/budgets", json=_budget(team.id, applies_to="mcp"))
    client.post("/api/v1/agents/budgets", json=_budget(team.id, slug="api_calls", metric="requests",
                                                       usage_path=None, applies_to="http", limit_value=50))
    client.post("/api/v1/agents/budgets", json=_budget(team.id, slug="spend", metric="cost_micros",
                                                       usage_header="X-Usage-Cost", usage_path=None))

    mcp = build_config_bundle(db)["governance"]["budgets"]
    http = json.loads(generate_bundle(db))["governance"]["budgets"]
    assert sorted(b["slug"] for b in mcp) == ["llm_tokens", "spend"]
    assert sorted(b["slug"] for b in http) == ["api_calls", "spend"]
    spend = next(b for b in http if b["slug"] == "spend")
    assert spend["limit"] == 1000 and spend["usage_header"] == "X-Usage-Cost" and spend["per"] == "identity"


def test_budget_usage_reads_current_window(client, db, monkeypatch):
    from app.api.v1.agents import _budget_period_start

    team = _team(db)
    bid = client.post("/api/v1/agents/budgets", json=_budget(team.id)).json()["id"]
    start = _budget_period_start("day")

    class Fake:
        data = {
            f"cx:gov:bud:{bid}:i7:{start}": "250",
            f"cx:gov:bud:{bid}:i9:{start}": "1000",
            f"cx:gov:bud:{bid}:i7:{start - 86400}": "999",
        }

        def scan_iter(self, match, count):
            import fnmatch

            return [k for k in self.data if fnmatch.fnmatchcase(k, match)]

        def mget(self, keys):
            return [self.data.get(k) for k in keys]

    monkeypatch.setattr("app.services.agent_approvals._client", lambda: Fake())
    rows = {r["subject"]: r for r in client.get("/api/v1/agents/budgets/usage").json()}
    assert set(rows) == {"i7", "i9"}
    assert rows["i7"]["used"] == 250 and rows["i7"]["remaining_pct"] == 75
    assert rows["i9"]["remaining_pct"] == 0

    monkeypatch.setattr("app.services.agent_approvals._client", lambda: None)
    assert client.get("/api/v1/agents/budgets/usage").status_code == 503


def test_period_start_matches_utc_calendar():
    from app.api.v1.agents import _budget_period_start

    now = datetime(2026, 12, 21, 15, 42, 7, tzinfo=UTC)
    assert _budget_period_start("hour", now) == int(datetime(2026, 12, 21, 15, tzinfo=UTC).timestamp())
    assert _budget_period_start("day", now) == int(datetime(2026, 12, 21, tzinfo=UTC).timestamp())
    assert _budget_period_start("month", now) == int(datetime(2026, 12, 1, tzinfo=UTC).timestamp())
