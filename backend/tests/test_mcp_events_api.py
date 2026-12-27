"""MCP event list and alert history: action names and which events a user sees."""

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture
def team(db):
    from app.models.mcp import Team

    team = Team(name="mine", slug="mine")
    db.add(team)
    db.commit()
    return team


@pytest.fixture
def ingest(db, tmp_path):
    """Store events as the sampler does, from lines as the gateway writes them."""
    from app.services import mcp_metrics

    def _ingest(*events):
        log = tmp_path / "events.ndjson"
        lines = [
            json.dumps({"ts": f"2026-12-20T10:00:{i:02d}Z", "request_id": f"r{i}", "method": "tools/call", **e})
            for i, e in enumerate(events)
        ]
        log.write_text("\n".join(lines) + "\n")
        mcp_metrics._ingest_file(str(log), 0, db)
        db.commit()

    return _ingest


@pytest.fixture
def as_operator(client, db):
    """Requests of the client come from an operator, who is in no team yet."""
    from app.core.dependencies import get_current_user
    from app.main import app
    from app.models.models import User

    operator = User(username="operator", role="operator", is_admin=False, hashed_password="x")
    db.add(operator)
    db.commit()
    original = app.dependency_overrides[get_current_user]
    app.dependency_overrides[get_current_user] = lambda: operator
    yield operator
    app.dependency_overrides[get_current_user] = original


def _history(client):
    resp = client.get("/api/v1/mcp/alerts/history")
    assert resp.status_code == 200
    return resp.json()


def test_policy_denial_is_in_the_alert_history(client, team, ingest):
    ingest(
        {"team_id": team.id, "action": "allow", "status": "ok"},
        {"team_id": team.id, "action": "deny", "status": "policy_denied", "error": "Policy denied: no-delete"},
    )
    (alert,) = _history(client)
    assert alert["event_type"] == "deny"
    assert alert["message"] == "Policy denied: no-delete"


def test_alert_history_has_the_refusals_only(client, team, ingest):
    ingest(
        {"team_id": team.id, "action": "allow", "status": "upstream_error"},
        {"team_id": team.id, "action": "approval_pending", "status": "approval_required"},
        {"action": "ip_rate_limited", "status": "rate_limited"},
        {"team_id": team.id, "action": "dlp_blocked", "status": "dlp_blocked"},
        {"team_id": team.id, "action": "guardrail_blocked", "status": "guardrail_blocked_response"},
        {"team_id": team.id, "action": "blocked", "status": "scan_blocked"},
        {"team_id": team.id, "action": "deny", "status": "budget_exceeded"},
        {"team_id": team.id, "action": "rate_limited", "status": "concurrent_limit"},
        {"action": "auth_failed", "status": "auth_failed"},
    )
    assert [a["event_type"] for a in _history(client)] == [
        "auth_failed",
        "rate_limited",
        "deny",
        "blocked",
        "guardrail_blocked",
        "dlp_blocked",
    ]


@pytest.mark.parametrize("action", ["auth_failed", "ip_rate_limited", "invalid_origin", "gateway_disabled"])
def test_admin_finds_events_without_a_team(client, team, ingest, action):
    ingest({"team_id": team.id, "action": "allow", "status": "ok"}, {"action": action, "status": "error"})
    body = client.get("/api/v1/mcp/events", params={"action": action}).json()
    assert body["total"] == 1
    assert body["events"][0]["action"] == action


def test_member_sees_only_events_of_their_teams(client, db, team, ingest, as_operator):
    from app.models.mcp import UserTeam

    db.add(UserTeam(user_id=as_operator.id, team_id=team.id))
    db.commit()
    ingest(
        {"team_id": team.id, "action": "deny", "status": "policy_denied", "error": "mine"},
        {"team_id": team.id + 1, "action": "deny", "status": "policy_denied", "error": "other"},
        {"action": "auth_failed", "status": "auth_failed", "error": "no team"},
    )
    assert [e["error"] for e in client.get("/api/v1/mcp/events").json()["events"]] == ["mine"]
    assert [a["message"] for a in _history(client)] == ["mine"]


def test_operator_without_a_team_sees_no_events(client, team, ingest, as_operator):
    ingest(
        {"team_id": team.id, "action": "deny", "status": "policy_denied"},
        {"action": "auth_failed", "status": "auth_failed"},
    )
    assert client.get("/api/v1/mcp/events").json() == {"events": [], "total": 0}
    assert _history(client) == []


def _gateway_actions() -> set[str]:
    """Every action that the gateway writes. rustfmt puts each argument on a
    line of its own, and the action is argument 9 (4 before authentication)."""
    src = (REPO / "mcp-gateway-rs/crates/gateway/src/protocol.rs").read_text()
    calls = re.findall(r'\blog_event(?:_with)?\((?:\n[^\n]+,){8}\n\s+"(\w+)",', src)
    calls += re.findall(r'\blog_event_unauth\((?:\n[^\n]+,){3}\n\s+"(\w+)",', src)
    # enforce_call_gate sets action and status in a match first.
    calls += re.findall(r'"(\w+)"\.to_string\(\),\s+"\w+"\.to_string\(\)', src)
    return set(calls)


def test_action_names_are_those_of_the_gateway():
    from app.api.v1.mcp import ALERT_ACTIONS

    actions = _gateway_actions()
    assert {"allow", "deny", "auth_failed", "approval_pending"} <= actions
    assert set(ALERT_ACTIONS) <= actions

    # The options of the event filter, and the colors.
    ts = (REPO / "frontend/src/components/mcp/eventActions.ts").read_text()
    options = re.findall(r"^  (\w+): '", ts, re.M)
    assert sorted(options) == sorted(actions)
