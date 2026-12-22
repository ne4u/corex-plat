"""Unified agent audit: both samplers feed agent_events, joinable by trace id."""

import json

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"


def _http_line(decision, status=0, **extra):
    line = {
        "time": 1766300000,
        "unique_id": "u-1",
        "client_ip": "10.0.0.5",
        "uri": "/v1/orders?id=7",
        "host": "api.example.com",
        "module": "governance",
        "action": "deny" if status else "pass",
        "status": status,
        "msg": "x",
        "plane": "http",
        "principal_id": 7,
        "principal_name": "ci-bot",
        "team_id": 3,
        "cred_kind": "pat",
        "key_id": None,
        "root_subject": "ci-bot",
        "chain": [{"sub": "ci-bot", "iid": 7}],
        "decision": decision,
        "scope": "orders:write",
        "approval_id": "",
        "budget": None,
        "trace_id": TRACE,
        **extra,
    }
    return json.dumps(line, separators=(",", ":")) + "\n"


def _mcp_event(decision, **extra):
    return json.dumps(
        {
            "ts": "2025-12-21T10:00:00Z",
            "request_id": "r-1",
            "session_id": "s",
            "identity_id": 7,
            "identity_name": "ci-bot",
            "team_id": 3,
            "server_name": "jira",
            "method": "tools/call",
            "tool": "jira__delete_issue",
            "action": "deny",
            "status": "error",
            "cred_kind": "pat",
            "root_subject": "ci-bot",
            "decision": decision,
            "scope": "jira:admin",
            "approval_id": "apr_abc",
            "trace_id": TRACE,
            **extra,
        }
    ) + "\n"


def test_samplers_route_governance_events(client, db, tmp_path):
    from app.models.agent_governance import AgentEvent
    from app.models.mcp import McpEvent
    from app.models.models import WafMetric
    from app.services import mcp_metrics, waf_metrics
    from app.services.settings import set_setting

    waf_log = tmp_path / "policy-agent.log"
    waf_log.write_text(
        _http_line("allow")
        + _http_line("deny:insufficient_scope", status=403)
        + json.dumps({"time": 1, "unique_id": "w", "module": "rules", "action": "deny", "status": 403,
                      "rule_id": 942100, "msg": "SQLi", "uri": "/x"}) + "\n"
    )
    waf_metrics._ingest_file(str(waf_log), 0, db, None)

    mcp_log = tmp_path / "events.ndjson"
    mcp_log.write_text(_mcp_event("approval_pending") + json.dumps({"ts": "2025-12-21T10:00:01Z", "method": "tools/list"}) + "\n")
    mcp_metrics._ingest_file(str(mcp_log), 0, db)
    db.commit()
    # Governance disabled: MCP decisions are not mirrored.
    assert db.query(AgentEvent).filter(AgentEvent.plane == "mcp").count() == 0
    assert db.query(McpEvent).count() == 2

    set_setting(db, "agent_governance_enabled", "true")
    mcp_metrics._ingest_file(str(mcp_log), 0, db)
    db.commit()

    # Governance lines are kept out of WAF metrics.
    assert [m.rule_id for m in db.query(WafMetric).all()] == ["942100"]
    http = db.query(AgentEvent).filter(AgentEvent.plane == "http").order_by(AgentEvent.id).all()
    assert [e.decision for e in http] == ["allow", "deny:insufficient_scope"]
    assert http[0].target == "api.example.com/v1/orders" and http[0].status is None
    assert http[1].status == 403 and http[1].chain == [{"sub": "ci-bot", "iid": 7}]
    assert http[0].approval_id is None and http[0].budget is None

    r = client.get("/api/v1/agents/events", params={"trace_id": TRACE})
    assert r.status_code == 200, r.text
    rows = r.json()
    assert {e["plane"] for e in rows} == {"http", "mcp"}
    mcp = next(e for e in rows if e["plane"] == "mcp")
    assert mcp["target"] == "mcp:jira/jira__delete_issue"
    assert mcp["approval_id"] == "apr_abc" and mcp["detail"]["method"] == "tools/call"

    r = client.get("/api/v1/agents/events", params={"decision": "deny"})
    assert [e["decision"] for e in r.json()] == ["deny:insufficient_scope"]
    r = client.get("/api/v1/agents/events", params={"decision": "deny:insufficient_scope"})
    assert len(r.json()) == 1
    assert client.get("/api/v1/agents/events", params={"decision": "den"}).json() == []
    r = client.get("/api/v1/agents/events", params={"plane": "mcp", "identity_id": 7})
    assert len(r.json()) == 1
    assert client.get("/api/v1/agents/events", params={"plane": "ftp"}).status_code == 422


def test_events_are_team_scoped(client, db):
    from app.api.deps import get_current_user
    from app.main import app
    from app.models.agent_governance import AgentEvent
    from app.models.models import Team, User

    team = Team(name="mine", slug="mine")
    db.add(team)
    db.commit()
    db.add_all([AgentEvent(plane="http", team_id=team.id, decision="allow"),
                AgentEvent(plane="http", team_id=team.id + 100, decision="allow")])
    member = User(username="member", email="m@example.com", hashed_password="x", role="operator", is_admin=False)
    db.add(member)
    db.commit()

    import app.api.v1.agents as agents_api

    original = app.dependency_overrides.get(get_current_user)
    app.dependency_overrides[get_current_user] = lambda: member
    try:
        agents_api.get_user_team_ids, saved = (lambda _db, _u: [team.id]), agents_api.get_user_team_ids
        try:
            rows = client.get("/api/v1/agents/events").json()
        finally:
            agents_api.get_user_team_ids = saved
    finally:
        app.dependency_overrides[get_current_user] = original
    assert [e["team_id"] for e in rows] == [team.id]


def test_parsers_ignore_unrelated_lines():
    from app.services import agent_events

    assert agent_events.from_http_line('{"module":"rules","action":"deny"}') is None
    assert agent_events.from_http_line("not json governance") is None
    assert agent_events.from_mcp_event({"method": "tools/list"}) is None
    ev = agent_events.from_http_line(_http_line("allow", chain="bogus", principal_id="x"))
    assert ev.chain is None and ev.identity_id is None
