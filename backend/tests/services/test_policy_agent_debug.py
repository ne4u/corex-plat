"""Policy-agent debug overview aggregator."""

from app.services import policy_agent_debug


def test_overview_unavailable_when_stats_missing(monkeypatch):
    monkeypatch.setattr(policy_agent_debug, "_agent_get", lambda path: None)
    out = policy_agent_debug.get_policy_agent_overview()
    assert out["available"] is False
    assert out["stats"] is None


def test_overview_merges_stats_health_and_state(monkeypatch):
    payloads = {
        "/debug/stats": {
            "bundle_version": 7,
            "boot_id": "abc",
            "uptime_secs": 12,
            "xnap": {"requests": 3},
            "bundle": {"security_rules": 2},
        },
        "/debug/health": {"be1/srv1": {"up": True, "consec_fail": 0}},
        "/debug/state": {"enabled": True},
    }
    monkeypatch.setattr(
        policy_agent_debug,
        "_agent_get",
        lambda path: payloads.get(path),
    )
    out = policy_agent_debug.get_policy_agent_overview()
    assert out["available"] is True
    assert out["stats"]["bundle_version"] == 7
    assert out["stats"]["xnap"]["requests"] == 3
    assert out["health"]["be1/srv1"]["up"] is True
    assert out["state"]["enabled"] is True
