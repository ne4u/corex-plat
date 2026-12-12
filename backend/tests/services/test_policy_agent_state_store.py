"""Tests for HA shared policy-state bundle emission."""

import json

from app.models.routing import RateLimit
from app.models.waf import WafRule
from app.services import policy_agent
from app.services.policy_agent import generate_bundle
from app.services.settings import set_setting


def _bundle(db) -> dict:
    return json.loads(generate_bundle(db))


def test_state_store_disabled_for_single_agent_even_with_sentinel(db):
    """Sentinel existing for other services must not activate policy-state
    sharing. Only HA enabled or multiple configured agents do."""
    set_setting(db, "ha_enabled", "false")
    set_setting(db, "agent_ha_replicas", "1")
    set_setting(db, "valkey_sentinel_enabled", "true")
    set_setting(db, "valkey_sentinel_hosts", "valkey-sentinel:26379")

    sec = _bundle(db)["state_store"]
    assert sec["enabled"] is False
    assert sec["mode"] == "disabled"
    # The topology remains available to independent CAPTCHA/transform
    # clients; it must not activate shared policy counters by itself.
    assert sec["sentinel"]["nodes"] == ["valkey-sentinel:26379"]


def test_state_store_direct_when_agent_replicas_over_one(db):
    set_setting(db, "ha_enabled", "false")
    set_setting(db, "agent_ha_replicas", "2")
    set_setting(db, "valkey_sentinel_enabled", "false")

    sec = _bundle(db)["state_store"]
    assert sec["enabled"] is True
    assert sec["mode"] == "direct"
    assert sec["direct"]["host"]
    assert sec["direct"]["port"]


def test_state_store_sentinel_when_ha_and_sentinel_configured(db):
    set_setting(db, "ha_enabled", "true")
    set_setting(db, "valkey_sentinel_enabled", "true")
    set_setting(db, "valkey_sentinel_hosts", "sentinel-a:26379,sentinel-b:26379")
    set_setting(db, "valkey_sentinel_service", "policy-master")

    sec = _bundle(db)["state_store"]
    assert sec["enabled"] is True
    assert sec["mode"] == "sentinel"
    assert sec["sentinel"]["master_name"] == "policy-master"
    assert sec["sentinel"]["nodes"] == ["sentinel-a:26379", "sentinel-b:26379"]


def test_state_store_enabled_when_ha_even_with_one_configured_agent(db):
    """HA enabled is itself the configured multi-agent dataplane signal."""
    set_setting(db, "ha_enabled", "true")
    set_setting(db, "agent_ha_replicas", "1")
    set_setting(db, "valkey_sentinel_enabled", "false")

    sec = _bundle(db)["state_store"]
    assert sec["enabled"] is True
    assert sec["mode"] == "direct"


def test_policy_state_shared_never_is_rollback(db, monkeypatch):
    set_setting(db, "ha_enabled", "true")
    monkeypatch.setattr(policy_agent.settings, "POLICY_STATE_SHARED", "never")

    sec = _bundle(db)["state_store"]
    assert sec["enabled"] is False
    assert sec["mode"] == "disabled"


def test_policy_state_shared_never_still_emits_sentinel_topology(db, monkeypatch):
    """Rollback disables policy sharing, not independent CAPTCHA/transform
    Sentinel discovery."""
    set_setting(db, "ha_enabled", "true")
    set_setting(db, "valkey_sentinel_enabled", "true")
    set_setting(db, "valkey_sentinel_hosts", "valkey-sentinel:26379")
    monkeypatch.setattr(policy_agent.settings, "POLICY_STATE_SHARED", "never")

    sec = _bundle(db)["state_store"]
    assert sec["enabled"] is False
    assert sec["mode"] == "disabled"
    assert sec["sentinel"]["nodes"] == ["valkey-sentinel:26379"]


def test_valkey_url_connection_params_and_legacy_url(monkeypatch):
    monkeypatch.setattr(
        policy_agent.settings,
        "VALKEY_URL",
        "valkey://acluser:p%40ss%2Fword@valkey.example:6380/2",
    )

    host, port, db, password, username = policy_agent.valkey_connection_params(policy_agent.settings)
    assert (host, port, db, password, username) == (
        "valkey.example",
        6380,
        2,
        "p@ss/word",
        "acluser",
    )
    assert policy_agent._valkey_url() == "valkey://acluser:p%40ss%2Fword@valkey.example:6380/2"

    monkeypatch.setattr(policy_agent.settings, "VALKEY_URL", "valkey://[2001:db8::10]:6380/3")
    assert policy_agent._valkey_url() == "valkey://[2001:db8::10]:6380/3"


def test_rate_limit_consistency_algorithm_emitted(db):
    db.add(
        RateLimit(
            name="shared-rl",
            limit_type="basic",
            events=10,
            window_seconds=60,
            consistency="local",
            algorithm="gcra",
        )
    )
    db.commit()

    rows = _bundle(db)["rate_limits"]
    row = next(r for r in rows if r["name"] == "shared-rl")
    assert row["consistency"] == "local"
    assert row["algorithm"] == "gcra"


def test_waf_profile_rate_consistency_algorithm_emitted(db):
    db.add(
        WafRule(
            name="waf-profile",
            rate_enabled=True,
            rate_events=5,
            rate_window_seconds=30,
            rate_consistency="local",
            rate_algorithm="gcra",
        )
    )
    db.commit()

    profiles = _bundle(db)["waf_profiles"]
    rate = profiles["default"]["rate_limit"]
    assert rate["consistency"] == "local"
    assert rate["algorithm"] == "gcra"


def test_partial_rate_limit_update_does_not_reset_consistency_algorithm(db):
    from app.schemas.rate_limits import RateLimitUpdate
    from app.services.rate_limits import update_rate_limit

    row = RateLimit(
        name="partial-rl",
        limit_type="basic",
        events=10,
        window_seconds=60,
        consistency="local",
        algorithm="gcra",
    )
    db.add(row)
    db.commit()

    updated = update_rate_limit(db, row.id, RateLimitUpdate(events=11))
    assert updated.consistency == "local"
    assert updated.algorithm == "gcra"


def test_partial_waf_update_does_not_reset_rate_consistency_algorithm(db):
    from app.schemas.waf import WafRuleUpdate

    row = WafRule(
        name="partial-waf",
        rate_enabled=True,
        rate_events=5,
        rate_window_seconds=30,
        rate_consistency="local",
        rate_algorithm="gcra",
    )
    db.add(row)
    db.commit()

    for key, value in WafRuleUpdate(rate_events=6).model_dump(exclude_unset=True).items():
        setattr(row, key, value)
    db.commit()
    db.refresh(row)
    assert row.rate_consistency == "local"
    assert row.rate_algorithm == "gcra"
