"""XDP host defense: settings validation, bundle section, preflight, JA4T lists."""

import json
import time
from pathlib import Path

import pytest
from app.models.models import Backend, Ja4List, Ja4ListEntry, NetworkList
from app.services import xdp_guard as xdp
from app.services.policy_agent import _lists, _xdp
from app.services.security_lists import is_ja4t_value, parse_feed_text, validate_ja4_value, validate_ja4t_value

GOLDEN = json.loads((Path(__file__).resolve().parents[3] / "shared" / "ja4t-golden.json").read_text())

READY_AGENT = {
    "platform_supported": True,
    "available": True,
    "sidecar_age_secs": 3,
    "sidecar": {"kernel": "6.1.0", "ifaces": [{"name": "eth0", "mode": "native", "error": None}]},
}


def _ready(monkeypatch, agent=READY_AGENT):
    monkeypatch.setattr(xdp, "fetch_agent_status", lambda: agent)


# --- JA4T values --------------------------------------------------------------


@pytest.mark.parametrize("g", GOLDEN, ids=lambda g: g["name"])
def test_golden_ja4t_values_are_canonical(g):
    assert validate_ja4t_value(g["ja4t"]) == g["ja4t"]
    # JA4 validator accepts them too and the shape is detected.
    assert validate_ja4_value(g["ja4t"]) == g["ja4t"]
    assert is_ja4t_value(g["ja4t"])


def test_ja4t_normalisation_matches_the_kernel_encoding():
    assert validate_ja4t_value("64240_2-4-8-1-3__") == "64240_2-4-8-1-3_0_0"
    assert validate_ja4t_value("1024__1337_20") == "1024__1337_20"
    # options beyond the kernel's 16 slots are dropped
    long = "512_" + "-".join(["1"] * 20) + "_0_0"
    assert validate_ja4t_value(long) == "512_" + "-".join(["1"] * 16) + "_0_0"


@pytest.mark.parametrize("bad", ["", "abc", "70000_2_1460_7", "1_300_1_1", "1_2_70000_1", "1_2_1_300", "1_2_3"])
def test_ja4t_rejects_garbage_and_out_of_range(bad):
    assert not is_ja4t_value(bad)
    with pytest.raises(ValueError):
        validate_ja4t_value(bad)


def test_plain_ja4_is_not_mistaken_for_ja4t():
    ja4 = "t13d1516h2_8daaf6152771_b186095e22b6"
    assert not is_ja4t_value(ja4)
    assert validate_ja4_value(ja4) == ja4


def test_csv_column_lookup_tolerates_header_case():
    csv_text = "Application,JA4T,Notes\nNmap,1024_3-4-2-0_1337_20,scan\n"
    rows = parse_feed_text(csv_text, "ja4", {"format": "csv", "csv_column": "ja4t", "note_fields": ["Application"]})
    assert rows and rows[0][0] == "1024_3-4-2-0_1337_20"


# --- settings -----------------------------------------------------------------


def test_defaults_are_off_and_safe(db):
    s = xdp.get_xdp_settings(db)
    assert s["enabled"] is False and s["mode"] == "monitor" and s["ja4t_mode"] == "monitor"
    assert s["ports"] == [80, 443]
    b = _xdp(db)
    assert b["enabled"] is False and b["mirror_ip_bans"] is True


def test_status_reports_whether_ports_were_persisted(db, monkeypatch):
    _ready(monkeypatch)
    assert xdp.get_xdp_status(db)["ports_user_configured"] is False
    xdp.update_xdp_settings(db, {"enabled": True, "ports": [80, 443]})
    assert xdp.get_xdp_status(db)["ports_user_configured"] is True


def test_update_validates_inputs(db):
    for patch in (
        {"mode": "bogus"},
        {"ports": []},
        {"ports": [22]},
        {"ports": [70000]},
        {"ports": [True]},
        {"max_ttl_secs": 5},
        {"sample_rate": -1},
        {"cidr_lists": ["missing"]},
        {"ja4t_lists": ["missing"]},
        {"allow_cidrs": ["office"]},
        {"allow_cidrs": ["0.0.0.0/0"]},
        {"allow_cidrs": ["::/0"]},
        {"allow_cidrs": [f"192.0.2.{i}" for i in range(256)] + ["198.51.100.1"]},
    ):
        with pytest.raises(ValueError):
            xdp.update_xdp_settings(db, patch)
    out = xdp.update_xdp_settings(db, {"enabled": True, "ports": [443, 8443, 443], "max_ttl_secs": 3600})
    assert out["enabled"] is True and out["ports"] == [443, 8443] and out["max_ttl_secs"] == 3600


def test_list_names_must_exist_and_are_emitted(db):
    db.add(NetworkList(name="feed"))
    db.add(Ja4List(name="scanners"))
    db.commit()
    out = xdp.update_xdp_settings(db, {"enabled": True, "cidr_lists": ["feed"], "ja4t_lists": ["scanners"]})
    assert out["cidr_lists"] == ["feed"] and out["ja4t_lists"] == ["scanners"]
    b = _xdp(db)
    assert b["cidr_lists"] == ["feed"] and b["ja4t_lists"] == ["scanners"]


def test_allowed_networks_are_normalised_and_emitted(db):
    assert _xdp(db)["allow_cidrs"] == []
    out = xdp.update_xdp_settings(
        db, {"allow_cidrs": [" 203.0.113.7/24", "203.0.113.0/24", "192.0.2.9", "2001:db8::1/48"]}
    )
    assert out["allow_cidrs"] == ["203.0.113.0/24", "192.0.2.9/32", "2001:db8::/48"]
    # other edits keep them
    xdp.update_xdp_settings(db, {"sample_rate": 5})
    assert _xdp(db)["allow_cidrs"] == out["allow_cidrs"]


def test_enforce_is_refused_until_the_sidecar_is_ready(db, monkeypatch):
    _ready(monkeypatch, None)
    with pytest.raises(ValueError, match="Cannot switch XDP to enforce"):
        xdp.update_xdp_settings(db, {"enabled": True, "mode": "enforce"})
    assert xdp.get_xdp_settings(db)["mode"] == "monitor"
    # monitor never needs the sidecar
    assert xdp.update_xdp_settings(db, {"enabled": True, "mode": "monitor"})["enabled"] is True
    _ready(monkeypatch)
    assert xdp.update_xdp_settings(db, {"mode": "enforce"})["mode"] == "enforce"
    # already enforcing: unrelated edits are not blocked when the sidecar blips
    _ready(monkeypatch, None)
    assert xdp.update_xdp_settings(db, {"sample_rate": 10})["sample_rate"] == 10


def test_realip_disables_ip_mirroring(db):
    xdp.update_xdp_settings(db, {"enabled": True})
    assert _xdp(db)["mirror_ip_bans"] is True
    db.add(Backend(name="cdn-pool", restore_client_ip=True))
    db.commit()
    assert xdp.realip_active(db) is True
    assert _xdp(db)["mirror_ip_bans"] is False


# --- preflight ----------------------------------------------------------------


def _check(pre, cid):
    return next(c for c in pre["checks"] if c["id"] == cid)


def test_preflight_ready():
    pre = xdp.preflight(READY_AGENT)
    assert pre["ready"] is True
    assert all(c["ok"] for c in pre["checks"])


def test_preflight_agent_unreachable():
    pre = xdp.preflight(None)
    assert pre["ready"] is False and _check(pre, "agent")["ok"] is False


def test_preflight_flags_each_failure_mode():
    assert _check(xdp.preflight({**READY_AGENT, "platform_supported": False}), "platform")["ok"] is False
    assert _check(xdp.preflight({**READY_AGENT, "sidecar": None}), "sidecar")["ok"] is False
    old = {**READY_AGENT, "sidecar": {**READY_AGENT["sidecar"], "kernel": "5.4.0"}}
    assert _check(xdp.preflight(old), "kernel")["ok"] is False
    detached = {**READY_AGENT, "sidecar": {"kernel": "6.1.0", "ifaces": [{"name": "eth0", "mode": "unknown", "error": "x"}]}}
    assert _check(xdp.preflight(detached), "attached")["ok"] is False
    assert xdp.preflight({**READY_AGENT, "available": False})["ready"] is False


@pytest.mark.parametrize(
    ("age", "published_ago", "ok"),
    [
        (3, None, True),
        (31, None, False),
        (3, 9999, True),  # measured on the agent's host: our clock may differ
        (None, 3, True),  # an agent that does not send the age
        (None, 3 * 86400, False),
        (None, None, False),
    ],
)
def test_preflight_does_not_trust_a_stale_sidecar_status(age, published_ago, ok):
    sidecar = dict(READY_AGENT["sidecar"])
    if published_ago is not None:
        sidecar["published_unix"] = int(time.time()) - published_ago
    pre = xdp.preflight({**READY_AGENT, "sidecar_age_secs": age, "sidecar": sidecar})
    assert _check(pre, "sidecar")["ok"] is ok
    assert pre["ready"] is ok


def test_preflight_warns_on_generic_mode_without_blocking():
    generic = {**READY_AGENT, "sidecar": {"kernel": "6.1.0", "ifaces": [{"name": "eth0", "mode": "generic"}]}}
    pre = xdp.preflight(generic)
    assert pre["ready"] is True
    assert _check(pre, "driver_mode")["level"] == "warn"


# --- JA4T list shipping ---------------------------------------------------------


def test_ja4_list_ships_ja4t_entries_as_their_own_kind(db):
    lst = Ja4List(name="mixed")
    db.add(lst)
    db.flush()
    db.add(Ja4ListEntry(list_id=lst.id, value="t13d1516h2_8daaf6152771_b186095e22b6"))
    db.add(Ja4ListEntry(list_id=lst.id, value="64240_2-4-8-1-3_1460_7"))
    db.commit()
    out = _lists(db)
    assert out["ja4:mixed"]["entries"] == ["t13d1516h2_8daaf6152771_b186095e22b6"]
    assert out["ja4t:mixed"] == {"kind": "ja4t", "name": "mixed", "entries": ["64240_2-4-8-1-3_1460_7"]}


def test_pure_ja4_list_has_no_ja4t_twin(db):
    lst = Ja4List(name="plain")
    db.add(lst)
    db.flush()
    db.add(Ja4ListEntry(list_id=lst.id, value="t13d1516h2_8daaf6152771_b186095e22b6"))
    db.commit()
    assert "ja4t:plain" not in _lists(db)


# --- routes ---------------------------------------------------------------------


def test_routes(client, db, monkeypatch):
    _ready(monkeypatch)
    assert client.get("/api/v1/xdp/settings").json()["enabled"] is False
    assert client.put("/api/v1/xdp/settings", json={"mode": "nope"}).status_code == 422
    assert client.put("/api/v1/xdp/settings", json={"ports": [22]}).status_code == 400
    assert client.put("/api/v1/xdp/settings", json={"allow_cidrs": ["x"]}).status_code == 400
    r = client.put("/api/v1/xdp/settings", json={"enabled": True, "mode": "enforce", "ports": [443]})
    assert r.status_code == 200 and r.json()["mode"] == "enforce"
    st = client.get("/api/v1/xdp/status").json()
    assert st["settings"]["enabled"] is True
    assert st["preflight"]["ready"] is True
    assert st["realip_active"] is False


def test_xdp_guard_is_restartable():
    from app.api.v1.system import RESTARTABLE_SERVICES

    assert "xdp-guard" in RESTARTABLE_SERVICES
