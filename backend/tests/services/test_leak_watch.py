"""Response leak-watch: bundle section sanitizing and the angie tap gate."""

import json

from app.models.routing import RateLimit
from app.services import angie
from app.services.policy_agent import generate_bundle, leak_watch_section
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server


def test_section_defaults_off(db):
    s = leak_watch_section(db)
    assert s["enabled"] is False
    assert (s["action"], s["deny_status"], s["max_decoded"], s["context_bytes"]) == ("log", 403, 262144, 0)
    assert json.loads(generate_bundle(db))["leak_watch"] == s


def test_section_drops_what_the_agent_would_reject(db):
    set_setting(db, "leak_watch_enabled", "true")
    set_setting(db, "leak_watch_phrases", json.dumps([" Traceback ", "", "ORA-00933", "Traceback"]))
    set_setting(db, "leak_watch_detectors", json.dumps(["jwt", "nope", "aws_key"]))
    set_setting(db, "leak_watch_listener_ids", json.dumps([3, "7", "x", -1]))
    set_setting(db, "leak_watch_action", "BLOCK")
    set_setting(db, "leak_watch_deny_status", "302")
    set_setting(db, "leak_watch_max_decoded", "0")
    set_setting(db, "leak_watch_context_bytes", "99999")
    s = leak_watch_section(db)
    assert s["enabled"] is True
    assert s["phrases"] == ["ORA-00933", "Traceback"]
    assert s["detectors"] == ["aws_key", "jwt"]
    assert s["listener_ids"] == [3, 7]
    assert (s["action"], s["deny_status"], s["max_decoded"], s["context_bytes"]) == ("log", 403, 262144, 0)


def test_enabled_without_patterns_stays_off(db):
    set_setting(db, "leak_watch_enabled", "true")
    set_setting(db, "leak_watch_detectors", json.dumps(["nope"]))
    assert leak_watch_section(db)["enabled"] is False


def test_angie_taps_in_scope_listeners_unless_held(db):
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend)

    set_setting(db, "leak_watch_enabled", "true")
    set_setting(db, "leak_watch_phrases", json.dumps(["Traceback"]))
    set_setting(db, "leak_watch_listener_ids", json.dumps([listener.id + 1000]))
    assert "xngin_response" not in angie.generate_config(db)

    set_setting(db, "leak_watch_listener_ids", "[]")
    set_setting(db, "leak_watch_max_decoded", "65536")
    cfg = angie.generate_config(db)
    assert "xngin_response  async;" in cfg
    assert "xngin_res_body_max  65536;" in cfg

    # a held-response consumer wins; the agent scans the held body inline
    db.add(
        RateLimit(
            name="resp-500",
            enabled=True,
            limit_type="response_code",
            match_status_code=500,
            events=10,
            window_seconds=60,
            listener_id=listener.id,
        )
    )
    db.commit()
    cfg = angie.generate_config(db)
    assert "xngin_response  on;" in cfg
    assert "xngin_response  async;" not in cfg


def test_settings_routes_validate_and_round_trip(client, db):
    r = client.get("/api/v1/leak-watch/settings")
    assert r.status_code == 200
    body = r.json()
    assert (body["enabled"], body["active"]) == (False, False)
    assert "aws_key" in body["available_detectors"]

    # enabling needs something to match
    assert client.put("/api/v1/leak-watch/settings", json={"enabled": True}).status_code == 400
    for bad in (
        {"detectors": ["nope"]},
        {"action": "block"},
        {"deny_status": 302},
        {"context_bytes": 99999},
        {"max_decoded": 10},
        {"phrases": ["x" * 600]},
    ):
        assert client.put("/api/v1/leak-watch/settings", json=bad).status_code == 400, bad

    l1 = make_listener(db, name="web1", bind_port=8081)
    l2 = make_listener(db, name="web2", bind_port=8082)
    db.commit()
    r = client.put(
        "/api/v1/leak-watch/settings",
        json={
            "enabled": True,
            "phrases": [" Traceback ", "ORA-00933", "Traceback"],
            "detectors": ["jwt", "aws_key"],
            "listener_ids": [l2.id, l1.id],
            "action": "deny",
            "deny_status": 502,
        },
    )
    assert r.status_code == 200, r.text
    s = r.json()
    assert (s["enabled"], s["active"], s["action"], s["deny_status"]) == (True, True, "deny", 502)
    assert s["phrases"] == ["ORA-00933", "Traceback"]
    assert s["detectors"] == ["aws_key", "jwt"]
    assert s["listener_ids"] == sorted([l1.id, l2.id])
    assert json.loads(generate_bundle(db))["leak_watch"]["action"] == "deny"

    # a failed update changes nothing
    assert client.put("/api/v1/leak-watch/settings", json={"phrases": [], "detectors": []}).status_code == 400
    assert client.get("/api/v1/leak-watch/settings").json()["phrases"] == ["ORA-00933", "Traceback"]


def _held_listener(db, **kw):
    backend = make_backend(db)
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, **kw)
    db.add(
        RateLimit(
            name="resp-500",
            enabled=True,
            limit_type="response_code",
            match_status_code=500,
            events=10,
            window_seconds=60,
            listener_id=listener.id,
        )
    )
    db.commit()
    return listener


def test_held_response_cap_follows_the_leak_scan_limit(db):
    listener = _held_listener(db)
    set_setting(db, "leak_watch_enabled", "true")
    set_setting(db, "leak_watch_phrases", json.dumps(["Traceback"]))

    # within the default 1 MiB hold cap: unchanged
    set_setting(db, "leak_watch_max_decoded", "65536")
    cfg = angie.generate_config(db)
    assert "xngin_response  on;" in cfg
    assert "xngin_res_body_max  1m;" in cfg

    # a 2 MiB scan limit must not be defeated by the 1 MiB wire cap
    set_setting(db, "leak_watch_max_decoded", str(2 * 1024 * 1024))
    cfg = angie.generate_config(db)
    assert "xngin_res_body_max  2097152;" in cfg
    assert "xngin_res_body_max  1m;" not in cfg

    # a listener outside the scope keeps the default cap
    set_setting(db, "leak_watch_listener_ids", json.dumps([listener.id + 1000]))
    cfg = angie.generate_config(db)
    assert "xngin_res_body_max  1m;" in cfg
    assert "2097152" not in cfg


def test_settings_reject_tcp_and_unknown_listeners(client, db):
    http = make_listener(db, name="web", bind_port=8080)
    tcp = make_listener(db, name="passthru", bind_port=8443, mode="tcp")
    db.commit()
    put = lambda ids: client.put(  # noqa: E731
        "/api/v1/leak-watch/settings", json={"phrases": ["x"], "listener_ids": ids}
    )
    assert put([tcp.id]).status_code == 400
    assert "not an HTTP listener" in put([http.id, tcp.id]).json()["detail"]
    assert put([http.id + 999]).status_code == 400
    r = put([http.id])
    assert r.status_code == 200 and r.json()["listener_ids"] == [http.id]


def test_unusable_explicit_scope_never_widens_to_all_listeners(db):
    set_setting(db, "leak_watch_enabled", "true")
    set_setting(db, "leak_watch_phrases", json.dumps(["Traceback"]))
    set_setting(db, "leak_watch_listener_ids", json.dumps(["x", -1]))
    s = leak_watch_section(db)
    assert s["listener_ids"] == [] and s["enabled"] is False
