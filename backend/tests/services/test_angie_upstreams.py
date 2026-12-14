"""Angie upstream feature emission: dynamic DNS, sticky cookies, and PROXY v2."""

import json

from app.models.routing import RateLimit
from app.services import angie, policy_agent
from tests.factories import make_backend, make_listener, make_server


def _server_line(block: str, address: str) -> str:
    return next(
        line.strip()
        for line in block.splitlines()
        if line.strip().startswith(f"server {address}:")
    )


def test_http_server_resolve_param_and_sid_emitted(db):
    backend = make_backend(db, name="dyn_http")
    backend.sticky_sessions = True
    backend.cookie_name = "SERVERID"
    srv = make_server(db, backend.id, name="app1", address="app.internal")
    srv.resolve = True
    db.flush()

    out = angie.generate_upstream(backend)

    assert "sticky cookie SERVERID;" in out
    assert "hash $cookie_" not in out
    line = _server_line(out, "app.internal")
    assert " resolve" in line
    assert " sid=app1" in line


def test_sticky_cookie_follows_balancing_method(db):
    backend = make_backend(db, name="sticky_order", algorithm="leastconn")
    backend.sticky_sessions = True
    backend.cookie_name = "STICKY"
    make_server(db, backend.id)
    db.flush()

    out = angie.generate_upstream(backend)

    assert out.index("least_conn;") < out.index("sticky cookie STICKY;")


def test_stream_resolve_gets_stream_resolver(db, monkeypatch):
    monkeypatch.setattr(angie.settings, "HAPROXY_RESOLVER_NAMESERVER", "10.96.0.10:53")
    backend = make_backend(db, name="dyn_tcp", protocol="tcp", mode="tcp")
    srv = make_server(db, backend.id, address="mysql.internal", port=3306)
    srv.resolve = True
    make_listener(db, backend=backend, name="tcp_in", protocol="tcp", mode="tcp", bind_port=3306)
    db.flush()

    out = angie.generate_stream_section(db)

    assert "resolver  10.96.0.10:53 valid=30s ipv6=off;" in out
    line = _server_line(out, "mysql.internal")
    assert " resolve" in line


def test_stream_send_proxy_v2_emits_protocol_version(db):
    backend = make_backend(db, name="pp_tcp", protocol="tcp", mode="tcp")
    srv = make_server(db, backend.id, port=5432)
    srv.send_proxy_v2 = True
    make_listener(db, backend=backend, name="pg_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.flush()

    out = angie.generate_stream_section(db)

    assert "proxy_protocol  on;" in out
    assert "proxy_protocol_version  2;" in out
    assert "not yet wired" not in out


def test_tarpit_extends_xngin_timeout_and_bundle_marks_enabled_rows(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="web_in")
    db.add(RateLimit(
        name="tarpit-rule",
        enabled=True,
        events=1,
        window_seconds=60,
        action="tarpit",
        duration_seconds=300,
    ))
    db.flush()

    cfg = angie.generate_config(db)
    bundle = json.loads(policy_agent.generate_bundle(db, version=1))

    assert "xngin_timeout  6s;" in cfg
    assert bundle["rate_limits"][0]["enabled"] is True
    assert bundle["rate_limits"][0]["action"] == "tarpit"


def test_tarpit_timeout_scopes_to_configured_listener(db):
    backend = make_backend(db, name="scoped_web")
    first = make_listener(db, backend=backend, name="web-a")
    second = make_listener(db, backend=backend, name="web-b", bind_port=8081)
    db.add(RateLimit(
        name="scoped-tarpit",
        enabled=True,
        action="tarpit",
        listener_id=first.id,
    ))
    db.flush()

    assert angie._tarpit_rate_limits_enabled(db, first.id) is True
    assert angie._tarpit_rate_limits_enabled(db, second.id) is False


def test_http_syslog_access_log_uses_valid_severity_parameter():
    out = angie.generate_log_formats()

    assert "syslog:server=vector:601,severity=info" in out
    assert "facility=info" not in out



def test_sticky_cookie_richer_controls_emitted(db):
    backend = make_backend(db, name="sticky_cookie_rich")
    backend.sticky_sessions = True
    backend.cookie_name = "SERVERID"
    backend.options = {
        "sticky_mode": "cookie",
        "sticky_cookie_path": "/",
        "sticky_cookie_domain": ".example.com",
        "sticky_cookie_max_age": 3600,
        "sticky_cookie_samesite": "lax",
        "sticky_cookie_httponly": True,
        "sticky_cookie_secure": True,
        "sticky_strict": True,
        "sticky_secret": "static.$remote_addr",
    }
    make_server(db, backend.id)
    db.flush()

    out = angie.generate_upstream(backend)

    assert "sticky cookie SERVERID path=/ domain=.example.com max-age=3600 samesite=lax httponly secure;" in out
    assert "sticky_strict on;" in out
    assert "sticky_secret static.$remote_addr;" in out


def test_sticky_route_mode_emitted(db):
    backend = make_backend(db, name="sticky_route_be")
    backend.sticky_sessions = True
    backend.options = {
        "sticky_mode": "route",
        "sticky_route_sources": "$cookie_route\n$arg_route",
        "sticky_strict": True,
    }
    make_server(db, backend.id, name="app_one")
    db.flush()

    out = angie.generate_upstream(backend)

    assert "sticky route $cookie_route $arg_route;" in out
    assert "sticky_strict on;" in out
    assert " sid=app_one" in out


def test_sticky_learn_mode_emitted(db):
    backend = make_backend(db, name="sticky_learn_be")
    backend.sticky_sessions = True
    backend.options = {
        "sticky_mode": "learn",
        "sticky_learn_create": ["$upstream_cookie_session", "$upstream_cookie_fallback"],
        "sticky_learn_lookup": ["$cookie_session", "$arg_session"],
        "sticky_learn_zone_size": "2m",
        "sticky_learn_timeout": "30m",
        "sticky_learn_header": True,
        "sticky_learn_norefresh": True,
    }
    make_server(db, backend.id)
    db.flush()

    out = angie.generate_upstream(backend)

    assert (
        "sticky learn zone=sticky_learn_be_sticky:2m "
        "create=$upstream_cookie_session create=$upstream_cookie_fallback "
        "lookup=$cookie_session lookup=$arg_session header norefresh timeout=30m;"
    ) in out


def test_invalid_legacy_sticky_options_fail_closed(db):
    backend = make_backend(db, name="bad_sticky")
    backend.sticky_sessions = True
    backend.options = {
        "sticky_mode": "learn",
        "sticky_learn_create": "$upstream_cookie_session;reset_timedout_connection on",
        "sticky_learn_lookup": "$cookie_session",
    }
    make_server(db, backend.id)
    db.flush()

    out = angie.generate_upstream(backend)

    assert "sticky learn" not in out
    assert "reset_timedout_connection" not in out
    assert "sticky affinity ignored" in out
