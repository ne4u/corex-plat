"""Angie upstream feature emission: dynamic DNS, sticky cookies, and PROXY v2."""

import json
import re

import pytest
from app.models.proxy import BackendRule, Certificate
from app.models.routing import RateLimit
from app.services import angie, policy_agent
from app.services.settings import set_setting
from app.services.upstream_tls import collapse_legacy_server_tls
from tests.factories import make_backend, make_cache_config, make_fcgi_app, make_listener, make_server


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


def test_governed_listeners_wait_for_the_agent_to_verify_a_token(db):
    """The first check of an agent token takes ~200 ms: at xngin's 50 ms default it was a 503."""
    from app.services.settings import set_setting

    governed = make_backend(db, name="governed_api")
    make_server(db, governed.id)
    other = make_backend(db, name="plain_web")
    make_server(db, other.id)
    by_listener = make_listener(db, backend=other, name="by_listener", bind_port=8081)
    make_listener(db, backend=governed, name="by_backend", bind_port=8082)
    make_listener(db, backend=other, name="ungoverned", bind_port=8083)
    set_setting(db, "agent_governance_http_listeners", json.dumps([by_listener.id]))
    set_setting(db, "agent_governance_http_backends", json.dumps([governed.id]))
    db.flush()

    def waits():
        servers = angie.generate_config(db).split("status_zone  ")[1:]
        names = ("by_listener", "by_backend", "ungoverned")
        return {n: s.count("xngin_timeout  6s;") for n in names for s in servers if s.startswith(n + ";")}

    assert waits() == {"by_listener": 0, "by_backend": 0, "ungoverned": 0}, "governance is off"
    set_setting(db, "agent_governance_enabled", "true")
    assert waits() == {"by_listener": 1, "by_backend": 1, "ungoverned": 0}
    # Angie refuses a directive that is set twice.
    db.add(RateLimit(name="tar", enabled=True, action="tarpit", listener_id=by_listener.id))
    db.flush()
    assert waits() == {"by_listener": 1, "by_backend": 1, "ungoverned": 0}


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
        "sticky learn zone=0cx_sticky_sticky_learn_be:2m "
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


def _write_upstream_certificates(db, tmp_path):
    ca_path = tmp_path / "ca.pem"
    ca_path.write_text("ca")
    client_cert_path = tmp_path / "fullchain.pem"
    client_key_path = tmp_path / "privkey.pem"
    client_cert_path.write_text("client-cert")
    client_key_path.write_text("client-key")
    ca = Certificate(name="upstream-ca", kind="ca", cert_path=str(ca_path), key_path=None)
    client = Certificate(
        name="upstream-client",
        kind="client",
        cert_path=str(client_cert_path),
        key_path=str(client_key_path),
    )
    db.add_all([ca, client])
    db.flush()
    return ca, client


def test_http_upstream_tls_profile_emitted(db, tmp_path):
    ca, client = _write_upstream_certificates(db, tmp_path)
    backend = make_backend(db, name="canonical_tls_http")
    make_server(db, backend.id)
    backend.upstream_tls_enabled = True
    backend.upstream_tls_verify = "required"
    backend.upstream_tls_ca_certificate_id = ca.id
    backend.upstream_tls_sni = "backend.example.com"
    backend.upstream_tls_client_certificate_id = client.id
    backend.upstream_tls_ciphers = "ECDHE-RSA-AES128-GCM-SHA256"
    make_listener(db, backend=backend, name="canonical_tls_http_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "proxy_pass  https://canonical_tls_http;" in cfg
    assert "proxy_ssl_server_name  on;" in cfg
    assert "proxy_ssl_name  backend.example.com;" in cfg
    assert "proxy_ssl_verify  on;" in cfg
    assert f"proxy_ssl_trusted_certificate  {ca.cert_path};" in cfg
    assert 'proxy_ssl_ciphers  "ECDHE-RSA-AES128-GCM-SHA256";' in cfg
    assert f"proxy_ssl_certificate  {client.cert_path};" in cfg
    assert f"proxy_ssl_certificate_key  {client.key_path};" in cfg
    assert "proxy_ssl_alpn" not in cfg


def test_stream_upstream_tls_profile_and_alpn_emitted(db):
    backend = make_backend(db, name="canonical_tls_tcp", protocol="tcp", mode="tcp")
    make_server(db, backend.id, port=5432)
    backend.upstream_tls_enabled = True
    backend.upstream_tls_sni = "db.example.com"
    backend.upstream_tls_ciphers = "ECDHE-RSA-AES128-GCM-SHA256"
    backend.upstream_tls_alpn = "h2,http/1.1"
    make_listener(db, backend=backend, name="canonical_tls_tcp_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.flush()

    out = angie.generate_stream_section(db)

    assert "proxy_ssl  on;" in out
    assert "proxy_ssl_server_name  on;" in out
    assert "proxy_ssl_name  db.example.com;" in out
    assert 'proxy_ssl_ciphers  "ECDHE-RSA-AES128-GCM-SHA256";' in out
    assert "proxy_ssl_alpn  h2 http/1.1;" in out


def test_upstream_verify_required_needs_ca_and_hostname(db):
    backend = make_backend(db, name="invalid_verify")
    make_server(db, backend.id)
    backend.upstream_tls_enabled = True
    backend.upstream_tls_verify = "required"
    make_listener(db, backend=backend, name="invalid_verify_in")
    db.flush()

    with pytest.raises(ValueError, match="requires a CA certificate"):
        angie.generate_config(db)


def test_upstream_verify_optional_fails_validation(db):
    backend = make_backend(db, name="optional_verify")
    make_server(db, backend.id)
    backend.upstream_tls_enabled = True
    backend.upstream_tls_verify = "optional"
    make_listener(db, backend=backend, name="optional_verify_in")
    db.flush()

    with pytest.raises(ValueError, match="unsupported"):
        angie.generate_config(db)


def test_legacy_server_tls_collapse_is_best_effort():
    rows = [
        {"id": 2, "ssl": True, "verify": "none", "sni": None, "verifyhost": "first.example.com", "ciphers": "AES128", "alpn": "h2", "ca_certificate_id": 3, "client_certificate_id": 4},
        {"id": 3, "ssl": True, "verify": "required", "sni": "second.example.com", "ciphers": "AES256", "alpn": "h3"},
        {"id": 4, "ssl": False, "verify": "required"},
    ]

    profile = collapse_legacy_server_tls(rows, "tcp")

    assert profile["upstream_tls_enabled"] is True
    assert profile["upstream_tls_verify"] == "required"
    assert profile["upstream_tls_sni"] == "first.example.com"
    assert profile["upstream_tls_ca_certificate_id"] == 3
    assert profile["upstream_tls_client_certificate_id"] == 4
    assert profile["upstream_tls_ciphers"] == "AES128"
    assert profile["upstream_tls_alpn"] == "h2"


def test_legacy_server_tls_collapse_preserves_optional_for_validation_failure():
    rows = [{"id": 1, "ssl": True, "verify": "optional"}]

    profile = collapse_legacy_server_tls(rows, "http")

    assert profile["upstream_tls_verify"] == "optional"


def test_http_retries_emit_next_upstream_try_budget(db):
    backend = make_backend(db, name="retry_http")
    backend.retries = 3
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="retry_http_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "proxy_pass  http://retry_http;" in cfg
    assert "proxy_next_upstream_tries  4;" in cfg


def test_fastcgi_retries_emit_next_upstream_try_budget(db):
    app = make_fcgi_app(db, name="retry_php")
    backend = make_backend(db, name="retry_fcgi", protocol="fastcgi", fcgi_app_id=app.id)
    backend.retries = 3
    make_server(db, backend.id, port=9000)
    make_listener(db, backend=backend, name="retry_fcgi_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "fastcgi_pass  retry_fcgi;" in cfg
    assert "fastcgi_next_upstream_tries  4;" in cfg


@pytest.mark.parametrize("path_info, split", [
    # The example in the UI
    (r"^(/.+\.php)(/.*)?$", r'"^(/.+\\.php)(/.*)?$"'),
    # HAProxy does not need the second group
    (r"^(/.+\.php)", r'"^(/.+\\.php)()"'),
    (r"^/.+\.php", None),
    (r"^(/(a|b)\.php)(/.*)?$", None),
    (r"^(/.+\.php", None),
])
def test_path_info_regex_has_two_groups(db, path_info, split):
    """`[emerg] pattern "…" must have 2 captures`: there was always a third
    group around the regex."""
    app = make_fcgi_app(db, name="php")
    app.path_info = path_info
    backend = make_backend(db, name="php", protocol="fastcgi", fcgi_app_id=app.id)
    make_server(db, backend.id)
    make_listener(db, backend=backend)
    db.commit()

    cfg = angie.generate_config(db)

    assert re.findall(r"fastcgi_split_path_info  (.*);", cfg) == ([split] if split else [])
    assert ("fastcgi_param  PATH_INFO" in cfg) is bool(split)
    assert ("# Path Info Regex left out" in cfg) is not split


def test_stream_retries_emit_next_upstream_try_budget(db):
    backend = make_backend(db, name="retry_tcp", protocol="tcp", mode="tcp")
    backend.retries = 3
    make_server(db, backend.id, port=5432)
    make_listener(db, backend=backend, name="retry_tcp_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.flush()

    out = angie.generate_stream_section(db)

    assert "proxy_pass  retry_tcp;" in out
    assert "proxy_next_upstream_tries  4;" in out


def test_invalid_legacy_negative_retries_fail_closed_to_one_attempt(db):
    backend = make_backend(db, name="bad_retry_tcp", protocol="tcp", mode="tcp")
    backend.retries = -2  # legacy direct-DB row; schema rejects new negative writes
    make_server(db, backend.id, port=5432)
    make_listener(db, backend=backend, name="bad_retry_tcp_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.flush()

    out = angie.generate_stream_section(db)

    assert "proxy_next_upstream_tries  1;" in out
    assert "proxy_next_upstream_tries  -1;" not in out


def test_legacy_advanced_fields_do_not_emit_upstream_output(db):
    backend = make_backend(db, name="legacy_advanced")
    backend.redispatch = True
    backend.timeout_queue = 100
    backend.timeout_tunnel = 100
    backend.fullconn = 10
    server = make_server(db, backend.id)
    server.maxqueue = 5
    server.agent_check = True
    server.agent_port = 5555
    server.track = "other/server"
    server.init_addr = "10.0.0.1"
    db.flush()

    out = angie.generate_upstream(backend)

    for token in ["redispatch", "timeout_queue", "timeout_tunnel", "fullconn", "maxqueue", "agent", "track", "init_addr"]:
        assert token not in out


def test_http_upstreams_emit_upstream_control_and_skip_static_down(db, monkeypatch):
    http_be = make_backend(db, name="web-app")
    srv = make_server(db, http_be.id, name="origin1", address="10.0.0.5", port=8080)
    srv.check_port = 8081
    empty_be = make_backend(db, name="empty_http")
    tcp_be = make_backend(db, name="pg_tcp", protocol="tcp", mode="tcp")
    make_server(db, tcp_be.id, name="pg1", address="10.0.0.9", port=5432)
    make_listener(db, backend=http_be, name="web_in")
    make_listener(db, backend=tcp_be, name="pg_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.flush()

    monkeypatch.setattr(
        angie,
        "_agent_health_snapshot",
        lambda: {"web-app/origin1": {"up": False}, "pg_tcp/pg1": {"up": False}},
    )
    angie._HEALTH_CACHE.update(ts=0.0, down=set())

    cfg = angie.generate_config(db)
    bundle = json.loads(policy_agent.generate_bundle(db, version=1))

    # xngin_agent_group lists only non-empty HTTP upstreams (never empty or stream TCP).
    assert "upstream_control  web-app;" in cfg
    assert "upstream_control  empty_http;" not in cfg
    assert "upstream_control  pg_tcp;" not in cfg
    assert bundle["peer_control_upstreams"] == ["web-app"]

    # HTTP upstream server line must NOT carry static `down` (xngin peer-down owns it),
    # whereas stream{} TCP upstream still carries config-level `down`.
    http_section = cfg[: cfg.index("\nstream {")]
    stream_section = cfg[cfg.index("\nstream {") :]
    assert " down;" not in http_section
    assert "server 10.0.0.9:5432 max_conns=10000 max_fails=3 fail_timeout=30s down;" in stream_section

    checks = {c["backend"]: c for c in bundle["health_checks"]}
    assert checks["web-app"]["upstream"] == "web-app"
    assert checks["web-app"]["peer"] == "10.0.0.5:8080"
    assert checks["web-app"]["port"] == 8081
    assert checks["pg_tcp"]["upstream"] is None
    assert checks["pg_tcp"]["peer"] == "10.0.0.9:5432"


@pytest.mark.parametrize("http_listener", [False, True])
def test_tcp_listener_can_use_an_http_backend(db, http_listener):
    """The backend gets an http{} and a stream{} upstream. They keep one name,
    but not one zone (`[emerg] the shared memory zone "pool" is already declared`)."""
    backend = make_backend(db, name="pool")
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="tcp_in", protocol="tcp", mode="tcp", bind_port=5432)
    if http_listener:
        make_listener(db, backend=backend, name="web_in", bind_port=80)
    db.flush()

    http, stream = angie.generate_config(db).split("\nstream {", 1)

    assert "upstream pool {" in http and "zone pool 1m;" in http
    assert "upstream pool {" in stream and "zone 0cx_stream_pool 1m;" in stream
    assert "zone pool " not in stream
    assert "proxy_pass  pool;" in stream
    assert ("proxy_pass  http://pool;" in http) is http_listener


@pytest.mark.parametrize("via_rule", [False, True])
def test_http_listener_can_use_a_tcp_backend(db, monkeypatch, via_rule):
    """TCP backends had no http{} upstream (`[emerg] host not found in upstream`)."""
    monkeypatch.setattr(angie, "_agent_down_servers", lambda: {"pool/origin"})
    pool = make_backend(db, name="pool", protocol="tcp", mode="tcp")
    make_server(db, pool.id, name="origin")
    make_cache_config(db, pool.id, haproxy_enabled=True)  # left over from its time as an HTTP backend
    site = make_backend(db, name="site")
    listener = make_listener(db, backend=site if via_rule else pool, name="web_in", bind_port=80)
    if via_rule:
        db.add(BackendRule(listener_id=listener.id, backend_id=pool.id, name="to-pool", value="/pool"))
    db.flush()

    cfg = angie.generate_config(db)

    assert "proxy_pass  http://pool;" in cfg
    assert cfg.count("upstream pool {") == 1
    upstream = cfg.split("upstream pool {", 1)[1].split("}", 1)[0]
    assert "zone pool 1m;" in upstream
    # xngin does not control TCP backends at runtime, so probes set `down`.
    assert " down;" in upstream
    assert "pool" not in angie.peer_control_upstreams(db)
    assert "cache_pool" not in cfg


@pytest.mark.parametrize("listener_on, rule_on", [(False, True), (True, False)])
def test_unused_tcp_backend_has_no_http_upstream(db, listener_on, rule_on):
    pool = make_backend(db, name="pool", protocol="tcp", mode="tcp")
    make_server(db, pool.id)
    listener = make_listener(db, name="web_in", bind_port=80, enabled=listener_on)
    db.add(BackendRule(listener_id=listener.id, backend_id=pool.id, name="to-pool", value="/pool", enabled=rule_on))
    db.flush()

    assert "upstream pool {" not in angie.generate_config(db)


def test_listener_with_mode_http_and_protocol_tcp_is_tcp_only(db):
    """In both sections, Angie could not bind the port (`Address already in use`)."""
    pool = make_backend(db, name="pool", protocol="tcp", mode="tcp")
    make_server(db, pool.id)
    make_listener(db, backend=pool, name="odd", protocol="tcp", mode="http", bind_port=5432)
    db.flush()

    http, stream = angie.generate_config(db).split("\nstream {", 1)

    assert ":5432" not in http
    assert "upstream pool {" not in http
    assert "listen  0.0.0.0:5432" in stream


# -- Connection reuse, weights and balancing methods ------------------------

def _backend(db, servers=2, protocol="http", **fields):
    backend = make_backend(db, name="pool", protocol=protocol, **fields)
    for i in range(1, servers + 1):
        make_server(db, backend.id, name=f"s{i}", address=f"10.0.0.{i}")
    db.refresh(backend)
    return backend


def _upstream(backend):
    return angie._stream_upstream(backend) if backend.protocol == "tcp" else angie.generate_upstream(backend)


def _lines(backend):
    return [line.strip() for line in _upstream(backend).splitlines()]


@pytest.mark.parametrize("workers, reuse, limits, expected", [
    (4, None, [10000, 10000], 256),
    (4, None, [None, None], 256),
    (4, "aggressive", [None, None], 1024),
    # Together the workers stay within Max Connections...
    (4, None, [200, 200], 100),
    # ...but no worker gets less than the 32 (128) it always had...
    (16, None, [200, 200], 32),
    (16, "aggressive", [200, 200], 128),
    # ...unless the servers do not even accept that many.
    (16, None, [5, 5], 10),
    # One server without a limit: the other one's says nothing.
    (4, None, [200, None], 256),
])
def test_idle_connections_per_worker(db, monkeypatch, workers, reuse, limits, expected):
    """At 20,000 requests/s with 32, most of them failed: every connection that
    does not fit is closed and blocks a local port for a minute."""
    monkeypatch.setenv("ANGIE_WORKER_PROCESSES", str(workers))
    backend = _backend(db, http_reuse=reuse)
    for server, limit in zip(backend.servers, limits):
        server.maxconn = limit
    assert [line for line in _lines(backend) if line.startswith("keepalive")] == [f"keepalive {expected};"]


def test_idle_connections_follow_the_number_of_workers_in_the_settings(db, monkeypatch):
    monkeypatch.setenv("ANGIE_WORKER_PROCESSES", "16")
    set_setting(db, "angie_worker_processes", "4")
    backend = _backend(db)
    for server in backend.servers:
        server.maxconn = 200
    assert "keepalive 100;" in _lines(backend)


def test_connections_are_closed_if_reuse_is_off(db):
    assert "keepalive" not in _upstream(_backend(db, http_reuse="never"))


def test_php_processes_are_not_kept_busy_by_idle_connections(db):
    assert "keepalive 32;" in _lines(_backend(db, fcgi_app_id=make_fcgi_app(db).id))


@pytest.mark.parametrize("protocol", ["http", "tcp"])
@pytest.mark.parametrize("weights, expected", [
    # The default of 100 got 4% next to a server with 50.
    ([100, 50], ["weight=2", "weight=1"]),
    ([None, 50], ["weight=2", "weight=1"]),
    ([100, 100], ["", ""]),
    ([10, 10], ["", ""]),
    ([1, 256], ["weight=1", "weight=256"]),
    ([100, 1], ["weight=100", "weight=1"]),
    ([90, 60, 30], ["weight=3", "weight=2", "weight=1"]),
    # 0 is no new visitors, not half of them.
    ([100, 0], ["", "drain"]),
    ([100, 50, 0], ["weight=2", "weight=1", "drain"]),
    ([0, 0], ["", ""]),
    # The API takes any number. HAProxy's scale ends at 256.
    ([1_000_000, 128, -1], ["weight=2", "weight=1", "drain"]),
])
def test_weights_are_proportional(db, protocol, weights, expected):
    backend = _backend(db, servers=len(weights), protocol=protocol)
    for server, weight in zip(backend.servers, weights):
        server.weight = weight
    servers = [line for line in _lines(backend) if line.startswith("server ")]
    assert [" ".join(re.findall(r"weight=\d+|drain", line)) for line in servers] == expected


@pytest.mark.parametrize("weights, method", [([100, 100, 0], "random two least_conn;"), ([100, 50, 0], "random;")])
def test_random_balancing_respects_weights(db, weights, method):
    """Of two idle servers, `two least_conn` takes the second one drawn: with
    weights 2 and 1 the lighter server got two thirds."""
    backend = _backend(db, servers=3, algorithm="random")
    for server, weight in zip(backend.servers, weights):
        server.weight = weight
    assert _lines(backend)[1] == method


@pytest.mark.parametrize("protocol, algorithm, method, refuses", [
    ("http", "roundrobin", None, set()),
    ("http", "leastconn", "least_conn;", set()),
    ("http", "source", "ip_hash;", {"backup", "slow_start"}),
    ("http", "uri", "hash $request_uri consistent;", {"backup", "slow_start"}),
    ("http", "random", "random;", {"backup", "slow_start"}),
    ("http", "least_time", "least_time header;", {"weight", "slow_start"}),
    ("tcp", "roundrobin", None, set()),
    ("tcp", "leastconn", "least_conn;", set()),
    ("tcp", "source", "hash $remote_addr consistent;", {"backup", "slow_start"}),
    ("tcp", "random", "random;", {"backup", "slow_start"}),
    ("tcp", "least_time", "least_time first_byte;", {"weight", "slow_start"}),
])
def test_servers_only_get_what_the_method_supports(db, protocol, algorithm, method, refuses):
    """`balancing method does not support parameter "backup"` and `invalid number
    of arguments in "least_time"` blocked every Apply, not only this backend's."""
    backend = _backend(db, servers=3, protocol=protocol, algorithm=algorithm)
    first, second, standby = backend.servers
    second.weight, second.slowstart, standby.backup = 50, 5, True
    lines = _lines(backend)
    methods = [line for line in lines if re.match("least_conn|ip_hash|hash|random|least_time", line)]
    assert methods == ([method] if method else [])
    servers = {line.split()[1]: line for line in lines if line.startswith("server ")}
    assert ("weight=" in servers["10.0.0.2:80"]) is ("weight" not in refuses)
    assert ("slow_start=5s" in servers["10.0.0.2:80"]) is ("slow_start" not in refuses)
    if "backup" in refuses:
        # As an ordinary server it would get visitors all the time.
        assert "10.0.0.3:80" not in servers
        assert any(line.startswith("# left out") and "10.0.0.3:80" in line for line in lines)
    else:
        assert servers["10.0.0.3:80"].endswith("backup;")


def test_backup_servers_are_used_if_there_are_no_others(db):
    backend = _backend(db, algorithm="source")
    for server in backend.servers:
        server.backup = True
    lines = _lines(backend)
    assert sum(line.startswith("server ") for line in lines) == 2
    assert not any("backup" in line for line in lines)


def test_tcp_affinity_is_the_only_method(db):
    """The second method replaced the first with a warning in every Apply."""
    backend = _backend(db, protocol="tcp", algorithm="leastconn", sticky_sessions=True)
    backend.servers[1].slowstart = 5
    text = _upstream(backend)
    assert "hash $remote_addr consistent;" in text
    assert "least_conn" not in text
    assert "slow_start" not in text


# -- Raw options of a backend ------------------------------------------------

def _raw(**options):
    return [{"target": "section", "directive": name, "value": value} for name, value in options.items()]


def test_a_raw_option_replaces_the_generated_line(db):
    """`"keepalive" directive is duplicate` blocked every Apply."""
    backend = _backend(db, haproxy_options=_raw(keepalive="64"))
    assert [line for line in _lines(backend) if line.startswith("keepalive")] == ["keepalive 64;"]


def test_a_raw_balancing_method_comes_first(db):
    """At the end of the block it switched off connection reuse and sticky sessions."""
    backend = _backend(db, algorithm="leastconn", sticky_sessions=True, cookie_name="S",
                       haproxy_options=_raw(hash="$http_x_tenant consistent"))
    backend.servers[1].backup = True
    lines = _lines(backend)
    assert lines[1:3] == ["hash $http_x_tenant consistent;", "sticky cookie S;"]
    assert "least_conn;" not in lines
    assert not any(line.startswith("server ") and "backup" in line for line in lines)


@pytest.mark.parametrize("protocol, value, expected", [
    # What the UI suggested
    ("http", "header inflight", "least_time header;"),
    ("http", "last_byte inflight", "least_time last_byte;"),
    ("http", "last_byte factor=50", "least_time last_byte factor=50;"),
    ("http", "first_byte", "least_time header;"),
    ("tcp", "header", "least_time first_byte;"),
    ("tcp", "connect", "least_time connect;"),
])
def test_raw_least_time_only_gets_arguments_that_angie_knows(db, protocol, value, expected):
    backend = _backend(db, protocol=protocol, haproxy_options=_raw(least_time=value))
    assert _lines(backend)[1] == expected


def test_directives_that_angie_does_not_have_are_left_out(db):
    """The UI suggested them, and one was enough to block every Apply."""
    backend = _backend(db, haproxy_options=_raw(queue="100 timeout=70s", ntlm="", state="/var/lib/x"))
    names = {line.split()[0].rstrip(";") for line in _lines(backend)[1:-1] if not line.startswith("#")}
    assert names == {"zone", "keepalive", "server"}
    assert sum("left out" in line for line in _lines(backend)) == 3


def test_a_tcp_pool_gets_no_http_options(db):
    backend = _backend(db, protocol="tcp", haproxy_options=_raw(keepalive="64", ip_hash=""))
    assert [line for line in _lines(backend) if line.startswith(("keepalive", "ip_hash"))] == []


@pytest.mark.parametrize("off", ["backend", "server"])
def test_stream_server_without_a_health_check_is_not_marked_down(db, monkeypatch, off):
    """The agent still reports the old state while the config is written. Without
    the check nobody would take the flag away again."""
    monkeypatch.setattr(angie, "_agent_down_servers", lambda: {"pool/origin"})
    backend = make_backend(db, name="pool", protocol="tcp", mode="tcp")
    srv = make_server(db, backend.id, name="origin", address="10.0.0.9", port=5432)
    make_listener(db, backend=backend, name="pool_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.flush()
    db.refresh(backend)
    assert _server_line(angie.generate_stream_section(db), "10.0.0.9").endswith(" down;")

    if off == "backend":
        backend.health_check_enabled = False
    else:
        srv.check = False
    db.flush()

    assert " down" not in _server_line(angie.generate_stream_section(db), "10.0.0.9")


@pytest.mark.parametrize("resolv_conf, expected", [
    ("search corex.svc.cluster.local\nnameserver 10.43.0.10\noptions ndots:5\n", "10.43.0.10"),
    ("nameserver 10.0.0.2\nnameserver fd00::a\n", "10.0.0.2 [fd00::a]"),
    ("", "127.0.0.11:53"),
])
def test_without_a_setting_angie_asks_the_dns_servers_of_the_container(monkeypatch, resolv_conf, expected):
    monkeypatch.setattr(angie.settings, "HAPROXY_RESOLVER_NAMESERVER", "")
    monkeypatch.setattr(angie, "_read_file", lambda path: resolv_conf if path == "/etc/resolv.conf" else "")
    assert angie._resolver_directive() == f"resolver  {expected} valid=30s ipv6=off;"
