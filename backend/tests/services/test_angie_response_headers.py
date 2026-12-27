"""Angie response-header emission, Server-Timing, and access-log formats."""

import json
import re

import pytest
from app.models.routing import ResponseHeader
from app.services import angie
from app.services.page_protect import update_page_protect_settings
from app.services.settings import set_setting
from tests.factories import make_backend, make_cache_config, make_listener, make_server


def _listener(db, backend=None):
    if backend is None:
        backend = make_backend(db, name="be_hdr")
        make_server(db, backend.id)
    return make_listener(db, backend=backend, name="hdr_in", bind_port=8080)


def _header(db, listener, header, value="", action="override", condition=None):
    db.add(ResponseHeader(
        name=f"{header}-{action}", listener_id=listener.id, header=header,
        value=value, action=action, condition=condition))
    db.flush()


def _location(cfg: str, title: str) -> str:
    m = re.search(re.escape(title) + r" \{\n(.*?)\n    \}", cfg, re.S)
    assert m, f"missing {title}"
    return m.group(1)


def _json_template(fmt: str) -> dict:
    """Parse a log_format template as Angie would fill it in."""
    m = re.search(r"'(\{.*?\})'", fmt, re.S)
    assert m, fmt
    return json.loads(re.sub(r"\$\w+", "x", m.group(1)))


# --------------------------------------------------------------- Server ----


def test_server_set_replaces_angie_server_header(db):
    _header(db, _listener(db), "Server", "coreX Edge")

    cfg = angie.generate_config(db)

    assert 'more_set_headers  "Server: coreX Edge";' in cfg
    assert "add_header  Server " not in cfg
    assert "proxy_hide_header  Server;" not in cfg


def test_server_del_clears_angie_server_header(db):
    _header(db, _listener(db), "Server", action="del")

    cfg = angie.generate_config(db)

    assert "more_clear_headers  Server;" in cfg
    assert "proxy_hide_header  Server;" not in cfg


def test_conditional_server_set_uses_headers_more(db):
    _header(db, _listener(db), "Server", "edge", condition="path_beg /api")

    cfg = angie.generate_config(db)

    assert re.search(r'more_set_headers  "Server: \$cx_rh_\d+";', cfg)
    assert "add_header  Server " not in cfg


def _server_rule_maps(cfg: str) -> tuple[str, str]:
    var = re.search(r'more_set_headers  "Server: (\$cx_rh_\d+)";', cfg).group(1)
    rule = re.search(r"map \S+ " + re.escape(var) + r" \{\n(.*?)\n\s*\}", cfg, re.S)
    keep = re.search(r"map \$sent_http_server " + re.escape(var) + r"_keep \{\n(.*?)\n\s*\}", cfg, re.S)
    assert rule and keep, cfg
    return rule.group(1), keep.group(1)


@pytest.mark.parametrize(("action", "matched"), [("override", '"edge"'), ("del", '""')])
def test_conditional_server_rule_keeps_angie_header_when_unmatched(db, action, matched):
    # The proxy hides the upstream Server by default, so $sent_http_server is
    # empty there; an empty more_set_headers value would clear Angie's own.
    _header(db, _listener(db), "Server", "edge", action=action, condition="path_beg /api")

    rule, keep = _server_rule_maps(angie.generate_config(db))

    assert f"1 {matched};" in rule
    assert re.search(r'default "\$cx_rh_\d+_keep";', rule)
    assert '"" "Angie";' in keep
    assert "default $sent_http_server;" in keep


def test_conditional_server_rule_fallback_follows_listener_server_tokens(db):
    listener = _listener(db)
    listener.haproxy_options = [{"directive": "server_tokens", "value": "on", "enabled": True}]
    _header(db, listener, "Server", "edge", condition="path_beg /api")

    _, keep = _server_rule_maps(angie.generate_config(db))

    assert '"" "Angie/$angie_version";' in keep


def test_other_headers_replace_what_the_backend_sent(db):
    """Not with `proxy_hide_header`: a rule with a condition could not send it on."""
    _header(db, _listener(db), "X-Frame-Options", "DENY")

    cfg = angie.generate_config(db)

    assert "more_clear_headers  X-Frame-Options;" in cfg
    assert "proxy_hide_header" not in cfg
    assert 'add_header  X-Frame-Options "DENY" always;' in cfg


# ------------------------------------------------- add_header inheritance ----


def test_location_with_own_add_header_repeats_server_level_ones(db):
    set_setting(db, "server_timing_metrics_enabled", "true")
    backend = make_backend(db, name="cached")
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    _header(db, _listener(db, backend), "X-Edge", "1", action="add")

    cfg = angie.generate_config(db)
    body = _location(cfg, "location /")

    assert "add_header  X-Cache-Status  $upstream_cache_status  always;" in body
    assert 'add_header  X-Edge "1" always;' in body
    assert "add_header  Server-Timing " in body


def test_location_without_add_header_inherits_instead_of_repeating(db):
    _header(db, _listener(db), "X-Edge", "1", action="add")

    cfg = angie.generate_config(db)

    assert cfg.count('add_header  X-Edge "1" always;') == 1
    assert "add_header" not in _location(cfg, "location /")


def test_beacon_script_location_keeps_server_timing(db):
    set_setting(db, "server_timing_metrics_enabled", "true")
    set_setting(db, "page_protect_monitoring_enabled", "true")
    update_page_protect_settings(
        db, {"beacon_injection_enabled": True, "beacon_trust_enabled": True})
    db.commit()
    _listener(db)

    cfg = angie.generate_config(db)
    body = _location(cfg, "location = /_cx-assets.js")

    assert "add_header  Cache-Control " in body
    assert "add_header  Server-Timing  $cx_st  always;" in body


# ---------------------------------------------------------- Server-Timing ----


def test_server_timing_without_upstream_reports_zero(db):
    set_setting(db, "server_timing_metrics_enabled", "true")
    _listener(db)

    cfg = angie.generate_config(db)

    for src, tag in (("$request_time", "tt"), ("$upstream_connect_time", "tc"),
                     ("$upstream_header_time", "tr")):
        block = _location(cfg, f"map {src} $cx_st_{tag}")
        assert 'default "0";' in block
    assert 'default "-";' not in cfg


# ------------------------------------------------------------ access logs ----


def test_http_log_format_is_valid_json(db):
    out = angie.generate_log_formats(db)

    fields = _json_template(out)

    assert fields["ts"] == "x"
    assert "bot_method" in fields


def test_the_log_names_the_listener_without_the_agent(db):
    """Also for a request that the agent does not see, or that a ban or a
    redirect answers. The variable needs a default for a config without
    listeners, which Angie would refuse."""
    cfg = angie.generate_config(db)
    assert '"listener":"$cx_listener"' in cfg
    assert "set  $cx_listener" not in cfg
    assert re.search(r'map "" \$cx_listener \{\s*default  "";', cfg)

    listener = _listener(db)
    listener.ssl_enabled = listener.force_https = True
    db.flush()
    cfg = angie.generate_config(db)
    name = f'set  $cx_listener  "{listener.name}";'
    servers = [block for block in cfg.split("server {")[1:] if "return  30" in block or name in block]
    assert servers and all(name in block for block in servers)


def test_the_log_prefers_what_the_waf_said_of_a_refused_response(db):
    """The request had passed the WAF, and the log kept saying so."""
    cfg = angie.generate_config(db)
    for name in ("waf_action", "waf_anomaly_score", "waf_rule_id", "waf_rules"):
        assert f'"{name}":"$cx_{name}"' in cfg
        assert re.search(
            rf'map \$xngin_res_{name} \$cx_{name} \{{\s*default  \$xngin_res_{name};\s*""  \$xngin_{name};\s*\}}', cfg
        )


def test_stream_log_format_is_valid_json(db):
    backend = make_backend(db, name="tcp_be", protocol="tcp", mode="tcp")
    make_server(db, backend.id, port=5432)
    make_listener(db, backend=backend, name="tcp_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.flush()

    out = angie.generate_stream_section(db)

    assert set(_json_template(out)) >= {"ts", "client_ip", "session_time"}


def test_syslog_target_follows_setting(db, monkeypatch):
    monkeypatch.setattr(angie.settings, "VECTOR_SYSLOG_TARGET", "127.0.0.1:601")
    backend = make_backend(db, name="tcp_be", protocol="tcp", mode="tcp")
    make_server(db, backend.id, port=5432)
    make_listener(db, backend=backend, name="tcp_in", protocol="tcp", mode="tcp", bind_port=5432)
    db.flush()

    http = angie.generate_log_formats(db)
    stream = angie.generate_stream_section(db)

    assert "syslog:server=127.0.0.1:601,severity=info corex_json" in http
    assert "syslog:server=127.0.0.1:601,severity=info corex_tcp" in stream
    assert "vector:601" not in http + stream


def test_syslog_target_cannot_inject_parameters(monkeypatch):
    monkeypatch.setattr(angie.settings, "VECTOR_SYSLOG_TARGET", "evil:514,tag=x; return 200")

    syslog = next(l for l in angie.generate_log_formats().splitlines() if "syslog:" in l)

    assert syslog == ("access_log  syslog:server=evil:514tagxreturn200,severity=info "
                      "corex_json if=$cx_log_write;")
