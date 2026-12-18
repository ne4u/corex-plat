"""Angie tuning knobs: timeouts, retries, buffers, client limits, backlog."""

import json
import re

import pytest
from app.services import angie, angie_tuning
from app.services.settings import set_setting
from tests.factories import make_backend, make_cache_config, make_listener, make_server


def _http_section(cfg: str) -> str:
    """The http{} block header — everything before the first server block."""
    start = cfg.index("http {")
    return cfg[start : cfg.index("server {", start)]


def _web_listener(db, *, bind_port=8081, name="http_in", backend=None):
    if backend is None:
        backend = make_backend(db, name=f"be_{name}")
        make_server(db, backend.id)
    return make_listener(db, backend=backend, name=name, bind_port=bind_port)


# ---------------------------------------------------------------- defaults --


def test_http_defaults_emit_timeouts_retries_buffers_and_limits(db):
    _web_listener(db)

    http = _http_section(angie.generate_config(db))

    for line in (
        "proxy_connect_timeout  5s;",
        "proxy_read_timeout  60s;",
        "proxy_send_timeout  60s;",
        "proxy_next_upstream  error timeout http_502 http_503 http_504;",
        "proxy_buffer_size  16k;",
        "proxy_buffers  8 16k;",
        "proxy_busy_buffers_size  32k;",
        "client_header_timeout  10s;",
        "client_body_timeout  30s;",
        "send_timeout  60s;",
        "large_client_header_buffers  4 16k;",
        "reset_timedout_connection  on;",
        "keepalive_requests  1000;",
        "open_file_cache  max=1000 inactive=20s;",
        "open_file_cache_valid  30s;",
        "open_file_cache_min_uses  2;",
    ):
        assert line in http, line


def test_optional_directives_are_absent_by_default(db):
    _web_listener(db)

    cfg = angie.generate_config(db)

    for directive in (
        "proxy_next_upstream_timeout",
        "worker_shutdown_timeout",
        "ssl_certificate_cache",
        "http3_max_concurrent_streams",
        "http3_stream_buffer_size",
        "quic_gso",
        "quic_bpf",
        "aio  threads",
        "buffer=",
        "non_idempotent",
        "ssl_reject_handshake",
    ):
        assert directive not in cfg, directive


def test_retry_attempts_still_come_from_backend_retries(db):
    backend = make_backend(db, name="retry_be")
    backend.retries = 2
    make_server(db, backend.id)
    db.flush()
    _web_listener(db, backend=backend)

    cfg = angie.generate_config(db)

    assert "proxy_next_upstream_tries  3;" in cfg
    # proxy_next_upstream itself is http-scope and inherited by the location
    assert cfg.count("proxy_next_upstream  ") == 1


def test_webp_fallback_inherits_http_scope_proxy_tuning(db):
    backend = make_backend(db, name="img")
    backend.options = {"img_2_webp_enabled": True}
    make_server(db, backend.id)
    db.flush()
    _web_listener(db, backend=backend)

    cfg = angie.generate_config(db)

    assert "location @webp_raw_img" in cfg
    # Not re-declared per location: inheritance from http{} covers it.
    assert "proxy_connect_timeout" in _http_section(cfg)
    assert cfg.count("proxy_connect_timeout") == 1


# --------------------------------------------------------------- overrides --


def test_settings_override_defaults(db):
    _web_listener(db)
    set_setting(db, "angie_proxy_connect_timeout", "2s")
    set_setting(db, "angie_proxy_read_timeout", "120s")
    set_setting(db, "angie_proxy_next_upstream", "error timeout")
    set_setting(db, "angie_proxy_next_upstream_timeout", "10s")
    set_setting(db, "angie_proxy_buffers", "16 8k")
    set_setting(db, "angie_keepalive_requests", "250")
    set_setting(db, "angie_worker_shutdown_timeout", "30s")

    cfg = angie.generate_config(db)
    http = _http_section(cfg)

    assert "proxy_connect_timeout  2s;" in http
    assert "proxy_read_timeout  120s;" in http
    assert "proxy_next_upstream  error timeout;" in http
    assert "proxy_next_upstream_timeout  10s;" in http
    assert "proxy_buffers  16 8k;" in http
    assert "keepalive_requests  250;" in http
    # worker_shutdown_timeout is a main-context directive
    main = cfg[: cfg.index("events {")]
    assert "worker_shutdown_timeout  30s;" in main


def test_empty_setting_omits_directive(db):
    _web_listener(db)
    set_setting(db, "angie_client_body_timeout", "")
    set_setting(db, "angie_proxy_next_upstream", "")

    http = _http_section(angie.generate_config(db))

    assert "client_body_timeout" not in http
    assert "proxy_next_upstream " not in http
    assert "client_header_timeout  10s;" in http


@pytest.mark.parametrize(
    ("key", "bad", "expected"),
    [
        ("angie_proxy_connect_timeout", "5s; return 200", "proxy_connect_timeout  5s;"),
        ("angie_proxy_read_timeout", "fast", "proxy_read_timeout  60s;"),
        ("angie_proxy_buffers", "8", "proxy_buffers  8 16k;"),
        ("angie_proxy_buffer_size", "16k }", "proxy_buffer_size  16k;"),
        ("angie_keepalive_requests", "0", "keepalive_requests  1000;"),
        ("angie_proxy_next_upstream", "error off", "proxy_next_upstream  error timeout http_502 http_503 http_504;"),
        ("angie_proxy_next_upstream", "http_502 evil", "proxy_next_upstream  error timeout http_502 http_503 http_504;"),
        ("angie_reset_timedout_connection", "maybe", "reset_timedout_connection  on;"),
    ],
)
def test_invalid_values_fall_back_to_default_and_cannot_inject(db, key, bad, expected):
    _web_listener(db)
    set_setting(db, key, bad)

    cfg = angie.generate_config(db)

    assert expected in _http_section(cfg)
    assert "5s; return 200" not in cfg
    assert "16k }" not in cfg


def test_non_idempotent_retry_is_opt_in(db):
    _web_listener(db)
    set_setting(db, "angie_proxy_next_upstream", "error timeout non_idempotent")

    assert "proxy_next_upstream  error timeout non_idempotent;" in angie.generate_config(db)


def test_raw_global_option_suppresses_matching_tuning_directive(db):
    _web_listener(db)
    set_setting(
        db,
        "haproxy_global_options",
        json.dumps([{"directive": "proxy_read_timeout", "value": "300s", "enabled": True}]),
    )

    http = _http_section(angie.generate_config(db))

    assert http.count("proxy_read_timeout") == 1
    assert "proxy_read_timeout 300s;" in http
    assert "proxy_read_timeout  60s;" not in http


def test_http3_and_cert_cache_knobs_are_emitted_when_set(db):
    _web_listener(db)
    set_setting(db, "angie_http3_max_concurrent_streams", "128")
    set_setting(db, "angie_http3_stream_buffer_size", "128k")
    set_setting(db, "angie_ssl_certificate_cache", "max=500 inactive=30s valid=1m")

    http = _http_section(angie.generate_config(db))

    assert "http3_max_concurrent_streams  128;" in http
    assert "http3_stream_buffer_size  128k;" in http
    assert "ssl_certificate_cache  max=500 inactive=30s valid=1m;" in http


def test_ssl_certificate_cache_rejects_malformed_value(db):
    _web_listener(db)
    set_setting(db, "angie_ssl_certificate_cache", "max=5; x")

    assert "ssl_certificate_cache" not in angie.generate_config(db)


# ------------------------------------------------------------------ QUIC ----


def test_quic_opt_ins(db):
    _web_listener(db)
    set_setting(db, "angie_quic_bpf", "true")
    set_setting(db, "angie_quic_gso", "true")

    cfg = angie.generate_config(db)

    assert "quic_bpf  on;" in cfg[: cfg.index("events {")]
    assert "quic_gso  on;" in _http_section(cfg)


# --------------------------------------------------------------- backlog ----


def test_listen_backlog_is_emitted_once_per_socket(db):
    _web_listener(db, bind_port=8081, name="a")
    _web_listener(db, bind_port=8082, name="b")

    cfg = angie.generate_config(db)

    assert cfg.count("listen  0.0.0.0:8081 backlog=4096;") == 1
    assert cfg.count("listen  0.0.0.0:8082 backlog=4096;") == 1
    assert len(re.findall(r"backlog=", cfg)) == 2


def test_listen_backlog_not_repeated_for_shared_socket(db):
    ctx = angie._GenCtx(db)

    assert angie._backlog_opts(ctx, "0.0.0.0", 80) == ["backlog=4096"]
    assert angie._backlog_opts(ctx, "0.0.0.0", 80) == []
    assert angie._backlog_opts(ctx, "0.0.0.0", 81) == ["backlog=4096"]


def test_listen_backlog_respects_setting_and_zero_disables(db):
    _web_listener(db)
    set_setting(db, "angie_listen_backlog", "1024")
    assert "listen  0.0.0.0:8081 backlog=1024;" in angie.generate_config(db)

    set_setting(db, "angie_listen_backlog", "0")
    cfg = angie.generate_config(db)
    assert "backlog=" not in cfg
    assert "listen  0.0.0.0:8081;" in cfg


def test_listen_backlog_defers_to_operator_bind_option(db):
    ctx = angie._GenCtx(db)

    assert angie._backlog_opts(ctx, "0.0.0.0", 90, ["backlog=64"]) == []
    # the operator's option claimed the socket, so nobody else adds one
    assert angie._backlog_opts(ctx, "0.0.0.0", 90) == []


def test_stream_listener_gets_backlog_and_connect_timeout(db):
    backend = make_backend(db, name="tcp_be", protocol="tcp", mode="tcp")
    make_server(db, backend.id, port=5432)
    make_listener(db, backend=backend, name="tcp_in", protocol="tcp", mode="tcp", bind_port=5432)

    cfg = angie.generate_config(db)
    stream = cfg[cfg.index("stream {") :]

    assert "listen  0.0.0.0:5432 backlog=4096;" in stream
    assert "proxy_connect_timeout  5s;" in stream
    # stream proxy_next_upstream is a boolean there — never emit the http list
    assert "proxy_next_upstream  " not in stream


def test_force_https_companion_gets_backlog(db):
    backend = make_backend(db, name="fh_be")
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, bind_port=443, ssl_enabled=True)
    listener.force_https = True
    db.flush()

    assert "listen  0.0.0.0:80 backlog=4096;" in angie.generate_config(db)


# ----------------------------------------------------------------- cache ----


def test_cache_location_gets_revalidate_lock_timeout_min_uses(db):
    backend = make_backend(db, name="cached")
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    _web_listener(db, backend=backend)

    cfg = angie.generate_config(db)

    assert "proxy_cache_revalidate  on;" in cfg
    assert "proxy_cache_lock_timeout  5s;" in cfg
    assert "proxy_cache_min_uses  1;" in cfg
    assert "aio  threads;" not in cfg


def test_cache_location_aio_threads_opt_in(db):
    backend = make_backend(db, name="cached")
    make_server(db, backend.id)
    make_cache_config(db, backend.id, haproxy_enabled=True)
    _web_listener(db, backend=backend)
    set_setting(db, "angie_aio_threads", "true")

    assert "aio  threads;" in angie.generate_config(db)


def test_proxy_cache_extras_not_emitted_without_cache(db):
    _web_listener(db)

    assert "proxy_cache_revalidate" not in angie.generate_config(db)


# ------------------------------------------------------------ access log ----


def test_access_log_buffer_is_opt_in_and_stdout_only(db):
    _web_listener(db)
    assert "buffer=" not in angie.generate_config(db)

    set_setting(db, "angie_access_log_buffer", "64k")
    cfg = angie.generate_config(db)

    assert "access_log  /dev/stdout corex_json buffer=64k flush=1s if=" in cfg
    syslog = next(l for l in cfg.splitlines() if "syslog:server=vector:601,severity=info corex_json" in l)
    assert "buffer=" not in syslog


# ------------------------------------------------------------- unit level ---


def test_knob_value_unit_behaviour(db):
    knob = angie_tuning.Knob("proxy_read_timeout", "60s", "duration")

    assert angie_tuning.knob_value(db, knob) == "60s"
    set_setting(db, knob.key, " 90s ")
    assert angie_tuning.knob_value(db, knob) == "90s"
    set_setting(db, knob.key, "90 s")
    assert angie_tuning.knob_value(db, knob) == "60s"
    set_setting(db, knob.key, "")
    assert angie_tuning.knob_value(db, knob) is None
    assert angie_tuning.knob_value(None, knob) == "60s"


def test_setting_flag_and_int_helpers(db):
    assert angie_tuning.setting_flag(db, "angie_quic_bpf") is False
    set_setting(db, "angie_quic_bpf", "TRUE")
    assert angie_tuning.setting_flag(db, "angie_quic_bpf") is True

    assert angie_tuning.setting_int(db, "angie_x", 5, lo=0, hi=10) == 5
    set_setting(db, "angie_x", "7")
    assert angie_tuning.setting_int(db, "angie_x", 5, lo=0, hi=10) == 7
    set_setting(db, "angie_x", "700")
    assert angie_tuning.setting_int(db, "angie_x", 5, lo=0, hi=10) == 5
    set_setting(db, "angie_x", "abc")
    assert angie_tuning.setting_int(db, "angie_x", 5, lo=0, hi=10) == 5


# --------------------------------------------- frontend/backend parity ----


def test_frontend_tuning_form_defaults_match_backend_knobs():
    """frontend/src/pages/angieTuning.ts hard-codes the defaults it shows;
    fail loudly if they drift from angie_tuning.py."""
    from pathlib import Path

    ts = (Path(__file__).parents[3] / "frontend" / "src" / "pages" / "angieTuning.ts").read_text()
    ui_defaults = dict(re.findall(r"key: '(angie_\w+)'[^}]*?defaultValue: '([^']*)'", ts))
    next_upstream = re.search(r"NEXT_UPSTREAM_DEFAULT = '([^']*)'", ts)
    assert next_upstream
    ui_defaults["angie_proxy_next_upstream"] = next_upstream.group(1)

    knobs = {
        k.key: k
        for k in (
            *angie_tuning.HTTP_PROXY_KNOBS,
            *angie_tuning.HTTP_CLIENT_KNOBS,
            angie_tuning.ACCESS_LOG_BUFFER,
        )
    }
    assert len(ui_defaults) >= 14
    for key, default in ui_defaults.items():
        if key == "angie_listen_backlog":
            assert default == str(angie.settings.ANGIE_LISTEN_BACKLOG)
            continue
        assert key in knobs, f"{key} in UI but not a backend knob"
        assert default == (knobs[key].default or ""), key
