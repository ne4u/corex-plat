"""Angie tuning knobs: timeouts, retries, buffers, client limits, backlog."""

import json
import re
import subprocess
from pathlib import Path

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
        "client_body_buffer_size  128k;",
        "proxy_max_temp_file_size  16m;",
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
        "multi_accept",
        "ssl_certificate_cache",
        "http3_max_concurrent_streams",
        "http3_stream_buffer_size",
        "quic_gso",
        "quic_bpf",
        "quic_retry",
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


def _main(cfg: str) -> str:
    return cfg[: cfg.index("events {")]


@pytest.mark.parametrize("env, stored, expected", [
    # Every node counts its own cores.
    (None, None, "auto"),
    # The Helm chart passes on what Angie's container may use.
    ("2", None, "2"),
    ("2", "6", "6"),
    ("2", "auto", "auto"),
    # Without the directive, Angie would start a single worker.
    ("2", "", "auto"),
    (None, "0", "auto"),
    (None, "2000", "auto"),
    (None, "4; user root", "auto"),
])
def test_number_of_workers(db, monkeypatch, env, stored, expected):
    if env is not None:
        monkeypatch.setenv("ANGIE_WORKER_PROCESSES", env)
    if stored is not None:
        set_setting(db, "angie_worker_processes", stored)

    assert f"worker_processes  {expected};" in _main(angie.generate_config(db))
    assert "user root" not in angie.generate_config(db)


@pytest.mark.parametrize("value, ok", [("auto", True), ("1", True), ("1024", True), ("0", False), ("1025", False), ("many", False)])
def test_settings_accept_only_what_works_as_number_of_workers(db, value, ok):
    assert (angie_tuning.validate_pending(db, {"angie_worker_processes": value}) is None) == ok


@pytest.mark.parametrize("workers, connections", [
    # A small machine can have as many as before...
    (1, 65535), (4, 65535),
    # ...and one with many cores does not reserve 27 MB for each of them.
    (8, 32768), (11, 23831), (16, 16384), (64, 16384),
])
def test_worker_connections_depend_on_the_number_of_workers(db, monkeypatch, workers, connections):
    monkeypatch.setenv("ANGIE_WORKER_PROCESSES", str(workers))
    cfg = angie.generate_config(db)

    assert f"worker_connections  {connections};" in cfg
    assert f"worker_rlimit_nofile  {2 * connections};" in _main(cfg)
    assert angie_tuning.deployment_default("angie_worker_rlimit_nofile") == str(2 * connections)
    assert angie_tuning.connection_capacity(db) == workers * connections


def test_a_chosen_number_of_connections_wins(db, monkeypatch):
    monkeypatch.setenv("ANGIE_WORKER_PROCESSES", "64")
    monkeypatch.setattr(angie.settings, "ANGIE_MAXCONN", 100000)

    assert "worker_connections  100000;" in angie.generate_config(db)


@pytest.mark.parametrize("value, expected", [(None, None), ("", None), ("1000", 1000)])
def test_a_blank_number_of_connections_is_not_set(value, expected):
    from app.core.config import Settings

    given = {} if value is None else {"ANGIE_MAXCONN": value}
    assert Settings(_env_file=None, SECRET_KEY="x" * 32, **given).ANGIE_MAXCONN == expected


def test_old_workers_do_not_stay_forever(db):
    assert "worker_shutdown_timeout  1h;" in _main(angie.generate_config(db))

    set_setting(db, "angie_worker_shutdown_timeout", "")
    assert "worker_shutdown_timeout" not in angie.generate_config(db)


def test_worker_rlimit_nofile_derives_from_worker_connections(db, monkeypatch):
    _web_listener(db)
    monkeypatch.setattr(angie.settings, "ANGIE_MAXCONN", 100000)

    assert "worker_rlimit_nofile  200000;" in _main(angie.generate_config(db))
    assert angie_tuning.deployment_default("angie_worker_rlimit_nofile") == "200000"


def test_worker_rlimit_nofile_caps_at_nr_open(db, monkeypatch):
    _web_listener(db)
    monkeypatch.setattr(angie.settings, "ANGIE_MAXCONN", 900000)

    assert "worker_rlimit_nofile  1048576;" in _main(angie.generate_config(db))


def test_worker_rlimit_nofile_override_env_and_opt_out(db, monkeypatch):
    _web_listener(db)
    monkeypatch.setenv("ANGIE_WORKER_RLIMIT_NOFILE", "65536")
    assert "worker_rlimit_nofile  65536;" in _main(angie.generate_config(db))

    set_setting(db, "angie_worker_rlimit_nofile", "300000")
    assert "worker_rlimit_nofile  300000;" in _main(angie.generate_config(db))

    set_setting(db, "angie_worker_rlimit_nofile", "")
    assert "worker_rlimit_nofile" not in angie.generate_config(db)


def test_worker_rlimit_nofile_invalid_falls_back_to_derived(db, monkeypatch):
    _web_listener(db)
    monkeypatch.setattr(angie.settings, "ANGIE_MAXCONN", 1000)
    set_setting(db, "angie_worker_rlimit_nofile", "4096; user root")

    cfg = angie.generate_config(db)

    assert "worker_rlimit_nofile  2000;" in _main(cfg)
    assert "user root" not in cfg
    assert angie_tuning.validate_setting_value("angie_worker_rlimit_nofile", "2000000")
    assert angie_tuning.validate_setting_value("angie_worker_rlimit_nofile", "200000") is None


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
    set_setting(db, "angie_quic_retry", "true")

    cfg = angie.generate_config(db)

    assert "quic_bpf  on;" in cfg[: cfg.index("events {")]
    assert "quic_gso  on;" in _http_section(cfg)
    assert "quic_retry  on;" in _http_section(cfg)
    assert cfg.count("quic_retry") == 1

    set_setting(db, "haproxy_global_options", json.dumps([{"directive": "quic_retry", "value": "off"}]))
    assert re.findall("quic_retry .*", angie.generate_config(db)) == ["quic_retry off;"]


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
    # Angie's 10 minutes cut the idle connections of database pools.
    assert "proxy_timeout  1h;" in stream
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
    assert "proxy_cache_lock_timeout  200ms;" in cfg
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

    knobs = angie_tuning.KNOBS_BY_KEY
    assert len(ui_defaults) >= 14
    for key, default in ui_defaults.items():
        if key == "angie_listen_backlog":
            assert default == str(angie.settings.ANGIE_LISTEN_BACKLOG)
            continue
        assert key in knobs, f"{key} in UI but not a backend knob"
        assert default == (knobs[key].default or ""), key


# ---------------------------------------------------- environment fallback --


def test_env_var_applies_when_no_db_row(db, monkeypatch):
    _web_listener(db)
    monkeypatch.setenv("ANGIE_PROXY_READ_TIMEOUT", "300s")
    monkeypatch.setenv("ANGIE_LISTEN_BACKLOG", "2048")

    cfg = angie.generate_config(db)

    assert "proxy_read_timeout  300s;" in _http_section(cfg)
    assert "listen  0.0.0.0:8081 backlog=2048;" in cfg


def test_db_row_wins_over_env_var(db, monkeypatch):
    _web_listener(db)
    monkeypatch.setenv("ANGIE_PROXY_READ_TIMEOUT", "300s")
    set_setting(db, "angie_proxy_read_timeout", "90s")

    assert "proxy_read_timeout  90s;" in _http_section(angie.generate_config(db))


def test_empty_env_var_omits_directive(db, monkeypatch):
    _web_listener(db)
    monkeypatch.setenv("ANGIE_CLIENT_BODY_TIMEOUT", "")

    assert "client_body_timeout" not in _http_section(angie.generate_config(db))


def test_env_flag_enables_opt_in(db, monkeypatch):
    monkeypatch.setenv("ANGIE_AIO_THREADS", "true")

    assert angie_tuning.setting_flag(db, "angie_aio_threads") is True


def test_env_fallback_is_limited_to_tuning_keys(monkeypatch):
    monkeypatch.setenv("ANGIE_SOMETHING_ELSE", "x")

    assert angie_tuning.env_value("angie_something_else") is None


def test_deployment_defaults_reflect_env_and_config(db, monkeypatch):
    monkeypatch.setattr(angie_tuning.os, "environ", {"ANGIE_SEND_TIMEOUT": "90s"})
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "ANGIE_LISTEN_BACKLOG", 8192)

    state = angie_tuning.tuning_state(db)

    assert state["defaults"]["angie_send_timeout"] == "90s"
    assert state["defaults"]["angie_listen_backlog"] == "8192"
    assert state["defaults"]["angie_proxy_connect_timeout"] == "5s"
    assert state["defaults"]["angie_proxy_busy_buffers_size"] == ""
    assert state["defaults"]["angie_quic_bpf"] == "false"
    assert state["stored"]["angie_send_timeout"] is None


# ------------------------------------------------------ proxy buffer group --


def test_busy_buffers_derived_from_raised_header_buffer(db):
    _web_listener(db)
    set_setting(db, "angie_proxy_buffer_size", "64k")

    http = _http_section(angie.generate_config(db))

    assert "proxy_buffer_size  64k;" in http
    # 2 x 64k would exceed (8 - 1) x 16k = 112k, so it is capped
    assert "proxy_busy_buffers_size  112k;" in http


@pytest.mark.parametrize(
    ("buffer_size", "buffers", "busy", "expected"),
    [
        ("16k", "8 16k", None, "32k"),
        ("4k", "8 4k", None, "8k"),
        ("64k", "8 16k", None, "112k"),
        ("16k", "4 32k", None, "64k"),
        (None, None, None, "8k"),
        ("16k", "8 16k", "48k", "48k"),
        ("16k", "8 $var", None, None),
    ],
)
def test_check_buffer_group_derives_busy(buffer_size, buffers, busy, expected):
    assert angie_tuning.check_buffer_group(buffer_size, buffers, busy) == expected


@pytest.mark.parametrize(
    ("buffer_size", "buffers", "busy", "message"),
    [
        ("16k", "1 16k", None, "at least 2 buffers"),
        ("256k", "8 16k", None, "too small"),
        ("16k", "8 16k", "8k", "at least 16k"),
        ("16k", "8 16k", "512k", "at most 112k"),
    ],
)
def test_check_buffer_group_rejects_invalid(buffer_size, buffers, busy, message):
    with pytest.raises(angie_tuning.BufferGroupError, match=message):
        angie_tuning.check_buffer_group(buffer_size, buffers, busy)


def test_invalid_buffer_group_fails_generation(db):
    _web_listener(db)
    set_setting(db, "angie_proxy_busy_buffers_size", "512k")

    with pytest.raises(angie_tuning.BufferGroupError):
        angie.generate_config(db)


def test_raw_global_buffer_option_counts_toward_validation(db):
    _web_listener(db)
    set_setting(
        db,
        "haproxy_global_options",
        json.dumps([{"directive": "proxy_buffers", "value": "4 64k", "enabled": True}]),
    )

    http = _http_section(angie.generate_config(db))

    assert "proxy_buffers 4 64k;" in http
    assert "proxy_buffers  " not in http
    # derived against the raw 4 x 64k: min(2 x 64k, 3 x 64k)
    assert "proxy_busy_buffers_size  128k;" in http


@pytest.mark.parametrize("settings, raw, expected", [
    ({"angie_proxy_max_temp_file_size": "0"}, {}, "0"),
    ({"angie_proxy_max_temp_file_size": "1g"}, {}, "16m"),
    ({"angie_proxy_max_temp_file_size": ""}, {}, None),
    ({}, {"proxy_max_temp_file_size": "2m"}, None),
    # `[emerg] "proxy_max_temp_file_size" must be ... equal to or greater than`
    # one buffer
    ({"angie_proxy_max_temp_file_size": "4k"}, {}, "16k"),
    ({"angie_proxy_buffers": "4 32m"}, {}, "32m"),
    ({"angie_proxy_buffer_size": "24m", "angie_proxy_buffers": "4 24m"}, {}, "24m"),
    ({}, {"proxy_buffers": "4 64m"}, "64m"),
])
def test_what_slow_visitors_have_not_taken_goes_to_disk_up_to_a_limit(db, settings, raw, expected):
    for key, value in settings.items():
        set_setting(db, key, value)
    lines = angie_tuning.proxy_temp_file_lines(db, raw)

    assert lines == ([] if expected is None else [f"proxy_max_temp_file_size  {expected};"])


def test_upload_buffer_of_zero_is_refused(db):
    """Angie accepts it, but then never answers a larger upload."""
    assert "larger than 0" in angie_tuning.validate_pending(db, {"angie_client_body_buffer_size": "0k"})
    set_setting(db, "angie_client_body_buffer_size", "0")

    assert "client_body_buffer_size  128k;" in _http_section(angie.generate_config(db))


@pytest.mark.parametrize("value, ms", [("60s", 60000), ("90", 90000), ("1h", 3600000), ("250ms", 250), ("1d", 86400000), ("", 0), (None, 0), ("1h 5m", 0)])
def test_duration_ms(value, ms):
    assert angie_tuning.duration_ms(value) == ms


def test_validate_pending_reports_buffer_group_errors(db):
    set_setting(db, "angie_proxy_buffers", "4 16k")

    err = angie_tuning.validate_pending(db, {"angie_proxy_buffer_size": "64k"})
    assert err and "too small" in err
    # deleting the buffers override restores 8 x 16k, which fits
    assert angie_tuning.validate_pending(
        db, {"angie_proxy_buffer_size": "64k", "angie_proxy_buffers": None}
    ) is None


def test_validate_pending_rejects_bad_formats_and_unknown_keys(db):
    assert "invalid duration" in angie_tuning.validate_pending(db, {"angie_send_timeout": "5s;"})
    assert "true or false" in angie_tuning.validate_pending(db, {"angie_quic_bpf": "maybe"})
    assert "whole number" in angie_tuning.validate_pending(db, {"angie_listen_backlog": "-1"})
    assert "not an Angie tuning" in angie_tuning.validate_pending(db, {"other_key": "1"})
    assert angie_tuning.validate_pending(db, {"angie_send_timeout": ""}) is None


# ------------------------------------------------------- quic_bpf preflight --


class _FakeRuntime:
    def __init__(self, exit_code, output):
        self.result = (exit_code, output)
        self.calls = []

    def dataplane_exec(self, command, timeout=15):
        self.calls.append(command)
        return self.result


def _status(cap_eff: int) -> str:
    return f"Name:\tangie\nCapInh:\t0000000000000000\nCapEff:\t{cap_eff:016x}\n"


def _use_runtime(monkeypatch, runtime):
    import app.services.runtime as runtime_mod

    monkeypatch.setattr(runtime_mod, "get_runtime", lambda: runtime)


# Raw options ------------------------------------------------------------------

def _raw_global(db, directive, value):
    set_setting(db, "haproxy_global_options", json.dumps(
        [{"directive": directive, "value": value, "enabled": True, "target": "section"}]))


def _http_directives(cfg):
    """(name, value) of what is directly in http{}, not in a block of it."""
    http = cfg.split("\nhttp {\n", 1)[1].split("\n}", 1)[0]
    return re.findall(r"^    (\w+)[ \t]+([^{};\n]*);$", http, re.M)


# They may be there more than once, or are not Angie's own.
_REPEATABLE = {"include", "log_format", "access_log", "proxy_cache_path",
               "xngin_cache_zone", "xngin_ip_bans", "xngin_ja4_bans"}


def test_a_raw_option_replaces_what_corex_sets_itself(db):
    """Angie refuses a second one: `[emerg] "sendfile" directive is duplicate`."""
    _web_listener(db)
    set_setting(db, "angie_quic_gso", "true")
    names = {name for name, _ in _http_directives(angie.generate_config(db))} - _REPEATABLE
    assert {"client_max_body_size", "keepalive_timeout", "sendfile", "tcp_nopush", "server_tokens", "resolver",
            "ssl_session_timeout", "server_names_hash_max_size", "proxy_read_timeout"} <= names

    for name in names:
        value = {"proxy_buffers": "16 16k", "proxy_buffer_size": "32k", "proxy_busy_buffers_size": "64k"}.get(name, "123")
        _raw_global(db, name, value)
        found = [v for n, v in _http_directives(angie.generate_config(db)) if n == name]
        assert found == [value], name


@pytest.mark.parametrize("directive", ["map_hash_max_size", "map_hash_bucket_size"])
def test_map_hash_options_come_before_the_first_map(db, directive):
    """Later ones are duplicates for Angie, and prometheus_all.conf has maps."""
    _web_listener(db)
    _raw_global(db, directive, "4096")
    cfg = angie.generate_config(db)
    assert cfg.count(f"{directive} 4096;") == 1
    assert cfg.index(f"{directive} 4096;") < cfg.index("prometheus_all.conf") < cfg.index("map ")


def test_a_raw_access_log_can_use_a_log_format_of_corex(db):
    _web_listener(db)
    cfg = angie.generate_config(db)
    name = re.search(r"log_format\s+(\S+)", cfg)[1]
    _raw_global(db, "access_log", f"/var/log/angie/extra.log {name}")
    cfg = angie.generate_config(db)
    assert re.search(rf"log_format\s+{name}", cfg).start() < cfg.index(f"access_log /var/log/angie/extra.log {name};")


_DOCKER_DEFAULT = 0x00000000A80425FB
_NET_ADMIN, _SYS_ADMIN, _PERFMON, _BPF = (1 << bit for bit in (12, 21, 38, 39))


@pytest.mark.parametrize("caps", [_NET_ADMIN | _PERFMON | _BPF, _SYS_ADMIN])
def test_quic_bpf_preflight_passes_with_what_the_program_needs(monkeypatch, caps):
    rt = _FakeRuntime(0, _status(_DOCKER_DEFAULT | caps))
    _use_runtime(monkeypatch, rt)

    angie.preflight_quic_bpf()

    assert rt.calls == [["cat", "/proc/1/status"]]


@pytest.mark.parametrize(("caps", "lacks"), [
    (0, "NET_ADMIN and PERFMON and BPF"),
    (_NET_ADMIN, "PERFMON and BPF"),
    # The advice used to be `cap_add: [BPF]`, and Angie did not start with it.
    (_BPF, "NET_ADMIN and PERFMON"),
    (_NET_ADMIN | _BPF, "PERFMON"),
    (_PERFMON | _BPF, "NET_ADMIN"),
])
def test_quic_bpf_preflight_says_which_capabilities_are_missing(monkeypatch, caps, lacks):
    _use_runtime(monkeypatch, _FakeRuntime(0, _status(_DOCKER_DEFAULT | caps)))

    with pytest.raises(ValueError, match=rf"which lacks {lacks}\..*cap_add: \[NET_ADMIN, PERFMON, BPF\]"):
        angie.preflight_quic_bpf()


_QUIC_BPF_OFF = "quic_bpf  off;  # on in coreX, but this container lacks the capabilities"


@pytest.mark.parametrize("before", ["quic_bpf  on;", _QUIC_BPF_OFF])
@pytest.mark.parametrize(("caps", "after"), [
    (0, _QUIC_BPF_OFF), (_NET_ADMIN | _BPF, _QUIC_BPF_OFF),
    (_NET_ADMIN | _PERFMON | _BPF, "quic_bpf  on;"), (_SYS_ADMIN, "quic_bpf  on;")])
def test_entrypoint_starts_without_quic_bpf_while_it_cannot_work(tmp_path, before, caps, after):
    """A node without the capabilities would not start at all. Once it has
    them, the option must not stay off."""
    script = (Path(__file__).resolve().parents[3] / "angie" / "entrypoint.sh").read_text()
    name = "turn_off_unusable_quic_bpf"
    call = f"\n{name} /app/data/angie.conf /proc/self/status\n"
    assert script.index(call) < script.index("receiver.py &") < script.index('\nexec "$@"')
    function = re.search(rf"^{name}\(\) {{\n.*?\n}}$", script, re.M | re.S)[0]
    config, status = tmp_path / "angie.conf", tmp_path / "status"
    config.write_text(f"user  angie;\n{before}\n\nhttp {{\n}}\n")
    status.write_text(_status(_DOCKER_DEFAULT | caps))

    done = subprocess.run(
        ["sh", "-c", f'set -e\n{function}\n{name} "$1" "$2"', "sh", str(config), str(status)],
        capture_output=True, text=True, check=True)

    assert config.read_text() == f"user  angie;\n{after}\n\nhttp {{\n}}\n"
    assert (f"WARNING: quic_bpf is turned off in {config}" in done.stderr) == (after == _QUIC_BPF_OFF)
    assert sorted(tmp_path.iterdir()) == [config, status]


def test_quic_bpf_preflight_fails_when_dataplane_unreachable(monkeypatch):
    _use_runtime(monkeypatch, _FakeRuntime(-1, "container not found"))

    with pytest.raises(ValueError, match="container not found"):
        angie.preflight_quic_bpf()


def test_write_config_refuses_quic_bpf_without_capability(db, monkeypatch, tmp_path):
    _web_listener(db)
    set_setting(db, "angie_quic_bpf", "true")
    _use_runtime(monkeypatch, _FakeRuntime(0, _status(0x00000000A80425FB)))
    monkeypatch.setattr(angie.settings, "ANGIE_CONFIG_PATH", str(tmp_path / "angie.conf"))
    import app.services.security_lists as security_lists

    monkeypatch.setattr(security_lists, "write_security_list_files", lambda db: None)

    with pytest.raises(ValueError, match="which lacks"):
        angie.write_config(db)
    assert not (tmp_path / "angie.conf").exists()


def test_write_config_skips_preflight_when_quic_bpf_off(db, monkeypatch, tmp_path):
    monkeypatch.setattr(angie.settings, "ANGIE_CONFIG_PATH", str(tmp_path / "angie.conf"))
    called = []
    monkeypatch.setattr(angie, "preflight_quic_bpf", lambda: called.append(True))
    monkeypatch.setattr(angie, "generate_config", lambda db: "cfg")
    import app.services.policy_agent as policy_agent
    import app.services.security_lists as security_lists

    monkeypatch.setattr(security_lists, "write_security_list_files", lambda db: None)

    def stop(db):
        raise RuntimeError("stop")

    monkeypatch.setattr(policy_agent, "current_bundle_version", stop)

    with pytest.raises(RuntimeError, match="stop"):
        angie.write_config(db)
    assert called == []
