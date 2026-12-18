"""xngin fingerprint capture — inspect directives + per-toggle log fields."""

import pytest

from app.services import angie
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server


def _listener(db, name="fp_in", **kw):
    backend = make_backend(db, name=f"be-{name}")
    make_server(db, backend.id)
    return make_listener(db, backend=backend, name=name, **kw)


@pytest.fixture
def fake_certs(monkeypatch):
    monkeypatch.setattr(angie, "_cert_paths", lambda listener, db: [("/c/fullchain.pem", "/c/key.pem")])


def _server_section(cfg: str, name: str) -> str:
    return cfg.split(f"server_name  {name};", 1)[1].split("server_name", 1)[0]


def _enable_xngin_captures(db):
    for key in ("h2fp_enabled", "ja4t_enabled", "ja4h_enabled"):
        set_setting(db, key, "true")


def test_xngin_captures_are_off_until_enabled(db, fake_certs):
    _listener(db, bind_port=443, ssl_enabled=True)
    section = _server_section(angie.generate_config(db), "fp_in")
    assert "xngin_tls_inspect  on;" in section
    for directive in ("xngin_h2_inspect", "xngin_tcp_inspect", "xngin_ja4h_inspect"):
        assert directive not in section


def test_plain_listener_emits_non_tls_inspect_flags(db):
    _listener(db)
    _enable_xngin_captures(db)
    cfg = angie.generate_config(db)
    section = _server_section(cfg, "fp_in")
    assert "xngin_tls_inspect" not in section
    assert "xngin_h2_inspect  on;" in section
    assert "xngin_tcp_inspect  on;" in section
    assert "xngin_ja4h_inspect  on;" in section


def test_capture_default_follows_config(db, monkeypatch):
    from app.core.config import get_settings

    _listener(db)
    monkeypatch.setattr(get_settings(), "JA4H_ENABLED", True)
    assert "xngin_ja4h_inspect  on;" in _server_section(angie.generate_config(db), "fp_in")


def test_tls_listener_emits_tls_inspect(db, fake_certs):
    _listener(db, bind_port=443, ssl_enabled=True)
    cfg = angie.generate_config(db)
    assert "xngin_tls_inspect  on;" in _server_section(cfg, "fp_in")


def test_each_toggle_gates_its_directive(db, fake_certs):
    _listener(db, bind_port=443, ssl_enabled=True)
    for key in ("ja4_enabled", "h2fp_enabled", "ja4t_enabled", "ja4h_enabled"):
        set_setting(db, key, "false")
    cfg = angie.generate_config(db)
    for directive in ("xngin_tls_inspect", "xngin_h2_inspect", "xngin_tcp_inspect", "xngin_ja4h_inspect"):
        assert directive not in cfg


def test_every_listener_block_carries_flags(db, fake_certs):
    """TLS/h2 capture follows each listen's default server, which is the
    listener's own block — every one needs the flags."""
    _listener(db, name="vh-a", bind_port=443, ssl_enabled=True)
    _listener(db, name="vh-b", bind_port=8443, ssl_enabled=True)
    _enable_xngin_captures(db)
    cfg = angie.generate_config(db)
    for name in ("vh-a", "vh-b"):
        section = _server_section(cfg, name)
        assert "xngin_tls_inspect  on;" in section
        assert "xngin_h2_inspect  on;" in section


def test_log_fields_follow_toggles(db):
    fields = angie._json_log_fields(db)
    assert "ja4" in fields
    assert not {"ja4h", "ja4t", "h2fp", "h3fp"} & set(fields)
    _enable_xngin_captures(db)
    fields = angie._json_log_fields(db)
    for key in ("ja4", "ja4h", "ja4t", "h2fp", "h3fp"):
        assert key in fields
    set_setting(db, "h2fp_enabled", "false")
    set_setting(db, "ja4h_enabled", "false")
    fields = angie._json_log_fields(db)
    assert "h2fp" not in fields and "h3fp" not in fields and "ja4h" not in fields
    assert fields["ja4t"] == "$xngin_ja4t"


def test_log_fields_carry_verified_bot_vars(db):
    fields = angie._json_log_fields(db)
    for key in ("bot_verified", "bot_slug", "bot_method"):
        assert fields[key] == f"$xngin_{key}"


def test_ja4_false_string_disables_ja4_log_field(db):
    set_setting(db, "ja4t_enabled", "true")
    set_setting(db, "ja4_enabled", "false")
    fields = angie._json_log_fields(db)
    assert "ja4" not in fields
    assert "ja4t" in fields
