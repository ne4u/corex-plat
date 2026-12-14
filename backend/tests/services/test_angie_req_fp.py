"""Angie xngin body-inspection gates for request fingerprinting."""

from app.services import angie
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server


def _web_listener(db, **kw):
    backend = make_backend(db)
    make_server(db, backend.id)
    return make_listener(db, backend=backend, **kw)


def test_req_fp_parse_body_enables_body_inspection(db):
    _web_listener(db)
    set_setting(db, "req_fp_enabled", "true")
    set_setting(db, "req_fp_parse_body", "true")
    db.commit()

    cfg = angie.generate_config(db)

    assert "xngin_body_inspect  on;" in cfg


def test_req_fp_parse_body_off_does_not_enable_body_inspection(db):
    _web_listener(db)
    set_setting(db, "req_fp_enabled", "true")
    set_setting(db, "req_fp_parse_body", "false")
    db.commit()

    cfg = angie.generate_config(db)

    assert "xngin_body_inspect  on;" not in cfg


def test_req_fp_parse_body_still_inspects_when_armor_listener_optin_is_inactive(db):
    """A stale per-listener Armor opt-in must not suppress req_fp capture
    when API Armor itself is disabled."""
    _web_listener(db, options={"api_armor": True})
    set_setting(db, "req_fp_enabled", "true")
    set_setting(db, "req_fp_parse_body", "true")
    set_setting(db, "api_armor_enabled", "false")
    db.commit()

    cfg = angie.generate_config(db)

    assert "xngin_body_inspect  on;" in cfg
