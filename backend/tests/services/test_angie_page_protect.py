"""Page Protect data-plane emission — sink-backed POST endpoints.

A rewrite-phase `return` answers before xngin's access phase, so Page
Protect POST endpoints must reach the agent through a proxied location
(the loopback sink answers the 204 afterwards).
"""

import re

from app.core.config import get_settings
from app.services import angie
from app.services.page_protect import update_page_protect_settings
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server

settings = get_settings()


def _listener(db):
    backend = make_backend(db, name="be-pp")
    make_server(db, backend.id)
    return make_listener(db, backend=backend, name="pp")


def _enable(db, **extra):
    set_setting(db, "page_protect_monitoring_enabled", "true")
    update_page_protect_settings(
        db,
        {"beacon_injection_enabled": True, "beacon_trust_enabled": True, **extra},
    )
    db.commit()


def _location(cfg: str, path: str) -> str:
    m = re.search(r"location = " + re.escape(path) + r" \{(.*?)\n\s*\}", cfg, re.S)
    assert m, f"missing location {path}"
    return m.group(1)


def test_beacon_and_report_locations_reach_agent(db):
    _listener(db)
    _enable(db)
    cfg = angie.generate_config(db)
    for path in ("/_cx-assets", "/_csp-report"):
        body = _location(cfg, path)
        assert "return" not in body
        assert "xngin_body_inspect  on;" in body
        assert f"proxy_pass  http://{settings.PAGE_PROTECT_SINK_SOCKET}:/;" in body
        assert "proxy_pass_request_body  off;" in body
    assert f"listen  {settings.PAGE_PROTECT_SINK_SOCKET};" in cfg


def test_client_hash_locations_only_when_active(db):
    _listener(db)
    _enable(db)
    cfg = angie.generate_config(db)
    assert "location = /_cx-assets/q" not in cfg
    assert "location = /_cx-assets/c" not in cfg

    _enable(db, client_hash_enabled=True, client_upload_max_bytes=4096)
    cfg = angie.generate_config(db)
    q = _location(cfg, "/_cx-assets/q")
    assert "limit_except  POST" in q
    assert "client_max_body_size  16384;" in q
    assert "no-store" in q
    c = _location(cfg, "/_cx-assets/c")
    assert "client_max_body_size  4096;" in c
    assert "xngin_body_max  4096;" in c
    # Rewrite-phase routing guard covers the new endpoints too.
    paths = angie._page_protect_endpoint_paths(db)
    assert {"/_cx-assets/q", "/_cx-assets/c"} <= set(paths)


def test_upload_location_skipped_when_uploads_disabled(db):
    _listener(db)
    _enable(db, client_hash_enabled=True, client_upload_max_bytes=0)
    cfg = angie.generate_config(db)
    assert "location = /_cx-assets/q" in cfg
    assert "location = /_cx-assets/c" not in cfg


def test_client_hash_requires_trust(db):
    _listener(db)
    _enable(db, client_hash_enabled=True, beacon_trust_enabled=False)
    cfg = angie.generate_config(db)
    assert "location = /_cx-assets/q" not in cfg


def test_no_sink_when_page_protect_disabled(db):
    _listener(db)
    cfg = angie.generate_config(db)
    assert "cx-pp-sink" not in cfg
