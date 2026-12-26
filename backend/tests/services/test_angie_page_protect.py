"""Page Protect data-plane emission — sink-backed POST endpoints.

A rewrite-phase `return` answers before xngin's access phase, so Page
Protect POST endpoints must reach the agent through a proxied location
(the loopback sink answers the 204 afterwards).
"""

import re

import pytest
from app.core.config import get_settings
from app.models.logging import VectorSink
from app.models.routing import Redirect, Rewrite
from app.services import angie, vector_pipeline
from app.services.page_protect import update_page_protect_settings
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server, make_waf_rule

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


def _held(cfg: str) -> bool:
    return "xngin_response  on;" in cfg


@pytest.mark.parametrize("only", ["beacon_injection_enabled", "beacon_trust_enabled"])
def test_beacon_alone_holds_responses(db, only):
    """The agent puts the script tag into the held page, so either beacon
    needs the response hook without a CSP policy or a transform."""
    _listener(db)
    set_setting(db, "resp_transform_enabled", "true")
    _enable(db, **{"beacon_injection_enabled": False, "beacon_trust_enabled": False, only: True})
    assert _held(angie.generate_config(db))


def test_no_beacon_holds_no_responses(db):
    _listener(db)
    set_setting(db, "resp_transform_enabled", "true")
    _enable(db, beacon_injection_enabled=False, beacon_trust_enabled=False)
    assert not _held(angie.generate_config(db))


@pytest.mark.parametrize("off", ["resp_transform_enabled", "page_protect_monitoring_enabled"])
def test_beacon_needs_transforms_and_page_protect(db, off):
    _listener(db)
    set_setting(db, "resp_transform_enabled", "true")
    _enable(db)
    set_setting(db, off, "false")
    assert not _held(angie.generate_config(db))


def test_beacon_holds_only_its_backends(db):
    listener = _listener(db)
    other = make_backend(db, name="be-other")
    set_setting(db, "resp_transform_enabled", "true")
    _enable(db, beacon_backend_ids=[other.id])
    assert not _held(angie.generate_config(db))
    _enable(db, beacon_backend_ids=[listener.default_backend_id])
    assert _held(angie.generate_config(db))


def test_no_beacon_script_when_monitoring_off(db):
    """Beacon flags alone must not emit /_cx-assets.js; injection is gated the same way."""
    _listener(db)
    update_page_protect_settings(
        db, {"beacon_injection_enabled": True, "beacon_trust_enabled": True}
    )
    db.commit()
    cfg = angie.generate_config(db)
    assert "location = /_cx-assets.js" not in cfg
    assert "location = /_cx-assets" not in cfg


def test_no_policy_answers_for_the_beacon_script(db):
    """The agent scores the request for the log, but neither it nor its absence
    can refuse the script, and nothing looks at the response."""
    listener = _listener(db)
    make_waf_rule(db, listener_id=listener.id)
    _enable(db)
    cfg = angie.generate_config(db)
    script = _location(cfg, "/_cx-assets.js")
    for line in (
        "xngin_fail  open;",
        # Not the 6s of a listener whose bodies or responses are checked.
        "xngin_timeout  50ms;",
        # A rate limit's cached deny is for the client's address.
        'xngin_cache_key  "";',
        "xngin_head_uninspectable  pass;",
        "xngin_body_inspect  off;",
        "xngin_response  off;",
    ):
        assert line in script, line
    # An own list would replace the listener's, which has its ID and name.
    assert "xngin_var" not in script
    assert "xngin_enable  off;" not in cfg
    # What is sent there is checked as before.
    assert "xngin_fail" not in _location(cfg, "/_cx-assets")


@pytest.mark.parametrize("change", [
    lambda: Rewrite(name="app", source_regex="^/(.*)$", target="/app/$1", type="path"),
    lambda: Redirect(name="moved", source="^/", target="https://new.example/", type="regex"),
])
def test_redirects_and_rewrites_leave_its_paths_alone(db, change):
    _listener(db)
    db.add(change())
    db.flush()
    assert "assets" not in angie.generate_config(db)
    _enable(db)
    cfg = angie.generate_config(db)
    [guard] = [line for line in cfg.splitlines() if line.endswith("{ break; }") and "assets" in line]
    own = re.compile(guard.split('"')[1].replace("\\\\", "\\"))
    assert all(own.search(path) for path in ("/_cx-assets.js", "/_cx-assets", "/_csp-report"))
    assert not any(own.search(path) for path in ("/", "/_cx-assets.js/x", "/a/_cx-assets.js"))
    first = re.search(r"^ *(rewrite |if .*new\.example)", cfg, re.M)
    assert first and cfg.index(guard) < first.start()


@pytest.mark.parametrize("via_vector", [False, True])
def test_a_vector_sink_does_not_take_the_beacons_away(db, monkeypatch, via_vector):
    """Angie may leave them out of its stdout, where the sampler reads them,
    only if Vector is told to write them to the file, and can: our deployments
    mount the directory read-only for it."""
    monkeypatch.setattr(settings, "PAGE_PROTECT_EVENTS_VIA_VECTOR", via_vector)
    _listener(db)
    _enable(db)
    db.add(VectorSink(name="logs", type="http", source="corex", options={"uri": "https://logs.example"}, enabled=True))
    db.commit()
    [stdout] = [line for line in angie.generate_config(db).splitlines() if "access_log  /dev/stdout" in line]
    assert stdout.endswith("if=$cx_log_stdout;" if via_vector else "if=$cx_log_write;")
    toml = vector_pipeline.generate_vector_toml_text(db)
    assert (settings.PAGE_PROTECT_EVENTS_PATH in toml) is via_vector
