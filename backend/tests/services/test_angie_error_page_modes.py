"""Error pages and the beacon script have to be readable by Angie workers.

Workers run as `angie`. A 0600 file, or a directory they cannot walk, is
served as Angie's stock 403: the beacon script, a deny from limit_except,
and an upstream 502 whose custom page cannot be opened.
"""

import os
from pathlib import Path

from app.core.config import get_settings
from app.models.logging import CustomErrorPage
from app.services import angie, policy_agent
from app.services.page_protect import update_page_protect_settings
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server


def _listener(db, name="http_in"):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    return make_listener(db, backend=backend, name=name)


def _page(db, code, content, **kwargs):
    page = CustomErrorPage(code=code, content=content, content_type="text/html", **kwargs)
    db.add(page)
    db.flush()
    return page


def _mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


def test_error_pages_are_written_readable_by_angie(db):
    """write_text kept a 0600 page, and mkdir kept a 0700 folder. Angie then
    answered with its own 403 instead of the branded page."""
    listener = _listener(db)
    page = _page(db, 403, "<p>denied</p>")
    folder = angie._errorfiles_dir(listener) / "_cx_ep"
    folder.mkdir(parents=True, exist_ok=True)
    dest = folder / f"{page.code}-{page.id}.html"
    dest.write_text("old")
    dest.chmod(0o600)
    folder.chmod(0o700)
    folder.parent.chmod(0o700)
    folder.parent.parent.chmod(0o700)

    cfg = angie.generate_config(db)

    assert dest.read_text() == "<p>denied</p>"
    assert _mode(dest) == 0o644
    for directory in (folder, folder.parent, folder.parent.parent):
        assert _mode(directory) & 0o055 == 0o055
    uri = angie._ep_uri(listener, page)
    assert f"error_page  403  {uri};" in cfg
    assert f"alias  {dest};" in cfg
    assert "ssi  on;" in cfg


def test_error_pages_ignore_a_restrictive_umask(db):
    listener = _listener(db)
    page = _page(db, 502, "<p>bad gateway</p>")
    old = os.umask(0o077)
    try:
        angie.generate_config(db)
    finally:
        os.umask(old)
    dest = angie._errorfiles_dir(listener) / "_cx_ep" / f"{page.code}-{page.id}.html"
    assert dest.is_file()
    assert _mode(dest) == 0o644
    folder = dest.parent
    while folder.name != "errorfiles":
        assert _mode(folder) & 0o055 == 0o055
        folder = folder.parent
    assert _mode(folder) & 0o055 == 0o055


def test_startup_repairs_modes_without_rewriting_pages(db, tmp_path, monkeypatch):
    listener = _listener(db)
    page = _page(db, 404, "<p>missing</p>")
    angie.generate_config(db)
    dest = angie._errorfiles_dir(listener) / "_cx_ep" / f"{page.code}-{page.id}.html"
    dest.chmod(0o600)
    dest.parent.chmod(0o700)
    beacon = tmp_path / "page-protect-beacon.js"
    beacon.write_text("/*! beacon */")
    beacon.chmod(0o600)
    monkeypatch.setattr(get_settings(), "PAGE_PROTECT_BEACON_JS_PATH", str(beacon))

    angie.repair_angie_readable_files()

    assert dest.read_text() == "<p>missing</p>"
    assert _mode(dest) == 0o644
    assert _mode(dest.parent) & 0o055 == 0o055
    assert beacon.read_text() == "/*! beacon */"
    assert _mode(beacon) == 0o644


def test_beacon_script_location_aliases_the_readable_file(db):
    set_setting(db, "page_protect_monitoring_enabled", "true")
    update_page_protect_settings(db, {"beacon_injection_enabled": True, "beacon_trust_enabled": True})
    db.commit()
    _listener(db, name="pp")
    cfg = angie.generate_config(db)
    path = get_settings().PAGE_PROTECT_BEACON_JS_PATH
    assert "location = /_cx-assets.js" in cfg
    assert f"alias  {path};" in cfg
    assert "default_type  application/javascript;" in cfg


def test_beacon_write_repairs_an_unreadable_parent(tmp_path, monkeypatch):
    folder = tmp_path / "data"
    folder.mkdir()
    folder.chmod(0o700)
    path = folder / "beacon.js"
    path.write_text("old")
    path.chmod(0o600)
    monkeypatch.setattr(get_settings(), "PAGE_PROTECT_BEACON_JS_PATH", str(path))
    policy_agent.write_beacon_js("/*! beacon */")
    assert path.read_text() == "/*! beacon */"
    assert _mode(path) == 0o644
    assert _mode(folder) & 0o055 == 0o055
