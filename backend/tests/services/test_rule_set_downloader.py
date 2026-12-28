"""Tests for the remote rule set downloader."""

import hashlib
import os
from unittest.mock import MagicMock, patch

from app.services import rule_set_downloader
from app.services.rule_set_downloader import RuleSetUpdater, download_rule_set
from tests.factories import make_backend, make_listener, make_waf_rule


def test_download_rule_set_success(db, tmp_path, monkeypatch):
    """Successful download writes the file and updates the rule."""
    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(
        db,
        name="remote-waf",
        listener_id=listener.id,
        rule_set="remote",
        rule_set_url="https://example.com/rules.conf",
    )

    mock_resp = MagicMock()
    mock_resp.text = 'SecRule REQUEST_URI "@rx ." "id:1,phase:1,deny"'
    mock_resp.raise_for_status = MagicMock()

    with patch("app.services.rule_set_downloader.requests.get", return_value=mock_resp):
        ok = download_rule_set(db, rule)["ok"]

    assert ok is True
    assert rule.rule_set_last_error is None
    assert rule.rule_set_last_updated_at is not None
    path = rule_set_downloader._rule_file_path(rule)
    assert os.path.exists(path)
    with open(path) as f:
        assert "SecRule REQUEST_URI" in f.read()


def test_download_rule_set_sha256_mismatch(db, tmp_path, monkeypatch):
    """SHA256 mismatch sets error and does not write the file."""
    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    content = 'SecRule REQUEST_URI "@rx ." "id:1,phase:1,deny"'
    expected_hash = hashlib.sha256(content.encode()).hexdigest()
    rule = make_waf_rule(
        db,
        name="remote-waf",
        listener_id=listener.id,
        rule_set="remote",
        rule_set_url="https://example.com/rules.conf",
        rule_set_sha256="wrong_hash",
    )

    mock_resp = MagicMock()
    mock_resp.text = content
    mock_resp.raise_for_status = MagicMock()

    with patch("app.services.rule_set_downloader.requests.get", return_value=mock_resp):
        ok = download_rule_set(db, rule)["ok"]

    assert ok is False
    assert "SHA256 mismatch" in (rule.rule_set_last_error or "")
    path = rule_set_downloader._rule_file_path(rule)
    assert not os.path.exists(path)


def test_download_rule_set_sha256_match(db, tmp_path, monkeypatch):
    """SHA256 match writes the file."""
    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    content = 'SecRule REQUEST_URI "@rx ." "id:1,phase:1,deny"'
    expected_hash = hashlib.sha256(content.encode()).hexdigest()
    rule = make_waf_rule(
        db,
        name="remote-waf",
        listener_id=listener.id,
        rule_set="remote",
        rule_set_url="https://example.com/rules.conf",
        rule_set_sha256=expected_hash,
    )

    mock_resp = MagicMock()
    mock_resp.text = content
    mock_resp.raise_for_status = MagicMock()

    with patch("app.services.rule_set_downloader.requests.get", return_value=mock_resp):
        ok = download_rule_set(db, rule)["ok"]

    assert ok is True
    assert rule.rule_set_last_error is None


def test_download_rule_set_network_error(db, tmp_path, monkeypatch):
    """Network error sets error and does not write the file."""
    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(
        db,
        name="remote-waf",
        listener_id=listener.id,
        rule_set="remote",
        rule_set_url="https://example.com/rules.conf",
    )

    import requests as req

    with patch("app.services.rule_set_downloader.requests.get", side_effect=req.RequestException("timeout")):
        ok = download_rule_set(db, rule)["ok"]

    assert ok is False
    assert "timeout" in (rule.rule_set_last_error or "")


def test_download_rule_set_no_url(db, tmp_path, monkeypatch):
    """No URL configured returns False with error."""
    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(
        db,
        name="remote-waf",
        listener_id=listener.id,
        rule_set="remote",
        rule_set_url=None,
    )

    ok = download_rule_set(db, rule)["ok"]
    assert ok is False
    assert "No URL" in (rule.rule_set_last_error or "")


def test_rule_set_updater_tick_downloads_missing_file(db, tmp_path, monkeypatch):
    """Updater downloads files that don't exist yet."""
    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    rule = make_waf_rule(
        db,
        name="auto-waf",
        listener_id=listener.id,
        rule_set="remote",
        rule_set_url="https://example.com/rules.conf",
        rule_set_auto_update=False,
    )
    db.commit()  # Ensure data is visible to other sessions

    mock_resp = MagicMock()
    mock_resp.text = 'SecRule REQUEST_URI "@rx ." "id:1,phase:1,deny"'
    mock_resp.raise_for_status = MagicMock()

    updater = RuleSetUpdater()
    with patch("app.services.rule_set_downloader.requests.get", return_value=mock_resp):
        with patch("app.services.rule_set_downloader.has_unapplied_changes", return_value=True):
            with patch("app.services.rule_set_downloader.SessionLocal") as mock_session:
                mock_session.return_value.__enter__.return_value = db
                updater._tick()

    path = rule_set_downloader._rule_file_path(rule)
    assert os.path.exists(path)


def test_rule_set_updater_skips_non_remote_rules(db, tmp_path, monkeypatch):
    """Updater only processes rules with rule_set == 'remote'."""
    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    backend = make_backend(db)
    listener = make_listener(db, backend=backend)
    make_waf_rule(db, name="crs-waf", listener_id=listener.id, rule_set="crs")

    mock_get = MagicMock()
    updater = RuleSetUpdater()
    with patch("app.services.rule_set_downloader.requests.get", mock_get):
        updater._tick()

    mock_get.assert_not_called()


RULES = 'SecRule REQUEST_URI "@rx ." "id:1,phase:1,deny"'


def _remote(db, tmp_path, monkeypatch, **fields):
    monkeypatch.setattr(rule_set_downloader.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    return make_waf_rule(db, **{"name": "feed", "rule_set": "remote", "rule_set_url": "https://example.com/a", **fields})


def _get(db, rule, text):
    resp = MagicMock(text=text)
    with (patch("app.services.rule_set_downloader.requests.get", return_value=resp),
          patch("app.services.rule_set_downloader.has_unapplied_changes", return_value=True)):
        return download_rule_set(db, rule)


def test_another_name_keeps_the_signatures(db, tmp_path, monkeypatch):
    rule = _remote(db, tmp_path, monkeypatch)
    _get(db, rule, RULES)
    before = rule_set_downloader.rule_file(rule)
    rule.name = "another name"
    assert before and rule_set_downloader.rule_file(rule) == before


def test_names_that_look_alike_do_not_share_a_file(db, tmp_path, monkeypatch):
    one = _remote(db, tmp_path, monkeypatch, name="Shop feed")
    two = _remote(db, tmp_path, monkeypatch, name="Shop.feed")
    _get(db, one, RULES)
    _get(db, two, RULES.replace("id:1", "id:2"))
    assert "id:1," in open(rule_set_downloader.rule_file(one)).read()
    assert "id:2," in open(rule_set_downloader.rule_file(two)).read()


def test_a_file_without_signatures_does_not_replace_any(db, tmp_path, monkeypatch):
    rule = _remote(db, tmp_path, monkeypatch)
    _get(db, rule, RULES)
    for text in ("", "# nothing here\n", "<html>Not found</html>"):
        assert _get(db, rule, text)["ok"] is False
        assert "no signatures" in rule.rule_set_last_error
    assert RULES in open(rule_set_downloader.rule_file(rule)).read()


def test_signatures_of_another_address_are_replaced(db, tmp_path, monkeypatch):
    rule = _remote(db, tmp_path, monkeypatch)
    _get(db, rule, RULES)
    db.commit()
    with patch.object(rule_set_downloader, "download_rule_set") as download:
        RuleSetUpdater(1)._update_due_rules(db)
        assert not download.called
        rule.rule_set_url = "https://example.com/b"
        db.commit()
        # Those of the old one protect until then.
        assert rule_set_downloader.rule_file(rule)
        RuleSetUpdater(1)._update_due_rules(db)
        assert download.called


def test_a_new_policy_does_not_get_the_file_of_a_deleted_one(db, tmp_path, monkeypatch):
    rule = _remote(db, tmp_path, monkeypatch)
    _get(db, rule, RULES)
    rule.rule_set_url, rule.rule_set_last_updated_at = "https://example.com/b", None
    assert rule_set_downloader.rule_file(rule) is None


def test_a_file_from_before_goes_on_working(db, tmp_path, monkeypatch):
    from datetime import datetime

    rule = _remote(db, tmp_path, monkeypatch, name="Old feed")
    rule.rule_set_last_updated_at = datetime(2026, 1, 1)
    (tmp_path / "Oldfeed.conf").write_text(RULES)
    assert open(rule_set_downloader.rule_file(rule)).read().endswith(f"\n{RULES}")
    rule.name = "New feed"
    assert open(rule_set_downloader.rule_file(rule)).read().endswith(f"\n{RULES}")
    # The agent still reads it.
    assert (tmp_path / "Oldfeed.conf").exists()


def test_a_new_policy_does_not_get_the_copied_file_of_a_deleted_one(db, tmp_path, monkeypatch):
    """SQLite uses the ID of a deleted row again."""
    from datetime import datetime

    old = _remote(db, tmp_path, monkeypatch, name="Old feed")
    old.rule_set_last_updated_at = datetime(2026, 1, 1)
    (tmp_path / "Oldfeed.conf").write_text(RULES)
    assert rule_set_downloader.rule_file(old)
    old_id = old.id
    db.delete(old)
    db.commit()
    new = _remote(db, tmp_path, monkeypatch, name="Partner", rule_set_url="https://example.com/b")
    assert new.id == old_id
    assert rule_set_downloader.rule_file(new) is None
    # Nor are they suggested for exceptions.
    from app.services import waf_exception_options

    monkeypatch.setattr(waf_exception_options.settings, "CUSTOM_RULES_DIR", str(tmp_path))
    assert not [text for text in waf_exception_options._rule_texts(db) if RULES in text]
