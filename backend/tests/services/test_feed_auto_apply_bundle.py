"""Feed auto-apply when the policy-agent bundle embeds the refreshed list."""

import json

from app.models.models import DynamicFeed, NetworkList
from app.services import config


def _bundle(lists, **extra):
    return json.dumps({"lists": lists, "version": 1, **extra})


def _setup(db, monkeypatch, applied, pending):
    feed_list = NetworkList(name="corex_googlebot")
    db.add_all([feed_list, NetworkList(name="manual")])
    db.flush()
    db.add(DynamicFeed(name="googlebot", list_type="network", url="https://example.test/g.json",
                       target_list_id=feed_list.id, catalog_id="googlebot"))
    db.commit()
    monkeypatch.setattr(config, "_config_status_data",
                        lambda db: (True, {"policy-agent.json": "a"}, {"policy-agent.json": "b"}))
    monkeypatch.setattr(config, "_read_current_config", lambda path: applied)
    monkeypatch.setattr(config, "generate_bundle", lambda db: pending)


def test_feed_list_refresh_in_bundle_is_feed_only(db, monkeypatch):
    applied = _bundle({"network:corex_googlebot": {"entries": ["66.249.64.0/27"]}, "network:manual": {"entries": []}})
    pending = _bundle({"network:corex_googlebot": {"entries": ["66.249.64.0/27", "66.249.65.0/27"]},
                       "network:manual": {"entries": []}})
    _setup(db, monkeypatch, applied, pending)
    assert config.security_list_files_unapplied(db) == (True, False)


def test_unrelated_bundle_edit_blocks_auto_apply(db, monkeypatch):
    lists = {"network:corex_googlebot": {"entries": ["66.249.64.0/27"]}, "network:manual": {"entries": []}}
    _setup(db, monkeypatch, _bundle(lists), _bundle({**lists, "network:manual": {"entries": ["10.0.0.0/8"]}}))
    assert config.security_list_files_unapplied(db) == (False, True)


def test_secret_change_is_not_a_feed_refresh(db, monkeypatch):
    lists = {"network:corex_googlebot": {"entries": []}}
    _setup(db, monkeypatch, _bundle(lists, debug_api={"token": "old"}), _bundle(lists, debug_api={"token": "new"}))
    assert config.security_list_files_unapplied(db) == (False, True)
