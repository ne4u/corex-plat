"""Install-time proxy engine: default Angie, persistence, and mixed HA refusal."""

from pathlib import Path

import pytest
from app.services import proxy_engine
from app.services.settings import get_setting, set_setting


def test_ha_apply_uses_the_installed_engine():
    source = Path(__file__).resolve().parents[2] / "app" / "api" / "v1" / "ha.py"
    text = source.read_text()
    assert "from ...services.proxy_engine import applied_config, apply_locked, undo_apply, write_config" in text
    assert "from ...services.angie import applied_config" not in text


def test_ha_apply_writes_haproxy_config_when_that_engine_is_installed(client, db, monkeypatch):
    from app.core.config import get_settings
    from app.services import ha as ha_service
    from app.services import haproxy, node_sync
    from tests.factories import make_backend, make_listener, make_server

    monkeypatch.setattr(haproxy, "validate_config_text", lambda text: (True, ""))

    set_setting(db, "proxy_engine", "haproxy")
    backend = make_backend(db, name="web")
    make_server(db, backend.id, address="10.0.0.8", port=8080)
    make_listener(db, backend=backend, name="edge")
    db.commit()
    monkeypatch.setattr(node_sync, "send_files", lambda db: {})
    monkeypatch.setattr(node_sync, "sync_nodes", lambda db, **kwargs: {})
    monkeypatch.setattr(
        ha_service,
        "push_config_to_all_instances",
        lambda db, config, failed: {"local": {"status": "ok"}},
    )

    response = client.post("/api/v1/ha/apply")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    written = Path(get_settings().HAPROXY_CONFIG_PATH).read_text()
    assert "frontend edge" in written
    assert "filter xngin" in written
    assert "server {" not in written


def test_missing_engine_is_angie(db, monkeypatch):
    monkeypatch.delenv("COREX_PROXY_ENGINE", raising=False)
    assert proxy_engine.installed_engine(db) == "angie"
    assert proxy_engine.config_filename(db) == "angie.conf"
    assert proxy_engine.normalize_engine("") == "angie"
    assert proxy_engine.normalize_engine("nginx") == "angie"


def test_first_boot_records_the_install_engine(db, monkeypatch):
    monkeypatch.setenv("COREX_PROXY_ENGINE", "haproxy")
    assert proxy_engine.record_install_engine(db) == "haproxy"
    assert get_setting(db, "proxy_engine") == "haproxy"
    monkeypatch.setenv("COREX_PROXY_ENGINE", "angie")
    assert proxy_engine.record_install_engine(db) == "haproxy"
    assert proxy_engine.installed_engine(db) == "haproxy"


def test_refuse_engine_change_on_a_live_install(db):
    set_setting(db, "proxy_engine", "angie")
    proxy_engine.refuse_engine_change("angie", db)
    with pytest.raises(ValueError, match="new install"):
        proxy_engine.refuse_engine_change("haproxy", db)
    with pytest.raises(ValueError, match="angie or haproxy"):
        proxy_engine.refuse_engine_change("nginx", db)


def test_mixed_ha_peer_is_refused(db):
    set_setting(db, "proxy_engine", "angie")
    proxy_engine.refuse_mixed_peer({"proxy_engine": "angie"}, db)
    with pytest.raises(ValueError, match="Mixed engines"):
        proxy_engine.refuse_mixed_peer({"proxy_engine": "haproxy"}, db)
    with pytest.raises(ValueError, match="Mixed engines"):
        proxy_engine.refuse_mixed_peer({"config_path": "/app/data/haproxy.cfg"}, db)


def test_settings_put_cannot_change_the_engine(client, db):
    set_setting(db, "proxy_engine", "angie")
    response = client.put("/api/v1/settings/proxy_engine", json={"value": "haproxy"})
    assert response.status_code == 400
    assert "cannot be changed" in response.json()["detail"]
    assert get_setting(db, "proxy_engine") == "angie"


def test_health_reports_the_installed_engine(client, db):
    set_setting(db, "proxy_engine", "angie")
    data = client.get("/api/v1/system/health").json()
    assert data["proxy_engine"] == "angie"
    assert data["proxy_engine_label"] == "Angie"
