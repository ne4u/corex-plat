"""An Apply with HAProxy: what it writes, and what the answers of nodes mean."""

import pytest
from app.models.proxy import Certificate
from app.services import ha, haproxy, node_sync, policy_agent
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_server


@pytest.fixture
def folder(db, tmp_path, monkeypatch):
    for module in (haproxy, policy_agent):
        monkeypatch.setattr(module.settings, "HAPROXY_CONFIG_PATH", str(tmp_path / "haproxy.cfg"))
        monkeypatch.setattr(module.settings, "POLICY_AGENT_CONFIG_PATH", str(tmp_path / "policy-agent.json"))
        monkeypatch.setattr(module.settings, "PAGE_PROTECT_BEACON_JS_PATH", str(tmp_path / "beacon.js"))
        monkeypatch.setattr(module.settings, "CERT_DIR", str(tmp_path / "certs"))
    monkeypatch.setattr(haproxy, "validate_config_text", lambda text: (True, ""))
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="edge")
    return tmp_path


def test_an_apply_writes_what_the_status_compares(db, folder, monkeypatch):
    """Without these files, the page showed changes that no Apply could end."""
    from app.services import mcp_config, resp_transform, vector_pipeline

    written = []
    for module, name in ((resp_transform, "write_resp_transform_files"), (mcp_config, "write_config_bundle"),
                         (mcp_config, "write_applied_mcp_bundle"), (vector_pipeline, "write_vector_config")):
        monkeypatch.setattr(module, name, lambda db, name=name: written.append(name))
    set_setting(db, "mcp_gateway_enabled", "false")
    haproxy.write_config(db)
    assert written == ["write_resp_transform_files", "write_vector_config"]
    set_setting(db, "mcp_gateway_enabled", "true")
    written.clear()
    haproxy.write_config(db)
    assert written == ["write_resp_transform_files", "write_config_bundle", "write_applied_mcp_bundle", "write_vector_config"]


def test_a_listener_without_a_certificate_is_named(db, folder):
    make_listener(db, name="tls", bind_port=443, ssl_enabled=True)
    with pytest.raises(ValueError, match="TLS is enabled on listener 'tls' but no certificate files"):
        haproxy.write_config(db)
    assert not (folder / "haproxy.cfg").exists()


@pytest.fixture
def swarm(folder, monkeypatch):
    monkeypatch.setattr(haproxy.settings, "SWARM_MODE", True)
    monkeypatch.setattr(node_sync, "send_files", lambda db: {})
    pushed: dict = {}

    def nodes(config, reload):
        monkeypatch.setattr(ha, "push_config_to_all_instances", lambda db, text, failed: dict(config))
        monkeypatch.setattr(ha, "reload_all_instances", lambda db: dict(reload))
        monkeypatch.setattr(ha, "push_bundle_to_all_instances",
                            lambda db, text, failed=None: pushed.update(failed=failed, text=text) or {})
        return pushed
    return nodes


OK = {"status": "ok"}
DOWN = {"status": "error", "message": "connection refused"}
REFUSED = {"status": "error", "rejected": True, "message": "unknown keyword"}


def test_a_node_that_is_down_does_not_stop_the_others(db, folder, swarm):
    pushed = swarm({"a": OK, "b": DOWN}, {"a": OK, "b": DOWN})
    result = haproxy.apply_config(db)
    assert result["status"] == "ok" and "b: connection refused" in result["notice"]
    # The bundle belongs to the config, so this node gets neither.
    assert pushed["failed"] == {"b": "connection refused"}
    assert (folder / "haproxy.cfg.applied").exists()


def test_a_config_that_all_nodes_refuse_is_taken_back(db, folder, swarm):
    swarm({"a": OK}, {"a": OK})
    haproxy.apply_config(db)
    before = (folder / "haproxy.cfg.applied").read_text()
    bundle = (folder / "policy-agent.json").read_text()

    make_listener(db, name="another", bind_port=8088)
    pushed = swarm({"a": REFUSED}, {"a": OK})
    result = haproxy.apply_config(db)
    assert result["status"] == "error" and result["rejected"] and "unknown keyword" in result["message"]
    assert (folder / "haproxy.cfg.applied").read_text() == before
    # The nodes get the old bundle again.
    assert pushed["text"] == bundle


def test_the_other_nodes_reload_for_a_new_certificate(db, folder, monkeypatch):
    asked = []
    monkeypatch.setattr(node_sync, "request_reload", lambda: asked.append(True))
    monkeypatch.setattr(haproxy, "_reload_haproxy", lambda reload_agent: {"status": "ok"})
    haproxy.reload_haproxy()
    assert asked == [True]
    # After an Apply, they get the config itself.
    haproxy.reload_haproxy(reload_agent=False)
    assert asked == [True]


def test_client_certificates_of_backends_are_renewed_too(db, folder, monkeypatch):
    from app.models.proxy import Backend

    pem, key = folder / "client.pem", folder / "client.key"
    pem.write_text("CERT 1\n")
    key.write_text("PRIVATE KEY\n")
    cert = Certificate(name="client", domain="client", kind="client", cert_path=str(pem), key_path=str(key))
    db.add(cert)
    db.commit()
    backend = db.query(Backend).filter_by(name="web").one()
    backend.upstream_tls_enabled = True
    backend.upstream_tls_client_certificate_id = cert.id
    db.commit()
    haproxy.write_config(db)
    combined = folder / "certs" / "haproxy" / f"{cert.id}-client.pem"
    assert f" crt {combined}" in (folder / "haproxy.cfg").read_text()
    pem.write_text("CERT 2\n")
    haproxy.refresh_combined_certs(db)
    assert combined.read_text() == "CERT 2\nPRIVATE KEY\n"
