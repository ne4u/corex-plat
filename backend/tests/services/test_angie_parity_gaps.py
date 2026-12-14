"""Strict-xfail characterization tests for known UI/Angie parity gaps.

These tests describe the desired behavior for work explicitly deferred to later
remediation phases. strict=True means an implementation that fixes a gap must
also remove/adjust the xfail marker instead of leaving the characterization
test silently stale.
"""

import pytest
from app.models.proxy import BackendRule, Certificate, CipherSuite
from app.services import angie
from tests.factories import make_backend, make_listener, make_server


@pytest.mark.xfail(strict=True, reason="phase 2: non-path backend routing conditions are not compiled")
def test_host_backend_rule_generates_routing_config(db):
    backend = make_backend(db, name="host_routed")
    make_server(db, backend.id)
    listener = make_listener(db, backend=None, name="host_rule_in")
    db.add(BackendRule(
        listener_id=listener.id,
        backend_id=backend.id,
        name="host-route",
        priority=1,
        condition_type="host",
        operator="eq",
        value="example.com",
        enabled=True,
    ))
    db.flush()

    cfg = angie.generate_config(db)

    assert "proxy_pass  http://host_routed;" in cfg


@pytest.mark.xfail(strict=True, reason="phase 2: plaintext force-HTTPS listeners still proxy traffic")
def test_plaintext_force_https_listener_does_not_proxy_backend(db):
    backend = make_backend(db, name="plain_force_backend")
    make_server(db, backend.id)
    listener = make_listener(db, backend=backend, name="plain_force", bind_port=80)
    listener.force_https = True
    db.flush()

    cfg = angie.generate_config(db)

    assert "proxy_pass  http://plain_force_backend;" not in cfg
    assert "return  301 https://$host$request_uri;" in cfg


@pytest.mark.xfail(strict=True, reason="phase 3: TCP listeners ignore the selected cipher suite")
def test_tcp_listener_emits_selected_cipher_suite(db, tmp_path):
    cert_path = tmp_path / "fullchain.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_text("cert")
    key_path.write_text("key")
    cert = Certificate(name="tcp-cert", cert_path=str(cert_path), key_path=str(key_path))
    suite = CipherSuite(
        name="tcp-modern",
        baseline="custom",
        ciphers="ECDHE-RSA-AES128-GCM-SHA256",
    )
    db.add_all([cert, suite])
    db.flush()
    backend = make_backend(db, name="tcp_backend", protocol="tcp", mode="tcp")
    make_server(db, backend.id, port=5432)
    listener = make_listener(
        db,
        backend=backend,
        name="tls_tcp",
        protocol="tcp",
        mode="tcp",
        ssl_enabled=True,
        options={"cipher_suite": "tcp-modern"},
    )
    listener.certificate_ids = [cert.id]
    db.flush()

    cfg = angie.generate_config(db)

    assert 'ssl_ciphers  "ECDHE-RSA-AES128-GCM-SHA256";' in cfg


@pytest.mark.xfail(strict=True, reason="phase 3: upstream server ciphers are not rendered")
def test_upstream_server_ciphers_emit_proxy_ssl_ciphers(db):
    backend = make_backend(db, name="tls_upstream")
    server = make_server(db, backend.id)
    server.ssl = True
    server.ciphers = "ECDHE-RSA-AES128-GCM-SHA256"
    make_listener(db, backend=backend, name="tls_upstream_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "proxy_ssl_ciphers" in cfg
    assert "ECDHE-RSA-AES128-GCM-SHA256" in cfg


def test_webp_fallback_generation_does_not_raise(db):
    backend = make_backend(db, name="webp_backend")
    backend.options = {"img_2_webp_enabled": True, "img_2_webp_quality": 70}
    make_server(db, backend.id)
    make_listener(db, backend=backend, name="webp_in")
    db.flush()

    cfg = angie.generate_config(db)

    assert "image_filter_webp_quality  70;" in cfg
    assert "location @webp_raw_webp_backend" in cfg
