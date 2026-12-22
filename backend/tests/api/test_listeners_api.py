"""Listener API validation for strict bind ownership."""

import pytest


def _payload(name, port, **kw):
    data = {
        "name": name,
        "bind_address": "0.0.0.0",
        "bind_port": port,
        "mode": "http",
        "protocol": "http",
    }
    data.update(kw)
    return data


def test_create_duplicate_enabled_listener_bind_returns_400(client):
    first = client.post("/api/v1/listeners", json=_payload("one", 8088))
    assert first.status_code == 200

    second = client.post("/api/v1/listeners", json=_payload("two", 8088))

    assert second.status_code == 400
    assert "both bind" in second.json()["detail"]


def test_create_force_https_companion_conflict_returns_400(client):
    plain = client.post("/api/v1/listeners", json=_payload("plain", 80))
    assert plain.status_code == 200

    tls = client.post("/api/v1/listeners", json=_payload(
        "tls", 443, ssl_enabled=True, force_https=True,
    ))

    assert tls.status_code == 400
    assert "force-HTTPS companion" in tls.json()["detail"]


def test_update_listener_into_duplicate_bind_returns_400(client):
    first = client.post("/api/v1/listeners", json=_payload("one", 8088))
    second = client.post("/api/v1/listeners", json=_payload("two", 8089))
    assert first.status_code == 200
    assert second.status_code == 200

    r = client.put(f"/api/v1/listeners/{second.json()['id']}", json={"bind_port": 8088})

    assert r.status_code == 400
    assert "both bind" in r.json()["detail"]


def test_create_tls_force_https_custom_source_port_succeeds(client):
    r = client.post("/api/v1/listeners", json=_payload(
        "tls", 443, ssl_enabled=True, force_https=True,
        options={"force_https_source_port": 8080},
    ))
    assert r.status_code == 200
    assert r.json()["force_https"] is True


def test_listener_legacy_cipher_name_resolves_to_immutable_id(client, db):
    from app.models.proxy import CipherSuite

    suite = CipherSuite(name="api-modern", baseline="custom", ciphers="ECDHE-RSA-AES128-GCM-SHA256")
    db.add(suite)
    db.flush()

    r = client.post("/api/v1/listeners", json=_payload(
        "cipher_by_name", 8094, options={"cipher_suite": "api-modern"},
    ))

    assert r.status_code == 200
    assert r.json()["cipher_suite_id"] == suite.id
    assert r.json()["options"]["cipher_suite"] == "api-modern"


def test_listener_cipher_rejects_conflicting_name_and_id(client, db):
    from app.models.proxy import CipherSuite

    first = CipherSuite(name="api-first", baseline="custom", ciphers="ECDHE-RSA-AES128-GCM-SHA256")
    second = CipherSuite(name="api-second", baseline="custom", ciphers="ECDHE-RSA-AES256-GCM-SHA384")
    db.add_all([first, second])
    db.flush()

    r = client.post("/api/v1/listeners", json=_payload(
        "cipher_conflict",
        8095,
        cipher_suite_id=first.id,
        options={"cipher_suite": "api-second"},
    ))

    assert r.status_code == 400
    assert "conflicts" in r.json()["detail"]


def test_listener_cipher_id_can_be_selected_directly(client, db):
    from app.models.proxy import CipherSuite

    suite = CipherSuite(name="api-direct", baseline="custom", ciphers="ECDHE-RSA-AES128-GCM-SHA256")
    db.add(suite)
    db.flush()

    r = client.post("/api/v1/listeners", json=_payload(
        "cipher_by_id", 8096, cipher_suite_id=suite.id,
    ))

    assert r.status_code == 200
    assert r.json()["cipher_suite_id"] == suite.id
    assert r.json()["options"]["cipher_suite"] == "api-direct"


def test_listener_cipher_echo_survives_suite_rename(client, db):
    from app.models.proxy import CipherSuite

    suite = CipherSuite(name="api-renamed-before", baseline="custom", ciphers="ECDHE-RSA-AES128-GCM-SHA256")
    db.add(suite)
    db.flush()

    created = client.post("/api/v1/listeners", json=_payload(
        "cipher_rename_echo", 8097, cipher_suite_id=suite.id,
    ))
    assert created.status_code == 200
    listener = created.json()

    suite.name = "api-renamed-after"
    db.commit()

    r = client.put(f"/api/v1/listeners/{listener['id']}", json={
        "cipher_suite_id": listener["cipher_suite_id"],
        "options": listener["options"],
    })

    assert r.status_code == 200
    assert r.json()["cipher_suite_id"] == suite.id
    assert r.json()["options"]["cipher_suite"] == "api-renamed-after"


def test_listener_rejects_invalid_alpn_token(client):
    r = client.post("/api/v1/listeners", json=_payload(
        "bad_alpn", 8098, ssl_enabled=True, protocol="tcp", mode="tcp", alpn="h2;rm",
    ))

    assert r.status_code == 400
    assert "invalid ALPN" in r.json()["detail"]


def test_listener_rejects_control_characters_in_alt_svc(client):
    r = client.post("/api/v1/listeners", json=_payload(
        "bad_alt_svc", 8099, ssl_enabled=True, quic=True, options={"alt_svc": "h3=\":443\"\r\nx-bad: 1"},
    ))

    assert r.status_code == 400
    assert "alt_svc" in r.json()["detail"]


@pytest.mark.parametrize("fields, mode", [
    ({"protocol": "tcp"}, "tcp"),
    # Would be an HTTP and a TCP listener on one port.
    ({"protocol": "tcp", "mode": "http"}, "tcp"),
    # A TCP listener already, so it stays one.
    ({"mode": "tcp"}, "tcp"),
    ({"protocol": "grpc"}, "http"),
])
def test_listener_mode_follows_tcp_protocol(client, fields, mode):
    r = client.post("/api/v1/listeners", json={"name": "l", "bind_port": 5432, **fields})
    assert r.status_code == 200
    assert r.json()["mode"] == mode


def test_listener_mode_follows_a_protocol_update(client):
    lid = client.post("/api/v1/listeners", json=_payload("l", 5432)).json()["id"]

    def update(**fields):
        r = client.put(f"/api/v1/listeners/{lid}", json=fields)
        assert r.status_code == 200
        return r.json()["protocol"], r.json()["mode"]

    assert update(protocol="tcp") == ("tcp", "tcp")
    assert update(name="renamed") == ("tcp", "tcp")
    assert update(protocol="http") == ("http", "http")


def test_saving_an_old_mismatched_listener_repairs_it(client, db):
    from tests.factories import make_listener

    lid = make_listener(db, name="old", protocol="tcp", mode="http", bind_port=5432).id
    db.commit()
    r = client.put(f"/api/v1/listeners/{lid}", json={"name": "old"})
    assert r.json()["mode"] == "tcp"
