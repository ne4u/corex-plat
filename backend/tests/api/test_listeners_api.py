"""Listener API validation for strict bind ownership."""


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
