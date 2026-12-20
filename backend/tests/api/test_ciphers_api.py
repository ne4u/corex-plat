"""API validation for custom OpenSSL cipher-list input."""

VALID = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305"


def test_create_cipher_suite_enables_quantum_safe_by_default(client):
    r = client.post(
        "/api/v1/ciphers",
        json={
            "name": "default-qs",
            "baseline": "modern",
        },
    )
    assert r.status_code == 200
    assert r.json()["quantum_safe"] is True
    assert "ECDHE-RSA-AES128-GCM-SHA256" in r.json()["ciphers"]


def test_create_cipher_suite_accepts_openssl_names_and_operators(client):
    r = client.post(
        "/api/v1/ciphers",
        json={
            "name": "custom-valid",
            "baseline": "custom",
            "ciphers": "DEFAULT:!aNULL:ECDHE-RSA-AES128-GCM-SHA256:@STRENGTH",
        },
    )
    assert r.status_code == 200
    assert r.json()["ciphers"] == "DEFAULT:!aNULL:ECDHE-RSA-AES128-GCM-SHA256:@STRENGTH"


def test_create_cipher_suite_rejects_iana_tls12_name(client):
    r = client.post(
        "/api/v1/ciphers",
        json={
            "name": "custom-iana",
            "baseline": "custom",
            "ciphers": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        },
    )
    assert r.status_code == 422
    assert "TLS_* names are unsupported" in str(r.json())


def test_create_cipher_suite_rejects_tls13_name_because_it_is_not_rendered(client):
    r = client.post(
        "/api/v1/ciphers",
        json={
            "name": "custom-tls13",
            "baseline": "custom",
            "ciphers": f"{VALID}:TLS_AES_128_GCM_SHA256",
        },
    )
    assert r.status_code == 422


def test_create_cipher_suite_rejects_config_injection_characters(client):
    r = client.post(
        "/api/v1/ciphers",
        json={
            "name": "custom-injection",
            "baseline": "custom",
            "ciphers": 'ECDHE-RSA-AES128-GCM-SHA256";\nreset_timedout_connection on;#',
        },
    )
    assert r.status_code == 422


def test_create_cipher_suite_rejects_empty_entries_and_whitespace(client):
    for ciphers in (f"{VALID}::{VALID}", f"{VALID} {VALID}"):
        r = client.post(
            "/api/v1/ciphers",
            json={"name": "custom-invalid", "baseline": "custom", "ciphers": ciphers},
        )
        assert r.status_code == 422


def test_update_cipher_suite_validates_ciphers(client):
    created = client.post(
        "/api/v1/ciphers",
        json={"name": "custom-update", "baseline": "custom", "ciphers": VALID},
    )
    assert created.status_code == 200
    cid = created.json()["id"]

    r = client.put(f"/api/v1/ciphers/{cid}", json={"ciphers": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"})
    assert r.status_code == 422

    r = client.put(f"/api/v1/ciphers/{cid}", json={"ciphers": VALID})
    assert r.status_code == 200
    assert r.json()["ciphers"] == VALID


def test_legacy_invalid_stored_rows_remain_readable_and_deletable(client, db):
    from app.models.proxy import CipherSuite

    db.add(CipherSuite(
        name="legacy-invalid",
        baseline="custom",
        ciphers='ECDHE-RSA-AES128-GCM-SHA256";reset_timedout_connection on;#',
    ))
    db.flush()

    r = client.get("/api/v1/ciphers")
    assert r.status_code == 200
    row = next(item for item in r.json() if item["name"] == "legacy-invalid")
    assert row["ciphers"].startswith("ECDHE-RSA-AES128-GCM-SHA256")

    r = client.delete(f"/api/v1/ciphers/{row['id']}")
    assert r.status_code == 200
