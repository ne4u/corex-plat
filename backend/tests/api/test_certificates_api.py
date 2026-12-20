"""Certificate API validation for ACME settings and shared storage."""

from app.models.models import Certificate


def _le(**kw):
    body = {"name": "site", "domain": "example.com", "provider": "letsencrypt", "acme_challenge": "http"}
    body.update(kw)
    return body


def test_create_defaults_http_challenge(client):
    r = client.post("/api/v1/certificates", json={"name": "site", "domain": "example.com", "provider": "letsencrypt"})
    assert r.status_code == 200
    assert r.json()["acme_challenge"] == "http"


def test_create_stores_normalized_extra_domains(client):
    r = client.post("/api/v1/certificates", json=_le(extra_domains=" WWW.Example.com, example.com "))
    assert r.status_code == 200
    assert r.json()["extra_domains"] == "www.example.com, example.com"


def test_create_rejects_invalid_extra_domain(client):
    r = client.post("/api/v1/certificates", json=_le(extra_domains="not a domain"))
    assert r.status_code == 400
    assert "extra domain" in r.json()["detail"].lower()


def test_create_rejects_wildcard_over_http(client):
    r = client.post("/api/v1/certificates", json=_le(is_wildcard=True))
    assert r.status_code == 400
    assert "DNS-01" in r.json()["detail"]


def test_create_rejects_unknown_ca(client):
    r = client.post("/api/v1/certificates", json=_le(acme_ca="file:///etc/passwd"))
    assert r.status_code == 400


def test_create_rejects_duplicate_domain(client):
    assert client.post("/api/v1/certificates", json=_le()).status_code == 200
    r = client.post("/api/v1/certificates", json=_le(name="site-2"))
    assert r.status_code == 409


def test_create_rejects_reserved_name(client):
    r = client.post(
        "/api/v1/certificates",
        json={"name": ".acme.sh", "provider": "custom", "fullchain": "x", "key": "y"},
    )
    assert r.status_code == 400


def test_create_rejects_unknown_dns_credential_keys(client):
    r = client.post(
        "/api/v1/certificates",
        json=_le(acme_challenge="dns", dns_provider="cloudflare", dns_credentials={"CF_Token": "t", "PATH": "/x"}),
    )
    assert r.status_code == 400
    assert "PATH" in r.json()["detail"]


def test_update_rejects_switch_to_http_for_wildcard(client, db):
    r = client.post(
        "/api/v1/certificates",
        json=_le(acme_challenge="dns", dns_provider="cloudflare", is_wildcard=True),
    )
    assert r.status_code == 200
    cert_id = r.json()["id"]
    r = client.put(f"/api/v1/certificates/{cert_id}", json={"acme_challenge": "http"})
    assert r.status_code == 400
    assert db.get(Certificate, cert_id).acme_challenge == "dns"


def test_create_rejects_retired_p256(client):
    r = client.post("/api/v1/certificates", json=_le(key_type="ecdsa-p256"))
    assert r.status_code == 400
    assert "ecdsa-p384" in r.json()["detail"]


def test_existing_p256_cert_stays_editable(client, db):
    cert = Certificate(name="legacy", domain="legacy.example.com", provider="letsencrypt", key_type="ecdsa-p256")
    cert.acme_challenge = "http"
    db.add(cert)
    db.commit()
    r = client.put(f"/api/v1/certificates/{cert.id}", json={"key_type": "ecdsa-p256", "auto_renew": False})
    assert r.status_code == 200
    rsa = client.post("/api/v1/certificates", json=_le(key_type="rsa-2048")).json()["id"]
    r = client.put(f"/api/v1/certificates/{rsa}", json={"key_type": "ecdsa-p256"})
    assert r.status_code == 400


def test_issue_rejects_dns_without_provider(client):
    cert_id = client.post("/api/v1/certificates", json=_le(acme_challenge="dns")).json()["id"]
    r = client.post(f"/api/v1/certificates/{cert_id}/issue")
    assert r.status_code == 400
    assert "DNS provider" in r.json()["detail"]


def test_create_and_delete_protect_live_cert_dir_after_domain_edit(client, db, tmp_path, monkeypatch):
    import os

    from app.services import certificates

    cert_root = tmp_path / "certs"
    monkeypatch.setattr(certificates.settings, "CERT_DIR", str(cert_root))
    monkeypatch.setattr(certificates.settings, "ACME_SH_HOME", str(cert_root / ".acme.sh"))

    old_dir = cert_root / "old.example.com"
    old_dir.mkdir(parents=True)
    bundle = old_dir / "haproxy.pem"
    bundle.write_text("LIVE-PEM\n")

    # Cert A was issued at old.example.com, then its domain was edited to new.example.com.
    r = client.post("/api/v1/certificates", json=_le(name="cert-a", domain="old.example.com"))
    assert r.status_code == 200
    cert_a = db.get(Certificate, r.json()["id"])
    cert_a.cert_path = str(bundle)
    cert_a.key_path = str(old_dir / "privkey.pem")
    cert_a.chain_path = str(old_dir / "chain.pem")
    db.commit()

    assert client.put(f"/api/v1/certificates/{cert_a.id}", json={"domain": "new.example.com"}).status_code == 200

    # Cert B cannot claim old.example.com while Cert A's live paths still reference it.
    conflict = client.post("/api/v1/certificates", json=_le(name="cert-b", domain="old.example.com"))
    assert conflict.status_code == 409
    assert "cert-a" in conflict.json()["detail"]

    # Even if a legacy record also had cert_path pointing at old.example.com and was edited
    # to third.example.com, deleting that record must not erase Cert A's live files.
    legacy = Certificate(
        name="cert-legacy",
        domain="third.example.com",
        provider="letsencrypt",
        acme_challenge="http",
        cert_path=str(bundle),
        key_path=str(old_dir / "privkey.pem"),
        chain_path=str(old_dir / "chain.pem"),
    )
    db.add(legacy)
    db.commit()

    del_resp = client.delete(f"/api/v1/certificates/{legacy.id}")
    assert del_resp.status_code == 200
    assert os.path.exists(bundle)
