"""Certificate API validation for ACME settings and shared storage."""

import datetime
import os
import time

import pytest
from app.models.base import utcnow
from app.models.models import Certificate, Task
from sqlalchemy import event
from tests.factories import make_backend, make_listener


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


def test_unknown_provider_is_an_error_that_names_the_known_ones(client, db):
    r = client.post("/api/v1/certificates", json=_le(provider="upload"))
    assert r.status_code == 422
    error = r.json()["detail"][0]
    assert error["loc"] == ["body", "provider"]
    assert "'letsencrypt' or 'custom'" in error["msg"]
    assert db.query(Certificate).count() == 0

    cert_id = client.post("/api/v1/certificates", json=_le()).json()["id"]
    assert client.put(f"/api/v1/certificates/{cert_id}", json={"provider": "upload"}).status_code == 422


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


def _issued(db, tmp_path, **kw):
    """An issued certificate whose files are a month old."""
    cert = Certificate(
        **{"name": "site", "domain": "site.example", "provider": "letsencrypt", "acme_challenge": "http"} | kw
    )
    path = tmp_path / f"{cert.domain}.pem"
    path.write_text("old")
    os.utime(path, (time.time() - 30 * 86400,) * 2)
    cert.cert_path = str(path)
    db.add(cert)
    db.commit()
    return cert


def _status(client, cert):
    return client.get("/api/v1/certificates/issue-status").json()["statuses"].get(str(cert.id))


@pytest.mark.parametrize("status", ["failed", "running", "pending"])
def test_status_of_a_reissue_is_not_success_because_old_files_exist(client, db, tmp_path, status):
    cert = _issued(db, tmp_path)
    db.add(
        Task(task_type="issue_certificate", status=status, payload={"cert_id": cert.id}, result={"message": "NXDOMAIN"})
    )
    db.commit()
    assert (_status(client, cert)["status"], _status(client, cert)["message"]) == (status, "NXDOMAIN")


def test_status_does_not_read_every_task_ever_made(client, db, tmp_path):
    cert = _issued(db, tmp_path)
    db.add(Certificate(name="own", domain="own.example", provider="custom"))
    payload, nothing_due = {"cert_id": cert.id}, {"outcomes": {}}
    db.add_all(Task(task_type="issue_certificate", status="success", payload=payload) for _ in range(450))
    db.add_all(Task(task_type="auto_renew", status="success", result=nothing_due) for _ in range(450))
    db.commit()
    db.refresh(cert)
    read = []

    def note(task, _):
        read.append(task.task_type)

    event.listen(Task, "load", note)
    try:
        assert _status(client, cert)["status"] == "success"
    finally:
        event.remove(Task, "load", note)
    assert set(read) == {"issue_certificate"} and len(read) <= 200


def test_status_includes_automatic_renewals(client, db, tmp_path):
    cert, other = _issued(db, tmp_path), _issued(db, tmp_path, name="b", domain="b.example")
    day = datetime.timedelta(days=1)
    db.add(
        Task(
            task_type="issue_certificate",
            status="success",
            payload={"cert_id": cert.id},
            created_at=utcnow() - 60 * day,
        )
    )
    failed = {
        str(cert.id): {"status": "failed", "message": "Timeout during connect"},
        "999": {"status": "failed", "message": ""},
    }
    db.add(Task(task_type="auto_renew", status="failed", result={"outcomes": failed}, created_at=utcnow() - day))
    db.add(Task(task_type="auto_renew", status="success", result={"message": "No certificates due for renewal"}))
    db.commit()
    status = _status(client, cert)
    assert (status["action"], status["status"], status["message"]) == ("renew", "failed", "Timeout during connect")
    assert _status(client, other) is None


def test_list_says_who_uses_and_who_issues_a_certificate(client, db, tmp_path):
    cert = _issued(db, tmp_path, acme_ca="https://ca.corp.example/acme/directory")
    ca = _issued(db, tmp_path, name="ca", domain="ca", provider="custom", kind="ca")
    first = _issued(db, tmp_path, name="first", domain="first.example", acme_ca="zerossl")
    listener = make_listener(db, name="edge", bind_port=443)
    listener.certificate_id, listener.certificate_ids = first.id, [first.id, cert.id]
    make_backend(db, name="secure", upstream_tls_ca_certificate_id=ca.id)
    db.commit()
    listed = {c["name"]: c for c in client.get("/api/v1/certificates").json()}
    assert [(u["kind"], u["name"]) for u in listed["site"]["used_by"]] == [("listener", "edge")]
    assert [(u["kind"], u["name"]) for u in listed["first"]["used_by"]] == [("listener", "edge")]
    assert [(u["kind"], u["name"]) for u in listed["ca"]["used_by"]] == [("backend", "secure")]
    assert [listed[n]["ca_name"] for n in ("site", "first", "ca")] == ["ca.corp.example", "ZeroSSL", None]


@pytest.mark.parametrize(
    "use", ["certificate_id", "certificate_ids", "upstream_tls_ca_certificate_id", "upstream_tls_client_certificate_id"]
)
def test_a_certificate_in_use_is_kept_with_its_files(client, db, tmp_path, use):
    cert = _issued(db, tmp_path)
    if use.startswith("upstream"):
        make_backend(db, name="edge", **{use: cert.id})
    else:
        setattr(make_listener(db, name="edge", bind_port=443), use, [cert.id] if use.endswith("s") else cert.id)
    db.add(Task(task_type="issue_certificate", status="running", payload={"cert_id": cert.id}))
    db.commit()
    r = client.delete(f"/api/v1/certificates/{cert.id}")
    assert r.status_code == 409
    kind = "backend" if use.startswith("upstream") else "listener"
    assert r.json()["detail"] == f"Certificate 'site' is still used by {kind} 'edge'. Change or delete that first."
    assert os.path.exists(cert.cert_path)
    assert _status(client, cert)["status"] == "running"
