"""DNS account CRUD, secret redaction, public IP, and record capability errors."""

from unittest.mock import MagicMock, patch

import pytest
from app.models.models import Certificate, DnsAccount
from app.services.dns_accounts import account_credentials
from app.services.dns_secrets import decrypt_credentials


def _cf_account(**kw):
    body = {"name": "cf-prod", "provider": "cloudflare", "credentials": {"CF_Token": "secret-token"}}
    body.update(kw)
    return body


def test_create_account_hides_secrets(client, db):
    r = client.post("/api/v1/dns/accounts", json=_cf_account())
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["credentials_set"] is True
    assert "credentials" not in data
    assert "secret-token" not in r.text
    stored = db.get(DnsAccount, data["id"])
    assert stored.credentials_enc.startswith("enc:")
    assert decrypt_credentials(stored.credentials_enc)["CF_Token"] == "secret-token"


def test_list_and_get_never_return_secrets(client):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    listed = client.get("/api/v1/dns/accounts")
    assert listed.status_code == 200
    assert "secret-token" not in listed.text
    got = client.get(f"/api/v1/dns/accounts/{created['id']}")
    assert got.status_code == 200
    assert "secret-token" not in got.text
    assert got.json()["credentials_set"] is True


def test_update_account_keeps_omitted_secrets(client, db):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    r = client.put(f"/api/v1/dns/accounts/{created['id']}", json={"name": "cf-renamed"})
    assert r.status_code == 200
    assert r.json()["name"] == "cf-renamed"
    assert account_credentials(db.get(DnsAccount, created["id"]))["CF_Token"] == "secret-token"


def test_delete_blocked_when_certificate_uses_account(client, db):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    cert = client.post(
        "/api/v1/certificates",
        json={
            "name": "wild",
            "domain": "example.com",
            "provider": "letsencrypt",
            "acme_challenge": "dns",
            "dns_account_id": created["id"],
        },
    )
    assert cert.status_code == 200, cert.text
    assert cert.json()["dns_account_id"] == created["id"]
    assert cert.json()["dns_credentials_set"] is True
    assert "secret-token" not in cert.text
    blocked = client.delete(f"/api/v1/dns/accounts/{created['id']}")
    assert blocked.status_code == 409
    db.delete(db.get(Certificate, cert.json()["id"]))
    db.commit()
    assert client.delete(f"/api/v1/dns/accounts/{created['id']}").status_code == 200


def test_cert_create_with_account_under_certbot(client, monkeypatch):
    from app.services import dns_providers

    monkeypatch.setattr(dns_providers.settings, "ACME_SH_ENABLED", False)
    assert dns_providers.get_active_acme_client() == "certbot"
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    cert = client.post(
        "/api/v1/certificates",
        json={
            "name": "wild-certbot",
            "domain": "example.com",
            "provider": "letsencrypt",
            "acme_challenge": "dns",
            "dns_account_id": created["id"],
        },
    )
    assert cert.status_code == 200, cert.text
    assert cert.json()["dns_account_id"] == created["id"]


def test_cert_create_with_inline_creds_makes_encrypted_account(client, db):
    r = client.post(
        "/api/v1/certificates",
        json={
            "name": "dns-site",
            "domain": "dns.example.com",
            "provider": "letsencrypt",
            "acme_challenge": "dns",
            "dns_provider": "cloudflare",
            "dns_credentials": {"CF_Token": "inline-secret"},
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["dns_account_id"]
    assert "inline-secret" not in r.text
    cert = db.get(Certificate, body["id"])
    assert cert.dns_credentials is None
    account = db.get(DnsAccount, cert.dns_account_id)
    assert account_credentials(account)["CF_Token"] == "inline-secret"


def test_custom_account_record_endpoints_need_lexicon_provider(client):
    created = client.post(
        "/api/v1/dns/accounts",
        json={
            "name": "hook",
            "provider": "custom",
            "credentials": {"_provider_code": "dns_example", "MY_TOKEN": "abc"},
        },
    )
    assert created.status_code == 200, created.text
    assert created.json()["record_management"] is False
    zones = client.get(f"/api/v1/dns/accounts/{created.json()['id']}/zones")
    assert zones.status_code == 400
    assert "lexicon" in zones.json()["detail"].lower()


def test_custom_account_with_lexicon_can_list_records(client):
    created = client.post(
        "/api/v1/dns/accounts",
        json={
            "name": "hook-cf",
            "provider": "custom",
            "credentials": {
                "_provider_code": "dns_cf",
                "CF_Token": "tok",
                "_lexicon_provider": "cloudflare",
            },
        },
    )
    assert created.status_code == 200, created.text
    fake = MagicMock()
    fake.__enter__.return_value = fake
    fake.list_records.return_value = [{"id": "1", "type": "A", "name": "www.example.com", "content": "1.2.3.4", "ttl": 300}]
    with patch("app.services.dns_records.Client", return_value=fake):
        r = client.get(f"/api/v1/dns/accounts/{created.json()['id']}/zones/example.com/records")
    assert r.status_code == 200, r.text
    assert r.json()[0]["content"] == "1.2.3.4"


def test_record_crud_uses_mocked_lexicon(client):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    fake = MagicMock()
    fake.__enter__.return_value = fake
    fake.list_records.return_value = [
        {"id": "rec1", "type": "A", "name": "www.example.com", "content": "1.2.3.4", "ttl": 120}
    ]
    with patch("app.services.dns_records.Client", return_value=fake):
        listed = client.get(f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records")
        assert listed.status_code == 200
        created_rec = client.post(
            f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records",
            json={"type": "A", "name": "www", "content": "1.2.3.4", "ttl": 120},
        )
        assert created_rec.status_code == 200, created_rec.text
        updated = client.put(
            f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records/rec1",
            json={"content": "5.6.7.8"},
        )
        assert updated.status_code == 200
        deleted = client.delete(f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records/rec1")
        assert deleted.status_code == 200
    fake.create_record.assert_called()
    fake.update_record.assert_called()
    fake.delete_record.assert_called()


def test_records_without_provider_ids_can_be_updated_and_deleted(client):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    fake = MagicMock()
    fake.__enter__.return_value = fake
    fake.list_records.return_value = [
        {"type": "A", "name": "www.example.com", "content": "1.2.3.4", "ttl": 120},
        {"type": "NS", "name": "example.com", "content": "ns1.example.com"},
    ]
    with patch("app.services.dns_records.Client", return_value=fake):
        listed = client.get(f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records")
        assert listed.status_code == 200, listed.text
        records = {item["type"]: item for item in listed.json()}
        assert records["A"]["id"].startswith("corex-")
        assert "1.2.3.4" not in records["A"]["id"]
        updated = client.put(
            f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records/{records['A']['id']}",
            json={"content": "5.6.7.8"},
        )
        assert updated.status_code == 200, updated.text
        blocked = client.delete(
            f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records/{records['NS']['id']}"
        )
        assert blocked.status_code == 400
        missing = client.delete(f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records/missing")
        assert missing.status_code == 404
    fake.delete_record.assert_any_call(rtype="A", name="www.example.com", content="1.2.3.4")
    fake.create_record.assert_any_call(rtype="A", name="www.example.com", content="5.6.7.8")
    assert all(call.kwargs.get("identifier") != "missing" for call in fake.delete_record.call_args_list)


def test_idless_ns_update_is_refused_without_deleting(client):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    fake = MagicMock()
    fake.__enter__.return_value = fake
    fake.list_records.return_value = [{"type": "NS", "name": "example.com", "content": "ns1.example.com"}]
    with patch("app.services.dns_records.Client", return_value=fake):
        listed = client.get(f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records")
        record_id = listed.json()[0]["id"]
        updated = client.put(
            f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records/{record_id}",
            json={"content": "ns2.example.com"},
        )
    assert updated.status_code == 400, updated.text
    fake.delete_record.assert_not_called()
    fake.create_record.assert_not_called()


def test_idless_update_restores_record_when_create_fails(client):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    fake = MagicMock()
    fake.__enter__.return_value = fake
    fake.list_records.return_value = [{"type": "A", "name": "www.example.com", "content": "1.2.3.4", "ttl": 120}]
    fake.create_record.side_effect = [RuntimeError("provider rejected the record"), True]
    with patch("app.services.dns_records.Client", return_value=fake):
        listed = client.get(f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records")
        record_id = listed.json()[0]["id"]
        updated = client.put(
            f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records/{record_id}",
            json={"content": "5.6.7.8"},
        )
    assert updated.status_code == 502, updated.text
    fake.delete_record.assert_called_once_with(rtype="A", name="www.example.com", content="1.2.3.4")
    assert fake.create_record.call_args_list[0].kwargs == {
        "rtype": "A",
        "name": "www.example.com",
        "content": "5.6.7.8",
    }
    assert fake.create_record.call_args_list[1].kwargs == {
        "rtype": "A",
        "name": "www.example.com",
        "content": "1.2.3.4",
    }


def test_idless_mx_records_with_different_priority_get_distinct_ids(client):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    fake = MagicMock()
    fake.__enter__.return_value = fake
    fake.list_records.return_value = [
        {"type": "MX", "name": "example.com", "content": "mx.example.com", "priority": 10},
        {"type": "MX", "name": "example.com", "content": "mx.example.com", "priority": 20},
    ]
    with patch("app.services.dns_records.Client", return_value=fake):
        listed = client.get(f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records")
    assert listed.status_code == 200, listed.text
    ids = [item["id"] for item in listed.json()]
    assert ids[0] != ids[1]
    assert all(item_id.startswith("corex-") for item_id in ids)


def test_list_accounts_includes_certificate_counts(client):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    cert = client.post(
        "/api/v1/certificates",
        json={
            "name": "counted",
            "domain": "example.com",
            "provider": "letsencrypt",
            "acme_challenge": "dns",
            "dns_account_id": created["id"],
        },
    )
    assert cert.status_code == 200, cert.text
    listed = client.get("/api/v1/dns/accounts")
    assert listed.status_code == 200
    match = next(item for item in listed.json() if item["id"] == created["id"])
    assert match["certificate_count"] == 1


def test_ns_delete_requires_confirm(client):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    fake = MagicMock()
    fake.__enter__.return_value = fake
    fake.list_records.return_value = [{"id": "ns1", "type": "NS", "name": "example.com", "content": "ns1.example.com"}]
    with patch("app.services.dns_records.Client", return_value=fake):
        blocked = client.delete(f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records/ns1")
        assert blocked.status_code == 400
        ok = client.delete(
            f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records/ns1",
            params={"confirm": True},
        )
        assert ok.status_code == 200


def test_public_ip_uses_server_egress_not_browser(client):
    mock_client = MagicMock()
    ipv4 = MagicMock()
    ipv4.text = '{"ip":"203.0.113.10"}'
    ipv4.raise_for_status = MagicMock()
    ipv6 = MagicMock()
    ipv6.text = "not-an-ip"
    ipv6.raise_for_status = MagicMock()
    mock_client.get.side_effect = [ipv4, ipv4, ipv6, ipv6]
    with patch("app.services.dns_public_ip.httpx.Client", return_value=mock_client):
        r = client.get("/api/v1/dns/public-ip", headers={"X-Forwarded-For": "198.51.100.9"})
    assert r.status_code == 200
    assert r.json()["ipv4"] == "203.0.113.10"
    assert r.json()["ipv4"] != "198.51.100.9"


def test_create_account_strips_name_before_uniqueness_check(client):
    assert client.post("/api/v1/dns/accounts", json=_cf_account()).status_code == 200
    clash = client.post("/api/v1/dns/accounts", json=_cf_account(name="cf-prod "))
    assert clash.status_code == 409


def test_provider_change_requires_new_credentials(client, db):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    blocked = client.put(f"/api/v1/dns/accounts/{created['id']}", json={"provider": "digitalocean"})
    assert blocked.status_code == 400
    assert db.get(DnsAccount, created["id"]).provider == "cloudflare"
    updated = client.put(
        f"/api/v1/dns/accounts/{created['id']}",
        json={"provider": "digitalocean", "credentials": {"DO_API_KEY": "do-token"}},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["provider"] == "digitalocean"
    stored = account_credentials(db.get(DnsAccount, created["id"]))
    assert stored == {"DO_API_KEY": "do-token"}


def test_update_credentials_after_undecryptable_blob(client, db):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    account = db.get(DnsAccount, created["id"])
    account.credentials_enc = "enc:not-a-valid-token"
    db.commit()
    r = client.put(
        f"/api/v1/dns/accounts/{created['id']}",
        json={"credentials": {"CF_Token": "replacement-token"}},
    )
    assert r.status_code == 200, r.text
    assert account_credentials(db.get(DnsAccount, created["id"]))["CF_Token"] == "replacement-token"


def test_namecheap_zone_error_does_not_leak_api_key(client):
    import httpx

    created = client.post(
        "/api/v1/dns/accounts",
        json={
            "name": "nc",
            "provider": "namecheap",
            "credentials": {
                "NAMECHEAP_API_KEY": "super-secret-namecheap-key",
                "NAMECHEAP_USERNAME": "ncuser",
                "NAMECHEAP_SOURCEIP": "203.0.113.10",
            },
        },
    )
    assert created.status_code == 200, created.text
    request = httpx.Request(
        "GET",
        "https://api.namecheap.com/xml.response?ApiKey=super-secret-namecheap-key&ApiUser=ncuser",
    )
    response = httpx.Response(500, request=request)

    def boom(*_args, **_kwargs):
        raise httpx.HTTPStatusError("server error", request=request, response=response)

    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.get.side_effect = boom
    with patch("app.services.dns_records._http", return_value=mock_client):
        r = client.get(f"/api/v1/dns/accounts/{created.json()['id']}/zones")
    assert r.status_code == 502
    assert "super-secret-namecheap-key" not in r.text
    assert "ApiKey=" not in r.text


def test_record_create_matches_lexicon_signature(client):
    from unittest.mock import create_autospec

    from lexicon.client import _ClientOperations

    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    fake = create_autospec(_ClientOperations, instance=True)
    fake.list_records.return_value = [
        {"id": "rec1", "type": "A", "name": "www.example.com", "content": "1.2.3.4", "ttl": 120}
    ]
    wrapper = MagicMock()
    wrapper.__enter__.return_value = fake
    with patch("app.services.dns_records.Client", return_value=wrapper):
        r = client.post(
            f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records",
            json={"type": "A", "name": "www", "content": "1.2.3.4", "ttl": 120, "priority": 10},
        )
    assert r.status_code == 200, r.text
    fake.create_record.assert_called_once_with(rtype="A", name="www", content="1.2.3.4")

    fake.update_record.reset_mock()
    with patch("app.services.dns_records.Client", return_value=wrapper):
        updated = client.put(
            f"/api/v1/dns/accounts/{created['id']}/zones/example.com/records/rec1",
            json={"content": "5.6.7.8", "ttl": 300},
        )
    assert updated.status_code == 200, updated.text
    fake.update_record.assert_called_once_with(
        identifier="rec1",
        rtype="A",
        name="www.example.com",
        content="5.6.7.8",
    )


@pytest.mark.parametrize("zone", ["example.com", "sub.example.com", "2.0.192.in-addr.arpa", "corp.internal"])
def test_cloudns_is_asked_for_the_exact_zone(client, zone, tmp_path, monkeypatch):
    """Lexicon alone would ask for the registered domain: "Missing domain-name", or the parent zone's records."""
    from tldextract.suffix_list import SuffixListNotFound

    monkeypatch.setenv("TLDEXTRACT_CACHE_PATH", str(tmp_path))
    created = client.post(
        "/api/v1/dns/accounts",
        json={
            "name": "cloudns",
            "provider": "cloudns",
            "credentials": {"CLOUDNS_AUTH_ID": "1234", "CLOUDNS_AUTH_PASSWORD": "cloudns-secret"},
        },
    )
    assert created.status_code == 200, created.text
    asked = []

    def cloudns(_action, url, params=None, data=None, **_kwargs):
        name = (params or data)["domain-name"]
        asked.append(name)
        response = MagicMock()
        if name != zone:
            response.json.return_value = {"status": "Failed", "statusDescription": "Missing domain-name"}
        elif url.endswith("/dns/get-zone-info.json"):
            response.json.return_value = {"name": name, "type": "master", "zone": "domain", "status": "1"}
        else:
            response.json.return_value = {
                "7": {"id": "7", "type": "A", "host": "www", "record": "192.0.2.1", "ttl": "300"}
            }
        return response

    # No public suffix download: Lexicon falls back to the list packaged with tldextract.
    with (
        patch("lexicon._private.providers.cloudns.requests.request", side_effect=cloudns),
        patch("tldextract.suffix_list.find_first_response", side_effect=SuffixListNotFound),
    ):
        r = client.get(f"/api/v1/dns/accounts/{created.json()['id']}/zones/{zone}/records")
    assert r.status_code == 200, r.text
    assert set(asked) == {zone}
    assert r.json()[0]["name"] == f"www.{zone}"


def test_account_test_does_not_echo_secrets(client):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    with patch("app.api.v1.dns.test_account", return_value={"ok": True, "detail": "Authenticated. 1 zone(s) visible.", "zones": ["example.com"]}):
        r = client.post(f"/api/v1/dns/accounts/{created['id']}/test")
    assert r.status_code == 200
    assert "secret-token" not in r.text
    assert r.json()["ok"] is True
