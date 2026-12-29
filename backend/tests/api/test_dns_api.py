"""DNS account CRUD, secret redaction, public IP, and record capability errors."""

from unittest.mock import MagicMock, patch

import httpx
import pytest
from app.models.models import Certificate, DnsAccount
from app.services.dns_accounts import account_credentials
from app.services.dns_secrets import decrypt_credentials
from app.services.settings import set_setting


def _cf_account(**kw):
    body = {"name": "cf-prod", "provider": "cloudflare", "credentials": {"CF_Token": "secret-token"}}
    body.update(kw)
    return body


@pytest.fixture(autouse=True)
def dns_management(db):
    set_setting(db, "dns_management_enabled", "true")


@pytest.fixture
def packaged_suffix_list(tmp_path, monkeypatch):
    """No public suffix download: Lexicon falls back to the list packaged with tldextract."""
    from tldextract.suffix_list import SuffixListNotFound

    monkeypatch.setenv("TLDEXTRACT_CACHE_PATH", str(tmp_path))
    with patch("tldextract.suffix_list.find_first_response", side_effect=SuffixListNotFound):
        yield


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
def test_cloudns_is_asked_for_the_exact_zone(client, zone, packaged_suffix_list):
    """Lexicon alone would ask for the registered domain: "Missing domain-name", or the parent zone's records."""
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

    with patch("lexicon._private.providers.cloudns.requests.request", side_effect=cloudns):
        r = client.get(f"/api/v1/dns/accounts/{created.json()['id']}/zones/{zone}/records")
    assert r.status_code == 200, r.text
    assert set(asked) == {zone}
    assert r.json()[0]["name"] == f"www.{zone}"


def _cloudns_account(client, **credentials):
    credentials = credentials or {"CLOUDNS_AUTH_ID": "1234"}
    created = client.post(
        "/api/v1/dns/accounts",
        json={
            "name": "cloudns",
            "provider": "cloudns",
            "credentials": {**credentials, "CLOUDNS_AUTH_PASSWORD": "cloudns-secret"},
        },
    )
    assert created.status_code == 200, created.text
    return created.json()


def _failed(text):
    return {"status": "Failed", "statusDescription": text}


class _FakeClouDns:
    """Stands in for the ClouDNS API as its docs describe it: errors come with HTTP 200."""

    def __init__(self, zones=(), info_error=None, register_error=None):
        self.zones = set(zones)
        self.info_error = info_error
        self.register_error = register_error
        self.requests = []

    def __call__(self, request):
        path = request.url.path
        params = dict(httpx.QueryParams(request.content.decode()))
        self.requests.append((request.method, path, params, str(request.url)))
        name = params["domain-name"]
        if path == "/dns/get-zone-info.json":
            if self.info_error:
                return httpx.Response(200, json=_failed(self.info_error))
            if name in self.zones:
                return httpx.Response(200, json={"name": name, "type": "master", "zone": "domain", "status": "1"})
            return httpx.Response(200, json=_failed("Missing domain-name"))
        assert path == "/dns/register.json"
        if self.register_error:
            return httpx.Response(200, json=_failed(self.register_error))
        self.zones.add(name)
        return httpx.Response(200, json={"status": "Success", "statusDescription": "Domain zone was created."})

    @property
    def paths(self):
        return [path for _, path, _, _ in self.requests]

    def patch(self):
        return patch("app.services.dns_records._http", lambda: httpx.Client(transport=httpx.MockTransport(self)))


def test_add_zone_creates_it_at_cloudns(client):
    account = _cloudns_account(client)
    assert account["zone_creation"] is True
    fake = _FakeClouDns()
    with fake.patch():
        r = client.post(f"/api/v1/dns/accounts/{account['id']}/zones", json={"name": " New.Example.com. "})
    assert r.status_code == 200, r.text
    assert r.json() == {"name": "new.example.com", "created": True}
    assert fake.zones == {"new.example.com"}
    method, path, params, url = fake.requests[-1]
    assert (method, path) == ("POST", "/dns/register.json")
    assert params == {
        "auth-id": "1234",
        "auth-password": "cloudns-secret",
        "domain-name": "new.example.com",
        "zone-type": "master",
    }
    assert "cloudns-secret" not in url


def test_add_zone_opens_one_the_account_already_has(client):
    account = _cloudns_account(client)
    fake = _FakeClouDns(zones=["example.com"])
    with fake.patch():
        r = client.post(f"/api/v1/dns/accounts/{account['id']}/zones", json={"name": "example.com"})
    assert r.status_code == 200, r.text
    assert r.json() == {"name": "example.com", "created": False}
    assert fake.paths == ["/dns/get-zone-info.json"]


def test_add_zone_does_not_register_when_the_lookup_fails_for_another_reason(client):
    account = _cloudns_account(client)
    fake = _FakeClouDns(info_error="Invalid authentication, incorrect auth-id or auth-password.")
    with fake.patch():
        r = client.post(f"/api/v1/dns/accounts/{account['id']}/zones", json={"name": "example.com"})
    assert r.status_code == 502
    assert "Invalid authentication" in r.json()["detail"]
    assert fake.paths == ["/dns/get-zone-info.json"]


def test_add_zone_reports_why_cloudns_refused(client):
    account = _cloudns_account(client)
    url = f"/api/v1/dns/accounts/{account['id']}/zones"
    with _FakeClouDns(register_error="xxxx is invalid domain name.").patch():
        r = client.post(url, json={"name": "example.com"})
    assert r.status_code == 502
    assert r.json()["detail"] == "xxxx is invalid domain name."
    with _FakeClouDns(register_error="example.com has been already added.").patch():
        r = client.post(url, json={"name": "example.com"})
    assert r.status_code == 502
    assert "already added" in r.json()["detail"]
    assert "cannot see it" in r.json()["detail"]


@pytest.mark.parametrize("name", ["", "localhost", "not a domain", "exa_mple.com", "-a.com", "a..com", "a.com/x"])
def test_add_zone_rejects_names_that_are_not_domains(client, name):
    account = _cloudns_account(client)
    fake = _FakeClouDns()
    with fake.patch():
        r = client.post(f"/api/v1/dns/accounts/{account['id']}/zones", json={"name": name})
    assert r.status_code == 422
    assert fake.requests == []


def test_add_zone_is_refused_where_corex_cannot_create_zones(client):
    account = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    assert account["zone_creation"] is False
    r = client.post(f"/api/v1/dns/accounts/{account['id']}/zones", json={"name": "example.com"})
    assert r.status_code == 400
    assert "Cloudflare" in r.json()["detail"]


def test_cloudns_uses_the_sub_user_for_zones_and_records(client):
    """The password belongs to one of the two users, so every call has to pick the same one."""
    from app.services.dns_records import lexicon_options

    both = {"CLOUDNS_AUTH_ID": "1234", "CLOUDNS_SUB_AUTH_ID": "5678"}
    account = _cloudns_account(client, **both)
    fake = _FakeClouDns()
    with fake.patch():
        r = client.post(f"/api/v1/dns/accounts/{account['id']}/zones", json={"name": "example.com"})
    assert r.status_code == 200, r.text
    assert all(params["sub-auth-id"] == "5678" and "auth-id" not in params for _, _, params, _ in fake.requests)
    options = lexicon_options("cloudns", "cloudns", {**both, "CLOUDNS_AUTH_PASSWORD": "cloudns-secret"})
    assert options == {"auth_password": "cloudns-secret", "auth_subid": "5678"}


def test_record_of_the_zone_itself_has_the_zone_as_its_name(client, packaged_suffix_list):
    account = _cloudns_account(client)
    sent = []

    def cloudns(_action, url, params=None, data=None, **_kwargs):
        sent.append((url.rsplit("/", 1)[1], data))
        response = MagicMock()
        if url.endswith("/dns/get-zone-info.json"):
            response.json.return_value = {"name": "example.com", "type": "master", "zone": "domain", "status": "1"}
        elif url.endswith("/dns/records.json"):
            record = {"id": "7", "type": "A", "host": "", "record": "192.0.2.1", "ttl": "300"}
            response.json.return_value = {"7": record}
        else:
            response.json.return_value = {"status": "Success", "statusDescription": "The record was modified."}
        return response

    url = f"/api/v1/dns/accounts/{account['id']}/zones/example.com/records"
    with patch("lexicon._private.providers.cloudns.requests.request", side_effect=cloudns):
        records = client.get(url)
        assert records.status_code == 200, records.text
        assert records.json()[0]["name"] == "example.com"
        # The page sends the name back when the record is edited.
        r = client.put(f"{url}/7", json={"type": "A", "name": "example.com", "content": "192.0.2.2"})
    assert r.status_code == 200, r.text
    changes = [data for path, data in sent if path == "mod-record.json"]
    assert [(data["host"], data["record"]) for data in changes] == [("", "192.0.2.2")]


def test_records_of_a_zone_cloudns_does_not_have_say_so(client, packaged_suffix_list):
    account = _cloudns_account(client)
    response = MagicMock()
    response.json.return_value = _failed("Missing domain-name")
    with patch("lexicon._private.providers.cloudns.requests.request", return_value=response):
        r = client.get(f"/api/v1/dns/accounts/{account['id']}/zones/gone.example/records")
    assert r.status_code == 502
    assert r.json()["detail"] == "This ClouDNS account has no zone gone.example. Add the zone first."


def test_account_test_does_not_echo_secrets(client):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    with patch("app.api.v1.dns.test_account", return_value={"ok": True, "detail": "Authenticated. 1 zone(s) visible.", "zones": ["example.com"]}):
        r = client.post(f"/api/v1/dns/accounts/{created['id']}/test")
    assert r.status_code == 200
    assert "secret-token" not in r.text
    assert r.json()["ok"] is True


def _provider_account(client, provider):
    created = client.post("/api/v1/dns/accounts", json=_cf_account()).json()
    return created["id"], patch("app.services.dns_records.lexicon_provider_name", return_value=provider)


def _fake_provider(*records):
    fake = MagicMock()
    fake.__enter__.return_value = fake
    fake.list_records.return_value = [dict(r) for r in records]
    return fake, patch("app.services.dns_records.Client", return_value=fake)


def test_powerdns_records_can_be_changed_although_their_ids_contain_slashes(client):
    raw = {"type": "A", "name": "www.example.com", "content": "192.0.2.1", "ttl": 300}
    raw["id"] = "A/www.example.com.=192.0.2.1"
    account_id, provider = _provider_account(client, "powerdns")
    fake, lexicon = _fake_provider(raw)
    base = f"/api/v1/dns/accounts/{account_id}/zones/example.com/records"
    with provider, lexicon:
        record_id = client.get(base).json()[0]["id"]
        assert "/" not in record_id
        assert client.put(f"{base}/{record_id}", json={"content": "192.0.2.2"}).status_code == 200
        assert client.delete(f"{base}/{record_id}").status_code == 200
    assert fake.update_record.call_args.kwargs["identifier"] == raw["id"]
    fake.delete_record.assert_called_once_with(identifier=raw["id"])


def test_gandi_delete_leaves_the_other_records_of_the_host(client):
    """Gandi's id is the host, and deleting by it removes the records of every type there."""
    account_id, provider = _provider_account(client, "gandi")
    fake, lexicon = _fake_provider(
        {"id": "@", "type": "A", "name": "example.com", "content": "192.0.2.1", "ttl": 300},
        {"id": "@", "type": "MX", "name": "example.com", "content": "10 mx.example.com.", "ttl": 300},
        {"id": "@", "type": "TXT", "name": "example.com", "content": "v=spf1 -all", "ttl": 300},
    )
    base = f"/api/v1/dns/accounts/{account_id}/zones/example.com/records"
    with provider, lexicon:
        listed = {r["type"]: r["id"] for r in client.get(base).json()}
        assert len(set(listed.values())) == 3
        assert client.delete(f"{base}/{listed['TXT']}").status_code == 200
        fake.delete_record.assert_called_once_with(rtype="TXT", name="example.com", content="v=spf1 -all")
        assert client.put(f"{base}/{listed['MX']}", json={"content": "20 mx.example.com."}).status_code == 200
    fake.update_record.assert_not_called()
    fake.delete_record.assert_called_with(rtype="MX", name="example.com", content="10 mx.example.com.")
    fake.create_record.assert_called_once_with(rtype="MX", name="example.com", content="20 mx.example.com.")


def test_ns1_only_uses_its_id_for_a_record_that_is_alone_in_its_set(client):
    def raw(rtype, content):
        return {"id": f"example.com/example.com/{rtype}", "type": rtype, "name": "example.com", "content": content}

    account_id, provider = _provider_account(client, "nsone")
    fake, lexicon = _fake_provider(
        raw("TXT", "alone"), raw("A", "192.0.2.1"), raw("A", "192.0.2.2"), raw("MX", "10 mx1"), raw("MX", "20 mx2")
    )
    base = f"/api/v1/dns/accounts/{account_id}/zones/example.com/records"
    with provider, lexicon:
        ids = [r["id"] for r in client.get(base).json()]
        assert len(set(ids)) == 5 and not any("/" in i for i in ids)
        assert client.delete(f"{base}/{ids[0]}").status_code == 200
        fake.delete_record.assert_called_with(identifier="example.com/example.com/TXT")
        assert client.delete(f"{base}/{ids[1]}").status_code == 200
        fake.delete_record.assert_called_with(rtype="A", name="example.com", content="192.0.2.1")
        fake.delete_record.reset_mock()
        # Lexicon would report success here without removing anything.
        for refused in (client.delete(f"{base}/{ids[3]}"), client.put(f"{base}/{ids[3]}", json={"ttl": 60})):
            assert refused.status_code == 400 and "Change it at NS1" in refused.text
    fake.delete_record.assert_not_called()


@pytest.mark.parametrize("value", ["false", None])
def test_feature_off_refuses_everything_but_accounts(client, db, value):
    """Off is also the default. Certificates need the accounts for DNS-01, so those stay."""
    from app.api.v1.dns import management

    set_setting(db, "dns_management_enabled", value)
    assert len(management.routes) >= 10
    for route in management.routes:
        path = route.path.format(account_id=1, zone="example.com", domain="example.com", record_id="r1")
        for method in route.methods:
            r = client.request(method, f"/api/v1{path}")
            assert r.status_code == 403 and "Global Options" in r.json()["detail"], (method, path, r.text)

    account = client.post("/api/v1/dns/accounts", json=_cf_account())
    assert account.status_code == 200, account.text
    account_id = account.json()["id"]
    assert [a["id"] for a in client.get("/api/v1/dns/accounts").json()] == [account_id]
    with patch("app.api.v1.dns.lookup_public_ips", return_value={"ipv4": "192.0.2.1", "ipv6": None}):
        assert client.get("/api/v1/dns/public-ip").status_code == 200
    cert = client.post(
        "/api/v1/certificates",
        json={"name": "w", "domain": "example.com", "is_wildcard": True, "acme_challenge": "dns", "dns_account_id": account_id},
    )
    assert cert.status_code == 200, cert.text
    assert cert.json()["dns_account_id"] == account_id
