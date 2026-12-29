"""Name servers: status of a zone, and changing them at each registrar with its documented answers."""

import hashlib
import json
from unittest.mock import MagicMock, patch

import httpx
import pytest
from app.models.models import DnsNameserverChange
from app.services import dns_registrars
from app.services.dns_records import DnsProviderError
from app.services.dns_registrars import REGISTRARS, DomainNotAtRegistrar
from app.services.settings import set_setting

ZONE_NS = ["ns1.cloudns.example", "ns2.cloudns.example"]
OLD_NS = ["dns1.registrar-servers.com", "dns2.registrar-servers.com"]

CREDENTIALS = {
    "namecheap": {"NAMECHEAP_API_KEY": "nc-secret", "NAMECHEAP_USERNAME": "owner", "NAMECHEAP_SOURCEIP": "192.0.2.9"},
    "godaddy": {"GD_Key": "gd-key", "GD_Secret": "gd-secret"},
    "namecom": {"Namecom_Token": "name-secret", "Namecom_Username": "owner"},
    "gandi": {"GANDI_LIVEDNS_TOKEN": "gandi-secret"},
    "ovh": {"OVH_AK": "ovh-app", "OVH_AS": "ovh-secret", "OVH_CK": "ovh-consumer", "OVH_END_POINT": "ovh-eu"},
    "dnsimple": {"DNSimple_OAUTH_TOKEN": "simple-secret", "DNSimple_ACCOUNT_ID": "42"},
    "route53": {"AWS_ACCESS_KEY_ID": "AKIA123", "AWS_SECRET_ACCESS_KEY": "aws-secret"},
}


class FakeApi:
    """Answers requests from `routes` ((method, path) -> response or function) and records them."""

    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        answer = self.routes[(request.method, request.url.path)]
        return answer(request) if callable(answer) else answer

    def patch(self):
        return patch("app.services.dns_records._http", lambda: httpx.Client(transport=httpx.MockTransport(self)))


def _json(data, status=200):
    return httpx.Response(status, json=data)


def _xml(body, status="OK"):
    text = f'<ApiResponse Status="{status}" xmlns="http://api.namecheap.com/xml.response">{body}</ApiResponse>'
    return httpx.Response(200, text=f'<?xml version="1.0" encoding="utf-8"?>{text}')


def _namecheap_api(nameservers, updated="true"):
    state = {"ns": list(nameservers)}

    def answer(request):
        params = dict(request.url.params)
        command = params["Command"].rsplit(".", 1)[1]
        assert params["ApiKey"] == "nc-secret" and params["ClientIp"] == "192.0.2.9"
        if (params["SLD"], params["TLD"]) not in {("example", "com"), ("example", "co.uk")}:
            return _xml('<Errors><Error Number="2019166">Domain not found</Error></Errors><CommandResponse/>', "ERROR")
        if command == "getList":
            servers = "".join(f"<Nameserver>{name}</Nameserver>" for name in state["ns"])
            return _xml(
                '<Errors /><CommandResponse Type="namecheap.domains.dns.getList">'
                f'<DomainDNSGetListResult Domain="example.com" IsUsingOurDNS="true">{servers}</DomainDNSGetListResult>'
                "</CommandResponse>"
            )
        state["ns"] = OLD_NS if command == "setDefault" else params["Nameservers"].split(",")
        result = "DomainDNSSetDefaultResult" if command == "setDefault" else "DomainDNSSetCustomResult"
        return _xml(f'<CommandResponse><{result} Domain="example.com" Updated="{updated}" /></CommandResponse>')

    api = FakeApi({("GET", "/xml.response"): answer})
    api.state = state
    return api


# --- Each registrar -------------------------------------------------------------------------------


def test_namecheap_reads_and_sets_custom_servers():
    creds = CREDENTIALS["namecheap"]
    api = _namecheap_api(OLD_NS)
    with api.patch():
        assert REGISTRARS["namecheap"].read(creds, "example.com") == OLD_NS
        REGISTRARS["namecheap"].write(creds, "example.co.uk", ZONE_NS)
    params = dict(api.requests[-1].url.params)
    assert params["Command"] == "namecheap.domains.dns.setCustom"
    assert (params["SLD"], params["TLD"]) == ("example", "co.uk")
    assert params["Nameservers"] == ",".join(ZONE_NS)


def test_namecheap_goes_back_to_its_own_dns_with_set_default():
    api = _namecheap_api(ZONE_NS)
    with api.patch():
        REGISTRARS["namecheap"].write(CREDENTIALS["namecheap"], "example.com", OLD_NS)
    assert dict(api.requests[-1].url.params)["Command"] == "namecheap.domains.dns.setDefault"


def test_namecheap_that_did_not_update_is_an_error():
    with _namecheap_api(OLD_NS, updated="false").patch(), pytest.raises(DnsProviderError):
        REGISTRARS["namecheap"].write(CREDENTIALS["namecheap"], "example.com", ZONE_NS)


def test_namecheap_reports_its_own_error_text():
    refused = _xml('<Errors><Error Number="1011150">Invalid request IP: 192.0.2.9</Error></Errors>', "ERROR")
    with FakeApi({("GET", "/xml.response"): refused}).patch(), pytest.raises(DnsProviderError, match="Invalid request IP"):
        REGISTRARS["namecheap"].read(CREDENTIALS["namecheap"], "example.com")


def test_godaddy():
    path = "/v1/domains/example.com"
    api = FakeApi({("GET", path): _json({"nameServers": OLD_NS}), ("PATCH", path): httpx.Response(204)})
    with api.patch():
        assert REGISTRARS["godaddy"].read(CREDENTIALS["godaddy"], "example.com") == OLD_NS
        REGISTRARS["godaddy"].write(CREDENTIALS["godaddy"], "example.com", ZONE_NS)
    assert api.requests[-1].headers["Authorization"] == "sso-key gd-key:gd-secret"
    assert json.loads(api.requests[-1].content) == {"nameServers": ZONE_NS}


def test_namecom():
    api = FakeApi(
        {
            ("GET", "/core/v1/domains/example.com"): _json({"domainName": "example.com", "nameservers": OLD_NS}),
            ("POST", "/core/v1/domains/example.com:setNameservers"): _json({"nameservers": ZONE_NS}),
        }
    )
    with api.patch():
        assert REGISTRARS["namecom"].read(CREDENTIALS["namecom"], "example.com") == OLD_NS
        REGISTRARS["namecom"].write(CREDENTIALS["namecom"], "example.com", ZONE_NS)
    # The API does not accept an encoded colon.
    assert api.requests[-1].url.raw_path == b"/core/v1/domains/example.com:setNameservers"
    assert api.requests[-1].headers["Authorization"].startswith("Basic ")
    assert json.loads(api.requests[-1].content) == {"nameservers": ZONE_NS}


@pytest.mark.parametrize(
    ("credentials", "header"),
    [
        ({"GANDI_LIVEDNS_TOKEN": "pat"}, "Bearer pat"),
        ({"GANDI_LIVEDNS_KEY": "old-key"}, "Apikey old-key"),
    ],
)
def test_gandi(credentials, header):
    path = "/v5/domain/domains/example.com/nameservers"
    api = FakeApi({("GET", path): _json(OLD_NS), ("PUT", path): _json({"message": "Accepted"}, 202)})
    with api.patch():
        assert REGISTRARS["gandi"].read(credentials, "example.com") == OLD_NS
        REGISTRARS["gandi"].write(credentials, "example.com", ZONE_NS)
    assert api.requests[-1].headers["Authorization"] == header
    assert json.loads(api.requests[-1].content) == {"nameservers": ZONE_NS}


def test_ovh_allows_other_servers_before_it_sets_them():
    base = "/1.0/domain/example.com"
    api = FakeApi(
        {
            ("GET", "/1.0/auth/time"): httpx.Response(200, text="1700000000"),
            ("GET", f"{base}/nameServer"): _json([1, 2, 3]),
            ("GET", f"{base}/nameServer/1"): _json({"id": 1, "host": OLD_NS[0], "toDelete": False}),
            ("GET", f"{base}/nameServer/2"): _json({"id": 2, "host": OLD_NS[1], "toDelete": False}),
            ("GET", f"{base}/nameServer/3"): _json({"id": 3, "host": "leaving.example.net", "toDelete": True}),
            ("PUT", base): httpx.Response(200, text="null"),
            ("POST", f"{base}/nameServers/update"): _json({"id": 7, "status": "todo"}),
        }
    )
    with api.patch():
        assert REGISTRARS["ovh"].read(CREDENTIALS["ovh"], "example.com") == OLD_NS
        REGISTRARS["ovh"].write(CREDENTIALS["ovh"], "example.com", ZONE_NS)
    writes = [request for request in api.requests if request.method != "GET"]
    assert [(request.method, request.url.path) for request in writes] == [
        ("PUT", base),
        ("POST", f"{base}/nameServers/update"),
    ]
    assert json.loads(writes[0].content) == {"nameServerType": "external"}
    assert json.loads(writes[1].content) == {"nameServers": [{"host": name} for name in ZONE_NS]}
    url = f"https://eu.api.ovh.com{base}/nameServers/update"
    signed = f"ovh-secret+ovh-consumer+POST+{url}+{writes[1].content.decode()}+1700000000"
    assert writes[1].headers["X-Ovh-Signature"] == "$1$" + hashlib.sha1(signed.encode()).hexdigest()


def test_dnsimple():
    path = "/v2/42/registrar/domains/example.com/delegation"
    api = FakeApi({("GET", path): _json({"data": OLD_NS}), ("PUT", path): _json({"data": ZONE_NS})})
    with api.patch():
        assert REGISTRARS["dnsimple"].read(CREDENTIALS["dnsimple"], "example.com") == OLD_NS
        REGISTRARS["dnsimple"].write(CREDENTIALS["dnsimple"], "example.com", ZONE_NS)
    assert json.loads(api.requests[-1].content) == ZONE_NS


def test_route53():
    client = MagicMock()
    client.get_domain_detail.return_value = {"Nameservers": [{"Name": name} for name in OLD_NS]}
    boto3 = MagicMock()
    boto3.client.return_value = client
    botocore = MagicMock()
    botocore.ClientError = type("ClientError", (Exception,), {})
    with patch.dict("sys.modules", {"boto3": boto3, "botocore": MagicMock(), "botocore.exceptions": botocore}):
        assert REGISTRARS["route53"].read(CREDENTIALS["route53"], "example.com") == OLD_NS
        REGISTRARS["route53"].write(CREDENTIALS["route53"], "example.com", ZONE_NS)
        missing = botocore.ClientError()
        missing.response = {"Error": {"Code": "InvalidInput"}}
        client.get_domain_detail.side_effect = missing
        with pytest.raises(DomainNotAtRegistrar):
            REGISTRARS["route53"].read(CREDENTIALS["route53"], "other.com")
    assert boto3.client.call_args.kwargs["region_name"] == "us-east-1"
    client.update_domain_nameservers.assert_called_once_with(
        DomainName="example.com", Nameservers=[{"Name": name} for name in ZONE_NS]
    )


@pytest.mark.parametrize("provider", ["godaddy", "namecom", "gandi", "ovh", "dnsimple"])
def test_a_domain_the_registrar_does_not_know(provider):
    def answer(request):
        if request.url.path.endswith("/auth/time"):
            return httpx.Response(200, text="1700000000")
        return _json({"message": "Not found"}, 404)

    http = patch("app.services.dns_records._http", lambda: httpx.Client(transport=httpx.MockTransport(answer)))
    with http, pytest.raises(DomainNotAtRegistrar):
        REGISTRARS[provider].read(CREDENTIALS[provider], "example.com")


def test_a_refusal_carries_the_reason_of_the_registrar():
    reason = {"message": "Domain status does not allow this operation.", "details": "clientUpdateProhibited"}
    api = FakeApi({("POST", "/core/v1/domains/example.com:setNameservers"): _json(reason, 400)})
    with api.patch(), pytest.raises(DnsProviderError, match="does not allow this operation. clientUpdateProhibited"):
        REGISTRARS["namecom"].write(CREDENTIALS["namecom"], "example.com", ZONE_NS)


@pytest.mark.parametrize(
    ("zone", "registered"),
    [
        ("example.com", True),
        ("example.co.uk", True),
        ("sub.example.com", False),
        ("co.uk", False),
        ("2.0.192.in-addr.arpa", False),
        ("corp.internal", False),
    ],
)
def test_only_registered_domains_have_a_registrar(zone, registered):
    assert dns_registrars.is_registered_domain(zone) is registered


# --- API ------------------------------------------------------------------------------------------


@pytest.fixture
def accounts(client, db):
    """A ClouDNS account with the zone example.com, and the Namecheap account that registered it."""
    set_setting(db, "dns_management_enabled", "true")
    ids = {}
    cloudns = {"CLOUDNS_AUTH_ID": "1234", "CLOUDNS_AUTH_PASSWORD": "cloudns-secret"}
    for provider, credentials in (("cloudns", cloudns), ("namecheap", CREDENTIALS["namecheap"])):
        created = client.post(
            "/api/v1/dns/accounts", json={"name": f"my {provider}", "provider": provider, "credentials": credentials}
        )
        assert created.status_code == 200, created.text
        ids[provider] = created.json()["id"]
    records = [
        {"type": "NS", "name": "example.com", "content": f"{ZONE_NS[1]}."},
        {"type": "NS", "name": "example.com", "content": ZONE_NS[0].upper()},
        {"type": "NS", "name": "sub.example.com", "content": "ns.delegated.example"},
        {"type": "A", "name": "example.com", "content": "192.0.2.1"},
    ]
    public = {"NS": [f"{name}." for name in OLD_NS], "DS": []}
    with (
        patch("app.services.dns_records.list_records", return_value=records),
        patch("app.services.dns_registrars._public_dns", side_effect=lambda _domain, rtype: public[rtype]),
    ):
        yield ids | {"public": public}


def _status(client, accounts, zone="example.com"):
    r = client.get(f"/api/v1/dns/accounts/{accounts['cloudns']}/zones/{zone}/nameservers")
    assert r.status_code == 200, r.text
    return r.json()


def _change(client, account_id, nameservers, domain="example.com", confirm="?confirm=true"):
    url = f"/api/v1/dns/accounts/{account_id}/domains/{domain}/nameservers{confirm}"
    return client.put(url, json={"nameservers": nameservers})


def test_status_finds_the_registrar_among_the_saved_accounts(client, accounts):
    with _namecheap_api(OLD_NS).patch():
        status = _status(client, accounts)
    assert status["applicable"] is True
    assert status["expected"] == ZONE_NS
    assert status["live"] == OLD_NS
    assert status["registrar"] == {
        "account_id": accounts["namecheap"],
        "account_name": "my namecheap",
        "provider": "Namecheap",
        "nameservers": OLD_NS,
    }
    assert status["previous"] is None
    assert status["dnssec"] is False
    assert status["errors"] == []
    assert "GoDaddy" in status["supported_registrars"]


def test_status_of_a_domain_registered_elsewhere(client, accounts):
    api = FakeApi({("GET", "/xml.response"): _xml('<Errors><Error Number="2016166">x</Error></Errors>', "ERROR")})
    with api.patch():
        status = _status(client, accounts)
    assert status["registrar"] is None
    assert status["errors"] == []
    assert status["expected"] == ZONE_NS


def test_status_says_which_account_could_not_be_checked(client, accounts):
    refused = _xml('<Errors><Error Number="1">API Key nc-secret is invalid</Error></Errors>', "ERROR")
    with FakeApi({("GET", "/xml.response"): refused}).patch():
        status = _status(client, accounts)
    assert status["registrar"] is None
    assert status["errors"] == [{"account": "my namecheap", "detail": "API Key *** is invalid"}]


def test_status_at_the_registrar_after_a_switch_still_offers_the_old_servers(client, accounts):
    """Namecheap does not list the records of a domain that uses other name servers."""
    with _namecheap_api(OLD_NS).patch():
        assert _change(client, accounts["namecheap"], ZONE_NS).status_code == 200
        refused = DnsProviderError("Domain is not using proper DNS servers")
        with patch("app.services.dns_records.list_records", side_effect=refused):
            r = client.get(f"/api/v1/dns/accounts/{accounts['namecheap']}/zones/example.com/nameservers")
    assert r.status_code == 200, r.text
    status = r.json()
    assert status["expected"] == []
    assert status["registrar"]["nameservers"] == ZONE_NS
    assert status["previous"] == OLD_NS
    assert status["errors"] == [{"account": "my namecheap", "detail": "Domain is not using proper DNS servers"}]


def test_status_warns_about_dnssec_and_a_failed_lookup(client, accounts):
    accounts["public"].update(NS=None, DS=["12345 13 2 ABCDEF"])
    with _namecheap_api(OLD_NS).patch():
        status = _status(client, accounts)
    assert status["live"] is None
    assert status["dnssec"] is True


def test_status_does_not_call_a_domain_unsigned_when_the_lookup_failed(client, accounts):
    accounts["public"].update(DS=None)
    with _namecheap_api(OLD_NS).patch():
        assert _status(client, accounts)["dnssec"] is None


def test_credentials_in_urls_stay_out_of_the_log(client, accounts, caplog):
    with caplog.at_level("DEBUG"), _namecheap_api(OLD_NS).patch():
        assert _status(client, accounts)["registrar"]
    assert "nc-secret" not in caplog.text


def test_status_of_a_zone_without_a_registrar_asks_nobody(client, accounts):
    api = _namecheap_api(OLD_NS)
    with api.patch():
        status = _status(client, accounts, "sub.example.com")
    assert status["applicable"] is False
    assert api.requests == []


def test_change_and_switch_back(client, db, accounts):
    api = _namecheap_api(OLD_NS)
    with api.patch():
        r = _change(client, accounts["namecheap"], [f"{ZONE_NS[1].upper()}.", ZONE_NS[0]])
        assert r.status_code == 200, r.text
        assert r.json() == {"domain": "example.com", "nameservers": ZONE_NS, "previous": OLD_NS, "changed": True}
        assert api.state["ns"] == ZONE_NS
        status = _status(client, accounts)
        assert status["registrar"]["nameservers"] == ZONE_NS
        assert status["previous"] == OLD_NS

        r = _change(client, accounts["namecheap"], status["previous"])
        assert r.status_code == 200, r.text
        assert api.state["ns"] == OLD_NS
        assert _status(client, accounts)["previous"] == ZONE_NS
    assert db.query(DnsNameserverChange).count() == 2


def test_change_to_the_same_servers_does_nothing(client, db, accounts):
    api = _namecheap_api(ZONE_NS)
    with api.patch():
        r = _change(client, accounts["namecheap"], ZONE_NS)
    assert r.json()["changed"] is False
    assert len(api.requests) == 1
    assert db.query(DnsNameserverChange).count() == 0


def test_old_servers_are_kept_when_the_answer_to_a_change_is_lost(client, db, accounts):
    """A timeout does not say whether the registrar made the change."""
    api = _namecheap_api(OLD_NS)
    answer = api.routes[("GET", "/xml.response")]

    def lost(request):
        response = answer(request)
        if "setCustom" in str(request.url):
            raise httpx.ReadTimeout("timed out", request=request)
        return response

    api.routes[("GET", "/xml.response")] = lost
    with api.patch():
        r = _change(client, accounts["namecheap"], ZONE_NS)
        assert r.status_code == 502
        assert _status(client, accounts)["previous"] == OLD_NS


def test_change_needs_confirmation(client, accounts):
    api = _namecheap_api(OLD_NS)
    with api.patch():
        r = _change(client, accounts["namecheap"], ZONE_NS, confirm="")
    assert r.status_code == 400
    assert api.requests == []


@pytest.mark.parametrize("nameservers", [[], ["ns1.example.net"], ["ns1.example.net"] * 2, ["ns1.example.net", "x y"]])
def test_change_rejects_unusable_lists(client, accounts, nameservers):
    assert _change(client, accounts["namecheap"], nameservers).status_code == 422


def test_change_is_refused_for_providers_that_are_no_registrar(client, accounts):
    r = _change(client, accounts["cloudns"], ZONE_NS)
    assert r.status_code == 400
    assert "ClouDNS" in r.json()["detail"]


def test_change_of_a_domain_the_account_does_not_hold(client, db, accounts):
    with _namecheap_api(OLD_NS).patch():
        r = _change(client, accounts["namecheap"], ZONE_NS, domain="other.com")
    assert r.status_code == 502
    assert r.json()["detail"] == "my namecheap does not hold the registration of other.com."
    assert db.query(DnsNameserverChange).count() == 0


def test_cloudflare_zone_uses_the_servers_cloudflare_assigned(client, accounts):
    body = {"name": "cf", "provider": "cloudflare", "credentials": {"CF_Token": "cf-secret"}}
    account = client.post("/api/v1/dns/accounts", json=body).json()
    namecheap = _namecheap_api(OLD_NS)
    zones = _json({"success": True, "result": [{"name": "example.com", "name_servers": ["a.ns.example", "b.ns.example"]}]})
    namecheap.routes[("GET", "/client/v4/zones")] = zones
    with namecheap.patch():
        status = client.get(f"/api/v1/dns/accounts/{account['id']}/zones/example.com/nameservers").json()
    assert status["expected"] == ["a.ns.example", "b.ns.example"]


def test_a_read_only_user_cannot_change_name_servers(client, accounts):
    from app.api.deps import get_current_user
    from app.main import app
    from app.models.models import User

    app.dependency_overrides[get_current_user] = lambda: User(username="viewer", role="viewer", hashed_password="x")
    api = _namecheap_api(OLD_NS)
    with api.patch():
        assert _change(client, accounts["namecheap"], ZONE_NS).status_code == 403
    assert api.requests == []


def test_restoring_an_older_configuration_keeps_the_old_servers(client, db, accounts, tmp_path):
    """The restore does not change anything at the registrar, so switching back must stay possible."""
    from app.services import snapshots

    path = str(tmp_path / "before.json")
    snapshots._write_db_snapshot(snapshots._build_db_snapshot(db), path)
    with _namecheap_api(OLD_NS).patch():
        assert _change(client, accounts["namecheap"], ZONE_NS).status_code == 200
    snapshots.load_config_snapshot(db, path)
    assert db.query(DnsNameserverChange).one().previous == OLD_NS
