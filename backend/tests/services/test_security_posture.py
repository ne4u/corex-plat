"""The security risks on the dashboard: what each check does and does not report."""

from datetime import timedelta

import pytest
from app.api.deps import MCP_SERVICE_USERNAME
from app.models.api_armor import ApiEndpoint, ApiFinding
from app.models.audit import AuditEvent
from app.models.auth import Setting, User
from app.models.base import utcnow
from app.models.proxy import BackendRule, Certificate, CipherSuite
from app.models.security import DynamicFeed, NetworkList
from app.services import crs_downloader
from app.services.security_posture import MAX_ITEMS, certificate_level, get_security_risks
from tests.factories import make_backend, make_listener, make_page_protect_script, make_rate_limit, make_waf_rule

SIGNATURE = 'SecRule ARGS "@rx evil" "id:900100,phase:2,deny,status:403"'


@pytest.fixture(autouse=True)
def crs(monkeypatch):
    """The CRS files, which are on no machine that runs the tests."""
    status = {"files_present": True}
    monkeypatch.setattr(crs_downloader, "get_crs_status", lambda _db: status)
    return status


def kinds(db, is_admin=False):
    db.commit()
    return {risk["kind"]: risk for risk in get_security_risks(db, is_admin=is_admin)["risks"]}


def areas(db, is_admin=False):
    db.commit()
    return get_security_risks(db, is_admin=is_admin)["areas"]


@pytest.fixture
def certificate(db, tmp_path):
    def make(name="www.example.com", days=60, lifetime=90, **fields):
        crt, key = tmp_path / f"{name}.pem", tmp_path / f"{name}.key"
        crt.write_text("x")
        key.write_text("x")
        end = utcnow() + timedelta(days=days)
        cert = Certificate(
            name=name,
            domain=fields.pop("domain", name),
            cert_path=str(crt),
            key_path=str(key),
            not_before=end - timedelta(days=lifetime),
            not_after=end,
            **fields,
        )
        db.add(cert)
        db.flush()
        return cert

    return make


def tls_listener(db, *certs, name="https_in", port=443, **fields):
    listener = make_listener(db, make_backend(db, name=f"be_{name}"), name=name, bind_port=port, ssl_enabled=True)
    listener.certificate_id = certs[0].id if certs else None
    listener.certificate_ids = [cert.id for cert in certs]
    for field, value in fields.items():
        setattr(listener, field, value)
    db.flush()
    return listener


def test_nothing_to_check_is_not_a_risk(db):
    result = get_security_risks(db)
    assert result == {"risks": [], "areas": {"api": "off", "pages": "off"}}


def test_a_protected_site_has_no_risks(db, certificate):
    listener = tls_listener(db, certificate())
    make_waf_rule(db, listener_id=listener.id, rate_enabled=True)
    assert kinds(db) == {}
    assert areas(db)["waf"] == areas(db)["tls"] == "ok"


# ── WAF ─────────────────────────────────────────────────────────────────────


def test_listener_without_waf(db):
    make_listener(db, make_backend(db), name="open")
    assert kinds(db)["listener_without_waf"]["items"] == ["open"]


@pytest.mark.parametrize("fields", [{"engine": "Off"}, {"enabled": False}])
def test_a_waf_that_is_off_is_no_waf(db, fields):
    listener = make_listener(db, make_backend(db), name="open")
    make_waf_rule(db, listener_id=listener.id, **fields)
    assert "listener_without_waf" in kinds(db)


def test_a_policy_for_all_listeners_protects_each(db):
    make_listener(db, make_backend(db), name="open")
    make_waf_rule(db)
    assert "listener_without_waf" not in kinds(db)


@pytest.mark.parametrize("fields", [{"engine": "DetectionOnly"}, {"action": "log"}, {"action": "allow"}])
def test_a_waf_that_only_detects(db, fields):
    listener = make_listener(db, make_backend(db), name="watching")
    make_waf_rule(db, listener_id=listener.id, **fields)
    found = kinds(db)
    assert found["waf_not_blocking"]["items"] == ["watching"]
    assert "listener_without_waf" not in found


def test_a_waf_without_signatures(db, crs):
    crs["files_present"] = False
    make_listener(db, make_backend(db), name="hollow")
    policy = make_waf_rule(db)
    assert kinds(db)["waf_without_signatures"]["items"] == ["hollow"]
    policy.sec_rules = SIGNATURE
    assert "waf_without_signatures" not in kinds(db)


def test_a_disabled_or_unused_listener_is_not_checked(db):
    make_listener(db, make_backend(db), name="off", enabled=False)
    make_listener(db, name="to_nowhere", bind_port=81)
    assert kinds(db) == {}


def test_a_listener_that_only_has_routes_is_checked(db):
    listener = make_listener(db, name="routed")
    db.add(BackendRule(name="r", listener_id=listener.id, backend_id=make_backend(db).id, enabled=True))
    assert kinds(db)["listener_without_waf"]["items"] == ["routed"]


def test_any_blocking_rate_limit_counts(db):
    make_listener(db, make_backend(db))
    assert "no_rate_limit" in kinds(db)
    make_rate_limit(db)
    assert "no_rate_limit" not in kinds(db)


# ── TLS ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("days", "lifetime", "renews", "level"),
    [
        (-1, 90, False, "expired"),
        (5, 90, False, "urgent"),
        (25, 90, False, "soon"),
        (60, 90, False, "ok"),
        # The renewal starts 30 days before the end: it is late only after a while.
        (25, 90, True, "ok"),
        (15, 90, True, "soon"),
        # Six days is the whole life of a short-lived one.
        (4, 6, True, "ok"),
    ],
)
def test_certificate_levels(certificate, days, lifetime, renews, level):
    fields = {"provider": "letsencrypt", "auto_renew": True} if renews else {"provider": "custom", "auto_renew": False}
    assert certificate_level(certificate(days=days, lifetime=lifetime, **fields), utcnow()) == level


def test_expired_and_expiring_certificates(db, certificate):
    tls_listener(db, certificate("old.example.com", days=-2), name="a")
    tls_listener(db, certificate("soon.example.com", days=3, provider="custom", auto_renew=False), name="b", port=8443)
    found = kinds(db)
    assert (found["certificate_expired"]["severity"], found["certificate_expired"]["items"]) == (
        "critical",
        ["old.example.com"],
    )
    assert (found["certificate_expiring"]["severity"], found["certificate_expiring"]["items"]) == (
        "high",
        ["soon.example.com"],
    )


def test_a_certificate_that_nothing_serves_is_no_risk(db, certificate):
    tls_listener(db, certificate())
    certificate("unused.example.com", days=-20)
    assert "certificate_expired" not in kinds(db)


def test_an_expired_certificate_with_a_good_replacement_is_no_risk(db, certificate):
    tls_listener(db, certificate("old", sans="a.example.com", days=-2), certificate("new", sans="*.example.com"))
    assert "certificate_expired" not in kinds(db)


def test_a_replacement_that_expires_soon_is_the_one_to_report(db, certificate):
    fields = {"sans": "a.example.com", "key_type": "rsa2048", "provider": "custom", "auto_renew": False}
    tls_listener(db, certificate("old", days=-2, **fields), certificate("new", days=3, **fields))
    found = kinds(db)
    assert "certificate_expired" not in found
    assert found["certificate_expiring"]["items"] == ["new"]


def test_certificates_that_visitors_still_get_are_reported(db, certificate):
    # The exact name wins over the wildcard until it has expired.
    soon = certificate("exact", sans="a.example.com", days=3, provider="custom", auto_renew=False)
    tls_listener(db, soon, certificate("wildcard", sans="*.example.com"), name="a")
    # Clients without ECDSA get the RSA certificate.
    rsa = certificate("rsa", sans="b.example.com", key_type="rsa2048", days=-2)
    tls_listener(db, rsa, certificate("ec", sans="b.example.com", key_type="ecdsa256"), name="b", port=8443)
    found = kinds(db)
    assert found["certificate_expiring"]["items"] == ["exact"]
    assert found["certificate_expired"]["items"] == ["rsa"]


@pytest.mark.parametrize(("last", "expired"), [("old", True), ("new", False)])
def test_a_tcp_listener_serves_its_last_certificate(db, certificate, last, expired):
    certs = {
        name: certificate(name, sans="a.example.com", key_type="rsa2048", days=days)
        for name, days in (("old", -2), ("new", 60))
    }
    tls_listener(db, *sorted(certs.values(), key=lambda cert: cert.name == last), mode="tcp", protocol="tcp")
    assert ("certificate_expired" in kinds(db)) is expired


def test_tls_without_certificate_files(db, certificate):
    cert = certificate()
    cert.cert_path = "/nowhere/cert.pem"
    tls_listener(db, cert, name="bare")
    assert kinds(db)["tls_without_certificate"]["items"] == ["bare"]


@pytest.mark.parametrize(
    ("lowest", "old"), [("TLSv1.0", True), ("TLSv1.1", True), ("TLSv1.2", False), ("TLSv1.3", False)]
)
def test_old_tls_versions(db, certificate, lowest, old):
    suite = CipherSuite(name="s", baseline="custom", ciphers="ECDHE-RSA-AES128-GCM-SHA256", min_tls_version=lowest)
    db.add(suite)
    db.flush()
    tls_listener(db, certificate(), cipher_suite_id=suite.id)
    assert ("old_tls" in kinds(db)) is old


def test_plain_http(db):
    make_listener(db, make_backend(db), name="plain")
    make_listener(db, make_backend(db, name="local"), name="local", bind_address="127.0.0.1", bind_port=81)
    make_listener(db, make_backend(db, name="cdn", restore_client_ip=True), name="behind_cdn", bind_port=82)
    make_listener(db, make_backend(db, name="lb"), name="behind_lb", bind_port=83).proxy_protocol = True
    assert kinds(db)["plain_http"]["items"] == ["plain"]


def test_upstream_that_is_not_verified(db):
    backend = make_backend(db, name="app", upstream_tls_enabled=True, upstream_tls_verify="none")
    make_backend(db, name="unused", upstream_tls_enabled=True, upstream_tls_verify="none")
    make_listener(db, backend)
    assert kinds(db)["upstream_not_verified"]["items"] == ["app"]
    backend.upstream_tls_verify = "required"
    assert "upstream_not_verified" not in kinds(db)


# ── What the other pages have found ─────────────────────────────────────────


def finding(db, kind, severity, key, status="open"):
    endpoint = db.query(ApiEndpoint).first()
    if endpoint is None:
        endpoint = ApiEndpoint(host="a.example.com", method="GET", path_template="/api/orders")
        db.add(endpoint)
        db.flush()
    db.add(
        ApiFinding(endpoint_id=endpoint.id, kind=kind, severity=severity, subject=key, dedupe_key=key, status=status)
    )


def test_api_findings(db):
    finding(db, "pii_unauth_response", "critical", "exposed")
    finding(db, "no_auth_policy", "medium", "first")
    finding(db, "shadow_endpoint", "high", "second")
    finding(db, "shadow_endpoint", "critical", "done", status="resolved")
    finding(db, "shadow_endpoint", "low", "minor")
    assert kinds(db) == {}, "API Armor is off"
    assert areas(db)["api"] == "off"

    db.add_all([Setting(key="api_armor_enabled", value="true"), Setting(key="api_discovery_enabled", value="true")])
    found = kinds(db)
    assert found["api_data_exposed"]["items"] == ["exposed"]
    assert found["api_findings"] == {
        "area": "api",
        "kind": "api_findings",
        "severity": "high",
        "count": 2,
        "items": ["second", "first"],
        "item_count": 2,
    }


def test_page_protect_scripts(db):
    changed = make_page_protect_script(db, url="https://a.example/changed.js", hash_changed=True)
    changed.review_status = "approved"
    make_page_protect_script(db, url="https://a.example/ignored.js", ignored=True).review_status = "new"
    for n in range(MAX_ITEMS + 2):
        make_page_protect_script(db, url=f"https://a.example/{n}.js").review_status = "new"
    assert kinds(db) == {}, "Page Protect is off"

    db.add(Setting(key="page_protect_monitoring_enabled", value="true"))
    found = kinds(db)
    assert found["script_changed"]["items"] == ["https://a.example/changed.js"]
    assert found["script_new"]["count"] == MAX_ITEMS + 2
    assert len(found["script_new"]["items"]) == MAX_ITEMS


def test_a_feed_that_keeps_failing(db):
    target = NetworkList(name="drop")
    db.add(target)
    db.flush()
    feed = DynamicFeed(
        name="DROP",
        list_type="network",
        url="https://feeds.example/drop.txt",
        target_list_id=target.id,
        enabled=True,
        consecutive_failures=1,
        last_error="HTTP 503",
    )
    db.add(feed)
    assert areas(db)["lists"] == "ok", "one miss is no news"
    feed.consecutive_failures = 3
    assert kinds(db)["feed_failing"]["items"] == ["DROP"]
    feed.enabled = False
    assert "lists" not in areas(db)


def test_accounts_are_for_admins(db):
    db.add_all(
        [
            User(username="amy", hashed_password="x", role="admin", is_admin=True),
            User(username="bob", hashed_password="x", role="admin", is_admin=True, totp_enabled=True),
            User(username="cat", hashed_password="x", role="viewer"),
            User(username=MCP_SERVICE_USERNAME, hashed_password="x", role="admin", is_admin=True),
        ]
    )
    assert kinds(db, is_admin=True)["admin_without_2fa"]["items"] == ["amy"]
    assert kinds(db) == {}
    assert "access" not in areas(db)


def test_failed_logins(db):
    def fail(times, ip, age=timedelta(), status=401):
        db.add_all(
            AuditEvent(
                action="login",
                method="POST",
                path="/auth/token",
                status_code=status,
                ip_address=ip,
                created_at=utcnow() - age,
            )
            for _ in range(times)
        )

    fail(300, "198.51.100.9", timedelta(days=2))
    fail(19, "198.51.100.1")
    assert "failed_logins" not in kinds(db, is_admin=True)
    fail(30, "198.51.100.2")
    found = kinds(db, is_admin=True)["failed_logins"]
    assert (found["severity"], found["count"]) == ("medium", 49)
    assert found["items"] == ["198.51.100.2", "198.51.100.1"]
    # Those that came too fast to be checked count, too. Good ones do not.
    fail(60, "198.51.100.2", status=429)
    fail(500, "198.51.100.3", status=200)
    found = kinds(db, is_admin=True)["failed_logins"]
    assert (found["severity"], found["count"], found["item_count"]) == ("high", 109, 2)


def test_failed_logins_from_many_addresses(db):
    db.add_all(
        AuditEvent(action="login", method="POST", path="/auth/token", status_code=401, ip_address=f"198.51.100.{n}")
        for n in range(40)
        for _ in range(2)
    )
    found = kinds(db, is_admin=True)["failed_logins"]
    assert (found["count"], found["item_count"], len(found["items"])) == (80, 40, MAX_ITEMS)


def test_the_worst_comes_first(db, certificate):
    make_listener(db, make_backend(db), name="plain")
    tls_listener(db, certificate(days=-1))
    severities = [risk["severity"] for risk in get_security_risks(db)["risks"]]
    assert severities == sorted(severities, key=("critical", "high", "medium", "low").index)
    assert severities[0] == "critical"
