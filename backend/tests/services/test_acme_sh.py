"""acme.sh / certbot command construction, renewal, and certificate storage."""

import os
import stat
import subprocess
from datetime import datetime, timedelta

import pytest
from app.models.models import Certificate
from app.services import acme_cas, certificates, tasks
from app.services.dns_providers import dns_credential_values, validate_dns_credentials

LE_URL = "https://acme-v02.api.letsencrypt.org/directory"


class FakeAcme:
    """Stands in for acme.sh: records commands and writes the files --install-cert would."""

    def __init__(self, issue_rc=0, stdout="", stderr=""):
        self.calls = []
        self.issue_rc = issue_rc
        self.stdout = stdout
        self.stderr = stderr

    def __call__(self, cmd, extra_env=None):
        self.calls.append((cmd, extra_env or {}))
        if "--install-cert" in cmd:
            for flag in ("--key-file", "--fullchain-file"):
                with open(cmd[cmd.index(flag) + 1], "w") as f:
                    f.write("PEM\n")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, self.issue_rc, self.stdout, self.stderr)

    def cmd(self, action):
        return next(c for c, _ in self.calls if action in c)

    def env(self, action):
        return next(e for c, e in self.calls if action in c)


@pytest.fixture
def acme_dirs(tmp_path, monkeypatch):
    s = certificates.settings
    monkeypatch.setattr(s, "ACME_SH_HOME", str(tmp_path / "certs" / ".acme.sh"))
    monkeypatch.setattr(s, "CERT_DIR", str(tmp_path / "certs"))
    monkeypatch.setattr(s, "ACME_WEBROOT_PATH", str(tmp_path / "webroot"))
    monkeypatch.setattr(s, "ACME_SH_CA", "letsencrypt")
    monkeypatch.setattr(s, "ACME_ACCOUNT_EMAIL", "")
    monkeypatch.setattr(s, "ACME_EAB", {})
    monkeypatch.setattr(s, "ACME_SH_ENABLED", True)
    monkeypatch.setattr(s, "ACME_SH_DNS_SLEEP", 0)
    return tmp_path


@pytest.fixture
def fake_acme(monkeypatch, acme_dirs):
    fake = FakeAcme()
    monkeypatch.setattr(certificates, "_run_acme_client", fake)
    return fake


def _cert(db, **kw):
    fields = {
        "name": kw.get("domain", "example.com"),
        "domain": "example.com",
        "provider": "letsencrypt",
        "acme_challenge": "http",
        "key_type": "ecdsa-p384",
        "email": "ops@corp.test",
    }
    fields.update(kw)
    cert = Certificate(**fields)
    db.add(cert)
    db.flush()
    return cert


def _write_domain_conf(cert, **values):
    ecc = certificates._acme_sh_is_ecc(cert)
    d = os.path.join(certificates.settings.ACME_SH_HOME, f"{cert.domain}_ecc" if ecc else cert.domain)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"{cert.domain}.conf"), "w") as f:
        for k, v in values.items():
            f.write(f"{k}='{v}'\n")
    return d


# --- ECC handling -----------------------------------------------------------


def test_ecc_install_passes_ecc_flag(db, fake_acme):
    cert = _cert(db, key_type="ecdsa-p384")
    res = certificates.generate_certificate(cert, db)
    assert res["status"] == "ok", res
    assert "--ecc" in fake_acme.cmd("--install-cert")
    assert fake_acme.cmd("--issue")[fake_acme.cmd("--issue").index("--keylength") + 1] == "ec-384"


def test_retired_p256_moves_to_p384_at_issue(db, fake_acme):
    cert = _cert(db, key_type="ecdsa-p256")
    _write_domain_conf(cert, Le_Keylength="ec-256")
    assert certificates.generate_certificate(cert, db)["status"] == "ok"
    cmd = fake_acme.cmd("--issue")
    assert cmd[cmd.index("--keylength") + 1] == "ec-384"
    assert "ec-256" not in cmd
    assert cert.key_type == "ecdsa-p384"


def test_rsa_install_has_no_ecc_flag(db, fake_acme):
    cert = _cert(db, key_type="rsa-2048")
    assert certificates.generate_certificate(cert, db)["status"] == "ok"
    assert "--ecc" not in fake_acme.cmd("--install-cert")


# --- Exit code 2 (RENEW_SKIP) ------------------------------------------------


def test_issue_skip_reinstalls_existing_cert(db, fake_acme):
    fake_acme.issue_rc = 2
    cert = _cert(db)
    res = certificates.generate_certificate(cert, db)
    assert res["status"] == "ok"
    assert "not yet due" in res["message"]
    assert os.path.exists(cert.cert_path)


def test_issue_failure_is_reported(db, fake_acme):
    fake_acme.issue_rc = 1
    fake_acme.stderr = "sh: INFO: out of range\nexample.com: Verify error: 403\n"
    cert = _cert(db)
    res = certificates.generate_certificate(cert, db)
    assert res["status"] == "error"
    assert "Verify error" in res["message"]
    assert not any("--install-cert" in c for c, _ in fake_acme.calls)


def test_failed_issue_keeps_previous_paths(db, fake_acme):
    fake_acme.issue_rc = 1
    cert = _cert(db, cert_path="/previous/haproxy.pem")
    certificates.generate_certificate(cert, db)
    assert cert.cert_path == "/previous/haproxy.pem"


# --- Forcing when settings changed -------------------------------------------


def test_issue_without_prior_state_is_not_forced(db, fake_acme):
    cert = _cert(db)
    certificates.generate_certificate(cert, db)
    assert "--force" not in fake_acme.cmd("--issue")


def test_issue_with_unchanged_settings_is_not_forced(db, fake_acme, acme_dirs):
    cert = _cert(db)
    _write_domain_conf(cert, Le_API=LE_URL, Le_Keylength="ec-384", Le_Webroot=certificates.settings.ACME_WEBROOT_PATH)
    certificates.generate_certificate(cert, db)
    assert "--force" not in fake_acme.cmd("--issue")


@pytest.mark.parametrize(
    "saved",
    [
        {"Le_API": "https://acme.zerossl.com/v2/DV90"},
        {"Le_Keylength": "ec-256"},
        {"Le_Webroot": "dns_cf"},
    ],
)
def test_issue_forces_when_ca_key_or_challenge_changed(db, fake_acme, saved):
    cert = _cert(db)
    _write_domain_conf(cert, **saved)
    certificates.generate_certificate(cert, db)
    assert "--force" in fake_acme.cmd("--issue")


# --- Renewal ----------------------------------------------------------------


def test_renew_reissues_with_current_settings(db, fake_acme):
    cert = _cert(db, acme_ca="google", not_after=datetime.now() + timedelta(days=5))
    res = certificates.renew_certificates(db)
    assert res["results"][0]["result"]["status"] == "ok"
    cmd = fake_acme.cmd("--issue")
    assert "--force" in cmd
    assert "--renew" not in cmd
    assert cmd[cmd.index("--server") + 1] == acme_cas.ACME_CA_MAP["google"]["url"]
    assert "renewed" in res["results"][0]["result"]["message"]


def test_renew_skips_unissued_and_not_due(db, fake_acme):
    _cert(db, domain="new.example.com", name="new")
    _cert(db, domain="fresh.example.com", name="fresh", not_after=datetime.now() + timedelta(days=80))
    res = certificates.renew_certificates(db)
    assert fake_acme.calls == []
    assert [r["cert"] for r in res["results"]] == ["new"]
    assert res["results"][0]["result"]["status"] == "skipped"


@pytest.mark.parametrize(
    ("lifetime_days", "remaining_days", "due"),
    [(90, 31, False), (90, 29, True), (45, 16, False), (45, 14, True), (6, 3, False), (6, 1, True)],
)
def test_renewal_window_scales_with_lifetime(db, fake_acme, lifetime_days, remaining_days, due):
    not_after = datetime.now() + timedelta(days=remaining_days)
    _cert(db, not_after=not_after, not_before=not_after - timedelta(days=lifetime_days))
    certificates.renew_certificates(db)
    assert bool(fake_acme.calls) is due


# --- CA server, email, EAB ---------------------------------------------------


@pytest.mark.parametrize("ca", ["buypass", "sslcom_ecc", "pebble", "google_test", "letsencrypt"])
def test_acme_sh_gets_directory_url_for_every_listed_ca(ca):
    assert acme_cas.resolve_ca_server(ca, "acme.sh") == acme_cas.ACME_CA_MAP[ca]["url"]


def test_acme_sh_aliases_and_custom_urls():
    assert acme_cas.resolve_ca_server("googletest", "acme.sh") == acme_cas.ACME_CA_MAP["google_test"]["url"]
    assert acme_cas.resolve_ca_server("https://ca.corp.test/dir", "acme.sh") == "https://ca.corp.test/dir"


@pytest.mark.parametrize("value", [None, "", "zerossl", "googletest", "https://ca.corp.test/directory"])
def test_validate_ca_value_accepts(value):
    assert acme_cas.validate_ca_value(value) is None


@pytest.mark.parametrize("value", ["nonsense", "http://ca.corp.test/dir", "file:///etc/passwd"])
def test_validate_ca_value_rejects(value):
    assert acme_cas.validate_ca_value(value)


def test_pebble_is_insecure(db, fake_acme):
    cert = _cert(db, acme_ca="pebble")
    certificates.generate_certificate(cert, db)
    assert "--insecure" in fake_acme.cmd("--issue")


def test_no_placeholder_account_email(db, fake_acme):
    cert = _cert(db, email=None)
    certificates.generate_certificate(cert, db)
    cmd = fake_acme.cmd("--issue")
    assert "--accountemail" not in cmd
    assert "admin@example.com" not in cmd


def test_default_account_email_setting(db, fake_acme, monkeypatch):
    monkeypatch.setattr(certificates.settings, "ACME_ACCOUNT_EMAIL", "pki@corp.test")
    cert = _cert(db, email=None)
    certificates.generate_certificate(cert, db)
    cmd = fake_acme.cmd("--issue")
    assert cmd[cmd.index("--accountemail") + 1] == "pki@corp.test"


def test_zerossl_requires_email(db, fake_acme):
    cert = _cert(db, email=None, acme_ca="zerossl")
    res = certificates.generate_certificate(cert, db)
    assert res["status"] == "error"
    assert "ZeroSSL" in res["message"]
    assert fake_acme.calls == []


def test_eab_passed_for_configured_ca(db, fake_acme, monkeypatch):
    monkeypatch.setattr(certificates.settings, "ACME_EAB", {"google": {"kid": "kid-1", "hmac_key": "hmac-1"}})
    cert = _cert(db, acme_ca="google")
    certificates.generate_certificate(cert, db)
    cmd = fake_acme.cmd("--issue")
    assert cmd[cmd.index("--eab-kid") + 1] == "kid-1"
    assert cmd[cmd.index("--eab-hmac-key") + 1] == "hmac-1"


def test_eab_not_passed_for_other_ca(db, fake_acme, monkeypatch):
    monkeypatch.setattr(certificates.settings, "ACME_EAB", {"google": {"kid": "kid-1", "hmac_key": "hmac-1"}})
    cert = _cert(db)
    certificates.generate_certificate(cert, db)
    assert "--eab-kid" not in fake_acme.cmd("--issue")


# --- Validation ---------------------------------------------------------------


def test_wildcard_requires_dns(db, fake_acme):
    cert = _cert(db, is_wildcard=True, acme_challenge="http")
    res = certificates.generate_certificate(cert, db)
    assert res["status"] == "error"
    assert "DNS-01" in res["message"]
    assert fake_acme.calls == []


@pytest.mark.parametrize("domain", ["-d", "--force", "exa mple.com", "localhost", "a..b.com"])
def test_invalid_domains_rejected(db, domain):
    cert = Certificate(name="x", domain=domain, provider="letsencrypt", acme_challenge="http")
    assert certificates.validate_acme_settings(cert)


def test_dns_requires_provider_at_issue(db, fake_acme):
    cert = _cert(db, acme_challenge="dns", dns_provider=None)
    assert certificates.validate_acme_settings(cert) is None
    assert "DNS provider" in certificates.validate_acme_settings(cert, for_issue=True)


def test_dns_issue_passes_only_declared_credentials(db, fake_acme):
    cert = _cert(db, acme_challenge="dns", dns_provider="cloudflare", dns_credentials={"CF_Token": "tok"})
    assert certificates.generate_certificate(cert, db)["status"] == "ok"
    assert fake_acme.env("--issue") == {"CF_Token": "tok"}
    cmd = fake_acme.cmd("--issue")
    assert cmd[cmd.index("--dns") + 1] == "dns_cf"


def test_unknown_credential_keys_rejected():
    err = validate_dns_credentials("cloudflare", {"CF_Token": "t", "PATH": "/tmp"}, "acme.sh")
    assert err and "PATH" in err


def _custom_provider_id(client_key):
    from app.services.dns_providers import list_dns_providers

    flag = "custom_code" if client_key == "acme_sh" else "custom_plugin"
    return next(p["id"] for p in list_dns_providers() if (p.get(client_key) or {}).get(flag))


@pytest.mark.parametrize("name", ["PATH", "LD_PRELOAD", "LE_WORKING_DIR", "https_proxy", "ACME_DIRECTORY", "bad-name"])
def test_custom_provider_rejects_reserved_or_invalid_names(name):
    provider = _custom_provider_id("acme_sh")
    err = validate_dns_credentials(provider, {"_provider_code": "dns_example", name: "x"}, "acme.sh")
    assert err


@pytest.mark.parametrize("code", ["../../tmp/x", "dns_cf; rm -rf /", "--force", "cf"])
def test_custom_provider_code_must_be_dns_api_name(code):
    provider = _custom_provider_id("acme_sh")
    assert validate_dns_credentials(provider, {"_provider_code": code, "MY_TOKEN": "x"}, "acme.sh")


def test_custom_provider_accepts_normal_names():
    provider = _custom_provider_id("acme_sh")
    creds = {"_provider_code": "dns_acmedns", "ACMEDNS_USERNAME": "u", "MY_TOKEN": "x"}
    assert validate_dns_credentials(provider, creds, "acme.sh") is None
    assert dns_credential_values(provider, creds, "acme.sh") == {"ACMEDNS_USERNAME": "u", "MY_TOKEN": "x"}


def test_credential_values_must_be_single_line():
    assert validate_dns_credentials("cloudflare", {"CF_Token": "a\nb"}, "acme.sh")


# --- Timeouts and locking ----------------------------------------------------


def test_timeout_is_reported(db, acme_dirs, monkeypatch):
    def _hang(cmd, extra_env=None):
        raise subprocess.TimeoutExpired(cmd, 5)

    monkeypatch.setattr(certificates, "_run_acme_client", _hang)
    cert = _cert(db)
    res = certificates.generate_certificate(cert, db)
    assert res["status"] == "error"
    assert "did not finish" in res["message"]


def test_client_lock_times_out_when_held(acme_dirs, monkeypatch):
    import fcntl

    monkeypatch.setattr(certificates, "_acme_timeout", lambda: 0)
    home = certificates.settings.ACME_SH_HOME
    os.makedirs(home, exist_ok=True)
    with open(os.path.join(home, ".corex.lock"), "a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(TimeoutError):
            with certificates._client_lock(home):
                pass


# --- Files on disk -----------------------------------------------------------


def test_bundle_and_key_are_private(db, fake_acme):
    cert = _cert(db)
    certificates.generate_certificate(cert, db)
    for path in (cert.cert_path, cert.key_path):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


@pytest.mark.parametrize("name", ["", ".acme.sh", ".certbot", "internal", "../x", "a/b"])
def test_safe_cert_name_rejects_platform_dirs(name):
    with pytest.raises(ValueError):
        certificates._safe_cert_name(name)


def test_delete_removes_acme_state(acme_dirs):
    home = certificates.settings.ACME_SH_HOME
    for d in ("example.com", "example.com_ecc", "other.com"):
        os.makedirs(os.path.join(home, d))
    os.makedirs(os.path.join(certificates.settings.CERT_DIR, "example.com"))
    certificates.delete_cert_files("example.com")
    assert sorted(os.listdir(home)) == ["other.com"]
    assert not os.path.exists(os.path.join(certificates.settings.CERT_DIR, "example.com"))


def test_storage_conflict_and_shared_names(db, acme_dirs):
    first = _cert(db, name="one", domain="example.com")
    dup = Certificate(name="two", domain="example.com", provider="letsencrypt", acme_challenge="http")
    assert "one" in certificates.certificate_storage_conflict(dup, db)
    assert certificates.certificate_storage_conflict(first, db) is None
    # A legacy duplicate must not take the survivor's files with it.
    db.add(dup)
    db.flush()
    assert certificates.certificate_storage_names(dup, db) == []


def test_storage_names_include_previous_domain_dir(db, acme_dirs):
    old_dir = os.path.join(certificates.settings.CERT_DIR, "old.example.com")
    cert = _cert(db, domain="new.example.com", cert_path=os.path.join(old_dir, "haproxy.pem"))
    assert certificates.certificate_storage_names(cert, db) == ["new.example.com", "old.example.com"]


# --- Certbot fallback ---------------------------------------------------------


def test_certbot_persistent_account_and_no_credential_leak(db, acme_dirs, monkeypatch):
    seen = {}

    def _certbot(cmd, extra_env=None):
        seen["cmd"] = cmd
        cred = cmd[cmd.index("--dns-cloudflare-credentials") + 1]
        seen["cred"] = cred
        assert stat.S_IMODE(os.stat(cred).st_mode) == 0o600
        live = os.path.join(cmd[cmd.index("--config-dir") + 1], "live", "example.com")
        os.makedirs(live, exist_ok=True)
        for name in ("fullchain.pem", "privkey.pem", "chain.pem"):
            with open(os.path.join(live, name), "w") as f:
                f.write("PEM\n")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(certificates.settings, "ACME_SH_ENABLED", False)
    monkeypatch.setattr(certificates, "_run_acme_client", _certbot)
    cert = _cert(
        db,
        email=None,
        acme_challenge="dns",
        dns_provider="cloudflare",
        dns_credentials={"dns_cloudflare_api_token": "tok"},
    )
    res = certificates.generate_certificate(cert, db)
    assert res["status"] == "ok", res
    cmd = seen["cmd"]
    assert cmd[cmd.index("--config-dir") + 1] == certificates._certbot_config_dir()
    assert cmd[cmd.index("--cert-name") + 1] == "example.com"
    assert "--register-unsafely-without-email" in cmd
    assert not os.path.exists(seen["cred"])
    assert stat.S_IMODE(os.stat(cert.key_path).st_mode) == 0o600


# --- Task plumbing ------------------------------------------------------------


def test_json_safe_drops_orm_objects():
    cert = Certificate(name="x")
    out = tasks._json_safe({"status": "ok", "cert": cert, "results": [{"cert": "x", "result": {"cert": cert}}]})
    assert out == {"status": "ok", "results": [{"cert": "x", "result": {}}]}


def test_renew_and_reload_reloads_when_renewed(db, monkeypatch):
    monkeypatch.setattr(
        tasks.certificates,
        "renew_certificates",
        lambda db: {
            "status": "ok",
            "results": [
                {"cert": "a", "result": {"status": "ok"}},
                {"cert": "b", "result": {"status": "skipped"}},
            ],
        },
    )
    reloads = []
    monkeypatch.setattr(tasks.angie, "reload_angie", lambda: reloads.append(1) or {"status": "ok", "message": "ok"})
    monkeypatch.setattr(tasks.angie, "write_config", lambda *a, **k: pytest.fail("must not regenerate config"))
    res = tasks._renew_and_reload(db)
    assert reloads == [1]
    assert res["status"] == "ok"
    assert res["renewed"] == ["a"]
    assert res["skipped"] == ["b"]


def test_renew_and_reload_skips_reload_when_nothing_renewed(db, monkeypatch):
    monkeypatch.setattr(
        tasks.certificates,
        "renew_certificates",
        lambda db: {"status": "ok", "results": [{"cert": "b", "result": {"status": "skipped"}}]},
    )
    monkeypatch.setattr(tasks.angie, "reload_angie", lambda: pytest.fail("no reload expected"))
    assert tasks._renew_and_reload(db)["status"] == "ok"


def test_manual_renew_task_stores_json_result(db, monkeypatch):
    from app.models.models import Task

    cert = Certificate(name="x")
    monkeypatch.setattr(
        tasks.certificates,
        "renew_certificates",
        lambda db: {"status": "ok", "results": [{"cert": "x", "result": {"status": "ok", "cert": cert}}]},
    )
    monkeypatch.setattr(tasks.angie, "reload_angie", lambda: {"status": "ok", "message": "ok"})
    task = Task(task_type="renew_certificates", payload={}, status="pending")
    db.add(task)
    db.commit()
    tasks._run_task(task, db)
    db.refresh(task)
    assert task.status == "success"
    assert task.result["renewed"] == ["x"]
