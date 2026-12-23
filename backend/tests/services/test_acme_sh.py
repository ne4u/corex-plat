"""acme.sh / certbot command construction, renewal, and certificate storage."""

import os
import stat
import subprocess
from datetime import UTC, datetime, timedelta

import pytest
from app.models.models import Certificate
from app.services import acme_cas, certificates, tasks
from app.services.dns_providers import dns_credential_values, validate_dns_credentials
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

LE_URL = "https://acme-v02.api.letsencrypt.org/directory"
_PEM_CACHE: dict[tuple[str, tuple[str, ...], str], tuple[str, str]] = {}


def _make_pem_pair(
    keylength: str = "ec-384",
    domains: tuple[str, ...] = ("example.com",),
    tag: str = "default",
) -> tuple[str, str]:
    """Return ``(fullchain_pem, privkey_pem)`` cached by ``(keylength, domains, tag)``."""
    cache_key = (keylength, tuple(domains), tag)
    if cache_key in _PEM_CACHE:
        return _PEM_CACHE[cache_key]

    if keylength.startswith("ec-"):
        curves = {"ec-256": ec.SECP256R1(), "ec-384": ec.SECP384R1(), "ec-521": ec.SECP521R1()}
        priv = ec.generate_private_key(curves[keylength])
    else:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=int(keylength))

    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0])])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(d) for d in domains]), critical=False)
        .sign(priv, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    _PEM_CACHE[cache_key] = (cert_pem, key_pem)
    return cert_pem, key_pem


class FakeAcme:
    """Stands in for acme.sh: records commands and writes valid PEM files on --install-cert."""

    def __init__(self, issue_rc=0, stdout="", stderr=""):
        self.calls = []
        self.issue_rc = issue_rc
        self.stdout = stdout
        self.stderr = stderr
        self.last_keylength = "ec-384"
        self.last_domains: tuple[str, ...] = ("example.com",)
        self.install_override: tuple[str, str] | None = None

    def __call__(self, cmd, extra_env=None):
        self.calls.append((cmd, extra_env or {}))
        if "--issue" in cmd:
            if "--keylength" in cmd:
                self.last_keylength = cmd[cmd.index("--keylength") + 1]
            ds = [cmd[i + 1] for i, tok in enumerate(cmd[:-1]) if tok == "-d"]
            if ds:
                self.last_domains = tuple(ds)
            return subprocess.CompletedProcess(cmd, self.issue_rc, self.stdout, self.stderr)
        if "--install-cert" in cmd:
            cert_pem, key_pem = self.install_override or _make_pem_pair(self.last_keylength, self.last_domains)
            with open(cmd[cmd.index("--fullchain-file") + 1], "w") as f:
                f.write(cert_pem)
            with open(cmd[cmd.index("--cert-file") + 1], "w") as f:
                f.write(cert_pem)
            with open(cmd[cmd.index("--ca-file") + 1], "w") as f:
                f.write(cert_pem)
            with open(cmd[cmd.index("--key-file") + 1], "w") as f:
                f.write(key_pem)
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


def test_issue_requests_extra_domains(db, fake_acme):
    cert = _cert(db, extra_domains="www.example.com")
    assert certificates.generate_certificate(cert, db)["status"] == "ok"
    cmd = fake_acme.cmd("--issue")
    assert [cmd[i + 1] for i, tok in enumerate(cmd[:-1]) if tok == "-d"] == ["example.com", "www.example.com"]
    assert "www.example.com" in (cert.sans or "")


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
        cert_pem, key_pem = _make_pem_pair("ec-384", ("example.com",))
        with open(os.path.join(live, "fullchain.pem"), "w") as f:
            f.write(cert_pem)
        with open(os.path.join(live, "chain.pem"), "w") as f:
            f.write(cert_pem)
        with open(os.path.join(live, "privkey.pem"), "w") as f:
            f.write(key_pem)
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
    monkeypatch.setattr(tasks.angie, "reload_angie", lambda **kw: reloads.append(1) or {"status": "ok", "message": "ok"})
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


# --- PR review regressions ----------------------------------------------------


def test_failed_force_reissue_retry_forces_and_preserves_live_cert(db, acme_dirs, monkeypatch):
    """After a failed --force key-size change mutates <domain>.conf and <domain>.key,
    a retry must still pass --force and never overwrite live cert_dir with a mismatched pair.
    """
    fake = FakeAcme()
    monkeypatch.setattr(certificates, "_run_acme_client", fake)

    cert = _cert(db, key_type="rsa-2048")
    assert certificates.generate_certificate(cert, db)["status"] == "ok"
    with open(cert.cert_path) as f:
        initial_bundle = f.read()

    # Simulate acme.sh --issue --force mutating conf + private key before HTTP-01 fails.
    cert.key_type = "rsa-3072"
    domain_dir = _write_domain_conf(
        cert,
        Le_Domain="example.com",
        Le_Alt="no",
        Le_API=LE_URL,
        Le_Keylength="2048",
        Le_Webroot=certificates.settings.ACME_WEBROOT_PATH,
    )
    old_cert_pem, _ = _make_pem_pair("2048", ("example.com",))
    _, new_key_pem = _make_pem_pair("3072", ("example.com",))

    def _failing_force_issue(cmd, extra_env=None):
        fake.calls.append((cmd, extra_env or {}))
        assert "--force" in cmd
        _write_domain_conf(
            cert,
            Le_Domain="example.com",
            Le_Alt="no",
            Le_API=LE_URL,
            Le_Keylength="3072",
            Le_Webroot=certificates.settings.ACME_WEBROOT_PATH,
        )
        with open(os.path.join(domain_dir, "fullchain.cer"), "w") as f:
            f.write(old_cert_pem)
        with open(os.path.join(domain_dir, "example.com.key"), "w") as f:
            f.write(new_key_pem)
        return subprocess.CompletedProcess(cmd, 1, "", "example.com: Verify error: 403")

    monkeypatch.setattr(certificates, "_run_acme_client", _failing_force_issue)
    failed = certificates.generate_certificate(cert, db)
    assert failed["status"] == "error"
    with open(cert.cert_path) as f:
        assert f.read() == initial_bundle

    # Retry after fixing validation: <domain>.conf already says Le_Keylength='3072',
    # yet --force must STILL be passed so acme.sh does not exit 2 (RENEW_SKIP).
    fake.calls.clear()
    monkeypatch.setattr(certificates, "_run_acme_client", fake)
    retried = certificates.generate_certificate(cert, db)
    assert retried["status"] == "ok", retried
    assert "--force" in fake.cmd("--issue")
    assert (
        certificates._validate_cert_and_key_files(
            os.path.join(os.path.dirname(cert.cert_path), "fullchain.pem"),
            cert.key_path,
            expected_keylength="3072",
            expected_domains=["example.com"],
        )
        is None
    )


def test_install_rejects_mismatched_key_without_clobbering_live_cert(db, fake_acme):
    cert = _cert(db, key_type="rsa-2048")
    assert certificates.generate_certificate(cert, db)["status"] == "ok"
    with open(cert.cert_path) as f:
        live_bundle = f.read()
    with open(cert.key_path) as f:
        live_key = f.read()

    # Even if acme.sh exits 2 (RENEW_SKIP) and --install-cert emits a mismatched pair,
    # staging verification must abort before touching live cert_dir files.
    old_cert_pem, _ = _make_pem_pair("2048", ("example.com",))
    _, mismatched_key_pem = _make_pem_pair("3072", ("example.com",))
    fake_acme.issue_rc = 2
    fake_acme.install_override = (old_cert_pem, mismatched_key_pem)
    cert.key_type = "rsa-3072"

    res = certificates.generate_certificate(cert, db)
    assert res["status"] == "error"
    assert "do not match" in res["message"]
    with open(cert.cert_path) as f:
        assert f.read() == live_bundle
    with open(cert.key_path) as f:
        assert f.read() == live_key


def test_storage_conflict_and_delete_respect_live_paths_after_domain_edit(db, acme_dirs):
    old_dir = os.path.join(certificates.settings.CERT_DIR, "old.example.com")
    cert_a = _cert(
        db,
        name="cert-a",
        domain="new.example.com",
        cert_path=os.path.join(old_dir, "haproxy.pem"),
        key_path=os.path.join(old_dir, "privkey.pem"),
        chain_path=os.path.join(old_dir, "chain.pem"),
    )
    candidate_b = Certificate(name="cert-b", domain="old.example.com", provider="letsencrypt", acme_challenge="http")
    assert "cert-a" in (certificates.certificate_storage_conflict(candidate_b, db) or "")

    # If a second legacy record also references old_dir via cert_path and was edited to third.example.com,
    # deleting it must only clean third.example.com and leave old.example.com intact for cert_a.
    legacy_b = _cert(
        db,
        name="cert-b",
        domain="third.example.com",
        cert_path=os.path.join(old_dir, "haproxy.pem"),
        key_path=os.path.join(old_dir, "privkey.pem"),
        chain_path=os.path.join(old_dir, "chain.pem"),
    )
    assert certificates.certificate_storage_names(legacy_b, db) == ["third.example.com"]
    assert certificates.certificate_storage_names(cert_a, db) == ["new.example.com"]


def _baseline_applied_configs(db, acme_dirs, monkeypatch):
    from app.services import angie
    from app.services import config as config_svc
    from app.services.resp_transform import generate_resp_transform_file_contents
    from app.services.security_lists import write_security_list_files

    angie_conf = acme_dirs / "angie" / "angie.conf"
    policy_json = acme_dirs / "angie" / "policy-agent.json"
    lists_dir = acme_dirs / "lists"
    rt_dir = acme_dirs / "resp-transform"
    for d in (angie_conf.parent, lists_dir, rt_dir):
        d.mkdir(parents=True, exist_ok=True)
    for target_settings in (config_svc.get_settings(), angie.settings):
        monkeypatch.setattr(target_settings, "ANGIE_CONFIG_PATH", str(angie_conf))
        monkeypatch.setattr(target_settings, "POLICY_AGENT_CONFIG_PATH", str(policy_json))
        monkeypatch.setattr(target_settings, "SECURITY_LISTS_DIR", str(lists_dir))
        monkeypatch.setattr(target_settings, "RESP_TRANSFORM_DIR", str(rt_dir))
        monkeypatch.setattr(target_settings, "MCP_GATEWAY_ENABLED", False)

    applied_angie = angie.generate_config(db)
    angie_conf.write_text(applied_angie)
    (acme_dirs / "angie" / "angie.conf.applied").write_text(applied_angie)
    bundle = config_svc.generate_bundle(db)
    policy_json.write_text(bundle)
    (acme_dirs / "angie" / "policy-agent.json.applied").write_text(bundle)
    write_security_list_files(db)
    for fname, content in generate_resp_transform_file_contents(db).items():
        (rt_dir / fname).write_text(content)
        (rt_dir / f"{fname}.applied").write_text(content)
    return applied_angie


def test_renew_auto_applies_when_only_cert_path_changed(db, acme_dirs, monkeypatch):
    from app.models.models import Backend, Listener, Server
    from app.services import angie
    from app.services import config as config_svc

    fake = FakeAcme()
    monkeypatch.setattr(certificates, "_run_acme_client", fake)

    cert = _cert(db, name="site", domain="old.example.com", auto_renew=True)
    assert certificates.generate_certificate(cert, db)["status"] == "ok"
    cert.not_before = datetime.now() - timedelta(days=85)
    cert.not_after = datetime.now() + timedelta(days=5)

    be = Backend(name="web", mode="http")
    db.add(be)
    db.flush()
    db.add(Server(backend_id=be.id, name="s1", address="127.0.0.1", port=8080))
    listener = Listener(
        name="https",
        bind_address="0.0.0.0",
        bind_port=443,
        mode="http",
        ssl_enabled=True,
        certificate_id=cert.id,
        default_backend_id=be.id,
    )
    db.add(listener)
    db.commit()

    applied_angie = _baseline_applied_configs(db, acme_dirs, monkeypatch)
    assert "old.example.com/" in applied_angie
    assert config_svc._config_status_data(db)[0] is False

    # User edits domain to new.example.com without reissuing yet; renewal runs.
    cert.domain = "new.example.com"
    db.commit()

    writes = []
    reloads = []

    def _fake_write(session, created_by=None, comment=None, **_):
        writes.append((created_by, comment))
        new_cfg = angie.generate_config(session)
        (acme_dirs / "angie" / "angie.conf.applied").write_text(new_cfg)

    monkeypatch.setattr(tasks.angie, "write_config", _fake_write)
    monkeypatch.setattr(tasks.angie, "reload_angie", lambda **kw: reloads.append(1) or {"status": "ok", "message": "ok"})

    res = tasks._renew_and_reload(db)
    assert res["status"] == "ok", res
    assert len(writes) == 1
    assert reloads == [1]
    assert "new.example.com/" in (acme_dirs / "angie" / "angie.conf.applied").read_text()


def test_renew_does_not_auto_apply_when_unrelated_config_changes_staged(db, acme_dirs, monkeypatch):
    from app.models.models import Backend, Listener, Server

    fake = FakeAcme()
    monkeypatch.setattr(certificates, "_run_acme_client", fake)

    cert = _cert(db, name="site", domain="old.example.com", auto_renew=True)
    assert certificates.generate_certificate(cert, db)["status"] == "ok"
    cert.not_before = datetime.now() - timedelta(days=85)
    cert.not_after = datetime.now() + timedelta(days=5)

    be = Backend(name="web", mode="http")
    db.add(be)
    db.flush()
    srv = Server(backend_id=be.id, name="s1", address="127.0.0.1", port=8080)
    db.add(srv)
    listener = Listener(
        name="https",
        bind_address="0.0.0.0",
        bind_port=443,
        mode="http",
        ssl_enabled=True,
        certificate_id=cert.id,
        default_backend_id=be.id,
    )
    db.add(listener)
    db.commit()

    _baseline_applied_configs(db, acme_dirs, monkeypatch)

    # Stage BOTH a certificate domain change AND an unrelated backend port edit.
    cert.domain = "new.example.com"
    srv.port = 9090
    db.commit()

    monkeypatch.setattr(
        tasks.angie, "write_config", lambda *a, **k: pytest.fail("must not auto-apply unrelated staged edits")
    )
    monkeypatch.setattr(tasks.angie, "reload_angie", lambda: {"status": "ok", "message": "ok"})

    res = tasks._renew_and_reload(db)
    assert res["status"] == "error"
    assert res["pending_apply"] == ["site"]
    assert "apply configuration" in res["message"]


def test_issue_task_marks_unapplied_when_domain_path_changed(db, fake_acme, acme_dirs, monkeypatch):
    from app.models.models import Task
    from app.services import config as config_svc

    angie_conf = acme_dirs / "angie" / "angie.conf"
    monkeypatch.setattr(config_svc.get_settings(), "ANGIE_CONFIG_PATH", str(angie_conf))

    cert = _cert(db, name="site", domain="old.example.com")
    assert certificates.generate_certificate(cert, db)["status"] == "ok"

    cert.domain = "new.example.com"
    db.commit()

    monkeypatch.setattr(tasks.angie, "reload_angie", lambda: pytest.fail("reload alone would not activate new path"))
    task = Task(task_type="issue_certificate", payload={"cert_id": cert.id}, status="pending")
    db.add(task)
    db.commit()
    tasks._run_task(task, db)
    db.refresh(task)
    assert task.status == "success"
    assert "apply configuration" in task.result["message"]


def test_dns_providers_schema_and_legacy_credentials():
    from app.schemas.certificates import DnsProvider
    from app.services.dns_providers import list_dns_providers

    for entry in list_dns_providers():
        DnsProvider(**entry)

    # Azure: current AZUREDNS_APPID and legacy AZUREDNS_CLIENTID both validate and map to AZUREDNS_APPID.
    azure_base = {
        "AZUREDNS_SUBSCRIPTIONID": "sub",
        "AZUREDNS_TENANTID": "tenant",
        "AZUREDNS_CLIENTSECRET": "secret",
    }
    assert validate_dns_credentials("azure", {**azure_base, "AZUREDNS_APPID": "app"}, "acme.sh") is None
    assert validate_dns_credentials("azure", {**azure_base, "AZUREDNS_CLIENTID": "app"}, "acme.sh") is None
    assert (
        dns_credential_values("azure", {**azure_base, "AZUREDNS_CLIENTID": "app"}, "acme.sh")["AZUREDNS_APPID"] == "app"
    )

    # Route 53: temporary STS credentials with AWS_SESSION_TOKEN / aws_session_token are accepted.
    r53 = {
        "AWS_ACCESS_KEY_ID": "AKIA",
        "AWS_SECRET_ACCESS_KEY": "sec",
        "AWS_SESSION_TOKEN": "sts-tok",
    }
    assert validate_dns_credentials("route53", r53, "acme.sh") is None
    assert dns_credential_values("route53", r53, "acme.sh") == r53
    r53_cb = {
        "aws_access_key_id": "AKIA",
        "aws_secret_access_key": "sec",
        "aws_session_token": "sts-tok",
    }
    assert validate_dns_credentials("route53", r53_cb, "certbot") is None
    assert dns_credential_values("route53", r53_cb, "certbot") == r53_cb

    # Cloudflare: global key + email and optional CF_Account_ID / CF_Zone_ID work alongside token auth.
    assert validate_dns_credentials("cloudflare", {"CF_Key": "k", "CF_Email": "ops@corp.test"}, "acme.sh") is None
    assert (
        validate_dns_credentials(
            "cloudflare", {"CF_Token": "t", "CF_Account_ID": "acc", "CF_Zone_ID": "zone"}, "acme.sh"
        )
        is None
    )

    # Legacy provider key aliases map to actual acme.sh dnsapi env vars.
    assert dns_credential_values("linode", {"LINODE_API_KEY": "k"}, "acme.sh") == {"LINODE_V4_API_KEY": "k"}
    assert dns_credential_values("ns1", {"NS1_API_KEY": "k"}, "acme.sh") == {"NS1_Key": "k"}
    assert dns_credential_values("hetzner", {"HETZNER_API_TOKEN": "k"}, "acme.sh") == {"HETZNER_TOKEN": "k"}
    assert dns_credential_values("namecom", {"NAMECOM_USERNAME": "u", "NAMECOM_API_TOKEN": "t"}, "acme.sh") == {
        "Namecom_Username": "u",
        "Namecom_Token": "t",
    }


def test_zerossl_allows_registered_account_without_email_or_eab(db, fake_acme, acme_dirs):
    ca_dir = os.path.join(certificates.settings.ACME_SH_HOME, "ca", "acme.zerossl.com", "v2", "DV90")
    os.makedirs(ca_dir, exist_ok=True)
    with open(os.path.join(ca_dir, "account.key"), "w") as f:
        f.write("REGISTERED-KEY\n")
    with open(os.path.join(ca_dir, "ca.conf"), "w") as f:
        f.write("ACCOUNT_URL='https://acme.zerossl.com/v2/DV90/account/abc'\nCA_KEY_HASH='hash123'\n")

    cert = _cert(db, email=None, acme_ca="zerossl")
    res = certificates.generate_certificate(cert, db)
    assert res["status"] == "ok", res


def test_zerossl_allows_certbot_registered_account(db, acme_dirs, monkeypatch):
    monkeypatch.setattr(certificates.settings, "ACME_SH_ENABLED", False)
    acc_dir = os.path.join(
        certificates._certbot_config_dir(), "accounts", "acme.zerossl.com", "v2", "DV90", "directory", "acct1"
    )
    os.makedirs(acc_dir, exist_ok=True)
    with open(os.path.join(acc_dir, "regr.json"), "w") as f:
        f.write("{}")
    with open(os.path.join(acc_dir, "private_key.json"), "w") as f:
        f.write('{"kty":"RSA"}')

    cert = _cert(db, email=None, acme_ca="zerossl")
    assert certificates.validate_acme_settings(cert, for_issue=True) is None


@pytest.mark.parametrize(
    ("alias", "expected_id"),
    [
        ("LetsEncrypt.org", "letsencrypt"),
        ("LetsEncrypt.org_test", "letsencrypt_test"),
        ("ZeroSSL.com", "zerossl"),
        ("BuyPass.com", "buypass"),
        ("BuyPass.com_test", "buypass_test"),
        ("Google.com", "google"),
        ("Google.com_test", "google_test"),
        ("SSL.com", "sslcom"),
        ("Actalis.com", "actalis"),
    ],
)
def test_legacy_acme_sh_ca_names_aliases_validate_and_resolve(alias, expected_id, monkeypatch):
    assert acme_cas.validate_ca_value(alias) is None
    assert acme_cas.resolve_ca_server(alias, "acme.sh") == acme_cas.ACME_CA_MAP[expected_id]["url"]
    monkeypatch.setattr(acme_cas.settings, "ACME_EAB", {expected_id: {"kid": "k1", "hmac_key": "h1"}})
    assert acme_cas.eab_for_ca(alias) == ("k1", "h1")


def test_ci_workflow_runs_rust_audit_unconditionally():
    from pathlib import Path

    import yaml

    repo_root = Path(__file__).resolve().parents[3]
    wf = yaml.safe_load((repo_root / ".github" / "workflows" / "ci.yml").read_text())
    jobs = wf["jobs"]
    assert "rust-audit" in jobs
    audit_job = jobs["rust-audit"]
    assert "if" not in audit_job
    assert any("cargo audit --file Cargo.lock" in (step.get("run") or "") for step in audit_job["steps"])
    assert "rust-audit" in jobs["ci-complete"]["needs"]
