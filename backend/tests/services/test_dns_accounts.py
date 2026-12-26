"""DNS account encryption, fingerprint grouping, and issuance credential resolution."""

from app.models.models import Certificate, DnsAccount
from app.services.dns_accounts import (
    bind_certificate_dns,
    credential_fingerprint,
    resolve_certificate_dns,
    set_account_credentials,
)
from app.services.dns_secrets import decrypt_credentials, encrypt_credentials


def test_encrypt_roundtrip():
    stored = encrypt_credentials({"CF_Token": "abc"})
    assert stored.startswith("enc:")
    assert decrypt_credentials(stored) == {"CF_Token": "abc"}


def test_identical_credentials_share_fingerprint():
    a = credential_fingerprint("cloudflare", {"CF_Token": "tok"})
    b = credential_fingerprint("cloudflare", {"dns_cloudflare_api_token": "tok"})
    assert a == b


def test_bind_inline_credentials_creates_one_account(db):
    cert = Certificate(name="a", domain="a.example.com", provider="letsencrypt", acme_challenge="dns")
    db.add(cert)
    db.flush()
    assert bind_certificate_dns(cert, db, dns_provider="cloudflare", dns_credentials={"CF_Token": "tok"}) is None
    other = Certificate(name="b", domain="b.example.com", provider="letsencrypt", acme_challenge="dns")
    db.add(other)
    db.flush()
    assert bind_certificate_dns(other, db, dns_provider="cloudflare", dns_credentials={"CF_Token": "tok"}) is None
    assert cert.dns_account_id == other.dns_account_id
    assert db.query(DnsAccount).count() == 1
    assert cert.dns_credentials is None


def test_issue_prefers_linked_account_over_legacy_json(db):
    account = DnsAccount(name="cf", provider="cloudflare")
    set_account_credentials(account, {"CF_Token": "from-account"})
    db.add(account)
    db.flush()
    cert = Certificate(
        name="c",
        domain="c.example.com",
        provider="letsencrypt",
        acme_challenge="dns",
        dns_provider="cloudflare",
        dns_credentials={"CF_Token": "legacy"},
        dns_account_id=account.id,
    )
    db.add(cert)
    db.commit()
    provider, creds = resolve_certificate_dns(cert, db)
    assert provider == "cloudflare"
    assert creds["CF_Token"] == "from-account"


def test_legacy_cert_credentials_still_resolve(db):
    cert = Certificate(
        name="legacy",
        domain="legacy.example.com",
        provider="letsencrypt",
        dns_provider="cloudflare",
        dns_credentials={"CF_Token": "legacy"},
    )
    provider, creds = resolve_certificate_dns(cert, db)
    assert provider == "cloudflare"
    assert creds["CF_Token"] == "legacy"
