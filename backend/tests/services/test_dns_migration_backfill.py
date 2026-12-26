"""Alembic backfill groups identical per-cert DNS credentials into one account."""

import importlib.util
from pathlib import Path

from app.services.dns_accounts import credential_fingerprint


def _load_migration():
    path = Path(__file__).resolve().parents[2] / "app" / "db" / "versions" / "d1n2s3a4c5c6_add_dns_accounts.py"
    spec = importlib.util.spec_from_file_location("dns_accounts_migration", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_backfill_fingerprint_groups_certbot_and_acme_keys():
    mig = _load_migration()
    acme = mig._fingerprint("cloudflare", {"CF_Token": "same"})
    certbot = mig._fingerprint("cloudflare", {"dns_cloudflare_api_token": "same"})
    other = mig._fingerprint("cloudflare", {"CF_Token": "other"})
    assert acme == certbot
    assert acme != other
    assert acme == credential_fingerprint("cloudflare", {"CF_Token": "same"})


def test_backfill_canonicalizes_before_encrypt():
    mig = _load_migration()
    canonical = mig._canonicalize("route53", {"aws_access_key_id": "AKIA", "aws_secret_access_key": "secret"})
    assert canonical == {"AWS_ACCESS_KEY_ID": "AKIA", "AWS_SECRET_ACCESS_KEY": "secret"}
