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


def test_upgrade_nulls_plaintext_and_downgrade_restores_credentials(tmp_path):
    import json

    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import create_engine, text

    mig = _load_migration()
    engine = create_engine(f"sqlite:///{tmp_path}/dns.db")
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE certificates ("
                "id INTEGER PRIMARY KEY, dns_provider TEXT, dns_credentials JSON)"
            )
        )
        conn.execute(
            text("INSERT INTO certificates (id, dns_provider, dns_credentials) VALUES (1, 'cloudflare', :creds)"),
            {"creds": json.dumps({"CF_Token": "legacy-token"})},
        )

    def run(fn):
        with engine.begin() as conn:
            context = MigrationContext.configure(conn)
            with Operations.context(context):
                fn()

    run(mig.upgrade)
    with engine.begin() as conn:
        row = conn.execute(text("SELECT dns_account_id, dns_credentials FROM certificates WHERE id = 1")).one()
        assert row.dns_account_id is not None
        assert row.dns_credentials is None
        conn.execute(
            text(
                "INSERT INTO certificates (id, dns_provider, dns_credentials, dns_account_id) "
                "VALUES (2, 'cloudflare', NULL, :account_id)"
            ),
            {"account_id": row.dns_account_id},
        )

    run(mig.downgrade)
    with engine.connect() as conn:
        restored = {
            item.id: json.loads(item.dns_credentials) if isinstance(item.dns_credentials, str) else item.dns_credentials
            for item in conn.execute(text("SELECT id, dns_credentials FROM certificates ORDER BY id"))
        }
    assert restored[1]["CF_Token"] == "legacy-token"
    assert restored[2]["CF_Token"] == "legacy-token"
