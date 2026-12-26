"""add_dns_accounts

Revision ID: d1n2s3a4c5c6
Revises: s1l2o3w4s5t6
Create Date: 2026-12-26 00:00:00.000000

Reusable encrypted DNS provider accounts. Existing per-certificate DNS
credentials are grouped by provider + fingerprint and linked to one account.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision: str = "d1n2s3a4c5c6"
down_revision: str | Sequence[str] | None = "s1l2o3w4s5t6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_CERTBOT_TO_CANONICAL: dict[str, dict[str, str]] = {
    "cloudflare": {
        "dns_cloudflare_api_token": "CF_Token",
        "dns_cloudflare_api_key": "CF_Key",
        "dns_cloudflare_email": "CF_Email",
    },
    "route53": {
        "aws_access_key_id": "AWS_ACCESS_KEY_ID",
        "aws_secret_access_key": "AWS_SECRET_ACCESS_KEY",
        "aws_session_token": "AWS_SESSION_TOKEN",
    },
    "digitalocean": {"dns_digitalocean_token": "DO_API_KEY"},
    "google": {"dns_google_credentials": "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE"},
    "linode": {"dns_linode_token": "LINODE_V4_API_KEY"},
    "namecheap": {
        "dns_namecheap_api_key": "NAMECHEAP_API_KEY",
        "dns_namecheap_username": "NAMECHEAP_USERNAME",
    },
    "godaddy": {"dns_godaddy_key": "GD_Key", "dns_godaddy_secret": "GD_Secret"},
    "duckdns": {"dns_duckdns_token": "DuckDNS_Token"},
    "azure": {
        "dns_azure_client_id": "AZUREDNS_APPID",
        "dns_azure_client_secret": "AZUREDNS_CLIENTSECRET",
        "dns_azure_subscription_id": "AZUREDNS_SUBSCRIPTIONID",
        "dns_azure_tenant_id": "AZUREDNS_TENANTID",
        "dns_azure_resource_group": "AZUREDNS_RESOURCEGROUP",
    },
    "ovh": {
        "dns_ovh_application_key": "OVH_AK",
        "dns_ovh_application_secret": "OVH_AS",
        "dns_ovh_consumer_key": "OVH_CK",
        "dns_ovh_endpoint": "OVH_END_POINT",
    },
    "powerdns": {
        "dns_powerdns_api_url": "PDNS_Url",
        "dns_powerdns_api_key": "PDNS_Token",
    },
    "aliyun": {"dns_aliyun_access_key": "Ali_Key", "dns_aliyun_access_key_secret": "Ali_Secret"},
    "dnsimple": {"dns_dnsimple_token": "DNSimple_OAUTH_TOKEN"},
    "ns1": {"dns_nsone_api_key": "NS1_Key"},
    "vultr": {"dns_vultr_api_key": "VULTR_API_KEY"},
    "yandex": {"dns_yandex_token": "YANDEX_PDD_TOKEN"},
    "namecom": {"dns_namecom_token": "Namecom_Token", "dns_namecom_username": "Namecom_Username"},
    "gandi": {"dns_gandi_api_key": "GANDI_LIVEDNS_KEY"},
    "hetzner": {"dns_hetzner_api_token": "HETZNER_TOKEN"},
    "cloudns": {
        "dns_cloudns_auth_id": "CLOUDNS_AUTH_ID",
        "dns_cloudns_sub_auth_id": "CLOUDNS_SUB_AUTH_ID",
        "dns_cloudns_auth_password": "CLOUDNS_AUTH_PASSWORD",
    },
}


def _canonicalize(provider: str, credentials: dict) -> dict[str, str]:
    mapping = _CERTBOT_TO_CANONICAL.get(provider, {})
    out: dict[str, str] = {}
    for key, value in (credentials or {}).items():
        if value is None or str(value) == "":
            continue
        out[mapping.get(key, key)] = str(value)
    return out


def _fingerprint(provider: str, credentials: dict) -> str:
    payload = json.dumps(
        {"provider": provider, "credentials": _canonicalize(provider, credentials)},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _parse_credentials(raw) -> dict:
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return data if isinstance(data, dict) else {}
    return {}


def upgrade() -> None:
    op.create_table(
        "dns_accounts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("provider", sa.String(), nullable=False),
        sa.Column("credentials_enc", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )
    op.create_index(op.f("ix_dns_accounts_id"), "dns_accounts", ["id"], unique=False)
    op.create_index(op.f("ix_dns_accounts_name"), "dns_accounts", ["name"], unique=True)

    with op.batch_alter_table("certificates") as batch:
        batch.add_column(sa.Column("dns_account_id", sa.Integer(), nullable=True))
        batch.create_index("ix_certificates_dns_account_id", ["dns_account_id"])
        batch.create_foreign_key(
            "fk_certificates_dns_account_id",
            "dns_accounts",
            ["dns_account_id"],
            ["id"],
            ondelete="RESTRICT",
        )

    bind = op.get_bind()
    rows = bind.execute(
        sa.text(
            "SELECT id, dns_provider, dns_credentials FROM certificates "
            "WHERE dns_provider IS NOT NULL AND dns_credentials IS NOT NULL"
        )
    ).fetchall()
    if not rows:
        return

    from app.services.dns_secrets import encrypt_credentials

    groups: dict[tuple[str, str], list[int]] = {}
    creds_by_group: dict[tuple[str, str], dict[str, str]] = {}
    for cert_id, provider, raw in rows:
        creds = _parse_credentials(raw)
        if not provider or not creds:
            continue
        key = (provider, _fingerprint(provider, creds))
        groups.setdefault(key, []).append(cert_id)
        creds_by_group[key] = _canonicalize(provider, creds)

    now = datetime.now(UTC).replace(tzinfo=None)
    used_names: set[str] = set()
    for (provider, fingerprint), cert_ids in groups.items():
        base = provider
        name = base
        n = 2
        while name in used_names:
            name = f"{base}-{n}"
            n += 1
        used_names.add(name)
        bind.execute(
            sa.text(
                "INSERT INTO dns_accounts (name, provider, credentials_enc, created_at, updated_at) "
                "VALUES (:name, :provider, :credentials_enc, :created_at, :updated_at)"
            ),
            {
                "name": name,
                "provider": provider,
                "credentials_enc": encrypt_credentials(creds_by_group[(provider, fingerprint)]),
                "created_at": now,
                "updated_at": now,
            },
        )
        account_id = bind.execute(
            sa.text("SELECT id FROM dns_accounts WHERE name = :name"), {"name": name}
        ).scalar()
        for cert_id in cert_ids:
            bind.execute(
                sa.text(
                    "UPDATE certificates SET dns_account_id = :account_id, dns_credentials = NULL WHERE id = :cert_id"
                ),
                {"account_id": account_id, "cert_id": cert_id},
            )


def downgrade() -> None:
    bind = op.get_bind()
    from app.services.dns_secrets import decrypt_credentials

    accounts = bind.execute(sa.text("SELECT id, credentials_enc FROM dns_accounts")).fetchall()
    for account_id, stored in accounts:
        try:
            creds = decrypt_credentials(stored)
        except ValueError:
            continue
        if not creds:
            continue
        bind.execute(
            sa.text(
                "UPDATE certificates SET dns_credentials = :creds "
                "WHERE dns_account_id = :account_id AND dns_credentials IS NULL"
            ).bindparams(sa.bindparam("creds", type_=sa.JSON())),
            {"creds": creds, "account_id": account_id},
        )

    with op.batch_alter_table("certificates") as batch:
        batch.drop_constraint("fk_certificates_dns_account_id", type_="foreignkey")
        batch.drop_index("ix_certificates_dns_account_id")
        batch.drop_column("dns_account_id")
    op.drop_index(op.f("ix_dns_accounts_name"), table_name="dns_accounts")
    op.drop_index(op.f("ix_dns_accounts_id"), table_name="dns_accounts")
    op.drop_table("dns_accounts")
