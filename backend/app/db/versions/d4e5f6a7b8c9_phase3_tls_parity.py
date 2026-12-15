"""phase 3 upstream tls profiles and listener cipher ids

Revision ID: d4e5f6a7b8c9
Revises: cc33dd44ee55
Create Date: 2026-12-24 00:00:00.000000
"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "d4e5f6a7b8c9"
down_revision: str | Sequence[str] | None = "cc33dd44ee55"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _table_exists(table_name: str) -> bool:
    from sqlalchemy import inspect

    conn = op.get_bind()
    return table_name in inspect(conn).get_table_names()


def _column_exists(table_name: str, column_name: str) -> bool:
    from sqlalchemy import inspect

    conn = op.get_bind()
    return any(c["name"] == column_name for c in inspect(conn).get_columns(table_name))


def _has_fk(table_name: str, column_name: str, referred_table: str) -> bool:
    conn = op.get_bind()
    try:
        for fk in conn.dialect.get_foreign_keys(conn, table_name):
            if fk.get("referred_table") != referred_table:
                continue
            if column_name in (fk.get("constrained_columns") or []):
                return True
    except Exception:
        return False
    return False


def _json_value(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return {}
    return value or {}


def upgrade() -> None:
    if _table_exists("listeners") and not _column_exists("listeners", "cipher_suite_id"):
        with op.batch_alter_table("listeners", schema=None) as batch_op:
            batch_op.add_column(sa.Column("cipher_suite_id", sa.Integer(), nullable=True))

    if _table_exists("listeners") and not _has_fk("listeners", "cipher_suite_id", "cipher_suites"):
        with op.batch_alter_table("listeners", schema=None) as batch_op:
            batch_op.create_foreign_key(
                "fk_listeners_cipher_suite_id_cipher_suites",
                "cipher_suites",
                ["cipher_suite_id"],
                ["id"],
                ondelete="SET NULL",
            )

    backend_columns = {
        "upstream_tls_enabled": sa.Column("upstream_tls_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        "upstream_tls_verify": sa.Column("upstream_tls_verify", sa.String(), nullable=False, server_default="none"),
        "upstream_tls_ca_certificate_id": sa.Column("upstream_tls_ca_certificate_id", sa.Integer(), nullable=True),
        "upstream_tls_sni": sa.Column("upstream_tls_sni", sa.String(), nullable=True),
        "upstream_tls_client_certificate_id": sa.Column("upstream_tls_client_certificate_id", sa.Integer(), nullable=True),
        "upstream_tls_ciphers": sa.Column("upstream_tls_ciphers", sa.String(), nullable=True),
        "upstream_tls_alpn": sa.Column("upstream_tls_alpn", sa.String(), nullable=True),
    }
    if _table_exists("backends"):
        with op.batch_alter_table("backends", schema=None) as batch_op:
            for name, column in backend_columns.items():
                if not _column_exists("backends", name):
                    batch_op.add_column(column)

        with op.batch_alter_table("backends", schema=None) as batch_op:
            if not _has_fk("backends", "upstream_tls_ca_certificate_id", "certificates"):
                batch_op.create_foreign_key(
                    "fk_backends_upstream_tls_ca_certificate_id_certificates",
                    "certificates",
                    ["upstream_tls_ca_certificate_id"],
                    ["id"],
                    ondelete="SET NULL",
                )
            if not _has_fk("backends", "upstream_tls_client_certificate_id", "certificates"):
                batch_op.create_foreign_key(
                    "fk_backends_upstream_tls_client_certificate_id_certificates",
                    "certificates",
                    ["upstream_tls_client_certificate_id"],
                    ["id"],
                    ondelete="SET NULL",
                )

    conn = op.get_bind()

    # Immutable listener cipher references: exact legacy option-name match only.
    if _table_exists("listeners") and _table_exists("cipher_suites"):
        rows = conn.execute(sa.text("SELECT id, options, cipher_suite_id FROM listeners")).mappings().all()
        for row in rows:
            if row.get("cipher_suite_id"):
                continue
            options = _json_value(row.get("options"))
            suite_name = options.get("cipher_suite")
            if not suite_name:
                continue
            suite_id = conn.execute(
                sa.text("SELECT id FROM cipher_suites WHERE name = :name"), {"name": suite_name}
            ).scalar()
            if suite_id:
                conn.execute(
                    sa.text("UPDATE listeners SET cipher_suite_id = :sid WHERE id = :lid"),
                    {"sid": suite_id, "lid": row["id"]},
                )

    # Best-effort backend TLS profile backfill. Mixed legacy profiles collapse
    # to the first TLS-enabled server; required verification wins pool-wide.
    if _table_exists("backends") and _table_exists("servers"):
        from app.services.upstream_tls import collapse_legacy_server_tls

        backend_rows = conn.execute(sa.text("SELECT id, protocol FROM backends")).mappings().all()
        server_rows = conn.execute(
            sa.text(
                "SELECT id, backend_id, ssl, verify, verifyhost, ciphers, alpn, sni, "
                "ca_certificate_id, client_certificate_id FROM servers ORDER BY id"
            )
        ).mappings().all()
        by_backend: dict[int, list[dict]] = {}
        for row in server_rows:
            by_backend.setdefault(row["backend_id"], []).append(dict(row))

        for backend in backend_rows:
            rows = by_backend.get(backend["id"], [])
            tls_rows = [r for r in rows if r.get("ssl")]
            if not tls_rows:
                continue
            profile = collapse_legacy_server_tls(rows, backend.get("protocol") or "http")
            conn.execute(
                sa.text(
                    "UPDATE backends SET upstream_tls_enabled = :enabled, upstream_tls_verify = :verify, "
                    "upstream_tls_ca_certificate_id = :ca_id, upstream_tls_sni = :sni, "
                    "upstream_tls_client_certificate_id = :client_id, upstream_tls_ciphers = :ciphers, "
                    "upstream_tls_alpn = :alpn WHERE id = :bid"
                ),
                {
                    "enabled": profile["upstream_tls_enabled"],
                    "verify": profile["upstream_tls_verify"],
                    "ca_id": profile["upstream_tls_ca_certificate_id"],
                    "sni": profile["upstream_tls_sni"],
                    "client_id": profile["upstream_tls_client_certificate_id"],
                    "ciphers": profile["upstream_tls_ciphers"],
                    "alpn": profile["upstream_tls_alpn"],
                    "bid": backend["id"],
                },
            )
            distinctive = {
                (
                    r.get("verify"), r.get("sni"), r.get("verifyhost"), r.get("ciphers"), r.get("alpn"),
                    r.get("ca_certificate_id"), r.get("client_certificate_id"),
                )
                for r in tls_rows
            }
            if len(distinctive) > 1:
                print(
                    f"phase3 TLS migration: backend {backend['id']} had mixed legacy server TLS settings; "
                    "collapsed to the first TLS-enabled server profile"
                )


def downgrade() -> None:
    if _table_exists("backends"):
        with op.batch_alter_table("backends", schema=None) as batch_op:
            if _has_fk("backends", "upstream_tls_client_certificate_id", "certificates"):
                batch_op.drop_constraint("fk_backends_upstream_tls_client_certificate_id_certificates", type_="foreignkey")
            if _has_fk("backends", "upstream_tls_ca_certificate_id", "certificates"):
                batch_op.drop_constraint("fk_backends_upstream_tls_ca_certificate_id_certificates", type_="foreignkey")
            for name in (
                "upstream_tls_alpn",
                "upstream_tls_ciphers",
                "upstream_tls_client_certificate_id",
                "upstream_tls_sni",
                "upstream_tls_ca_certificate_id",
                "upstream_tls_verify",
                "upstream_tls_enabled",
            ):
                if _column_exists("backends", name):
                    batch_op.drop_column(name)

    if _table_exists("listeners"):
        with op.batch_alter_table("listeners", schema=None) as batch_op:
            if _has_fk("listeners", "cipher_suite_id", "cipher_suites"):
                batch_op.drop_constraint("fk_listeners_cipher_suite_id_cipher_suites", type_="foreignkey")
            if _column_exists("listeners", "cipher_suite_id"):
                batch_op.drop_column("cipher_suite_id")
