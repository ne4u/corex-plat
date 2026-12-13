"""API Armor security hardening

Revision ID: bb22cc33dd44
Revises: aa11bb22cc33
Create Date: 2026-12-12 00:00:00.000000

Stores API key digests instead of plaintext, adds per-profile enforcement,
and uniqueness for learned schemas and profiles.
"""

from collections.abc import Sequence

import hashlib

import sqlalchemy as sa
from alembic import op

revision: str = "bb22cc33dd44"
down_revision: str | Sequence[str] | None = "aa11bb22cc33"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _backfill_body_required(conn) -> None:
    """Keep existing required OpenAPI bodies required after the column default.

    Rows whose spec cannot be read stay required. Learned rows stay optional.
    """
    conn.execute(sa.text("UPDATE api_schemas SET body_required = true WHERE source IS NULL OR source != 'learned'"))
    try:
        from app.services.api_armor_schemas import extract_schemas_from_openapi, parse_openapi_spec
    except Exception:
        return
    specs = conn.execute(sa.text("SELECT id, spec FROM openapi_specs")).fetchall()
    for spec_id, spec_text in specs:
        if not spec_text:
            continue
        try:
            parsed, _version = parse_openapi_spec(spec_text)
            extracted = extract_schemas_from_openapi(parsed)
        except Exception:
            continue
        for item in extracted:
            if item.get("body_required"):
                continue
            conn.execute(
                sa.text(
                    "UPDATE api_schemas SET body_required = false "
                    "WHERE spec_id = :sid AND upper(method) = :method AND path = :path"
                ),
                {"sid": spec_id, "method": item["method"], "path": item["path"]},
            )


def _mask(value: str) -> str:
    if not value or len(value) < 16:
        return "****"
    return f"{value[:4]}…{value[-4:]}"


def upgrade() -> None:
    op.add_column("api_key_list_entries", sa.Column("key_prefix", sa.String(), nullable=True))
    op.add_column(
        "api_profiles",
        sa.Column("enforcement", sa.String(), nullable=False, server_default="log_only"),
    )
    op.add_column(
        "api_schemas",
        sa.Column("body_required", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    conn = op.get_bind()
    _backfill_body_required(conn)
    # Every existing value is plaintext, including 64-character hex strings.
    rows = conn.execute(sa.text("SELECT id, value FROM api_key_list_entries")).fetchall()
    for row in rows:
        value = row[1] or ""
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
        conn.execute(
            sa.text("UPDATE api_key_list_entries SET value = :value, key_prefix = :prefix WHERE id = :id"),
            {"value": digest, "prefix": _mask(value), "id": row[0]},
        )
    conn.execute(
        sa.text(
            "DELETE FROM api_profiles WHERE id NOT IN ("
            "SELECT MIN(id) FROM api_profiles GROUP BY method, path)"
        )
    )
    conn.execute(
        sa.text(
            "DELETE FROM api_schemas WHERE source = 'learned' AND id NOT IN ("
            "SELECT MIN(id) FROM api_schemas WHERE source = 'learned' GROUP BY method, path)"
        )
    )
    # CREATE UNIQUE INDEX works on SQLite and PostgreSQL. ALTER TABLE ADD
    # CONSTRAINT does not on SQLite, which is the default database.
    op.create_index("uq_api_profile_method_path", "api_profiles", ["method", "path"], unique=True)
    op.create_index(
        "uq_api_schema_learned_method_path",
        "api_schemas",
        ["method", "path"],
        unique=True,
        sqlite_where=sa.text("source = 'learned'"),
        postgresql_where=sa.text("source = 'learned'"),
    )
    op.create_index(
        "uq_api_schema_spec_method_path",
        "api_schemas",
        ["spec_id", "method", "path"],
        unique=True,
        sqlite_where=sa.text("spec_id IS NOT NULL"),
        postgresql_where=sa.text("spec_id IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_api_schema_spec_method_path", table_name="api_schemas")
    op.drop_index("uq_api_schema_learned_method_path", table_name="api_schemas")
    op.drop_index("uq_api_profile_method_path", table_name="api_profiles")
    op.drop_column("api_schemas", "body_required")
    op.drop_column("api_profiles", "enforcement")
    op.drop_column("api_key_list_entries", "key_prefix")
