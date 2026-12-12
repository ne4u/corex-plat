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


def _mask(value: str) -> str:
    if not value or len(value) < 8:
        return "****"
    return f"{value[:4]}…{value[-4:]}"


def upgrade() -> None:
    op.add_column("api_key_list_entries", sa.Column("key_prefix", sa.String(), nullable=True))
    op.add_column(
        "api_profiles",
        sa.Column("enforcement", sa.String(), nullable=False, server_default="log_only"),
    )
    conn = op.get_bind()
    rows = conn.execute(sa.text("SELECT id, value FROM api_key_list_entries")).fetchall()
    for row in rows:
        value = row[1] or ""
        if len(value) == 64 and all(c in "0123456789abcdef" for c in value):
            digest, prefix = value, "****"
        else:
            digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
            prefix = _mask(value)
        conn.execute(
            sa.text("UPDATE api_key_list_entries SET value = :value, key_prefix = :prefix WHERE id = :id"),
            {"value": digest, "prefix": prefix, "id": row[0]},
        )
    conn.execute(
        sa.text(
            "DELETE FROM api_profiles WHERE id NOT IN ("
            "SELECT MIN(id) FROM api_profiles GROUP BY method, path)"
        )
    )
    conn.execute(
        sa.text(
            "DELETE FROM api_schemas WHERE id NOT IN ("
            "SELECT MIN(id) FROM api_schemas GROUP BY method, path, source)"
        )
    )
    op.create_unique_constraint("uq_api_profile_method_path", "api_profiles", ["method", "path"])
    op.create_unique_constraint(
        "uq_api_schema_method_path_source", "api_schemas", ["method", "path", "source"]
    )


def downgrade() -> None:
    op.drop_constraint("uq_api_schema_method_path_source", "api_schemas", type_="unique")
    op.drop_constraint("uq_api_profile_method_path", "api_profiles", type_="unique")
    op.drop_column("api_profiles", "enforcement")
    op.drop_column("api_key_list_entries", "key_prefix")
