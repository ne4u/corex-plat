"""backend_hsts

Revision ID: j0e1f2a3b4c5
Revises: i9d0e1f2a3b4
Create Date: 2026-12-19 00:00:00.000000

Move HSTS from cipher suites onto each site (backend). Existing TLS sites
keep the Strict-Transport-Security policy they inherited from the listener
cipher suite.
"""

from __future__ import annotations

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "j0e1f2a3b4c5"
down_revision: str | Sequence[str] | None = "i9d0e1f2a3b4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _as_bool(value) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in {"1", "true", "t", "yes"}


def _options_dict(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode()
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    backend_cols = {c["name"] for c in inspector.get_columns("backends")}

    with op.batch_alter_table("backends", schema=None) as batch_op:
        if "hsts_enabled" not in backend_cols:
            batch_op.add_column(
                sa.Column("hsts_enabled", sa.Boolean(), nullable=True, server_default=sa.text("false"))
            )
        if "hsts_max_age" not in backend_cols:
            batch_op.add_column(
                sa.Column("hsts_max_age", sa.Integer(), nullable=True, server_default="31536000")
            )
        if "hsts_include_subdomains" not in backend_cols:
            batch_op.add_column(
                sa.Column(
                    "hsts_include_subdomains",
                    sa.Boolean(),
                    nullable=True,
                    server_default=sa.text("true"),
                )
            )
        if "hsts_preload" not in backend_cols:
            batch_op.add_column(
                sa.Column("hsts_preload", sa.Boolean(), nullable=True, server_default=sa.text("false"))
            )

    inspector = sa.inspect(bind)
    cipher_cols = {c["name"] for c in inspector.get_columns("cipher_suites")}
    if "hsts_enabled" in cipher_cols:
        suites = {
            row["id"]: row
            for row in bind.execute(
                sa.text(
                    "SELECT id, name, hsts_enabled, hsts_max_age, "
                    "hsts_include_subdomains, hsts_preload FROM cipher_suites"
                )
            ).mappings()
        }
        suites_by_name = {row["name"]: row for row in suites.values()}
        listeners = list(
            bind.execute(
                sa.text(
                    "SELECT id, ssl_enabled, default_backend_id, cipher_suite_id, options "
                    "FROM listeners"
                )
            ).mappings()
        )
        rules = list(
            bind.execute(
                sa.text("SELECT listener_id, backend_id, enabled FROM backend_rules")
            ).mappings()
        )
        listeners_by_id = {row["id"]: row for row in listeners}
        backend_listeners: dict[int, list] = {}
        for listener in listeners:
            if not _as_bool(listener["ssl_enabled"]):
                continue
            backend_id = listener["default_backend_id"]
            if backend_id:
                backend_listeners.setdefault(backend_id, []).append(listener)
        for rule in rules:
            if not _as_bool(rule["enabled"]):
                continue
            listener = listeners_by_id.get(rule["listener_id"])
            if not listener or not _as_bool(listener["ssl_enabled"]):
                continue
            backend_listeners.setdefault(rule["backend_id"], []).append(listener)

        def suite_for(listener) -> dict | None:
            suite_id = listener["cipher_suite_id"]
            if suite_id and suite_id in suites:
                return suites[suite_id]
            name = str(_options_dict(listener["options"]).get("cipher_suite") or "").strip()
            return suites_by_name.get(name)

        for backend_id, tls_listeners in backend_listeners.items():
            chosen = None
            for listener in tls_listeners:
                suite = suite_for(listener)
                if suite and _as_bool(suite["hsts_enabled"]):
                    chosen = suite
                    break
            if not chosen:
                continue
            max_age = chosen["hsts_max_age"]
            bind.execute(
                sa.text(
                    "UPDATE backends SET hsts_enabled = :enabled, hsts_max_age = :max_age, "
                    "hsts_include_subdomains = :include_subdomains, hsts_preload = :preload "
                    "WHERE id = :id"
                ),
                {
                    "enabled": True,
                    "max_age": 31536000 if max_age is None else max_age,
                    "include_subdomains": True
                    if chosen["hsts_include_subdomains"] is None
                    else _as_bool(chosen["hsts_include_subdomains"]),
                    "preload": _as_bool(chosen["hsts_preload"]),
                    "id": backend_id,
                },
            )

        with op.batch_alter_table("cipher_suites", schema=None) as batch_op:
            batch_op.drop_column("hsts_preload")
            batch_op.drop_column("hsts_include_subdomains")
            batch_op.drop_column("hsts_max_age")
            batch_op.drop_column("hsts_enabled")


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    cipher_cols = {c["name"] for c in inspector.get_columns("cipher_suites")}
    with op.batch_alter_table("cipher_suites", schema=None) as batch_op:
        if "hsts_enabled" not in cipher_cols:
            batch_op.add_column(
                sa.Column("hsts_enabled", sa.Boolean(), nullable=True, server_default=sa.text("true"))
            )
        if "hsts_max_age" not in cipher_cols:
            batch_op.add_column(
                sa.Column("hsts_max_age", sa.Integer(), nullable=True, server_default="31536000")
            )
        if "hsts_include_subdomains" not in cipher_cols:
            batch_op.add_column(
                sa.Column(
                    "hsts_include_subdomains",
                    sa.Boolean(),
                    nullable=True,
                    server_default=sa.text("true"),
                )
            )
        if "hsts_preload" not in cipher_cols:
            batch_op.add_column(
                sa.Column("hsts_preload", sa.Boolean(), nullable=True, server_default=sa.text("false"))
            )

    backend_cols = {c["name"] for c in inspector.get_columns("backends")}
    with op.batch_alter_table("backends", schema=None) as batch_op:
        if "hsts_preload" in backend_cols:
            batch_op.drop_column("hsts_preload")
        if "hsts_include_subdomains" in backend_cols:
            batch_op.drop_column("hsts_include_subdomains")
        if "hsts_max_age" in backend_cols:
            batch_op.drop_column("hsts_max_age")
        if "hsts_enabled" in backend_cols:
            batch_op.drop_column("hsts_enabled")
