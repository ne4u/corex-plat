"""WAF limits and exceptions that did nothing keep doing nothing

Revision ID: w1a2f3l4i5m6
Revises: a1n2o3m4l5i6
Create Date: 2026-12-27 20:00:00.000000

The path and the content types of a policy had no effect: its signatures were
used for all requests. Now they have one, so what is left of them would end
protection that is there today. The same goes for exceptions that change what a
signature does but name no part of the request: they were skipped.

Each policy is saved as a version before, so that its limits can be restored.
"""

from collections.abc import Sequence
from datetime import UTC, date, datetime

import sqlalchemy as sa
from alembic import op

revision: str = "w1a2f3l4i5m6"
down_revision: str | Sequence[str] | None = "a1n2o3m4l5i6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

VERSION = "Before the update that made limits work"


def upgrade() -> None:
    conn = op.get_bind()
    now = datetime.now(UTC).replace(tzinfo=None)
    rules = sa.Table("waf_rules", sa.MetaData(), autoload_with=conn)
    versions = sa.table(
        "waf_rule_versions",
        sa.column("waf_rule_id", sa.Integer),
        sa.column("version", sa.String),
        sa.column("snapshot", sa.JSON),
        sa.column("created_at", sa.DateTime),
    )
    limited = (sa.func.trim(rules.c.path_pattern) != "") | (sa.func.trim(rules.c.content_types) != "")
    for rule in conn.execute(sa.select(rules).where(limited)).mappings().all():
        snapshot = {k: v.isoformat() if isinstance(v, date) else v for k, v in rule.items()}
        conn.execute(
            versions.insert().values(waf_rule_id=rule["id"], version=VERSION, snapshot=snapshot, created_at=now)
        )
        conn.execute(rules.update().where(rules.c.id == rule["id"]).values(path_pattern=None, content_types=None))

    exceptions = sa.table(
        "waf_exceptions",
        *(sa.column(name, sa.String) for name in ("action", "update_action", "update_target", "description")),
        sa.column("id", sa.Integer),
    )
    skipped = (
        (exceptions.c.action == "update")
        & (sa.func.trim(exceptions.c.update_action) != "")
        & (sa.func.trim(sa.func.coalesce(exceptions.c.update_target, "")) == "")
    )
    for ex in conn.execute(sa.select(exceptions).where(skipped)).mappings().all():
        note = f"Did nothing before the update. Its action was: {ex['update_action']}"
        conn.execute(
            exceptions.update()
            .where(exceptions.c.id == ex["id"])
            .values(update_action=None, description="\n".join(filter(None, (ex["description"], note))))
        )


def downgrade() -> None:
    """Without the limits, these policies do what they did with them."""
