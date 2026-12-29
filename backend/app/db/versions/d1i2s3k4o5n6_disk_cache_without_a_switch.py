"""The disk cache no longer has a switch of its own

Revision ID: d1i2s3k4o5n6
Revises: w1a2f3l4i5m6
Create Date: 2026-12-28 12:00:00.000000

A global setting had to allow the disk cache before a backend could use it. The
API refused to turn it on for a backend while the setting was off, but turning
the setting off left the backends as they were, without effect. They must not
start to write to the disk with an update, so it is turned off for them here.

Saved states and exports get the same in services/snapshots.py.
"""

import os
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "d1i2s3k4o5n6"
down_revision: str | Sequence[str] | None = "w1a2f3l4i5m6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

KEY = "disk_cache_enabled"
settings = sa.table(
    "settings",
    sa.column("key", sa.String),
    sa.column("value", sa.Text),
    sa.column("created_at", sa.DateTime),
    sa.column("updated_at", sa.DateTime),
)
configs = sa.table("cache_configs", sa.column("disk_cache_enabled", sa.Boolean))


def upgrade() -> None:
    conn = op.get_bind()
    allowed = conn.scalar(sa.select(settings.c.value).where(settings.c.key == KEY))
    if allowed is None:
        # The compose files no longer pass the variable on, so without it nothing
        # is known. A backend that has the disk cache on was allowed to.
        allowed = os.environ.get("DISK_CACHE_ENABLED", "true")
    if allowed.lower() not in ("true", "1", "yes"):
        conn.execute(configs.update().values(disk_cache_enabled=False))
    conn.execute(settings.delete().where(settings.c.key == KEY))


def downgrade() -> None:
    conn = op.get_bind()
    if conn.scalar(sa.select(sa.func.count()).select_from(configs).where(configs.c.disk_cache_enabled)):
        conn.execute(settings.delete().where(settings.c.key == KEY))
        now = sa.func.current_timestamp()
        conn.execute(settings.insert().values(key=KEY, value="true", created_at=now, updated_at=now))
