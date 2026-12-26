"""mask_audit_secrets

Revision ID: m1a2s3k4a5u6
Revises: n1s2c3h4a5n6
Create Date: 2026-12-26 18:00:00.000000

The audit log kept the passwords and keys of some requests in plain text, such
as the password of a new user. New entries are masked when they are written;
this masks the entries that were already saved.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "m1a2s3k4a5u6"
down_revision: str | Sequence[str] | None = "n1s2c3h4a5n6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_BATCH = 1000

_events = sa.table(
    "audit_events", sa.column("id", sa.Integer), sa.column("path", sa.String), sa.column("payload", sa.JSON)
)


def upgrade() -> None:
    from app.services.audit import mask_payload_secrets

    conn = op.get_bind()
    last_id = 0
    while True:
        rows = conn.execute(
            sa.select(_events)
            .where(_events.c.id > last_id, _events.c.payload.is_not(None))
            .order_by(_events.c.id)
            .limit(_BATCH)
        ).all()
        if not rows:
            break
        last_id = rows[-1].id
        for row in rows:
            masked = mask_payload_secrets(row.path or "", row.payload)
            if masked != row.payload:
                conn.execute(_events.update().where(_events.c.id == row.id).values(payload=masked))


def downgrade() -> None:
    """The masked values are gone, so there is nothing to bring back."""
