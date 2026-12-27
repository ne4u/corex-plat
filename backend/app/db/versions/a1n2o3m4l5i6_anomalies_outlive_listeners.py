"""anomalies outlive their listener

Revision ID: a1n2o3m4l5i6
Revises: h1d2r3b4a5c6
Create Date: 2026-12-27 18:00:00.000000

Anomalies are a log. With a foreign key, a listener could not be deleted once it
had one, and an anomaly of a listener that was just deleted made the database
refuse all samples that were saved together with it.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "a1n2o3m4l5i6"
down_revision: str | Sequence[str] | None = "h1d2r3b4a5c6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Postgres named the key by itself. In SQLite it has no name, so it gets this one.
_NAMING = {"fk": "%(table_name)s_%(column_0_name)s_fkey"}
_NAME = "api_anomalies_listener_id_fkey"


def upgrade() -> None:
    for key in sa.inspect(op.get_bind()).get_foreign_keys("api_anomalies"):
        if key["constrained_columns"] == ["listener_id"]:
            with op.batch_alter_table("api_anomalies", naming_convention=_NAMING) as batch_op:
                batch_op.drop_constraint(key["name"] or _NAME, type_="foreignkey")


def downgrade() -> None:
    op.execute("UPDATE api_anomalies SET listener_id = NULL WHERE listener_id NOT IN (SELECT id FROM listeners)")
    with op.batch_alter_table("api_anomalies") as batch_op:
        batch_op.create_foreign_key(_NAME, "listeners", ["listener_id"], ["id"])
