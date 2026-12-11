"""rename_coraza_to_policy_agent

Revision ID: g6a7b8c9d0e1
Revises: f5a6b7c8d9e0
Create Date: 2026-12-11 00:00:00.000000

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "g6a7b8c9d0e1"
down_revision: str | Sequence[str] | None = "f5a6b7c8d9e0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Converge coraza-spoa-era names onto policy-agent/CRS names.

    ``waf_rules.rule_set`` values "coraza" and "owasp-crs" both selected the
    OWASP CRS under coraza-spoa; the canonical value is now "crs". Existing
    rows are rewritten in-place so generated config is unchanged.

    The HA replica-count settings key ``coraza_ha_replicas`` (policy-agent
    instances under the unified agent) is renamed to ``agent_ha_replicas``.
    """
    op.execute("UPDATE waf_rules SET rule_set = 'crs' WHERE rule_set IN ('coraza', 'owasp-crs')")
    op.execute("UPDATE settings SET key = 'agent_ha_replicas' WHERE key = 'coraza_ha_replicas'")


def downgrade() -> None:
    """Restore the settings key; 'crs' was already a valid rule_set value."""
    op.execute("UPDATE settings SET key = 'coraza_ha_replicas' WHERE key = 'agent_ha_replicas'")
