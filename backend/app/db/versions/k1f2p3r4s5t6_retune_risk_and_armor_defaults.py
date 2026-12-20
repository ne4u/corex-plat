"""retune risk scoring and API Armor defaults

Revision ID: k1f2p3r4s5t6
Revises: j0e1f2a3b4c5
Create Date: 2026-12-20 00:00:00.000000

Disable or rewrite untouched default risk rules and retired API Armor
presets. Add the new fingerprint rules only on deployments that already
loaded the baseline.
"""

from collections.abc import Sequence

from alembic import op
from sqlalchemy.orm import Session

revision: str = "k1f2p3r4s5t6"
down_revision: str | Sequence[str] | None = "j0e1f2a3b4c5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SEEDED_MARKERS = {"IP in blocklist", "Known bot JA4", "TLS 1.0 or 1.1"}


def upgrade() -> None:
    from app.models.models import RiskRule, SecurityRule
    from app.services.api_armor_presets import apply_preset_rules, retune_untouched_preset_rules
    from app.services.risk_scoring import retune_untouched_risk_defaults, seed_baseline_rules

    session = Session(bind=op.get_bind())
    try:
        retune_untouched_risk_defaults(session)
        session.flush()
        seeded = (
            session.query(RiskRule.id)
            .filter(RiskRule.name.in_(_SEEDED_MARKERS))
            .first()
            is not None
        )
        if seeded:
            seed_baseline_rules(session)
        else:
            session.commit()

        retune_untouched_preset_rules(session)
        session.flush()
        applied = (
            session.query(SecurityRule.id)
            .filter(SecurityRule.name.like("API Armor:%"))
            .first()
            is not None
        )
        if applied:
            apply_preset_rules(session)
        else:
            session.commit()
    finally:
        session.close()


def downgrade() -> None:
    # Data retunes are not reversed: operators may already have edited the
    # rewritten rules, and restoring the noisy defaults would be unsafe.
    pass
