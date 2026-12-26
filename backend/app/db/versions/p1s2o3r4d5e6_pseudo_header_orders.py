"""correct the pseudo-header orders of the baseline risk rules

Revision ID: p1s2o3r4d5e6
Revises: m1a2s3k4a5u6
Create Date: 2026-12-26 20:30:00.000000

The "UA/pseudo-header order mismatch" rules gave 35 points to real browsers:
Firefox has another order over HTTP/3 than over HTTP/2, Safari 18 and current
curl have another one than before, and what Safari and curl send over HTTP/3
was a guess. Rules that were edited stay as they are.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "p1s2o3r4d5e6"
down_revision: str | Sequence[str] | None = "m1a2s3k4a5u6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_POINTS = 35

_FIREFOX = 'http.request.user_agent ~ "Firefox/" and not http.request.user_agent ~ "FxiOS|Seamonkey"'
_SAFARI = (
    'http.request.user_agent ~ "Version/[0-9.]+ .*Safari/" and not http.request.user_agent ~ '
    '"Chrome|Chromium|CriOS|FxiOS|EdgiOS|Edg/|OPR/|Android"'
)
_IOS_CHROME = 'http.request.user_agent ~ "CriOS/"'
_CURL = 'http.request.user_agent ~ "^curl/|nghttp2/"'


def _h2(order: str) -> str:
    return f'(http.request.h2fp ~ "." and not http.request.h2fp ~ "[|]{order}$")'


def _h3(order: str) -> str:
    return f'(http.request.h3fp ~ "." and not http.request.h3fp ~ "[|]{order}[|][^|]*$")'


# Name → (expression of the old baseline, corrected one).
CHANGES: dict[str, tuple[str, str]] = {
    f"UA/pseudo-header order mismatch: {family}": (f"{ua} and ({_h2(old)} or {_h3(old)})", f"{ua} and {new}")
    for family, ua, old, new in (
        ("Firefox", _FIREFOX, "m,p,a,s", f"({_h2('m,p,a,s')} or {_h3('m,s,a,p')})"),
        ("Safari", _SAFARI, "m,s,p,a", _h2("(m,s,p,a|m,s,a,p)")),
        ("iOS Chrome", _IOS_CHROME, "m,s,a,p", _h2("(m,s,p,a|m,s,a,p)")),
        ("curl", _CURL, "m,p,s,a", _h2("(m,p,s,a|m,s,a,p)")),
    )
}

_rules = sa.table(
    "risk_rules",
    sa.column("name", sa.String),
    sa.column("expression", sa.Text),
    sa.column("expression_ast", sa.JSON),
    sa.column("points", sa.Integer),
)


def upgrade() -> None:
    from app.services.risk_scoring import parse_expression

    conn = op.get_bind()
    for name, (old, new) in CHANGES.items():
        conn.execute(
            sa.update(_rules)
            .where(_rules.c.name == name, _rules.c.expression == old, _rules.c.points == _POINTS)
            .values(expression=new, expression_ast=parse_expression(new))
        )


def downgrade() -> None:
    # The old orders are wrong for real browsers.
    pass
