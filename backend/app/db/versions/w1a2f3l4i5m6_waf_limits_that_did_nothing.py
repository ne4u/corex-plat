"""WAF limits and exceptions that did nothing keep doing nothing

Revision ID: w1a2f3l4i5m6
Revises: a1n2o3m4l5i6
Create Date: 2026-12-27 20:00:00.000000

The path and the content types of a policy had no effect: its signatures were
used for all requests. Now they have one, so what is left of them would end
protection that is there today. Each policy is saved as a version before, so
that its limits can be restored.

The same goes for these exceptions. They stay in the list, without what they
need to work, and their description says what they were:

- Those that change what a signature does but name no part of the request. They
  were skipped.
- Those with a condition that never matched: a network or a list of addresses,
  which was compared as text, and what is only in the body, which was not read
  yet. Some turn the whole WAF off, and any sender can write a body that fits.
- Those that leave out a field by what is in it, if that is only in the body, or
  a list of fields, which was taken for the name of one.

Saved states and exports get the same in services/waf_before_limits.py.

A condition on ARGS stays: it matched fields in the address, so whoever wants to
get past the WAF with it can do that today.
"""

import ipaddress
import re
from collections.abc import Sequence
from datetime import UTC, date, datetime

import sqlalchemy as sa
from alembic import op

revision: str = "w1a2f3l4i5m6"
down_revision: str | Sequence[str] | None = "a1n2o3m4l5i6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

VERSION = "Before the update that made limits work"
NOTE = "Did nothing before the update."
# What these were when the conditions were checked. None: there was none.
BEFORE_THE_BODY = {
    **dict.fromkeys((
        "ARGS_POST", "ARGS_POST_NAMES", "FILES", "FILES_NAMES", "FILES_SIZES", "MULTIPART_FILENAME", "MULTIPART_NAME",
        "MULTIPART_PART_HEADERS", "MULTIPART_STRICT_ERROR", "REQBODY_PROCESSOR", "XML",
    )),
    "FILES_COMBINED_SIZE": "0",
    "REQBODY_ERROR": "0",
    "REQUEST_BODY": "",
    "REQUEST_BODY_LENGTH": "0",
}
SELECTORS = ("rule_id", "rule_tag", "rule_msg")
CONDITION = ("condition_variable", "condition_operator", "condition_value")
CONTENT = ("zone", "variable", "matcher", "value")


def _never_matched(ex: sa.RowMapping) -> bool:
    if not (ex["condition_variable"] or "").strip() or not (ex["condition_value"] or "").strip():
        return False
    return _none_matched(ex["condition_variable"], ex["condition_operator"], ex["condition_value"])


def _field_never_matched(ex: sa.RowMapping) -> bool:
    if ex["action"] != "allow" or not any(ex[name] for name in SELECTORS):
        return False
    if re.search(r"[,\s]", (ex["variable"] or "").strip()):
        return True
    content = [(ex[name] or "").strip() for name in ("zone", "matcher", "value")]
    return all(content) and _none_matched(*content)


def _none_matched(variables: str, operator: str | None, value: str) -> bool:
    operator, value = (operator or "").strip(), value.strip()
    if operator == "ipMatch":
        try:
            if str(ipaddress.ip_address(value)) != value:
                return True
        except ValueError:
            return True
    for variable in re.split(r"[|,\s]+", variables.strip()):
        name = variable.lstrip("&").partition(":")[0].upper()
        if name not in BEFORE_THE_BODY:
            return False
        was = BEFORE_THE_BODY[name]
        if variable.startswith("&"):
            was = "0" if was is None else "1"
        if was is not None and _matches(operator, value, was):
            return False
    return True


def _matches(operator: str, value: str, text: str) -> bool:
    try:
        if operator in ("gt", "lt"):
            return int(text or 0) > int(value) if operator == "gt" else int(text or 0) < int(value)
        if operator == "regex":
            return bool(re.search(value, text))
    except (ValueError, re.error):
        # Such a condition is refused now.
        return True
    if operator == "contains":
        return value in text
    return text.startswith(value) if operator == "startsWith" else text == value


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
        *(sa.column(n, sa.String) for n in (
            "update_action", "update_target", "description", *SELECTORS, *CONDITION, *CONTENT,
        )),
        sa.column("action", sa.String),
        sa.column("id", sa.Integer),
    )
    skipped = (
        (exceptions.c.action == "update")
        & (sa.func.trim(exceptions.c.update_action) != "")
        & (sa.func.trim(sa.func.coalesce(exceptions.c.update_target, "")) == "")
    )
    for ex in conn.execute(sa.select(exceptions).where(skipped)).mappings().all():
        note = f"{NOTE} Its action was: {ex['update_action']}"
        conn.execute(
            exceptions.update()
            .where(exceptions.c.id == ex["id"])
            .values(update_action=None, description="\n".join(filter(None, (ex["description"], note))))
        )

    for ex in conn.execute(sa.select(exceptions)).mappings().all():
        never, field = _never_matched(ex), _field_never_matched(ex)
        if not never and not field:
            continue
        # Without the signatures as well: for older versions, an exception that
        # has some and no condition is for all requests.
        signatures = ", ".join(ex[name] for name in SELECTORS if ex[name]) or "all"
        what = " ".join(ex[name] for name in (CONDITION if never else CONTENT) if ex[name])
        note = f"{NOTE} It was for signatures: {signatures}. {'Condition' if never else 'Field'}: {what}"
        conn.execute(
            exceptions.update()
            .where(exceptions.c.id == ex["id"])
            .values(
                **dict.fromkeys((*SELECTORS, *(("condition_variable", "condition_value") if never else ("value",)))),
                description="\n".join(filter(None, (ex["description"], note))),
            )
        )


def downgrade() -> None:
    """Without the limits, these policies do what they did with them."""
