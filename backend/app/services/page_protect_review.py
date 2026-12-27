"""Review of Page Protect assets: approve a new or changed script, and see what changed.

A script nobody has seen before is ``new`` until somebody approves it, and a
changed one is flagged (``hash_changed``) until its new content is approved.
Who did it and when is kept on the row; ``notes`` holds the reason. The audit
log has every approval.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import UTC, datetime
from difflib import SequenceMatcher
from typing import Any

from sqlalchemy.orm import Session

from ..models.models import PageProtectAssetContent, PageProtectScript, PageProtectScriptAnalysis
from .page_protect_analysis import content_hash as analyzed_hash
from .page_protect_analyzer import (
    StaticResult,
    analyze_script,
    first_party_hosts_from_db,
    third_party_hosts,
)
from .page_protect_domain_rules import load_rule_set

# Minified code has everything on one line. Longer lines are cut into statements.
LONG_LINE_CHARS = 200
# The exact comparison takes lines x lines. Beyond this, position is given up for speed.
MAX_EXACT_CELLS = 2_000_000
MAX_DIFF_LINES = 400
MAX_DIFF_LINE_CHARS = 400
CONTEXT_LINES = 2
MAX_HOSTS = 50


class ContentChanged(Exception):
    """The asset has other content now than the one that was looked at."""


def approve(
    db: Session,
    script: PageProtectScript,
    *,
    approved_by: str | None,
    note: str | None = None,
    expected_hash: str | None = None,
    expected_client_hash: str | None = None,
) -> None:
    """Approve an asset with the content it has now. The caller commits.

    ``expected_hash`` / ``expected_client_hash`` are what the person was shown.
    Content that changed since is not approved unseen. That browsers get other
    content than the server is only approved along with ``expected_client_hash``.
    """
    if (expected_hash and script.last_hash != expected_hash) or (
        expected_client_hash and script.client_hash != expected_client_hash
    ):
        raise ContentChanged
    now = datetime.now(UTC).replace(tzinfo=None)
    script.review_status = "approved"
    script.reviewed_at = now
    script.reviewed_by = approved_by
    if note is not None:
        script.notes = note.strip() or None
    if script.hash_changed:
        script.first_hash = script.last_hash
        script.first_hash_at = now if script.last_hash else None
        script.hash_changed = False
    script.previous_hash = None
    if expected_client_hash:
        script.client_hash_mismatch = False
    db.flush()


# ---------------------------------------------------------------------------
# What changed
# ---------------------------------------------------------------------------


def _statements(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        parts = re.split(r"(?<=[;{}])", line) if len(line) > LONG_LINE_CHARS else [line]
        out.extend(p.strip() for p in parts if p.strip())
    return out


def _cut(line: str) -> str:
    return line if len(line) <= MAX_DIFF_LINE_CHARS else line[:MAX_DIFF_LINE_CHARS] + "…"


def diff_lines(before: str, after: str) -> tuple[list[dict[str, str]], bool]:
    """Added and removed lines with some context, and whether the list was cut."""
    a, b = _statements(before), _statements(after)
    start = 0
    while start < min(len(a), len(b)) and a[start] == b[start]:
        start += 1
    end = 0
    while end < min(len(a), len(b)) - start and a[-1 - end] == b[-1 - end]:
        end += 1
    # Keep some equal lines around the change as context.
    lo = max(0, start - CONTEXT_LINES)
    keep = max(0, end - CONTEXT_LINES)
    a, b = a[lo : len(a) - keep], b[lo : len(b) - keep]

    lines: list[dict[str, str]] = []
    if len(a) * len(b) <= MAX_EXACT_CELLS:
        for group in SequenceMatcher(None, a, b).get_grouped_opcodes(CONTEXT_LINES):
            if lines:
                lines.append({"type": "gap", "text": ""})
            for tag, i1, i2, j1, j2 in group:
                if tag == "equal":
                    lines.extend({"type": "same", "text": _cut(x)} for x in a[i1:i2])
                    continue
                lines.extend({"type": "removed", "text": _cut(x)} for x in a[i1:i2])
                lines.extend({"type": "added", "text": _cut(x)} for x in b[j1:j2])
            if len(lines) > MAX_DIFF_LINES:
                break
    else:
        # What is new comes first: that is where harmful code would be.
        for kind, one, other in (("added", b, a), ("removed", a, b)):
            left = Counter(other)
            for line in one:
                if left[line] > 0:
                    left[line] -= 1
                else:
                    lines.append({"type": kind, "text": _cut(line)})
    return lines[:MAX_DIFF_LINES], len(lines) > MAX_DIFF_LINES


def _content(db: Session, script: PageProtectScript, content_hash: str | None) -> str | None:
    if not content_hash:
        return None
    row = db.get(PageProtectAssetContent, content_hash)
    if row is not None and row.content:
        return row.content
    # Fetched before bodies were stored by hash.
    return script.content if content_hash == script.last_hash and script.content else None


def _side(content_hash: str | None, text: str | None, risk: StaticResult | PageProtectScriptAnalysis | None) -> dict[str, Any]:
    return {
        "hash": content_hash,
        "available": text is not None,
        "size": len(text) if text is not None else None,
        "risk_score": (risk.score if isinstance(risk, StaticResult) else risk.risk_score) if risk else None,
        "risk_level": risk.risk_level if risk else None,
    }


def _stored_analysis(db: Session, script: PageProtectScript, text: str | None) -> PageProtectScriptAnalysis | None:
    if not text:
        return None
    return (
        db.query(PageProtectScriptAnalysis)
        # Analyses go by the decoded text, versions by the bytes that were served.
        .filter_by(script_id=script.id, content_hash=analyzed_hash(text), status="done")
        .filter(PageProtectScriptAnalysis.risk_score.isnot(None))
        .first()
    )


def compare(db: Session, script: PageProtectScript) -> dict[str, Any]:
    """The two versions behind a flagged asset and what is different.

    ``changed``: the version before the change and the one served now.
    ``mismatch``: what coreX fetches and what the browsers of visitors get.
    """
    if script.hash_changed or not script.client_hash_mismatch:
        kind, before_hash, after_hash = "changed", script.previous_hash or script.first_hash, script.last_hash
    else:
        kind, before_hash, after_hash = "mismatch", script.last_hash, script.client_hash
    before, after = _content(db, script, before_hash), _content(db, script, after_hash)

    first_party = first_party_hosts_from_db(db)
    rules = load_rule_set(db)

    def run(text: str | None) -> StaticResult | None:
        # The same engine for both sides, so that only the code makes a difference.
        return (
            analyze_script(
                text,
                url=script.url,
                resource_type=script.resource_type,
                first_party_hosts=first_party,
                domain_rules=rules,
            )
            if text is not None
            else None
        )

    old, new = run(before), run(after)
    # The inventory shows the stored analysis, which knows more than the code (and
    # may be refined by a model), so the same version must not get another score here.
    # Without one for the current version, both come from the code alone.
    analysis = _stored_analysis(db, script, after)
    old_risk = (analysis and _stored_analysis(db, script, before)) or old
    result: dict[str, Any] = {
        "kind": kind,
        "before": _side(before_hash, before, old_risk),
        "after": _side(after_hash, after, analysis or new),
        "behaviors_added": [],
        "behaviors_removed": [],
        "hosts_added": [],
        "hosts_removed": [],
        "lines": [],
        "truncated": False,
    }
    if before is None or after is None or old is None or new is None:
        return result

    # The label of this one lists the hosts, which have fields of their own.
    old_ids = {b.id for b in old.behaviors} | {"third_party_endpoints"}
    new_ids = {b.id for b in new.behaviors} | {"third_party_endpoints"}
    result["behaviors_added"] = [b for b in new.behaviors_dicts() if b["id"] not in old_ids]
    result["behaviors_removed"] = [b for b in old.behaviors_dicts() if b["id"] not in new_ids]
    own_host = script.domain.split(":")[0] if script.domain else ""
    old_hosts = {h for h, _ in third_party_hosts(before, own_host, first_party)}
    new_hosts = {h for h, _ in third_party_hosts(after, own_host, first_party)}
    result["hosts_added"] = sorted(new_hosts - old_hosts)[:MAX_HOSTS]
    result["hosts_removed"] = sorted(old_hosts - new_hosts)[:MAX_HOSTS]
    result["lines"], result["truncated"] = diff_lines(before, after)
    return result
