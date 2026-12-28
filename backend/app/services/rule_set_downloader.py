"""Remote rule set downloader for WAF rules.

A background thread polls enabled WafRules with rule_set == "remote" and
downloads the .conf file from the configured URL. The file is verified against
an optional SHA256 hash and written to the shared volume for the policy-agent
container to include.
"""

import hashlib
import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..models.models import WafRule
from .config import apply_unless_pending, get_config_status, has_unapplied_changes, invalidate_config_status
from .rx_normalize import normalize_rx_text
from .scheduler import PeriodicTask
from .waf_signatures import has_signatures

logger = logging.getLogger(__name__)
settings = get_settings()


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _rule_file_path(rule: WafRule) -> str:
    """Where the signatures of a policy are saved. Not under its name: that can
    change, and two can be alike without their special characters."""
    return os.path.join(os.path.abspath(settings.CUSTOM_RULES_DIR), f"policy.{rule.id}.conf")


def rule_file(rule: WafRule) -> str | None:
    """The file with the signatures of a policy, if they were downloaded."""
    path = _rule_file_path(rule)
    if os.path.exists(path):
        # A policy that got the ID of a deleted one has nothing of its own yet.
        if rule.rule_set_last_updated_at is None and _is_from_elsewhere(rule, path):
            return None
        return path
    if rule.rule_set_last_updated_at is None:
        return None
    # From before, when it was named after the policy. The agent reads that one
    # until the next Apply, so it stays.
    safe_name = "".join(c for c in rule.name if c.isalnum() or c in "-_") or "rule"
    old = os.path.join(os.path.dirname(path), f"{safe_name}.conf")
    if not os.path.exists(old):
        return None
    try:
        # With its source, or a policy that gets this ID later would take it for its own.
        Path(path + ".new").write_bytes(f"{_source(rule)}\n".encode() + Path(old).read_bytes())
        os.replace(path + ".new", path)
    except OSError as exc:
        logger.warning("Could not copy %s to %s: %s", old, path, exc)
        return old
    return path


def agent_path(path: str) -> str:
    """The path as seen from inside the policy-agent container."""
    return f"/app/data/custom-rules/{os.path.basename(path)}"


_SOURCE = "# Downloaded for "


def _source(rule: WafRule) -> str:
    """Says where the signatures are from. Not the URL, which can have a password in it."""
    asked = f"{rule.rule_set_url}\n{(rule.rule_set_sha256 or '').lower()}"
    return _SOURCE + hashlib.sha256(asked.encode()).hexdigest()


def _is_from_elsewhere(rule: WafRule, path: str) -> bool:
    """Whether a file is from before the policy got another URL, such as that of a saved version."""
    with open(path, encoding="utf-8", errors="replace") as f:
        first = f.readline().rstrip("\n")
    # Older files do not say it.
    return first.startswith(_SOURCE) and first != _source(rule)


# SHA256 of the content that was rejected, by rule id: the updater does not try it again.
_refused: dict[int, str] = {}


def download_rule_set(db: Session, rule: WafRule, created_by: str = "system", retry: bool = True) -> dict[str, Any]:
    """Download a single rule set from its URL and load it. If other changes are
    not applied yet, the next Apply loads it.

    On success: writes the file, updates rule_set_last_updated_at, clears error.
    On failure: sets rule_set_last_error, keeps the old file if it exists.
    ``retry``: also apply content that was rejected before.
    Returns: {ok, error, applied}
    """
    content = _fetch(db, rule)
    if content is None:
        return {"ok": False, "error": rule.rule_set_last_error, "applied": False}

    # Write to the shared volume
    path = Path(_rule_file_path(rule))
    old = path.read_bytes() if path.exists() else None
    digest = hashlib.sha256(content).hexdigest()
    if content != old:
        if not retry and _refused.get(rule.id) == digest:
            return {"ok": False, "error": rule.rule_set_last_error, "applied": False}
        pending = has_unapplied_changes(db)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        applied, refusal = apply_unless_pending(
            db, pending, lambda: path.unlink() if old is None else path.write_bytes(old),
            created_by=created_by, comment=f"Auto-apply: update of rule set '{rule.name}'")
        if refusal:
            _refused[rule.id] = digest
            rule.rule_set_last_error = refusal
            db.commit()
            logger.warning("Rule set '%s' was rejected: %s", rule.name, refusal)
            return {"ok": False, "error": refusal, "applied": False}
        logger.info("Downloaded rule set for '%s' to %s", rule.name, path)
    else:
        applied = not get_config_status(db)

    _refused.pop(rule.id, None)
    rule.rule_set_last_updated_at = _utcnow().replace(tzinfo=None)
    rule.rule_set_last_error = None
    db.commit()
    return {"ok": True, "error": None, "applied": applied}


def _fetch(db: Session, rule: WafRule) -> bytes | None:
    if not rule.rule_set_url:
        rule.rule_set_last_error = "No URL configured"
        db.commit()
        return None

    try:
        resp = requests.get(rule.rule_set_url, timeout=60)
        resp.raise_for_status()
    except requests.RequestException as exc:
        rule.rule_set_last_error = str(exc)
        db.commit()
        logger.warning("Failed to download rule set for '%s': %s", rule.name, exc)
        return None

    content = resp.text

    # Verify SHA256 if configured
    if rule.rule_set_sha256:
        actual = hashlib.sha256(content.encode("utf-8")).hexdigest()
        if actual.lower() != rule.rule_set_sha256.lower():
            rule.rule_set_last_error = f"SHA256 mismatch: expected {rule.rule_set_sha256}, got {actual}"
            db.commit()
            logger.warning("SHA256 mismatch for rule set '%s'", rule.name)
            return None

    if not has_signatures(content):
        # An empty file, or a page that says what went wrong.
        rule.rule_set_last_error = "There are no signatures in the file"
        db.commit()
        logger.warning("No signatures in the rule set for '%s'", rule.name)
        return None

    # Normalize PCRE-isms the Rust rule engine rejects (see crs_downloader)
    content, rx_subs = normalize_rx_text(content)
    if rx_subs:
        logger.info("normalized %d @rx pattern(s) for the Rust rule engine in '%s'", rx_subs, rule.name)
    return f"{_source(rule)}\n{content}".encode()


class RuleSetUpdater(PeriodicTask):
    """Background thread that downloads and auto-updates remote rule sets.

    Restart-safe: skips the immediate poll on startup when a poll was recently
    completed (within ``poll_interval_seconds``). The per-rule freshness check
    in ``_update_due_rules`` prevents redundant rule-set downloads regardless.
    """

    def __init__(self, poll_interval_seconds: int | None = None):
        super().__init__(
            name="rule_set_download_poll",
            interval_seconds=(
                poll_interval_seconds
                if poll_interval_seconds is not None
                else settings.RULE_SET_DOWNLOAD_INTERVAL_SECONDS
            ),
        )

    def _tick(self) -> bool:
        try:
            with SessionLocal() as db:
                self._update_due_rules(db)
        except Exception as exc:
            logger.exception("Rule set update tick failed: %s", exc)
            return False
        return True

    def _update_due_rules(self, db: Session):
        now = _utcnow()
        rules = (
            db.query(WafRule)
            .filter(
                WafRule.enabled == True,  # noqa: E712
                WafRule.rule_set == "remote",
                WafRule.rule_set_url.isnot(None),
            )
            .all()
        )

        for rule in rules:
            path = rule_file(rule)
            if path is None or _is_from_elsewhere(rule, path):
                # First download from there
                download_rule_set(db, rule, retry=False)
                continue

            if not rule.rule_set_auto_update:
                continue

            # Check if auto-update is due
            interval = rule.rule_set_update_interval_hours or 24
            last = rule.rule_set_last_updated_at
            if last is None:
                due = True
            else:
                # last is naive UTC; compare with naive UTC now
                now_naive = now.replace(tzinfo=None)
                due = (now_naive - last).total_seconds() >= interval * 3600

            if due and has_unapplied_changes(db):
                # Those must not go live with it, nor their Apply fail because of it.
                rule.rule_set_last_error = "The update waits, because other changes are not applied yet"
                db.commit()
                invalidate_config_status()
            elif due:
                download_rule_set(db, rule, retry=False)
