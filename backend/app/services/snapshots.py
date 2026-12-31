"""Database config snapshots — extracted verbatim from services/haproxy.py.

Snapshots every configuration table to JSON so "revert" and "rollback" can
restore the exact applied state. Only the artifact paths changed:
``_snapshot_path``/``_snapshots_dir`` now live next to ``ANGIE_CONFIG_PATH``
instead of the old ``HAPROXY_CONFIG_PATH``, and ``save_config_snapshot``
takes a ``{label: text}`` dict of generated artifacts (``angie.conf`` +
``policy-agent.json``) instead of hard-coded haproxy.cfg/vcl keys.
"""

from __future__ import annotations

import difflib
import json
import logging
import os
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime, Table, select, text
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import Base
from ..schemas.backends import MAX_SLOWSTART
from . import waf_before_limits
from .backend_names import refuse_restored_name_clashes
from .settings import set_setting

logger = logging.getLogger(__name__)
settings = get_settings()

# Runtime/observational tables — never part of a config snapshot.
_SNAPSHOT_EXCLUDED = {
    "users",
    "user_preferences",
    "audit_events",
    "tasks",
    # The history itself: restoring an old one would delete all newer entries.
    "config_snapshots",
    "metric_snapshots",
    "waf_metrics",
    "waf_rule_versions",
    "csp_reports",
    "page_protect_scripts",
    "page_protect_script_analyses",
    "page_protect_script_variants",
    "page_protect_script_pages",
    "page_protect_hash_observations",
    # Whole script bodies: they would bloat every snapshot, and a rollback would
    # delete the versions that a change is compared with
    "page_protect_asset_contents",
    "page_protect_alerts",
    # Analysis classification rules, not proxy configuration (built-ins re-sync from code)
    "page_protect_domain_rules",
    "page_protect_exclusions",
    "cache_metric_snapshots",
    "challenge_events",
    # AI provider keys are account settings, not proxy configuration
    "ai_credentials",
    "ai_confirm_uses",
    # API Armor observational data (not configuration)
    "api_profiles",
    "api_anomalies",
    # MCP Gateway observational data (not configuration)
    "mcp_events",
    # Logs of agent governance and business logic rules
    "agent_events",
    "approval_requests",
    "logic_events",
    # An older configuration must not bring revoked credentials back
    "credential_revocations",
    # Changes made at a registrar stay in place there, so the old name servers must stay known
    "dns_nameserver_changes",
}

# Settings that stay as they are when an older configuration comes back: the
# state of the applies and their history, and the keys that sign agent tokens.
# An old copy of the keys would trust a retired one again and drop the new one.
_KEPT_SETTINGS = (
    "agent_issuer_keys",
    "config_applied_generation",
    "last_applied_at",
    "max_snapshots",
    "node_reload_done",
    "page_protect_alert_events",
    "page_protect_alert_webhook_secret",
    "page_protect_alert_webhook_url",
    "page_protect_events_last_id",
    "node_reload_wanted",
    "policy_agent_bundle_version",
    "proxy_engine",
)

# A saved state or an export with this key is from after the disk cache lost its global switch.
DISK_CACHE_MARK = "disk_cache_without_switch"


def _snapshot_path() -> str:
    from .proxy_engine import config_path

    return os.path.join(os.path.dirname(config_path()), "config_snapshot.json")


def _snapshots_dir() -> str:
    from .proxy_engine import config_path

    return os.path.join(os.path.dirname(config_path()), "snapshots")


def _jsonable(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def _serialize_row(row: Any, table: Table) -> dict[str, Any]:
    return {col.name: _jsonable(row[col.name]) for col in table.columns}


def _build_db_snapshot(db: Session) -> dict[str, list[dict[str, Any]]]:
    snapshot: dict[str, list[dict[str, Any]]] = {}
    for table in Base.metadata.tables.values():
        if table.name in _SNAPSHOT_EXCLUDED:
            continue
        rows = []
        for row in db.execute(table.select()).mappings():
            rows.append(_serialize_row(row, table))
        snapshot[table.name] = rows
    return snapshot


def _write_db_snapshot(snapshot: dict[str, list[dict[str, Any]]], path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump({**snapshot, waf_before_limits.MARK: True, DISK_CACHE_MARK: True}, f, indent=2, default=str)


def _max_snapshots(db: Session) -> int:
    from ..services.settings import get_setting

    try:
        return int(get_setting(db, "max_snapshots", "10") or 10)
    except (TypeError, ValueError):
        return 10


def _prune_snapshots(db: Session) -> None:
    from ..models.models import ConfigSnapshot

    max_keep = _max_snapshots(db)
    total = db.query(ConfigSnapshot).count()
    if total <= max_keep:
        return
    to_remove = db.query(ConfigSnapshot).order_by(ConfigSnapshot.created_at.desc()).offset(max_keep).all()
    for snap in to_remove:
        # Delete the dated snapshot file on disk to save space, but KEEP the
        # ConfigSnapshot DB record. Audit events reference it via snapshot_id
        # FK, and nulling that FK would make them reappear as "pending changes"
        # in the audit log. The DB record is also needed for rollback.
        if snap.snapshot_path and os.path.exists(snap.snapshot_path):
            try:
                os.remove(snap.snapshot_path)
            except OSError:
                pass
        # Mark the snapshot as pruned so the UI/rollback can show it's no
        # longer available on disk, but keep the row for FK integrity.
        snap.snapshot_path = ""
        db.commit()


def _build_snapshot_diff(configs: dict[str, str], previous: dict[str, str]) -> str:
    """Build a combined unified diff for all generated artifacts.

    Every user can read the history, so credentials are masked, as in the
    preview and the diff of unapplied changes.
    """
    from .policy_agent import redact_bundle_text

    parts: list[str] = []
    for label, current in configs.items():
        old = previous.get(label) or ""
        if label == "policy-agent.json":
            old, current = redact_bundle_text(old), redact_bundle_text(current)
        diff = "\n".join(
            difflib.unified_diff(
                old.splitlines(),
                current.splitlines(),
                fromfile=f"{label}.applied",
                tofile=label,
                lineterm="",
            )
        )
        if diff:
            parts.append(f"--- {label} ---\n{diff}")
    return "\n\n".join(parts)


def save_config_snapshot(
    db: Session,
    artifacts: dict[str, str],
    previous_artifacts: dict[str, str] | None = None,
    created_by: str | None = None,
    comment: str | None = None,
) -> Any:
    """Persist a JSON snapshot of all configuration tables.

    The snapshot lives next to the applied angie config so it can be restored
    later to discard unapplied changes. A dated copy is also kept in the
    snapshots directory so users can roll back to any previous apply.
    """
    from ..models.models import ConfigSnapshot

    snapshot = _build_db_snapshot(db)
    timestamp = datetime.now(UTC).strftime("%Y%m%d%H%M%S_%f")
    snapshot_dir = _snapshots_dir()
    dated_path = os.path.join(snapshot_dir, f"snapshot_{timestamp}.json")

    _write_db_snapshot(snapshot, _snapshot_path())
    _write_db_snapshot(snapshot, dated_path)

    diff = _build_snapshot_diff(artifacts, previous_artifacts or {})
    record = ConfigSnapshot(
        created_by=created_by,
        comment=comment,
        diff=diff,
        snapshot_path=dated_path,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    # Record the timestamp of this apply as the "last applied" marker.
    # The audit log uses this (not snapshot_id FKs) to determine which
    # events are pending vs applied — see audit_events.py.
    set_setting(db, "last_applied_at", (record.created_at or datetime.now(UTC)).isoformat())

    try:
        _prune_snapshots(db)
    except Exception as e:
        logger.warning("Snapshot pruning failed (non-fatal): %s", e)
        db.rollback()
    return record


def discard_config_snapshot(db: Session, snapshot_id: int | None) -> None:
    """Remove the snapshot of an apply that Angie rejected."""
    from ..models.models import ConfigSnapshot

    record = db.get(ConfigSnapshot, snapshot_id) if snapshot_id else None
    if record is None:
        return
    if record.snapshot_path and os.path.exists(record.snapshot_path):
        os.remove(record.snapshot_path)
    db.delete(record)
    db.commit()


def _parse_value(value: Any, col: Any) -> Any:
    if value is None:
        return None
    if isinstance(col.type, DateTime) and isinstance(value, str):
        return datetime.fromisoformat(value)
    return value


def _reset_sequences(db: Session, snapshot: dict[str, list[dict[str, Any]]]) -> None:
    """Reset auto-increment sequences after a snapshot restore.

    On SQLite, updates the sqlite_sequence table so the next insert doesn't
    reuse an ID from the restored rows. On PostgreSQL, uses setval() to
    advance sequences past the highest restored ID.
    """
    if settings.DATABASE_URL.startswith("sqlite"):
        res = db.execute(text("SELECT name FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'"))
        if not res.fetchone():
            return
        for table in Base.metadata.sorted_tables:
            if table.name in _SNAPSHOT_EXCLUDED or table.name not in snapshot:
                continue
            rows = snapshot[table.name]
            ids = [r.get("id") for r in rows if r.get("id") is not None]
            if not ids:
                continue
            db.execute(
                text("INSERT OR REPLACE INTO sqlite_sequence(name, seq) VALUES (:name, :seq)"),
                {"name": table.name, "seq": max(ids)},
            )
        db.commit()
    else:
        for table in Base.metadata.sorted_tables:
            if table.name in _SNAPSHOT_EXCLUDED or table.name not in snapshot:
                continue
            rows = snapshot[table.name]
            ids = [r.get("id") for r in rows if r.get("id") is not None]
            if not ids:
                continue
            # Find the sequence backing the 'id' column (if any) and reset it.
            pk_col = next((c for c in table.columns if c.name == "id"), None)
            if pk_col is None:
                continue
            seq_result = db.execute(text(f"SELECT pg_get_serial_sequence('{table.name}', 'id')")).scalar()
            if seq_result:
                db.execute(text(f"SELECT setval('{seq_result}', {max(ids)}, true)"))
        db.commit()


def _clear_excluded_table_fks(db: Session) -> None:
    """Clear FK references from excluded (runtime) tables to included (config) tables.

    Excluded tables contain runtime/observational data that shouldn't be reverted.
    But some have FK constraints to config tables that ARE being deleted+restored.
    On PostgreSQL, deleting a config row that's still referenced by an excluded
    table raises a ForeignKeyViolation and aborts the transaction. On SQLite, FK
    enforcement is off by default so this silently succeeds.

    For nullable FKs: SET NULL (preserves observational data, detaches from config).
    For non-nullable FKs: DELETE the rows (can't preserve them without the parent).
    Those of waf_rule_versions come back with their policies, see _waf_versions_to_keep.
    """
    included_table_names = {t.name for t in Base.metadata.sorted_tables if t.name not in _SNAPSHOT_EXCLUDED}
    for table in Base.metadata.sorted_tables:
        if table.name not in _SNAPSHOT_EXCLUDED:
            continue
        for fk in table.foreign_keys:
            ref_table_name = fk.column.table.name
            if ref_table_name not in included_table_names:
                continue
            col = fk.parent
            if col.nullable:
                db.execute(table.update().values({col.name: None}))
            else:
                db.execute(table.delete())


def _keep_current_settings(db: Session, snapshot: dict[str, list[dict[str, Any]]]) -> None:
    """Replace the ``_KEPT_SETTINGS`` in a loaded snapshot with those in the database."""
    table = Base.metadata.tables["settings"]
    current = db.execute(select(table).where(table.c.key.in_(_KEPT_SETTINGS))).mappings().all()
    keys = {row["key"] for row in current}
    rows = [row for row in snapshot.get("settings", []) if row["key"] not in keys]
    # New IDs, because the snapshot may use the current ones for other settings.
    first_id = max((row["id"] for row in rows), default=0) + 1
    snapshot["settings"] = rows + [{**row, "id": i} for i, row in enumerate(current, first_id)]


def _keep_current_agent_tokens(db: Session, snapshot: dict[str, list[dict[str, Any]]]) -> None:
    """Give the agents in a loaded snapshot the access tokens they have now.

    A token that was replaced may have leaked, so it must not work again. An
    agent that was deleted since comes back without a token.
    """
    table = Base.metadata.tables["agent_identities"]
    # Another agent can have the ID by now, but not the same creation time.
    current = {(row["id"], row["created_at"]): row for row in db.execute(select(table)).mappings()}
    for row in snapshot.get(table.name, []):
        created_at = _parse_value(row.get("created_at"), table.c.created_at)
        now = current.get((row["id"], created_at), {})
        for col in ("pat_hash", "pat_prefix"):
            row[col] = now.get(col)


def _waf_versions_to_keep(db: Session, snapshot: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """The saved versions of the WAF policies that come back. They are there to
    go back to, but cannot stay while the policies are replaced."""
    versions, rules = (Base.metadata.tables[name] for name in ("waf_rule_versions", "waf_rules"))
    # Another policy can have the ID by now, but not the same creation time.
    back = {(row["id"], _parse_value(row.get("created_at"), rules.c.created_at)) for row in snapshot.get(rules.name, [])}
    same = [row.id for row in db.execute(select(rules.c.id, rules.c.created_at)) if (row.id, row.created_at) in back]
    kept = [dict(row) for row in db.execute(select(versions).where(versions.c.waf_rule_id.in_(same))).mappings()]
    # From keep_idle: once, however often this state comes back. The database
    # gives them an ID, or its next one would be taken.
    known = {(row["waf_rule_id"], row["version"]) for row in kept}
    return kept + [
        {name: _parse_value(value, versions.c[name]) for name, value in row.items() if name != "id"}
        for row in snapshot.pop(versions.name, [])
        if (row["waf_rule_id"], row["version"]) not in known
    ]


def slow_start_in_seconds(snapshot: dict[str, list[dict[str, Any]]]) -> None:
    """Convert servers that were saved when slow start was in milliseconds, as
    the migration did with those in the database."""
    for row in snapshot.get("servers", []):
        if (row.get("slowstart") or 0) > MAX_SLOWSTART:
            row["slowstart"] = min(max(row["slowstart"] // 1000, 1), MAX_SLOWSTART)


def drop_disk_cache_switch(snapshot: dict[str, Any]) -> None:
    """Convert a state from when a global setting allowed the disk cache, as the
    migration did with the one in the database. Without a value in the state,
    the environment decided, which is not known: the backends stay as they are."""
    switch = next((row for row in snapshot.get("settings", []) if row["key"] == "disk_cache_enabled"), None)
    if not switch:
        return
    snapshot["settings"].remove(switch)
    # Something like Terraform can still set it, but it has no effect any more.
    if snapshot.get(DISK_CACHE_MARK) or str(switch["value"]).lower() in ("true", "1", "yes"):
        return
    for row in snapshot.get("cache_configs", []):
        row["disk_cache_enabled"] = False


def load_config_snapshot(db: Session, path: str | None = None) -> None:
    """Restore configuration tables from a saved JSON snapshot."""
    path = path or _snapshot_path()
    if not os.path.exists(path):
        raise FileNotFoundError(f"No configuration snapshot exists at {path}")

    with open(path) as f:
        snapshot = json.load(f)

    _keep_current_settings(db, snapshot)
    _keep_current_agent_tokens(db, snapshot)
    slow_start_in_seconds(snapshot)
    drop_disk_cache_switch(snapshot)
    waf_before_limits.keep_idle(snapshot)
    waf_versions = _waf_versions_to_keep(db, snapshot)
    sorted_tables = list(Base.metadata.sorted_tables)
    # Clear FK references from excluded (runtime) tables to config tables that
    # are about to be deleted. Without this, PostgreSQL raises a FK violation
    # (e.g. waf_rule_versions → waf_rules) and aborts the entire transaction.
    _clear_excluded_table_fks(db)
    # Delete in reverse dependency order to avoid FK errors.
    for table in reversed(sorted_tables):
        if table.name in _SNAPSHOT_EXCLUDED:
            continue
        db.execute(table.delete())

    # Insert in dependency order.
    for table in sorted_tables:
        if table.name in _SNAPSHOT_EXCLUDED or table.name not in snapshot:
            continue
        rows = snapshot[table.name]
        if not rows:
            continue
        cleaned_rows = []
        for row in rows:
            cleaned = {col.name: _parse_value(row.get(col.name), col) for col in table.columns if col.name in row}
            cleaned_rows.append(cleaned)
        # A user or script that was deleted since does not come back, so rows
        # that belong to it cannot either.
        for fk in table.foreign_keys:
            if fk.column.table.name in _SNAPSHOT_EXCLUDED:
                parents = {None, *db.scalars(select(fk.column))}
                cleaned_rows = [row for row in cleaned_rows if row.get(fk.parent.name) in parents]
        if cleaned_rows:
            db.execute(table.insert(), cleaned_rows)

    for row in waf_versions:
        db.execute(Base.metadata.tables["waf_rule_versions"].insert().values(row))

    refuse_restored_name_clashes(db)
    db.commit()
    _reset_sequences(db, snapshot)
    if "verified_bots" not in snapshot:
        # Snapshot predates verified bots: restore the shipped core pack
        # (disabled) instead of leaving the catalog empty.
        from .verified_bots import seed_core_pack

        seed_core_pack(db)
