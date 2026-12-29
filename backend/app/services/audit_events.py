"""Audit event query and export helpers.

Snapshot association is computed dynamically from timestamps rather than
written to the ``snapshot_id`` column at apply time.  The ``last_applied_at``
setting (a single timestamp persisted on every apply) is the source of truth
for pending vs applied.  Individual ``ConfigSnapshot`` records are used
best-effort for grouping events under the apply that bundled them; if a
snapshot record is pruned, its events still show as applied via
``last_applied_at`` and fall into an "Earlier applies" bucket.
"""

import csv
import io
import json
from bisect import bisect_left
from datetime import UTC, datetime

from sqlalchemy import and_, distinct, or_
from sqlalchemy.orm import Session

from ..models.models import AuditEvent
from ..models.tasks import ConfigSnapshot
from ..schemas.audit import AuditEventFilterOptions, AuditEventResponse


def _parse_iso(dt_str: str | None) -> datetime | None:
    if not dt_str:
        return None
    dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
    if dt.tzinfo:
        dt = dt.astimezone(UTC).replace(tzinfo=None)
    return dt


def _get_last_applied_at(db: Session) -> datetime | None:
    """Return the timestamp of the last successful config apply.

    Reads the ``last_applied_at`` setting (set by ``save_config_snapshot``).
    Falls back to the latest ``ConfigSnapshot.created_at`` if the setting
    is missing (e.g. pre-migration databases).  Returns ``None`` if no
    apply has ever happened.
    """
    from .settings import get_setting

    val = get_setting(db, "last_applied_at", "")
    if val:
        try:
            dt = datetime.fromisoformat(val)
            if dt.tzinfo:
                dt = dt.astimezone(UTC).replace(tzinfo=None)
            return dt
        except (ValueError, TypeError):
            pass
    # Fallback: use the latest snapshot's created_at
    snap = db.query(ConfigSnapshot).order_by(ConfigSnapshot.created_at.desc()).first()
    return snap.created_at if snap else None


def _applying_snapshot(event: AuditEvent, snapshots: list[ConfigSnapshot]) -> ConfigSnapshot | None:
    """The first of the snapshots (oldest first) that was not made before the event.

    None if there is none. Also None before the oldest one if others were
    deleted: one of those may have been the first.

    The app keeps them all now, so only an older database can miss some. IDs
    count from 1, so a higher one at the start is taken as a sign of that. It
    can be wrong, as a failed insert uses up an ID, too. Then the event is shown
    as applied earlier, without a number, but never with that of another apply.
    """
    position = bisect_left(snapshots, event.created_at, key=lambda snap: snap.created_at)
    if position == len(snapshots):
        return None
    found = snapshots[position]
    if position == 0 and found.id > 1 and event.created_at < found.created_at:
        return None
    return found


def _is_change(event: AuditEvent) -> bool:
    """Whether it changed something that has to be applied. As _CHANGES."""
    return bool(event.config_change) and not 400 <= (event.status_code or 0) < 500


# A request that was refused (4xx) changed nothing. After an error of the server, nobody knows.
_CHANGES = and_(
    AuditEvent.config_change.is_(True),
    or_(AuditEvent.status_code.is_(None), AuditEvent.status_code < 400, AuditEvent.status_code >= 500),
)


def _compute_snapshot_for_events(events: list[AuditEvent], db: Session) -> dict[int, ConfigSnapshot | None]:
    """Map each event to its applying snapshot (best-effort).

    Returns ``{event_id: ConfigSnapshot or None}``, see ``_applying_snapshot``.
    """
    if not events:
        return {}
    snapshots = db.query(ConfigSnapshot).order_by(ConfigSnapshot.created_at.asc()).all()
    return {event.id: _applying_snapshot(event, snapshots) for event in events}


def _build_audit_event_query(
    db: Session,
    username: str | None = None,
    action: str | None = None,
    resource: str | None = None,
    ip_address: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    has_snapshot: bool | None = None,
    failed: bool | None = None,
    exact: bool = False,
):
    def matches(column, value: str):
        return column == value if exact else column.ilike(f"%{value}%")

    # The ID decides between events of the same moment, so that their order stays.
    query = db.query(AuditEvent).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
    if username:
        query = query.filter(matches(AuditEvent.username, username))
    if action:
        query = query.filter(matches(AuditEvent.action, action))
    if resource:
        query = query.filter(or_(matches(AuditEvent.resource_type, resource), matches(AuditEvent.resource_id, resource)))
    if ip_address:
        query = query.filter(matches(AuditEvent.ip_address, ip_address))
    if failed is not None:
        query = query.filter(AuditEvent.status_code >= 400 if failed else AuditEvent.status_code < 400)
    if start:
        query = query.filter(AuditEvent.created_at >= start)
    if end:
        query = query.filter(AuditEvent.created_at <= end)
    if has_snapshot is not None:
        # What needs no apply (sign-ins, users, validation, and so on) is neither pending nor applied.
        query = query.filter(_CHANGES)
        last_applied = _get_last_applied_at(db)
        if last_applied:
            query = query.filter(
                AuditEvent.created_at <= last_applied if has_snapshot else AuditEvent.created_at > last_applied
            )
        elif has_snapshot:
            query = query.filter(False)
    return query


def list_audit_events(
    db: Session,
    limit: int = 100,
    username: str | None = None,
    action: str | None = None,
    resource: str | None = None,
    ip_address: str | None = None,
    from_date: str | None = None,
    to_date: str | None = None,
    has_snapshot: bool | None = None,
    failed: bool | None = None,
    exact: bool = False,
):
    start = _parse_iso(from_date)
    end = _parse_iso(to_date)
    query = _build_audit_event_query(
        db, username, action, resource, ip_address, start, end, has_snapshot, failed, exact
    )
    events = query.limit(limit).all()

    # Compute snapshot association dynamically from timestamps.
    snap_map = _compute_snapshot_for_events(events, db)
    snap_ids = {s.id for s in snap_map.values() if s}
    snaps = (
        {s.id: s for s in db.query(ConfigSnapshot).filter(ConfigSnapshot.id.in_(snap_ids)).all()} if snap_ids else {}
    )
    last_applied = _get_last_applied_at(db)

    result = []
    for e in events:
        resp = AuditEventResponse.model_validate(e)
        # Determine applied status from last_applied_at timestamp.
        is_applied = bool(last_applied and e.created_at <= last_applied)
        if _is_change(e):
            resp.state = "applied" if is_applied else "pending"
        if is_applied:
            applying = snap_map.get(e.id)
            if applying:
                resp.snapshot_id = applying.id
                resp.snapshot_comment = applying.comment
                resp.snapshot_created_at = applying.created_at
            else:
                # Applied but the snapshot record was pruned.  Keep
                # snapshot_id null but set snapshot_created_at so the
                # frontend can group into "Earlier applies".
                resp.snapshot_id = None
                resp.snapshot_comment = None
                resp.snapshot_created_at = last_applied
        else:
            resp.snapshot_id = None
            resp.snapshot_comment = None
            resp.snapshot_created_at = None
        result.append(resp)
    return result


def export_audit_events_csv(
    db: Session,
    username: str | None = None,
    action: str | None = None,
    resource: str | None = None,
    ip_address: str | None = None,
    from_date: str | None = None,
    to_date: str | None = None,
    has_snapshot: bool | None = None,
    failed: bool | None = None,
    exact: bool = False,
) -> str:
    start = _parse_iso(from_date)
    end = _parse_iso(to_date)
    query = _build_audit_event_query(
        db, username, action, resource, ip_address, start, end, has_snapshot, failed, exact
    )

    # Pre-fetch snapshots (small list) and last_applied_at for dynamic lookup.
    snapshots = db.query(ConfigSnapshot).order_by(ConfigSnapshot.created_at.asc()).all()
    last_applied = _get_last_applied_at(db)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "created_at",
            "user_id",
            "username",
            "action",
            "method",
            "path",
            "resource_type",
            "resource_id",
            "status_code",
            "ip_address",
            "payload",
            "snapshot_id",
            "config_change",
        ]
    )
    for event in query.yield_per(1000):
        # Compute applying snapshot from timestamps.
        applying = None
        if last_applied and event.created_at <= last_applied:
            applying = _applying_snapshot(event, snapshots)
        writer.writerow(
            [
                event.id,
                event.created_at.isoformat() if event.created_at else "",
                event.user_id or "",
                event.username or "",
                event.action,
                event.method,
                event.path,
                event.resource_type or "",
                event.resource_id or "",
                event.status_code or "",
                event.ip_address or "",
                json.dumps(event.payload) if event.payload else "",
                applying.id if applying else "",
                "true" if event.config_change else "false",
            ]
        )
    return output.getvalue()


def get_audit_event_filter_options(db: Session) -> AuditEventFilterOptions:
    """Return distinct values for audit event filter dropdowns."""
    usernames = [
        r[0]
        for r in db.query(distinct(AuditEvent.username))
        .filter(AuditEvent.username.isnot(None))
        .order_by(AuditEvent.username)
        .all()
    ]
    actions = [r[0] for r in db.query(distinct(AuditEvent.action)).order_by(AuditEvent.action).all()]
    resource_types = [
        r[0]
        for r in db.query(distinct(AuditEvent.resource_type))
        .filter(AuditEvent.resource_type.isnot(None))
        .order_by(AuditEvent.resource_type)
        .all()
    ]
    ip_addresses = [
        r[0]
        for r in db.query(distinct(AuditEvent.ip_address))
        .filter(AuditEvent.ip_address.isnot(None))
        .order_by(AuditEvent.ip_address)
        .all()
    ]
    return AuditEventFilterOptions(
        usernames=usernames,
        actions=actions,
        resource_types=resource_types,
        ip_addresses=ip_addresses,
    )
