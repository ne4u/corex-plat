"""Page Protect sampler — stores CSP reports and asset beacons.

Reads the log lines of Angie's stdout via the runtime backend. With
``PAGE_PROTECT_EVENTS_VIA_VECTOR`` they are in ``page_protect_events.jsonl``
instead, which Vector writes (WAF-log style byte-offset tail). Where neither
can be read, as in Docker Swarm, the policy agents put them into a Valkey
stream (``share_events`` in their bundle).
"""

import json
import logging
import os
import threading
import time
from datetime import UTC, datetime

from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from ..core import leader, valkey_client
from ..core.config import get_settings
from ..core.database import SessionLocal
from ..models.auth import Setting
from . import tail_state
from .page_protect import (
    get_page_protect_settings,
    is_beacon_self_report,
    is_page_protect_enabled,
    parse_beacon_data,
    parse_csp_report,
    prune_csp_reports,
    prune_stale_scripts,
    store_beacon_resources,
    store_csp_report,
)
from .runtime import NullRuntime, get_runtime
from .vector_pipeline import page_protect_events_via_vector

logger = logging.getLogger(__name__)

settings = get_settings()

# Valkey stream of the policy agents (EVENTS_KEY in page_protect.rs). An entry
# has one field, `csp_report` or `asset_beacon`, with the body as it came in.
EVENTS_STREAM = "pp:events"
EVENTS_BATCH = 200
# Setting with the ID of the last entry that is in the database.
EVENTS_LAST_ID = "page_protect_events_last_id"

_last_prune_at = 0.0  # throttle DB prune to once per hour


def events_via_agent(db: Session) -> bool:
    """True when the policy agents have to hand over the events, because this
    process cannot read the proxy's log: Swarm gives it no Docker socket, and
    its proxies may run on other nodes."""
    if page_protect_events_via_vector(db):
        return False
    return settings.SWARM_MODE or isinstance(get_runtime(), NullRuntime)


def _offset_path() -> str:
    base = os.path.dirname(settings.ANGIE_CONFIG_PATH) or "."
    return os.path.join(base, ".page_protect_sampler_offset")


def _events_offset_path() -> str:
    base = os.path.dirname(_events_path()) or "."
    return os.path.join(base, ".page_protect_events_offset")


def _events_path() -> str:
    return getattr(
        settings,
        "PAGE_PROTECT_EVENTS_PATH",
        "/app/data/page_protect_events.jsonl",
    )


def _read_offset() -> float | None:
    """Read the last-seen Docker log timestamp (unix seconds) from disk."""
    try:
        with open(_offset_path()) as f:
            val = f.read().strip()
            return float(val) if val else None
    except Exception:
        return None


def _write_offset(ts: float | None) -> None:
    try:
        with open(_offset_path(), "w") as f:
            f.write(str(ts) if ts is not None else "")
    except Exception:
        pass


def _parse_log_line(line: str) -> dict | None:
    """Parse a HAProxy JSON log line and return it if it has a csp_report or asset_beacon field."""
    line = line.strip()
    if not line:
        return None
    # Docker timestamps=True prepends an ISO timestamp followed by a space.
    docker_ts = None
    parts = line.split(" ", 1)
    if len(parts) == 2 and (parts[0].endswith("Z") or "T" in parts[0]):
        docker_ts, log_line = parts[0], parts[1]
    else:
        log_line = line
    try:
        parsed = json.loads(log_line)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    csp_report = parsed.get("csp_report")
    # "-" is HAProxy's empty-value marker (emitted when the variable is unset,
    # now wrapped in quotes by the log format so it's valid JSON).
    # Treat it the same as missing/empty.
    if not csp_report or csp_report == "-":
        csp_report = None
    asset_beacon = parsed.get("asset_beacon")
    if not asset_beacon or asset_beacon == "-":
        asset_beacon = None
    if not csp_report and not asset_beacon:
        return None
    return {
        "docker_ts": docker_ts,
        "parsed": parsed,
        "csp_report": csp_report,
        "asset_beacon": asset_beacon,
    }


def _docker_ts_to_unix(ts_str: str) -> float | None:
    """Convert a Docker ISO timestamp string to unix seconds."""
    try:
        # Docker uses ISO 8601 with nanosecond precision sometimes; trim to microseconds.
        ts_str = ts_str.rstrip("Z")
        if "." in ts_str:
            dt = datetime.fromisoformat(ts_str)
        else:
            dt = datetime.fromisoformat(ts_str)
        return dt.replace(tzinfo=UTC).timestamp()
    except Exception:
        return None


def _process_entry(db: Session, entry: dict, beacon_script_path: str) -> int:
    stored = 0
    parsed_log = entry["parsed"]
    client_ip = parsed_log.get("client")
    backend_name = parsed_log.get("backend")
    listener_name = parsed_log.get("frontend")

    csp_body = entry.get("csp_report")
    if csp_body:
        if isinstance(csp_body, (dict, list)):
            csp_body = json.dumps(csp_body)
        report = parse_csp_report(csp_body)
        if report and not is_beacon_self_report(report, beacon_script_path):
            store_csp_report(
                db,
                report,
                client_ip=client_ip,
                backend_name=backend_name,
                listener_name=listener_name,
            )
            stored += 1

    beacon_body = entry.get("asset_beacon")
    if beacon_body:
        resources = parse_beacon_data(beacon_body)
        if resources:
            beacon_stored = store_beacon_resources(
                db, resources, backend_name=backend_name, client_ip=client_ip
            )
            if beacon_stored:
                logger.info(
                    "Stored %d resources from beacon (page=%s)",
                    beacon_stored,
                    parsed_log.get("path", "?"),
                )
    return stored


def _process_entries(db: Session, entries: list[dict]) -> int:
    """Add the entries to the session; returns the number of CSP reports.

    Anybody can post these. One that the database refuses, e.g. for a NUL
    character, is left out: it would else come back with every round, and
    nothing after it would ever be stored."""
    stored = 0
    beacon_script_path = get_page_protect_settings(db).get("beacon_script_path") or ""
    for entry in entries:
        try:
            with db.begin_nested():
                stored += _process_entry(db, entry, beacon_script_path)
        except OperationalError:
            raise  # the database, not the entry
        except Exception as exc:
            logger.warning("Left out a Page Protect event that cannot be stored: %s", type(exc).__name__)
    return stored


def _entry_id(text: str) -> tuple[int, int]:
    ms, _, seq = text.partition("-")
    return int(ms), int(seq or 0)


def _entries_after(client, last_id: str | None) -> list[tuple[str, dict]]:
    """The next entries after the one with this ID."""
    if last_id:
        rows = client.xrange(EVENTS_STREAM, min=f"({last_id}", count=EVENTS_BATCH)
        if rows or not client.xlen(EVENTS_STREAM):
            return rows
        # What is there is not after ours. Either it is stored and could not be
        # deleted, or Valkey began a new stream and its clock was ahead before.
        # IDs only rise in a stream, so the highest it ever gave tells.
        highest = client.xinfo_stream(EVENTS_STREAM)["last-generated-id"]
        if _entry_id(highest) >= _entry_id(last_id):
            return []
    return client.xrange(EVENTS_STREAM, count=EVENTS_BATCH)


def _lock_last_id(db: Session) -> Setting:
    """The row with the ID of the last entry, locked: only one at a time reads."""
    row = db.query(Setting).filter(Setting.key == EVENTS_LAST_ID).populate_existing().with_for_update()
    if row.first() is None:
        try:
            with db.begin_nested():
                db.add(Setting(key=EVENTS_LAST_ID))
        except IntegrityError:
            pass  # another one has just made it
    return row.one()


def _sample_from_agents(db: Session) -> int:
    """Store what the policy agents put into Valkey; returns the CSP reports.

    The ID of the last entry is committed along with the entries. So each is
    stored once, also if this stops halfway or runs twice at a time."""
    client = valkey_client._get_client()
    if client is None:
        logger.warning("No Valkey connection; cannot get Page Protect events from the policy agents")
        return 0
    stored = 0
    try:
        while True:
            last = _lock_last_id(db)
            rows = _entries_after(client, last.value)
            if not rows:
                db.commit()
                return stored
            stored += _process_entries(
                db,
                [
                    {"parsed": {}, "csp_report": body.get("csp_report"), "asset_beacon": body.get("asset_beacon")}
                    for _, body in rows
                ],
            )
            last.value = rows[-1][0]
            db.commit()
            client.xdel(EVENTS_STREAM, *(entry_id for entry_id, _ in rows))
    except Exception:
        valkey_client._reset_client()
        raise


def _events_max_bytes() -> int:
    return int(getattr(settings, "PAGE_PROTECT_EVENTS_MAX_BYTES", 8 * 1024 * 1024) or (8 * 1024 * 1024))


def _rotate_events_file(live: str, state: dict) -> dict:
    """Rename live JSONL to .1 once it exceeds the retention budget.

    Mirrors the WAF sampler: rename preserves Vector's checksum fingerprint;
    unread offsets carry into .1. The live file is recreated on Vector's next write.
    """
    rotated = live + ".1"
    if not os.path.exists(live):
        return state
    try:
        if os.path.getsize(live) <= _events_max_bytes():
            return state
    except OSError:
        return state
    try:
        if os.path.exists(rotated):
            os.remove(rotated)
        os.rename(live, rotated)
        state = {
            "live": 0,
            "live_ino": 0,
            "rotated": int(state.get("live", 0)),
            "rotated_ino": os.stat(rotated).st_ino,
        }
        logger.info("Rotated Page Protect events file to %s", rotated)
    except OSError as exc:
        logger.warning("Failed to rotate Page Protect events file: %s", exc)
    return state


def _sample_from_events_file(
    db: Session, force_recent: bool = False
) -> tuple[int, dict] | tuple[None, None]:
    """Tail Vector's page_protect_events.jsonl.

    Returns ``(stored, pending_offsets)`` or ``(None, None)`` if the file is
    absent. Offsets are returned for the caller to persist only after a
    successful DB commit.
    """
    live = _events_path()
    rotated = live + ".1"
    if not os.path.exists(live) and not os.path.exists(rotated):
        return None, None
    if force_recent and os.path.exists(live):
        size = os.path.getsize(live)
        state = {"live": max(0, size - 262_144), "live_ino": 0, "rotated": 0, "rotated_ino": 0}
    else:
        state = tail_state.reconcile(
            tail_state.read_offsets(_events_offset_path()), live, rotated
        )
    stored = 0
    for path, key in ((rotated, "rotated"), (live, "live")):
        if not os.path.exists(path):
            state[key] = 0
            continue
        offset = int(state.get(key, 0))
        size = os.path.getsize(path)
        if size < offset:
            offset = 0
        entries: list[dict] = []
        with open(path, encoding="utf-8", errors="replace") as f:
            f.seek(offset)
            for line in f:
                entry = _parse_log_line(line)
                if entry:
                    entries.append(entry)
            state[key] = f.tell()
        stored += _process_entries(db, entries)
    return stored, state



def sample_csp_reports(force_recent: bool = False) -> int:
    """One sampling cycle: read CSP/beacon events, store them.

    Reads what the policy agents hand over where they have to. Otherwise
    reads Vector's page_protect_events.jsonl if there is one, and Angie's
    stdout unless that file is there and gets the events. A file from before
    Vector was turned off must not hide what is on stdout since.

    If ``force_recent`` is True, ignore the saved offset (file: start of
    file; Docker: last 10 minutes).
    """
    db: Session | None = None
    try:
        db = SessionLocal()
        pp_settings = get_page_protect_settings(db)
        retention_days = pp_settings.get("report_retention_days", 7)

        via_agent = events_via_agent(db)
        # First, as it commits, and the offsets of the file are not saved yet.
        stored = _sample_from_agents(db) if via_agent else 0
        file_stored, pending_offsets = _sample_from_events_file(db, force_recent=force_recent)
        stored += file_stored or 0
        max_ts: float | None = None
        runtime = None
        if not via_agent and (file_stored is None or not page_protect_events_via_vector(db)):
            runtime = get_runtime()
        if runtime is not None and not runtime.is_available():
            logger.debug("Runtime unavailable; not reading Page Protect events from stdout")
            if file_stored is None:
                return 0
            runtime = None
        if runtime is not None:
            if force_recent:
                cutoff = int(time.time()) - 600
                raw = runtime.dataplane_logs(since=cutoff, timestamps=True)
            else:
                last_ts = _read_offset()
                if last_ts is not None:
                    raw = runtime.dataplane_logs(since=int(last_ts) + 1, timestamps=True)
                else:
                    cutoff = int(time.time()) - 300
                    raw = runtime.dataplane_logs(since=cutoff, timestamps=True)

            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", errors="replace")

            entries: list[dict] = []
            for line in raw.splitlines():
                entry = _parse_log_line(line)
                if not entry:
                    continue
                if entry.get("docker_ts"):
                    ts_unix = _docker_ts_to_unix(entry["docker_ts"])
                    if ts_unix and (max_ts is None or ts_unix > max_ts):
                        max_ts = ts_unix
                entries.append(entry)
            stored += _process_entries(db, entries)

        db.commit()
        if stored:
            logger.info("Stored %d CSP reports from Page Protect events", stored)

        # Persist file offsets only after a successful commit so a failed
        # transaction retries the same bytes on the next poll.
        if pending_offsets is not None:
            tail_state.write_offsets(_events_offset_path(), pending_offsets)
            pending_offsets = _rotate_events_file(_events_path(), pending_offsets)
            tail_state.write_offsets(_events_offset_path(), pending_offsets)

        # Prune old reports (throttled to once per hour)
        global _last_prune_at
        now = time.monotonic()
        if now - _last_prune_at >= 3600:
            _last_prune_at = now
            try:
                pruned = prune_csp_reports(db, retention_days)
                if pruned:
                    logger.debug("Pruned %d old CSP reports", pruned)
            except Exception:
                pass

            # Prune stale scripts (not seen in traffic or successfully hashed)
            try:
                stale_days = pp_settings.get("auto_prune_stale_days", 7)
                if stale_days and stale_days > 0:
                    pruned_scripts = prune_stale_scripts(db, stale_days)
                    if pruned_scripts:
                        logger.info("Pruned %d stale scripts (stale > %d days)", pruned_scripts, stale_days)
            except Exception:
                pass

        # Update the watermark
        if max_ts is not None:
            _write_offset(max_ts)

        return stored
    except Exception as exc:
        logger.exception("Failed to sample CSP reports: %s", exc)
        return 0
    finally:
        if db:
            try:
                db.close()
            except Exception:
                pass


def _monitoring_on() -> bool:
    db = SessionLocal()
    try:
        return is_page_protect_enabled(db)
    finally:
        db.close()


def _sampler_loop() -> None:
    # Stagger: offset 3s within the 10s window so this doesn't fire
    # simultaneously with the WAF metrics sampler or MCP catalog sync.
    time.sleep(3)
    while True:
        try:
            time.sleep(settings.PAGE_PROTECT_SAMPLER_INTERVAL_SECONDS)
            leader.pause_while_lost()
            if _monitoring_on():
                sample_csp_reports()
        except Exception as exc:
            logger.exception("Page Protect sampler loop error: %s", exc)


def start_page_protect_sampler() -> None:
    thread = threading.Thread(target=_sampler_loop, daemon=True)
    thread.start()
