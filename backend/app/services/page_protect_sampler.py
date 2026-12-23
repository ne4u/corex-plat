"""Page Protect sampler — stores CSP reports and asset beacons.

Prefer the Vector-filtered ``page_protect_events.jsonl`` sink (WAF-log style
byte-offset tail). Fall back to Angie container stdout via the runtime
backend only when that file is absent (legacy / Vector disabled).
"""

import json
import logging
import os
import threading
import time
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from ..core import leader
from ..core.config import get_settings
from ..core.database import SessionLocal
from . import tail_state
from .page_protect import (
    get_page_protect_settings,
    is_beacon_self_report,
    parse_beacon_data,
    parse_csp_report,
    prune_csp_reports,
    prune_stale_scripts,
    store_beacon_resources,
    store_csp_report,
)
from .runtime import get_runtime

logger = logging.getLogger(__name__)

settings = get_settings()

_last_prune_at = 0.0  # throttle DB prune to once per hour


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


def _process_entries(db: Session, entries: list[dict]) -> int:
    stored = 0
    beacon_script_path = get_page_protect_settings(db).get("beacon_script_path") or ""
    for entry in entries:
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

    Prefers Vector's dedicated page_protect_events.jsonl sink. Falls back to
    Docker/Angie stdout only when that file is missing.

    If ``force_recent`` is True, ignore the saved offset (file: start of
    file; Docker: last 10 minutes).
    """
    db: Session | None = None
    try:
        db = SessionLocal()
        pp_settings = get_page_protect_settings(db)
        retention_days = pp_settings.get("report_retention_days", 7)

        file_stored, pending_offsets = _sample_from_events_file(db, force_recent=force_recent)
        if file_stored is not None:
            stored = file_stored
            max_ts = None
        else:
            pending_offsets = None
            runtime = get_runtime()
            if not runtime.is_available():
                logger.debug(
                    "Page Protect events file missing and runtime unavailable; skipping"
                )
                return 0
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

            stored = 0
            max_ts: float | None = None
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
            stored = _process_entries(db, entries)

        if stored:
            db.commit()
            logger.info("Stored %d CSP reports from Page Protect events", stored)
        elif pending_offsets is not None:
            # Advance the offset even when nothing was stored so we do not
            # re-scan empty / non-CSP lines forever.
            db.commit()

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


def _sampler_loop() -> None:
    # Stagger: offset 3s within the 10s window so this doesn't fire
    # simultaneously with the WAF metrics sampler or MCP catalog sync.
    time.sleep(3)
    while True:
        try:
            time.sleep(settings.PAGE_PROTECT_SAMPLER_INTERVAL_SECONDS)
            leader.pause_while_lost()
            sample_csp_reports()
        except Exception as exc:
            logger.exception("Page Protect sampler loop error: %s", exc)


def start_page_protect_sampler() -> None:
    thread = threading.Thread(target=_sampler_loop, daemon=True)
    thread.start()
