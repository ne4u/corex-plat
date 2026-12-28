import json
import logging
import os
import re
import threading
import time
from collections import defaultdict
from collections.abc import Iterator
from contextlib import ExitStack, suppress
from datetime import UTC, datetime, timedelta
from itertools import count
from typing import Any, BinaryIO

import geoip2.database
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..core import leader
from ..core.config import get_settings
from ..core.database import SessionLocal
from ..core.valkey_client import cache
from ..models.models import WafMetric
from . import agent_events, business_logic, tail_state
from .log_tail import drain_pair

logger = logging.getLogger(__name__)

settings = get_settings()

_ACTIONS = {
    "Access allowed": "allow",
    "Access denied": "deny",
    "Access dropped": "drop",
    "Access redirected": "redirect",
    "Warning": "pass",
}

_FIELD_RE = re.compile(r'\[(\w+) "([^"]*)"\]')
_ACTION_RE = re.compile(
    r"Coraza:\s*(Access allowed|Access denied|Access dropped|Access redirected|Warning)(?:\s+\(phase \d+\))?\."
)

# CRS anomaly-score messages include a varying total score. Collapse them into
# a single breakdown key so they group together when breaking down by message.
_ANOMALY_SCORE_RE = re.compile(r"^Inbound Anomaly Score Exceeded \(Total Score:?\s*[0-9]+\)$")


def _normalize_breakdown_value(breakdown: str, value: str) -> str:
    """Normalize a breakdown value for grouping.

    Currently collapses CRS "Inbound Anomaly Score Exceeded (Total Score N)"
    messages into a single "Inbound Anomaly Score Exceeded" key when breaking
    down by message.
    """
    if breakdown == "msg" and value and _ANOMALY_SCORE_RE.match(value):
        return "Inbound Anomaly Score Exceeded"
    return value


def _action_from_message(message: str) -> str:
    match = _ACTION_RE.search(message)
    if match:
        return _ACTIONS.get(match.group(1), "unknown")
    return "unknown"


def _parse_message(message: str) -> dict[str, Any]:
    fields: dict[str, str] = {}
    for key, value in _FIELD_RE.findall(message):
        if key in ("id", "severity", "msg", "uri", "client", "unique_id") and value:
            fields[key] = value

    if "client" not in fields:
        # Old-style log starts with [client "IP"]
        client_match = re.match(r'\[client "([^"]+)"\]', message)
        if client_match:
            fields["client"] = client_match.group(1)

    # If no [msg "..."] bracket was found, extract the free-text message:
    # the text between [client "..."] and the first [file "..."] (or end).
    if "msg" not in fields:
        msg_match = re.match(r'\[client "[^"]*"\]\s*(.+?)(?:\s*\[(?:file|line|id|severity|uri|unique_id)\s)|$', message)
        if msg_match:
            fields["msg"] = msg_match.group(1).strip()

    action = _action_from_message(message)
    return {
        "action": action,
        "rule_id": fields.get("id"),
        "severity": fields.get("severity"),
        "msg": fields.get("msg"),
        "client": fields.get("client"),
        "uri": fields.get("uri"),
        "unique_id": fields.get("unique_id"),
    }


def _stringify(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        # Postgres takes no NUL, and a rule's message can quote the request.
        return value.replace("\x00", "")
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value)
    return str(value)


def _action_from_match(match: dict[str, Any]) -> str | None:
    action = match.get("action")
    if isinstance(action, str) and action:
        return action
    if match.get("disruptive") is True:
        return "deny"
    if match.get("disruptive") is False:
        return "pass"
    msg = _stringify(match.get("msg") or match.get("message")) or ""
    if not msg:
        return None
    parsed_action = _action_from_message(msg)
    if parsed_action != "unknown":
        return parsed_action
    return None


def _extract_from_match(match: dict[str, Any], time: Any = None, level: Any = None) -> dict[str, Any] | None:
    if not isinstance(match, dict):
        return None
    if not any(
        match.get(k)
        for k in ("action", "rule_id", "id", "msg", "message", "client", "uri", "unique_id", "file", "severity")
    ):
        return None

    rule_id_raw = match.get("rule_id")
    if rule_id_raw is None:
        rule_id_raw = match.get("id")
    msg_raw = match.get("msg") or match.get("message")
    client_raw = match.get("client") or match.get("client_ip")
    uri_raw = match.get("uri") or match.get("path")

    parsed = {
        "time": _stringify(time),
        "level": _stringify(level),
        "action": _action_from_match(match),
        "rule_id": _stringify(rule_id_raw),
        "severity": _stringify(match.get("severity")),
        "msg": _stringify(msg_raw),
        "client": _stringify(client_raw),
        "uri": _stringify(uri_raw),
        "unique_id": _stringify(match.get("unique_id")),
        "host": _stringify(match.get("host")),
    }
    # For all requests of one program, whatever address and name it uses.
    if ja4 := match.get("ja4"):
        parsed["ja4"] = _stringify(ja4)
    # The policy agent writes one line per request, with the rules behind it.
    detail = match.get("detail")
    profile = detail.get("profile") if isinstance(detail, dict) else None
    if isinstance(profile, str) and (listener := re.fullmatch(r"listener_(\d+)", profile)):
        parsed["listener_id"] = int(listener[1])
    if isinstance(detail, dict):
        # The score is there if the CRS is. "noticed" is what matched and passed below it.
        parsed.update({k: detail[k] for k in ("score", "threshold", "noticed") if detail.get(k) is not None})
    rules = detail.get("rules") if isinstance(detail, dict) else None
    if isinstance(rules, list):
        parsed["rules"] = [
            {k: _stringify(rule.get(k)) for k in ("rule_id", "severity", "msg", "target")}
            for rule in rules
            if isinstance(rule, dict)
        ]
    return parsed


def _parse_line(line: str) -> dict[str, Any] | None:
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
        if not isinstance(data, dict):
            return None

        time = data.get("time") if "time" in data else data.get("timestamp")
        level = data.get("level")

        # New policy-agent main emits a zerolog JSON line with a "match" object.
        match = data.get("match")
        if isinstance(match, dict):
            parsed = _extract_from_match(match, time=time, level=level)
            if parsed:
                return parsed

        # Already-structured JSON, including the raw errorLog object itself.
        if any(k in data for k in ("action", "rule_id", "id")):
            return _extract_from_match(data, time=time, level=level)

        # Some SPOA versions put the structured error object under "message"/"msg".
        for key in ("message", "msg"):
            raw_msg = data.get(key)
            if isinstance(raw_msg, dict):
                parsed = _extract_from_match(raw_msg, time=time, level=level)
                if parsed:
                    return parsed

        # Bracketed string message wrapped in a zerolog JSON log line.
        raw_msg = data.get("message")
        if raw_msg is None:
            raw_msg = data.get("msg")
        message = _stringify(raw_msg)
        if not message:
            return None
        parsed = _parse_message(message)
        if parsed:
            parsed["time"] = _stringify(time)
            parsed["level"] = _stringify(level)
            # If _parse_message found no WAF fields (action is "unknown" and
            # no rule_id/severity/msg/client/uri), this is a plain log line
            # (e.g. "Starting policy-agent"). Use the raw message and level.
            if parsed.get("action") == "unknown" and not any(
                parsed.get(k) for k in ("rule_id", "severity", "msg", "client", "uri")
            ):
                parsed["action"] = None
                parsed["msg"] = message
                if not parsed.get("severity"):
                    parsed["severity"] = _stringify(level)
        return parsed
    except json.JSONDecodeError:
        # Fall back to plain text parsing
        return _parse_message(line)
    except Exception:
        return None


def _geo_country(ip: str | None, reader: geoip2.database.Reader | None) -> str | None:
    if not ip or not reader:
        return "unknown"
    try:
        return reader.country(ip).country.iso_code or "unknown"
    except Exception:
        return "unknown"


def _offset_path() -> str:
    path = settings.POLICY_AGENT_LOG_PATH
    base = os.path.dirname(path) or "."
    return os.path.join(base, ".waf_metrics_offset")


def _rotated_path() -> str:
    return settings.POLICY_AGENT_LOG_PATH + ".1"


def _kept_path() -> str:
    """Not one that Vector reads, or it would send these events twice."""
    return settings.POLICY_AGENT_LOG_PATH + ".blocked"


_KEPT_PER_LISTENER = 500


def _backwards(f: BinaryIO, block: int = 1 << 16) -> Iterator[str]:
    """The lines of a file, the last first, without all of it in memory."""
    rest = b""
    position = f.seek(0, os.SEEK_END)
    while position:
        size = min(block, position)
        position = f.seek(position - size)
        rest, *lines = (f.read(size) + rest).split(b"\n")
        yield from (line.decode("utf-8", "replace") for line in reversed(lines))
    yield rest.decode("utf-8", "replace")


def latest_lines() -> Iterator[str]:
    """The lines of the log, the latest first, then those from before it was rotated,
    then what was blocked before that."""
    with ExitStack() as opened:
        files: dict[int, BinaryIO] = {}
        # All at once, as the log can be rotated while they are read.
        for path in (settings.POLICY_AGENT_LOG_PATH, _rotated_path(), _kept_path()):
            with suppress(FileNotFoundError):
                f = opened.enter_context(open(path, "rb"))
                files.setdefault(os.fstat(f.fileno()).st_ino, f)
        for f in files.values():
            yield from _backwards(f)


def event_module(line: str) -> str:
    found = re.search(r'"module":\s*"(\w+)"', line)
    # Agents that were only a WAF did not say so.
    return found[1] if found else "waf"


def _kept_as(line: str) -> tuple[str, int | None] | None:
    """Whose event it is, if it is one to keep: blocked, or it would have been."""
    module = event_module(line)
    parsed = _parse_line(line)
    if not parsed or parsed.get("action") in (None, "unknown") or _captured_at(parsed.get("time")) is None:
        return None
    if parsed["action"] not in _BLOCKING_ACTIONS and (module != "waf" or parsed.get("noticed")):
        return None
    return module, parsed.get("listener_id")


def _keep_blocked() -> None:
    """Save the blocked events of the rotated file, which is about to be replaced.

    Hits below the score limit and bans can be many a second. An exception is
    made from what was blocked, maybe days ago, so they must not push that out.
    """
    # Each listener has its own, for the same reason. The lines with their place.
    latest: defaultdict[tuple[str, int | None], dict[str, int]] = defaultdict(dict)
    place = count()
    for path in (_kept_path(), _rotated_path()):
        with suppress(FileNotFoundError), open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n")
                if whose := _kept_as(line):
                    lines = latest[whose]
                    # There already if this was interrupted before.
                    lines.pop(line, None)
                    lines[line] = next(place)
                    if len(lines) > _KEPT_PER_LISTENER:
                        del lines[next(iter(lines))]
    new = _kept_path() + ".new"
    with open(new, "w", encoding="utf-8") as f:
        both = {line: at for lines in latest.values() for line, at in lines.items()}
        f.writelines(line + "\n" for line in sorted(both, key=both.__getitem__))
    os.replace(new, _kept_path())


def _read_offsets() -> dict:
    return tail_state.read_offsets(_offset_path())


def _write_offsets(state: dict) -> None:
    tail_state.write_offsets(_offset_path(), state)


def _signal_agent_reopen() -> bool:
    """Ask policy-agent to reopen its log file (SIGHUP → config reload).

    On failure the agent keeps appending to the renamed file — not fatal, since
    Vector and this sampler both read policy-agent.log.1 — but a fresh live
    file is needed for the next rotation.
    """
    try:
        from .runtime import get_runtime

        return bool(get_runtime().reopen_agent_log())
    except Exception as exc:
        logger.warning("policy-agent log reopen signal failed: %s", exc)
        return False


def _captured_at(value: Any) -> datetime | None:
    """When it happened, as a line may wait in the log while the database is down.
    The present if the time of the line makes no sense. None if it is too old to keep."""
    now = datetime.now(UTC).replace(tzinfo=None)
    try:
        value = float(value)
    except TypeError, ValueError:
        pass
    try:
        time = agent_events._ts(value)
    except OverflowError, ValueError, OSError:
        return now
    # Before there were agents: a clock that is not set.
    if time.year < 2020:
        return now
    return None if time < now - timedelta(days=settings.WAF_METRICS_RETENTION_DAYS) else min(time, now)


def _rows(line: str, reader: geoip2.database.Reader | None) -> list[Any] | None:
    """What to store of a line."""
    # Agent-governance decisions belong to the agent audit trail, not WAF metrics.
    if '"module":"governance"' in line:
        event = agent_events.from_http_line(line)
        return [event] if event is not None else None
    # Neither do business-logic rule hits.
    if '"module":"logic"' in line:
        event = business_logic.event_from_line(line)
        return [event] if event is not None else None
    # Nor bans, rate limits, and the like. They have no signature.
    if event_module(line) != "waf":
        return None
    parsed = _parse_line(line)
    # Skip log lines that don't represent an actual WAF decision.
    # These are typically health-checks, startup noise, or plain
    # audit messages that the parser could not classify.
    if not parsed or not parsed.get("action") or parsed["action"] == "unknown":
        return None
    if (captured_at := _captured_at(parsed.get("time"))) is None:
        return None
    country = _geo_country(parsed.get("client"), reader)
    # One row per rule. Without an ID, each would count as a request.
    rules = parsed.get("rules") if parsed.get("unique_id") else None
    return [
        WafMetric(
            captured_at=captured_at,
            action=parsed["action"],
            rule_id=rule.get("rule_id"),
            severity=rule.get("severity"),
            msg=rule.get("msg"),
            client=parsed.get("client"),
            country=country,
            # Each value of a parameter would be a path of its own.
            uri=(parsed.get("uri") or "").partition("?")[0] or None,
            unique_id=parsed.get("unique_id") or None,
        )
        for rule in rules or [parsed]
    ]


def _save_rows(lines: list[list[Any]]) -> None:
    rows = [row for line in lines for row in line]
    with SessionLocal() as db:
        db.bulk_save_objects(rows, preserve_order=False)
        db.commit()
    logger.info("Stored %d events from %s", len(rows), settings.POLICY_AGENT_LOG_PATH)


def sample_waf_metrics() -> bool:
    """Store the new events of the policy agent. False if some have to wait for the database."""
    if not getattr(settings, "WAF_ENABLED", True):
        return True

    reader: geoip2.database.Reader | None = None
    geo_path = os.path.abspath(settings.GEOIP_DB_PATH)
    if os.path.exists(geo_path):
        try:
            reader = geoip2.database.Reader(geo_path)
        except Exception:
            pass
    try:
        return drain_pair(
            settings.POLICY_AGENT_LOG_PATH,
            _offset_path(),
            lambda line: _rows(line.decode(errors="replace"), reader),
            _save_rows,
        )
    except Exception as exc:
        logger.exception("Failed to sample WAF metrics: %s", exc)
        return False
    finally:
        if reader:
            reader.close()


def prune_waf_metrics(db: Session) -> int:
    cutoff = (datetime.now(UTC) - timedelta(days=settings.WAF_METRICS_RETENTION_DAYS)).replace(tzinfo=None)
    result = db.query(WafMetric).filter(WafMetric.captured_at < cutoff).delete()
    db.commit()
    return result


def _count_lines(path: str) -> int:
    """Count newline-terminated lines without materializing the file."""
    count = 0
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            count += chunk.count(b"\n")
    return count


def prune_waf_log_file(max_lines: int | None = None) -> int:
    """Rotate the raw policy-agent.log to policy-agent.log.1 by rename.

    Never rewrites a file Vector is tailing: renaming preserves inode +
    content, so Vector's checksum fingerprint follows the file to its new
    name and the tail survives across rotations. policy-agent is then sent
    SIGUSR1 so it reopens the event log without a CRS rebuild.

    Returns the number of lines moved to the rotated file (0 if the live
    file was within the limit or didn't exist).
    """
    if max_lines is None:
        max_lines = settings.WAF_LOG_RETENTION_LINES
    if max_lines <= 0:
        return 0

    path = settings.POLICY_AGENT_LOG_PATH
    rotated = _rotated_path()

    if not os.path.exists(path):
        # Live file missing but the rotated file is over the limit — the agent
        # is still appending to .1 (a previous reopen signal never landed).
        # Retry the signal so a fresh live file gets created.
        if os.path.exists(rotated) and _count_lines(rotated) > max_lines:
            _signal_agent_reopen()
        return 0

    try:
        state = _read_offsets()
        size = os.path.getsize(path)
        prev_size = int(state.get("live_size", 0))
        # Skip a full re-read when the file has not grown and we already know
        # it is under the line limit. Always count when size changed or we
        # have no prior estimate — short lines can exceed max_lines well
        # below any byte-based size hint.
        if (
            prev_size == size
            and prev_size > 0
            and int(state.get("live_line_estimate", 0)) > 0
            and int(state.get("live_line_estimate", 0)) <= max_lines
        ):
            return 0
        line_count = _count_lines(path)
        state["live_size"] = size
        state["live_line_estimate"] = line_count
        _write_offsets(state)
        if line_count <= max_lines:
            return 0

        # The not-yet-sampled tail (live offset .. EOF) moves to the rotated
        # file — carry the offset over so sample_waf_metrics drains it from
        # .1 instead of losing it.
        try:
            _keep_blocked()
        except OSError as exc:
            logger.warning("Could not keep the blocked events of %s: %s", rotated, exc)
        os.rename(path, rotated)
        _write_offsets(
            {
                "live": 0,
                "live_ino": 0,
                "rotated": int(state.get("live", 0)),
                "rotated_ino": os.stat(rotated).st_ino,
            }
        )

        if not _signal_agent_reopen():
            logger.warning(
                "Could not signal policy-agent to reopen %s; it will keep "
                "appending to %s (Vector + the sampler still read it)",
                path,
                rotated,
            )

        logger.info("Rotated %s to %s (%d lines)", path, rotated, line_count)
        return line_count
    except Exception as exc:
        logger.exception("Failed to rotate WAF log file: %s", exc)
        return 0


def _waf_sampler_loop() -> None:
    # Stagger: no offset (baseline at t=0 within the 10s window)
    _last_prune_at = 0.0
    while True:
        try:
            time.sleep(settings.WAF_METRICS_SAMPLE_INTERVAL_SECONDS)
            leader.pause_while_lost()
            all_stored = sample_waf_metrics()
            now = time.monotonic()
            if now - _last_prune_at >= 3600:
                _last_prune_at = now
                try:
                    with SessionLocal() as db:
                        prune_waf_metrics(db)
                        business_logic.prune_events(db)
                except Exception:
                    pass
            # Rotate the raw log file after sampling so the unsampled tail
            # carried into .1 is as small as possible. Not while events wait in
            # it for the database: the next rotation would overwrite them. The
            # agent rotates the log by itself if it gets far too big.
            if all_stored:
                try:
                    prune_waf_log_file()
                except Exception:
                    pass
        except Exception as exc:
            logger.exception("WAF metrics sampler loop error: %s", exc)


def start_waf_sampler() -> None:
    thread = threading.Thread(target=_waf_sampler_loop, daemon=True)
    thread.start()


def _bucket(ts: datetime, step: int) -> datetime:
    epoch = ts.replace(tzinfo=UTC).timestamp()
    return datetime.fromtimestamp((epoch // step) * step, tz=UTC)


def _auto_step(start: datetime, end: datetime) -> int:
    duration = (end - start).total_seconds()
    if duration <= 300:
        return 60
    if duration <= 3600:
        return 300
    if duration <= 86400:
        return 1800
    if duration <= 604800:
        return 21600
    return 86400


# The request a row is about: there is a row per rule that matched. Rows sampled
# before the unique_id column existed fall back to one "request" per row.
REQUEST_SQL = "COALESCE(NULLIF(unique_id, ''), 'row-' || CAST(id AS TEXT))"

# Whitelisted columns selectable as a breakdown. The value comes from a query
# param and is interpolated into raw SQL (column names can't be parameterized),
# so it must be validated against this set to prevent SQL injection.
_ALLOWED_BREAKDOWN_COLS = {"action", "rule_id", "severity", "msg", "client", "country", "uri"}


@cache(ttl=10, key_prefix="waf")
def get_waf_metrics(
    db: Session,
    start: datetime,
    end: datetime | None = None,
    step: int | None = None,
    breakdown: str = "action",
) -> dict[str, Any]:
    end = _naive_utc(end or datetime.now(UTC))
    start = _naive_utc(start) if start else (end - timedelta(minutes=5))
    step = step or _auto_step(start, end)

    if breakdown not in _ALLOWED_BREAKDOWN_COLS:
        breakdown = "action"

    # Push bucketing + per-breakdown counting into SQL so we return one row per
    # (bucket, breakdown_value) group instead of loading every WafMetric row
    # into Python and counting in a triple-nested loop. For a busy 7-day window
    # this reduces the result set from potentially millions of rows to at most
    # (buckets × distinct breakdown values).
    dialect = db.get_bind().dialect.name
    if dialect == "sqlite":
        bucket_sql = "(CAST(strftime('%s', captured_at) AS INTEGER) / :step) * :step"
    else:
        bucket_sql = "FLOOR(EXTRACT(epoch FROM captured_at) / :step) * :step"

    sql = text(
        f"SELECT {bucket_sql} AS bucket, {breakdown} AS bval, COUNT(DISTINCT {REQUEST_SQL}) AS cnt "
        "FROM waf_metrics "
        "WHERE captured_at >= :start AND captured_at <= :end AND action <> 'unknown' "
        "GROUP BY bucket, bval"
    )
    raw_rows = db.execute(sql, {"start": start, "end": end, "step": step}).fetchall()

    if not raw_rows:
        return {"time": [], "series": [], "breakdown": breakdown, "totals": {}}

    # Merge groups that normalize to the same breakdown key (e.g. CRS anomaly
    # score messages with varying totals collapse to one key), and aggregate
    # totals. bucket_epoch -> {normalized_key -> count}
    bucket_counts: dict[int, dict[str, int]] = {}
    totals: dict[str, int] = {}
    for row in raw_rows:
        bucket_epoch = int(row.bucket)
        bval = row.bval
        nval = _normalize_breakdown_value(breakdown, bval or "unknown")
        d = bucket_counts.setdefault(bucket_epoch, {})
        d[nval] = d.get(nval, 0) + int(row.cnt)
        totals[nval] = totals.get(nval, 0) + int(row.cnt)

    timestamps = sorted(bucket_counts)
    series_keys = sorted({k for d in bucket_counts.values() for k in d})
    series: list[dict[str, Any]] = []
    for key in series_keys:
        data = [
            {
                "time": datetime.fromtimestamp(ts, tz=UTC).isoformat(),
                "count": bucket_counts[ts].get(key, 0),
            }
            for ts in timestamps
        ]
        series.append({"key": key, "data": data})

    return {
        "time": [datetime.fromtimestamp(ts, tz=UTC).isoformat() for ts in timestamps],
        "series": series,
        "breakdown": breakdown,
        "totals": totals,
    }


# ---------------------------------------------------------------------------
# WAF overview summary (Metrics → WAF tab)
# ---------------------------------------------------------------------------

# Disruptive actions: the request did not reach the origin as sent.
_BLOCKING_ACTIONS = ("deny", "drop", "redirect", "challenge")
# Rule matches that let the request through: Coraza "Warning" and "Access
# allowed", and what a WAF rule with the action "allow" or "log" let pass.
_DETECTED_ACTIONS = ("pass", "allow")

# OWASP CRS rule-file prefixes (first three digits of the six-digit rule ID).
_CRS_CATEGORIES: dict[str, str] = {
    "911": "protocol",
    "913": "scanner",
    "920": "protocol",
    "921": "protocol",
    "922": "protocol",
    "930": "lfi",
    "931": "rfi",
    "932": "rce",
    "933": "php",
    "934": "nodejs",
    "941": "xss",
    "942": "sqli",
    "943": "session_fixation",
    "944": "java",
}
# Blocking-evaluation and correlation rules: they fire because other rules
# matched, so they count toward blocks rather than toward attack categories.
_CRS_ANOMALY_PREFIXES = ("949", "959", "980")

_SEVERITY_ORDER = ("EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG")
_HEATMAP_MIN_SECONDS = 86400
_TOP_N = 10


def _is_crs_id(rule_id: str | None) -> bool:
    return bool(rule_id) and len(rule_id) == 6 and rule_id.isdigit() and rule_id.startswith("9")


def _crs_category(rule_id: str | None) -> str | None:
    """Attack category for a rule ID; None for anomaly-score rules and missing IDs."""
    if not rule_id:
        return None
    if not _is_crs_id(rule_id):
        return "custom"
    prefix = rule_id[:3]
    if prefix in _CRS_ANOMALY_PREFIXES:
        return None
    return _CRS_CATEGORIES.get(prefix, "other")


def _normalize_severity(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    text_value = str(value).strip().upper()
    if text_value.isdigit():
        idx = int(text_value)
        return _SEVERITY_ORDER[idx] if idx < len(_SEVERITY_ORDER) else None
    return text_value if text_value in _SEVERITY_ORDER else None


def _sql_list(values: tuple[str, ...]) -> str:
    # Only ever called with the module constants above, never user input.
    return ", ".join(f"'{v}'" for v in values)


_BLOCKED_SQL = _sql_list(_BLOCKING_ACTIONS)
_FLAGGED_SQL = _sql_list(_BLOCKING_ACTIONS + _DETECTED_ACTIONS)
_CRS_ID_SQL = "(LENGTH(rule_id) = 6 AND SUBSTR(rule_id, 1, 1) = '9')"
_ANOMALY_SQL = f"({_CRS_ID_SQL} AND SUBSTR(rule_id, 1, 3) IN ({_sql_list(_CRS_ANOMALY_PREFIXES)}))"
_RULE_SQL = f"(rule_id IS NOT NULL AND rule_id <> '' AND NOT {_ANOMALY_SQL})"
def _category_case_sql() -> str:
    whens = []
    for category in dict.fromkeys(_CRS_CATEGORIES.values()):
        prefixes = tuple(p for p, c in _CRS_CATEGORIES.items() if c == category)
        whens.append(f"WHEN {_CRS_ID_SQL} AND SUBSTR(rule_id, 1, 3) IN ({_sql_list(prefixes)}) THEN '{category}'")
    return f"CASE {' '.join(whens)} WHEN {_CRS_ID_SQL} THEN 'other' ELSE 'custom' END"


_CATEGORY_SQL = _category_case_sql()

# The rows of the range, with the request each is about.
_BASE_CTE = (
    "WITH base AS ("
    "SELECT action, rule_id, severity, msg, client, country, uri, captured_at, "
    f"{REQUEST_SQL} AS req "
    "FROM waf_metrics "
    f"WHERE captured_at >= :start AND captured_at <= :end AND action IN ({_FLAGGED_SQL})"
    "), blocked AS ("
    f"SELECT DISTINCT req FROM base WHERE action IN ({_BLOCKED_SQL})"
    ") "
)


def _summary_kpis(db: Session, start: datetime, end: datetime) -> dict[str, Any]:
    row = db.execute(
        text(
            _BASE_CTE + "SELECT "
            "COUNT(DISTINCT base.req) AS flagged, "
            "COUNT(DISTINCT blocked.req) AS blocked, "
            "COUNT(DISTINCT base.client) AS clients, "
            "COUNT(DISTINCT CASE WHEN base.country IS NOT NULL AND base.country NOT IN ('', 'unknown') "
            "THEN base.country END) AS countries, "
            f"COUNT(DISTINCT CASE WHEN {_RULE_SQL.replace('rule_id', 'base.rule_id')} "
            "THEN base.rule_id END) AS rules "
            "FROM base LEFT JOIN blocked ON blocked.req = base.req"
        ),
        {"start": start, "end": end},
    ).one()
    flagged = int(row.flagged or 0)
    blocked = int(row.blocked or 0)
    return {
        "flagged": flagged,
        "blocked": blocked,
        "detected": flagged - blocked,
        "block_share": round(blocked * 100.0 / flagged, 1) if flagged else 0.0,
        "unique_clients": int(row.clients or 0),
        "unique_rules": int(row.rules or 0),
        "countries": int(row.countries or 0),
    }


def _naive_utc(ts: datetime) -> datetime:
    """captured_at is stored as naive UTC."""
    return ts.astimezone(UTC).replace(tzinfo=None) if ts.tzinfo else ts


def _bucket_sql(db: Session, column: str = "captured_at") -> str:
    if db.get_bind().dialect.name == "sqlite":
        return f"(CAST(strftime('%s', {column}) AS INTEGER) / :step) * :step"
    return f"FLOOR(EXTRACT(epoch FROM {column}) / :step) * :step"


@cache(ttl=10, key_prefix="waf_summary")
def get_waf_summary(db: Session, start: datetime, end: datetime | None = None) -> dict[str, Any]:
    """High-level WAF overview: KPIs vs the previous window, blocked/detected
    timeline, attack categories, severity, top rules/paths/sources, countries,
    and (for 24h+ windows) hourly buckets for a weekday/hour heatmap."""
    # Rows older than the retention window are pruned, so a wider range only
    # inflates the zero-filled timeline (one entry per bucket) without adding
    # data. Clamping both ends bounds the response for any client-supplied range.
    now = _naive_utc(datetime.now(UTC))
    max_span = timedelta(days=max(1, settings.WAF_METRICS_RETENTION_DAYS))
    end = min(_naive_utc(end) if end else now, now)
    end = max(end, now - max_span)
    start = _naive_utc(start) if start else (end - timedelta(minutes=5))
    if start >= end:
        start = end - timedelta(minutes=5)
    start = max(start, end - max_span)
    duration = end - start
    step = _auto_step(start, end)
    params = {"start": start, "end": end}

    kpis = _summary_kpis(db, start, end)
    # Both bounds are inclusive, so end the previous window just before `start`
    # or an event sampled exactly at `start` would count in both periods.
    # There is nothing to compare with if a part of that is no longer kept. Rows
    # are deleted once an hour, and the time until then is no reason.
    kept = start - duration >= now - max_span - timedelta(minutes=5)
    previous_kpis = _summary_kpis(db, start - duration, start - timedelta(microseconds=1)) if kept else None

    timeline_rows = db.execute(
        text(
            _BASE_CTE + f"SELECT {_bucket_sql(db, 'base.captured_at')} AS bucket, "
            "COUNT(DISTINCT base.req) AS flagged, COUNT(DISTINCT blocked.req) AS blocked "
            "FROM base LEFT JOIN blocked ON blocked.req = base.req GROUP BY bucket"
        ),
        {**params, "step": step},
    ).fetchall()
    by_bucket = {int(r.bucket): (int(r.blocked or 0), int(r.flagged or 0)) for r in timeline_rows}
    first = int(start.replace(tzinfo=UTC).timestamp()) // step * step
    last = int(end.replace(tzinfo=UTC).timestamp()) // step * step
    timeline = []
    for ts in range(first, last + 1, step):
        blocked, flagged = by_bucket.get(ts, (0, 0))
        timeline.append(
            {
                "time": datetime.fromtimestamp(ts, tz=UTC).isoformat(),
                "blocked": blocked,
                "detected": flagged - blocked,
            }
        )

    category_rows = db.execute(
        text(
            _BASE_CTE + f"SELECT {_CATEGORY_SQL} AS category, COUNT(DISTINCT req) AS cnt "
            f"FROM base WHERE {_RULE_SQL} GROUP BY category"
        ),
        params,
    ).fetchall()
    categories = sorted(
        ({"key": r.category, "count": int(r.cnt)} for r in category_rows),
        key=lambda c: -c["count"],
    )

    severity_rows = db.execute(
        text(
            _BASE_CTE + "SELECT severity, COUNT(DISTINCT req) AS cnt "
            f"FROM base WHERE {_RULE_SQL} GROUP BY severity"
        ),
        params,
    ).fetchall()
    severity_counts: dict[str, int] = {}
    for r in severity_rows:
        level = _normalize_severity(r.severity)
        if level:
            severity_counts[level] = severity_counts.get(level, 0) + int(r.cnt)
    severity = [{"key": s, "count": severity_counts[s]} for s in _SEVERITY_ORDER if s in severity_counts]

    rule_rows = db.execute(
        text(
            _BASE_CTE + "SELECT base.rule_id AS rule_id, MAX(base.msg) AS msg, "
            "COUNT(DISTINCT base.req) AS hits, COUNT(DISTINCT blocked.req) AS blocked "
            "FROM base LEFT JOIN blocked ON blocked.req = base.req "
            f"WHERE {_RULE_SQL.replace('rule_id', 'base.rule_id')} "
            "GROUP BY base.rule_id ORDER BY hits DESC, base.rule_id LIMIT :limit"
        ),
        {**params, "limit": _TOP_N},
    ).fetchall()
    top_rules = [
        {
            "rule_id": r.rule_id,
            "msg": r.msg,
            "category": _crs_category(r.rule_id),
            "hits": int(r.hits),
            "blocked": int(r.blocked or 0),
        }
        for r in rule_rows
    ]

    uri_rows = db.execute(
        text(
            _BASE_CTE + "SELECT base.uri AS uri, COUNT(DISTINCT base.req) AS hits, "
            "COUNT(DISTINCT base.client) AS clients, COUNT(DISTINCT blocked.req) AS blocked "
            "FROM base LEFT JOIN blocked ON blocked.req = base.req "
            "WHERE base.uri IS NOT NULL AND base.uri <> '' "
            "GROUP BY base.uri ORDER BY hits DESC, base.uri LIMIT :limit"
        ),
        {**params, "limit": _TOP_N},
    ).fetchall()
    top_uris = [
        {"uri": r.uri, "hits": int(r.hits), "clients": int(r.clients or 0), "blocked": int(r.blocked or 0)}
        for r in uri_rows
    ]

    client_rows = db.execute(
        text(
            _BASE_CTE + "SELECT base.client AS client, MAX(base.country) AS country, "
            "COUNT(DISTINCT base.req) AS hits, COUNT(DISTINCT blocked.req) AS blocked "
            "FROM base LEFT JOIN blocked ON blocked.req = base.req "
            "WHERE base.client IS NOT NULL AND base.client <> '' "
            "GROUP BY base.client ORDER BY hits DESC, base.client LIMIT :limit"
        ),
        {**params, "limit": _TOP_N},
    ).fetchall()
    top_clients = [
        {
            "client": r.client,
            "country": r.country if r.country not in (None, "", "unknown") else None,
            "hits": int(r.hits),
            "blocked": int(r.blocked or 0),
        }
        for r in client_rows
    ]

    country_rows = db.execute(
        text(
            _BASE_CTE + "SELECT country, COUNT(DISTINCT req) AS cnt FROM base "
            "WHERE country IS NOT NULL AND country NOT IN ('', 'unknown') GROUP BY country"
        ),
        params,
    ).fetchall()
    countries = {r.country: int(r.cnt) for r in country_rows}

    heatmap = None
    if duration.total_seconds() >= _HEATMAP_MIN_SECONDS:
        hour_rows = db.execute(
            text(
                _BASE_CTE + f"SELECT {_bucket_sql(db)} AS bucket, COUNT(DISTINCT req) AS cnt "
                "FROM base GROUP BY bucket"
            ),
            {**params, "step": 3600},
        ).fetchall()
        heatmap = [
            {"time": datetime.fromtimestamp(int(r.bucket), tz=UTC).isoformat(), "count": int(r.cnt)}
            for r in sorted(hour_rows, key=lambda r: int(r.bucket))
        ]

    return {
        "start": start.replace(tzinfo=UTC).isoformat(),
        "end": end.replace(tzinfo=UTC).isoformat(),
        "step": step,
        "kpis": kpis,
        "previous_kpis": previous_kpis,
        "timeline": timeline,
        "categories": categories,
        "severity": severity,
        "top_rules": top_rules,
        "top_uris": top_uris,
        "top_clients": top_clients,
        "countries": countries,
        "heatmap": heatmap,
    }
