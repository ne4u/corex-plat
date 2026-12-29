"""MCP Gateway metrics sampler — tails events.ndjson, stores McpEvent rows, prunes old data.

Mirrors the WAF metrics sampler pattern: file offset tracking, periodic sampling,
time-bucketed aggregation with breakdown support.
"""

import logging
import math
import os
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import bindparam, text
from sqlalchemy.orm import Session

from ..core import leader
from ..core.config import get_settings
from ..core.database import SessionLocal
from ..core.valkey_client import cache
from ..models.mcp import McpEvent
from . import agent_events
from .log_tail import drain_pair, parse_object
from .waf_metrics import _bucket_sql, _naive_utc

logger = logging.getLogger(__name__)

settings = get_settings()


def _offset_path() -> str:
    path = settings.MCP_EVENTS_LOG_PATH
    base = os.path.dirname(path) or "."
    return os.path.join(base, ".mcp_metrics_offset")


def _event(parsed: dict[str, Any]) -> McpEvent:
    try:
        captured_at = datetime.fromisoformat(parsed.get("ts")).replace(tzinfo=None)
    except Exception:
        captured_at = datetime.now(UTC).replace(tzinfo=None)
    return McpEvent(
        captured_at=captured_at,
        request_id=parsed.get("request_id"),
        session_id=parsed.get("session_id"),
        identity_id=parsed.get("identity_id"),
        identity_name=parsed.get("identity_name"),
        team_id=parsed.get("team_id"),
        team_name=parsed.get("team_name"),
        server_id=parsed.get("server_id"),
        server_name=parsed.get("server_name"),
        jsonrpc_method=parsed.get("method"),
        tool=parsed.get("tool"),
        resource_uri=parsed.get("resource_uri"),
        prompt=parsed.get("prompt"),
        action=parsed.get("action"),
        status=parsed.get("status"),
        latency_ms=parsed.get("latency_ms"),
        error=parsed.get("error"),
        bytes_in=parsed.get("bytes_in"),
        bytes_out=parsed.get("bytes_out"),
        dlp_hits=parsed.get("dlp_hits"),
        guardrail_hits=parsed.get("guardrail_hits"),
    )


def _save_events(entries: list[dict[str, Any]]) -> None:
    with SessionLocal() as db:
        db.add_all(_event(entry) for entry in entries)
        decisions = [entry for entry in entries if entry.get("decision")]
        if decisions and agent_events.governance_enabled(db):
            db.add_all(event for entry in decisions if (event := agent_events.from_mcp_event(entry)) is not None)
        db.commit()
    logger.info("Stored %d MCP events", len(entries))


def sample_mcp_metrics() -> None:
    """Read new lines from the events log and store them as McpEvent rows."""
    try:
        drain_pair(settings.MCP_EVENTS_LOG_PATH, _offset_path(), parse_object, _save_events)
    except Exception as exc:
        logger.exception("Failed to sample MCP metrics: %s", exc)


def prune_mcp_metrics(db: Session) -> int:
    """Delete McpEvent rows older than retention period."""
    cutoff = (datetime.now(UTC) - timedelta(days=settings.MCP_METRICS_RETENTION_DAYS)).replace(tzinfo=None)
    result = db.query(McpEvent).filter(McpEvent.captured_at < cutoff).delete()
    agent_events.prune(db)
    db.commit()
    return result


def _mcp_sampler_loop() -> None:
    while True:
        try:
            time.sleep(settings.MCP_METRICS_SAMPLE_INTERVAL_SECONDS)
            leader.pause_while_lost()
            sample_mcp_metrics()
            try:
                with SessionLocal() as db:
                    prune_mcp_metrics(db)
            except Exception:
                pass
        except Exception as exc:
            logger.exception("MCP metrics sampler loop error: %s", exc)


def start_mcp_sampler() -> None:
    """Start the MCP metrics sampler background thread."""
    thread = threading.Thread(target=_mcp_sampler_loop, daemon=True)
    thread.start()


# ---------------------------------------------------------------------------
# Aggregation / API
# ---------------------------------------------------------------------------


def _bucket(ts: datetime, step: int) -> datetime:
    epoch = ts.replace(tzinfo=UTC).timestamp()
    return datetime.fromtimestamp((epoch // step) * step, tz=UTC)


def _auto_step(start: datetime, end: datetime) -> int:
    """Pick a reasonable aggregation step based on the requested range.

    Finer than the WAF metrics schedule because MCP events are individual
    requests (not continuous samples), so sparse traffic needs small buckets
    to produce a meaningful chart.
    """
    duration = (end - start).total_seconds()
    if duration <= 300:  # <= 5 min
        return 10
    if duration <= 3600:  # <= 1 hour
        return 60
    if duration <= 86400:  # <= 1 day
        return 300  # 5 min
    if duration <= 604800:  # <= 7 days
        return 1800  # 30 min
    return 86400


# Of a chart. A month in steps of a second would be 2.6 million, for each line.
MAX_POINTS = 3000

_BREAKDOWN_FIELDS = {
    "method": "jsonrpc_method",
    "tool": "tool",
    "identity": "identity_id",
    "server": "server_id",
    "action": "action",
    "status": "status",
}


@cache(ttl=10, key_prefix="mcp_metrics")
def get_mcp_metrics(
    db: Session,
    start: datetime,
    end: datetime | None = None,
    step: int | None = None,
    breakdown: str = "action",
    team_ids: list[int] | None = None,
) -> dict[str, Any]:
    """Aggregate MCP events into time-bucketed series by breakdown field.

    With `team_ids`, only the events of these teams count. The database does the
    counting, so that a busy gateway does not lose the newest events to a limit.
    """
    end = _naive_utc(end or datetime.now(UTC))
    start = _naive_utc(start) if start else (end - timedelta(minutes=5))
    step = max(step or _auto_step(start, end), math.ceil((end - start).total_seconds() / MAX_POINTS))

    where = "WHERE captured_at >= :start AND captured_at <= :end"
    params: dict[str, Any] = {"start": start, "end": end, "step": step}
    if team_ids is not None:
        where += " AND team_id IN :team_ids"
        params["team_ids"] = team_ids

    def count_by(column: str, extra: str = "") -> list[Any]:
        sql = text(
            f"SELECT {_bucket_sql(db)} AS bucket, {column} AS value, COUNT(*) AS cnt "
            f"FROM mcp_events {where}{extra} GROUP BY bucket, value"
        )
        if team_ids is not None:
            sql = sql.bindparams(bindparam("team_ids", expanding=True))
        return list(db.execute(sql, params))

    counts: dict[str, dict[int, int]] = {}
    for bucket, value, count in count_by(_BREAKDOWN_FIELDS.get(breakdown, "action")):
        by_bucket = counts.setdefault(str(value or "unknown"), {})
        by_bucket[int(bucket)] = by_bucket.get(int(bucket), 0) + count
    if not counts:
        return {"time": [], "series": [], "breakdown": breakdown, "totals": {}, "latency": []}

    # How often each latency occurred, which is enough for exact percentiles.
    latencies: dict[int, list[tuple[int, int]]] = {}
    for bucket, value, count in count_by("latency_ms", " AND latency_ms IS NOT NULL"):
        latencies.setdefault(int(bucket), []).append((value, count))

    # Build a continuous time axis from the floored start to the floored end
    # at step intervals. This ensures the chart always shows the full selected
    # range with regular intervals, even when traffic is sparse (e.g. a handful
    # of requests during a day should produce many buckets, not a single bar).
    first, last = (int(_bucket(ts, step).timestamp()) for ts in (start, end))
    axis = range(first, last + 1, step)
    times = {epoch: datetime.fromtimestamp(epoch, tz=UTC).isoformat() for epoch in axis}

    return {
        "time": list(times.values()),
        "series": [
            {
                "key": key,
                "data": [{"time": time_, "count": counts[key].get(epoch, 0)} for epoch, time_ in times.items()],
            }
            for key in sorted(counts)
        ],
        "breakdown": breakdown,
        "totals": {key: sum(by_bucket.values()) for key, by_bucket in counts.items()},
        "latency": [{"time": time_, **_latency(latencies.get(epoch, []))} for epoch, time_ in times.items()],
    }


def _latency(values: list[tuple[int, int]]) -> dict[str, int]:
    """Percentiles and average of (latency, how often)."""
    total = sum(count for _, count in values)
    if not total:
        return {"p50": 0, "p99": 0, "avg": 0, "count": 0}

    def at(rank: int) -> int:
        for value, count in sorted(values):
            rank -= count
            if rank < 0:
                return value
        return 0

    return {
        "p50": at(total // 2),
        "p99": at(min(int(total * 0.99), total - 1)),
        "avg": int(sum(value * count for value, count in values) / total),
        "count": total,
    }
