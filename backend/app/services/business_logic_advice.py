"""Advice for business-logic rules, from what the agents have seen.

- Limits: how many different identifiers users usually ask for, or are
  refused. Agents keep that in Valkey per rule and day, as the number of user
  windows that reached each count (``policy-agent/src/modules/tally.rs``).
- Pages: endpoints that take an identifier and have no rule for it, from the
  API discovery inventory (``policy-agent/src/modules/armor/discovery.rs``).

Neither holds usernames or identifiers.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import date, timedelta
from typing import Any

from pydantic import ValidationError
from sqlalchemy.orm import Session

from ..core import valkey_client
from ..models.api_armor import ApiEndpoint
from ..models.base import utcnow
from ..models.business_logic import LogicLogin, LogicRule
from ..models.proxy import Listener
from ..schemas.business_logic import (
    LogicPage,
    LogicPages,
    LogicRuleBase,
    LogicRuleUsage,
    LogicUsage,
)

# ------------------------------------------------------------------
# Limits
# ------------------------------------------------------------------

_PREFIX = "cx:usual:v1:"
USAGE_DAYS = 28
# The counts agents note, as in tally.rs. A limit is suggested from them too.
MARKS = (
    *(1, 2, 3, 4, 5, 6, 8, 10, 12, 15, 20, 25, 30, 40, 50, 60, 80, 100, 120, 150, 200, 250, 300, 400),
    *(500, 600, 800, 1000, 1200, 1500, 2000, 2500, 3000, 4000, 5000, 6000, 8000, 10000),
)
# With fewer windows, one in a hundred is nobody.
WINDOWS_NEEDED = 100
UNUSUAL = 0.01
_LOWEST_LIMIT = {"objects": 10, "denied": 5}

# Everything that decides what is counted, and until where.
_COUNTED = {
    *("path", "methods", "conditions", "object_refs", "allowed_values", "exempt_expression"),
    *("login_ids", "listener_ids", "backend_ids", "window_seconds"),
}
_REFUSED = {"denied_statuses", "denied_location", "denied_texts"}


def usage_names(rule: LogicRuleBase, rule_id: int) -> dict[str, str]:
    """Where agents note how far a rule's counts go; empty for no such limit.
    Counts under other settings, limits included, say nothing about these."""

    def name(kind: str, limit: int, fields: set[str]) -> str:
        if rule.rule_type != "enumeration" or not limit:
            return ""
        settings = {**rule.model_dump(mode="json", include=fields), "limit": limit}
        digest = hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()
        return f"{rule_id}:{kind}:{digest[:16]}"

    return {
        "objects": name("objects", rule.max_objects, _COUNTED),
        "denied": name("denied", rule.max_denied, _COUNTED | _REFUSED),
    }


def _usage(kind: str, limit: int, reached: dict[str, int]) -> LogicUsage:
    windows, over = reached.get("1", 0), reached.get("over", 0)
    if windows < WINDOWS_NEEDED or over > windows * UNUSUAL:
        # Too early to tell, or cut off by a limit that normal use reaches.
        return LogicUsage(windows=windows, over=over)
    # The first count that hardly anyone reached: the others stayed below.
    rare = next((m for m in MARKS if m <= limit and reached.get(str(m), 0) <= windows * UNUSUAL), limit + 1)
    wanted = max(2 * (rare - 1), _LOWEST_LIMIT[kind])
    suggested = next((m for m in MARKS if m >= wanted), MARKS[-1])
    return LogicUsage(windows=windows, over=over, usual=rare - 1, suggested=suggested)


def rule_usage(row: LogicRule, client: Any = None) -> LogicRuleUsage:
    """What is usual for an ``enumeration`` rule. Without an answer from Valkey
    both parts are None."""
    out = LogicRuleUsage(windows_needed=WINDOWS_NEEDED)
    try:
        rule = LogicRuleBase.model_validate(row, from_attributes=True)
    except ValidationError:
        return out  # Not enforced either, see bundle_section.
    names = {kind: name for kind, name in usage_names(rule, row.id).items() if name}
    client = client or valkey_client._get_client()
    if not names or client is None:
        return out
    today = int(time.time() // 86400)
    keys = [(kind, day) for kind in names for day in range(today - USAGE_DAYS + 1, today + 1)]
    pipe = client.pipeline(transaction=False)
    for kind, day in keys:
        pipe.hgetall(f"{_PREFIX}{names[kind]}:{day}")
    try:
        answers = pipe.execute()
    except Exception:
        return out
    totals: dict[str, dict[str, int]] = {kind: {} for kind in names}
    days = []
    for (kind, day), marks in zip(keys, answers, strict=True):
        for mark, n in marks.items():
            totals[kind][mark] = totals[kind].get(mark, 0) + int(n)
            days.append(day)
    out.since = date(1970, 1, 1) + timedelta(days=min(days)) if days else None
    limits = {"objects": rule.max_objects, "denied": rule.max_denied}
    for kind, reached in totals.items():
        setattr(out, kind, _usage(kind, limits[kind], reached))
    return out


# ------------------------------------------------------------------
# Pages
# ------------------------------------------------------------------

MAX_PAGES = 20
_SEEN_WITHIN = timedelta(days=30)
# Fewer say little: a field with few values picks a tab rather than a record.
_MIN_REQUESTS = 10
_MIN_VALUES = 5
_ID_SEGMENTS = (":id", ":uuid", ":hash", ":param")
_ASSET = re.compile(
    r"\.(png|jpe?g|gif|webp|avif|svg|ico|css|js|mjs|map|woff2?|ttf|otf|eot|mp4|webm|mp3)$", re.IGNORECASE
)


def _rule_path(template: str) -> tuple[str, str | None]:
    """A path as rules write it, each parameter with a name of its own, and
    the name of the last identifier in it."""
    names: dict[str, int] = {}
    out, last = [], None
    for segment in template.split("/")[1:]:
        if segment.startswith(":"):
            names[segment] = names.get(segment, 0) + 1
            named = segment if names[segment] == 1 else f"{segment}{names[segment]}"
            last = named[1:] if segment in _ID_SEGMENTS else last
            segment = named
        out.append(segment)
    return "/" + "/".join(out), last


def _same_page(pattern: str, path: str) -> bool:
    """Whether a rule's path includes another's."""
    want, have = ([s for s in p.lower().split("/") if s] for p in (pattern, path))
    if want[-1:] == ["*"]:
        want, have = want[:-1], have[: len(want) - 1]
    return len(want) == len(have) and all(w.startswith(":") or w == h for w, h in zip(want, have, strict=True))


def _has_rule(rules: list[LogicRule], page: LogicPage) -> bool:
    given = {(c.name, c.value) for c in page.conditions}
    for rule in rules:
        if rule.listener_ids and page.listener_id not in rule.listener_ids:
            continue
        if not _same_page(rule.path, page.path):
            continue
        # A condition on another field may or may not hold.
        if any((c.get("name"), c.get("value")) not in given for c in rule.conditions or []):
            continue
        for ref in rule.object_refs or []:
            in_path = ref.get("source") == "path"
            if in_path == (page.object_ref.source == "path") and (in_path or ref.get("name") == page.object_ref.name):
                return True
    return False


def _answered(ep: ApiEndpoint) -> int:
    counts = ep.status_counts or {}
    return int(counts.get("2xx", 0)) + int(counts.get("3xx", 0))


def pages_with_ids(db: Session) -> LogicPages:
    """Endpoints that take an identifier no rule looks at, the busiest first."""
    from .api_discovery import get_discovery_settings

    settings = get_discovery_settings(db)
    out = LogicPages(discovery=settings["scope"] if settings["enabled"] else "off")
    listeners = {
        row.id for row in db.query(Listener).filter(Listener.enabled.is_(True)).all() if (row.mode or "http") == "http"
    }
    oldest = (utcnow() - _SEEN_WITHIN).date().isoformat()
    # The same page on another host, backend or with another method is one page.
    found: dict[tuple, dict[str, Any]] = {}
    rows = db.query(ApiEndpoint).filter(
        ApiEndpoint.state == "active",
        ApiEndpoint.listener_id.in_(listeners),
        ApiEndpoint.last_seen >= utcnow() - _SEEN_WITHIN,
    )
    for ep in rows:
        if not ep.path_template.startswith("/") or _ASSET.search(ep.path_template):
            continue
        path, in_path = _rule_path(ep.path_template)
        uses = [("", "path", in_path, _answered(ep), _MIN_VALUES)] if in_path else []
        for key, seen in (ep.id_fields or {}).items():
            if str(seen.get("last", "")) < oldest:
                continue  # One script may serve many pages, and this one is gone.
            when, _, name = key.rpartition("|")
            uses.append((when, "param", name, int(seen.get("n", 0)), int(seen.get("values", 0))))
        for when, source, name, requests, values in uses:
            page = found.setdefault(
                (ep.listener_id, path, when, source, name),
                {"requests": 0, "values": 0, "hosts": set(), "tokens": False},
            )
            page["requests"] += requests
            page["values"] = max(page["values"], values)
            page["hosts"].add(ep.host)
            page["tokens"] |= bool((ep.auth_counts or {}).get("ok"))

    rules = db.query(LogicRule).all()
    logins = db.query(LogicLogin).filter(LogicLogin.enabled.is_(True)).order_by(LogicLogin.id).all()
    for (listener_id, path, when, source, name), seen in sorted(found.items(), key=lambda f: (-f[1]["requests"], f[0])):
        if len(out.pages) >= MAX_PAGES or seen["requests"] < _MIN_REQUESTS:
            break
        if seen["values"] < _MIN_VALUES:
            continue
        pairs = [pair.split("=", 1) for pair in when.split("&") if "=" in pair]
        page = LogicPage(
            listener_id=listener_id,
            hosts=sorted(h for h in seen["hosts"] if h)[:3],
            path=path,
            conditions=[{"source": "param", "name": k, "value": v} for k, v in pairs],
            object_ref={"source": source, "name": name},
            requests=seen["requests"],
            login_ids=[login.id for login in logins if not login.listener_ids or listener_id in login.listener_ids],
            verified_tokens=seen["tokens"],
        )
        try:
            LogicRuleBase(name="x", claim="x", path=path, conditions=page.conditions, object_refs=[page.object_ref])
        except ValidationError:
            continue  # Such as a path with an escaped character.
        if not _has_rule(rules, page):
            out.pages.append(page)
    return out
