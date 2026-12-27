"""Which pages load a script.

A change matters more on the checkout than on a blog post. The beacon says on
which page it ran, and a CSP report names its document. Only scripts, frames
and plugins are tracked (``REVIEWED_TYPES``). Anybody can post these events and a
site can have any number of pages, so the list is bounded:

- a page is ``host/path``: no query, and IDs or tokens in the path become ``*``;
- more than ``MAX_SIBLINGS`` pages below one path become ``path/*``;
- at most ``MAX_PAGES`` per script. Pages that take credentials or payment data
  are the ones that matter, so these are never folded and have room of their own.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from ..models.models import PageProtectScript, PageProtectScriptPage

# Resources that run code or show a page of their own inside yours.
REVIEWED_TYPES = frozenset({"script", "frame", "object"})

MAX_PAGES = 100
MAX_SENSITIVE_PAGES = 50
MAX_SIBLINGS = 10
MAX_DEPTH = 6
MAX_PAGE_CHARS = 300
# One write per page and hour is enough for "last seen".
TOUCH_AFTER = timedelta(hours=1)

_ID_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}"
    r"|(?=[^-]*\d)(?=[^-]*[a-z])[^-]{20,}|.*(?:@|%40).*|.{80,})$",
    re.I,
)
_SENSITIVE = re.compile(
    r"(?:^|[/_.-])(?:checkout|cart|basket|payments?|pay|billing|orders?|log-?in|sign-?in|sign-?up|register"
    r"|password|account)(?:$|[/_.-])",
    re.I,
)


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def normalize_page(url: str | None) -> str | None:
    """``host/path`` of a page address, or None when it is not a web page."""
    if not isinstance(url, str) or "\x00" in url:
        return None
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host:
        return None
    segments = ["*" if _ID_SEGMENT.match(s) else s for s in parts.path.split("/") if s]
    if len(segments) > MAX_DEPTH:
        segments = [*segments[: MAX_DEPTH - 1], "*"]
    page = f"{host}:{port}" if port and port not in (80, 443) else host
    page = f"{page}/{'/'.join(segments)}"
    return page if len(page) <= MAX_PAGE_CHARS else None


def is_sensitive(page: str) -> bool:
    return bool(_SENSITIVE.search(page[page.index("/") :]))


def _parent(page: str) -> str | None:
    """The path a page is below, or None for the top level: folding that would hide everything."""
    parent = page.rsplit("/", 1)[0]
    return parent if "/" in parent else None


def record_page(db: Session, scripts: list[PageProtectScript], page_url: str | None) -> None:
    """Remember that ``scripts`` were loaded by one page. The caller commits."""
    page = normalize_page(page_url)
    ids = {s.id for s in scripts if s.resource_type in REVIEWED_TYPES and not s.ignored}
    if page is None or not ids:
        return
    now = _now()
    sensitive = is_sensitive(page)
    parent = _parent(page)
    covering = {page} if sensitive or parent is None else {page, f"{parent}/*"}
    known = (
        db.query(PageProtectScriptPage)
        .filter(PageProtectScriptPage.script_id.in_(ids), PageProtectScriptPage.page.in_(covering))
        .all()
    )
    for row in known:
        if row.last_seen is None or now - row.last_seen > TOUCH_AFTER:
            row.last_seen = now
    missing = ids - {row.script_id for row in known}
    if not missing:
        db.flush()
        return

    others: dict[int, list[PageProtectScriptPage]] = {sid: [] for sid in missing}
    for row in db.query(PageProtectScriptPage).filter(PageProtectScriptPage.script_id.in_(missing)):
        others[row.script_id].append(row)
    for script_id, rows in others.items():
        first_seen, name = now, page
        siblings = [r for r in rows if not r.sensitive and _parent(r.page) == parent] if parent else []
        if not sensitive and len(siblings) >= MAX_SIBLINGS:
            first_seen = min((r.first_seen for r in siblings if r.first_seen), default=now)
            name = f"{parent}/*"
            for row in siblings:
                db.delete(row)
        elif sum(bool(r.sensitive) == sensitive for r in rows) >= (MAX_SENSITIVE_PAGES if sensitive else MAX_PAGES):
            continue
        db.add(
            PageProtectScriptPage(
                script_id=script_id, page=name, sensitive=sensitive, first_seen=first_seen, last_seen=now
            )
        )
    db.flush()


def list_pages(db: Session, script_id: int) -> list[PageProtectScriptPage]:
    """Pages that load a script, those with credentials or payment data first."""
    return (
        db.query(PageProtectScriptPage)
        .filter(PageProtectScriptPage.script_id == script_id)
        .order_by(PageProtectScriptPage.sensitive.desc(), PageProtectScriptPage.page)
        .all()
    )


def merge_pages(db: Session, survivor_id: int, other_ids: list[int]) -> None:
    """Move the pages of merged rows to the row that stays."""
    rows = {r.page: r for r in db.query(PageProtectScriptPage).filter(PageProtectScriptPage.script_id == survivor_id)}
    for row in db.query(PageProtectScriptPage).filter(PageProtectScriptPage.script_id.in_(other_ids)).all():
        kept = rows.get(row.page)
        full = sum(bool(r.sensitive) == bool(row.sensitive) for r in rows.values()) >= (
            MAX_SENSITIVE_PAGES if row.sensitive else MAX_PAGES
        )
        if kept is None and not full:
            row.script_id = survivor_id
            rows[row.page] = row
            continue
        if kept is not None:
            kept.first_seen = min(filter(None, (kept.first_seen, row.first_seen)), default=None)
            kept.last_seen = max(filter(None, (kept.last_seen, row.last_seen)), default=None)
        db.delete(row)
    db.flush()
