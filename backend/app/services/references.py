"""What still points at a listener or a backend, for deletes that would break it."""

from __future__ import annotations

from sqlalchemy.orm import Session

from ..models.models import (
    ApiAnomaly,
    ApiProfile,
    BackendRule,
    CustomErrorPage,
    Listener,
    RateLimit,
    Redirect,
    RequestHeader,
    ResponseHeader,
    ResponseTransform,
    Rewrite,
    WafRule,
)

# How many objects of one kind are named; the rest are only counted.
_NAMED = 3

# (column, singular, plural). Every foreign key to the table must be here, unless
# the database or the delete itself takes care of it: see test_references.py.
_BACKEND_REFERENCES = (
    (Listener.default_backend_id, "listener", "listeners"),
    (BackendRule.backend_id, "routing rule", "routing rules"),
    (WafRule.backend_id, "WAF rule", "WAF rules"),
    (RequestHeader.backend_id, "request header", "request headers"),
    (ResponseTransform.backend_id, "response transform", "response transforms"),
)
_LISTENER_REFERENCES = (
    (WafRule.listener_id, "WAF rule", "WAF rules"),
    (RateLimit.listener_id, "rate limit", "rate limits"),
    (Redirect.listener_id, "redirect", "redirects"),
    (Rewrite.listener_id, "rewrite", "rewrites"),
    (ResponseHeader.listener_id, "response header", "response headers"),
    (CustomErrorPage.listener_id, "error page", "error pages"),
    (ApiProfile.listener_id, "API Armor profile", "API Armor profiles"),
    (ApiAnomaly.listener_id, "API Armor anomaly", "API Armor anomalies"),
)


class InUseError(ValueError):
    """The object cannot be deleted: others still point at it."""


def _describe(db: Session, column, target_id: int, singular: str, plural: str) -> str | None:
    model = column.class_
    query = db.query(model).filter(column == target_id)
    count = query.count()
    if not count:
        return None
    if count == 1 or hasattr(model, "name"):
        rows = query.order_by(model.id).limit(_NAMED).all()
        names = [f"'{row.name}'" for row in rows if getattr(row, "name", None)]
        if names:
            more = f" and {count - len(names)} more" if count > len(names) else ""
            return f"{singular if count == 1 else plural} {', '.join(names)}{more}"
    return f"{count} {singular if count == 1 else plural}"


def _raise_if_used(db: Session, kind: str, obj, references) -> None:
    used = [text for ref in references if (text := _describe(db, ref[0], obj.id, *ref[1:]))]
    if used:
        raise InUseError(f"{kind} '{obj.name}' is still used by {'; '.join(used)}. Change or delete that first.")


def raise_if_backend_used(db: Session, backend) -> None:
    _raise_if_used(db, "Backend", backend, _BACKEND_REFERENCES)


def raise_if_listener_used(db: Session, listener) -> None:
    _raise_if_used(db, "Listener", listener, _LISTENER_REFERENCES)
