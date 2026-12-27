"""What still points at a listener, a backend or a certificate, for deletes that would break it."""

from __future__ import annotations

from sqlalchemy import JSON, or_
from sqlalchemy.orm import Session

from ..models.models import (
    ApiAnomaly,
    ApiProfile,
    AuthPolicy,
    Backend,
    BackendRule,
    Certificate,
    CustomErrorPage,
    Listener,
    LogicLogin,
    LogicRule,
    OpenApiSpec,
    RateLimit,
    Redirect,
    RequestHeader,
    ResponseHeader,
    ResponseTransform,
    Rewrite,
    RiskRule,
    SecurityRule,
    WafRule,
)

# How many objects of one kind are named; the rest are only counted.
_NAMED = 3

# (columns, singular, plural). Every foreign key to the table must be here, unless the
# database or the delete itself takes care of it, and every list of ids, which the
# database knows nothing about: see test_references.py.
_BACKEND_REFERENCES = (
    ((Listener.default_backend_id,), "listener", "listeners"),
    ((BackendRule.backend_id,), "routing rule", "routing rules"),
    ((WafRule.backend_id,), "WAF rule", "WAF rules"),
    ((RequestHeader.backend_id, RequestHeader.backend_ids), "request header", "request headers"),
    ((ResponseHeader.backend_ids,), "response header", "response headers"),
    ((ResponseTransform.backend_id, ResponseTransform.backend_ids), "response transform", "response transforms"),
)
_LISTENER_REFERENCES = (
    ((WafRule.listener_id,), "WAF rule", "WAF rules"),
    ((SecurityRule.listener_ids,), "security rule", "security rules"),
    ((RiskRule.listener_ids,), "risk rule", "risk rules"),
    ((RateLimit.listener_id,), "rate limit", "rate limits"),
    ((Redirect.listener_id, Redirect.listener_ids), "redirect", "redirects"),
    ((Rewrite.listener_id, Rewrite.listener_ids), "rewrite", "rewrites"),
    ((ResponseHeader.listener_id, ResponseHeader.listener_ids), "response header", "response headers"),
    ((CustomErrorPage.listener_id, CustomErrorPage.listener_ids), "error page", "error pages"),
    ((ApiProfile.listener_id,), "API Armor profile", "API Armor profiles"),
    ((ApiAnomaly.listener_id,), "API Armor anomaly", "API Armor anomalies"),
    ((OpenApiSpec.listener_ids,), "API specification", "API specifications"),
    ((AuthPolicy.listener_ids,), "auth policy", "auth policies"),
    ((LogicLogin.listener_ids,), "business logic login", "business logic logins"),
    ((LogicRule.listener_ids,), "business logic rule", "business logic rules"),
)


class InUseError(ValueError):
    """The object cannot be deleted: others still point at it."""


def _name_all(names: list[str], count: int, singular: str, plural: str) -> str:
    more = f" and {count - len(names)} more" if count > len(names) else ""
    return f"{singular if count == 1 else plural} {', '.join(names)}{more}"


def _points_at(db: Session, column, target_id: int):
    if not isinstance(column.type, JSON):
        return column == target_id
    # Databases search JSON lists in different ways, and these tables are small.
    model_id = column.class_.id
    return model_id.in_([row_id for row_id, ids in db.query(model_id, column) if target_id in (ids or [])])


def _describe(db: Session, columns, target_id: int, singular: str, plural: str) -> str | None:
    model = columns[0].class_
    query = db.query(model).filter(or_(*(_points_at(db, column, target_id) for column in columns)))
    count = query.count()
    if not count:
        return None
    if count == 1 or hasattr(model, "name"):
        rows = query.order_by(model.id).limit(_NAMED).all()
        names = [f"'{row.name}'" for row in rows if getattr(row, "name", None)]
        if names:
            return _name_all(names, count, singular, plural)
    return f"{count} {singular if count == 1 else plural}"


def _raise_if_used(db: Session, kind: str, obj, references) -> None:
    _refuse_if_used(kind, obj, [text for ref in references if (text := _describe(db, ref[0], obj.id, *ref[1:]))])


def _refuse_if_used(kind: str, obj, used: list[str]) -> None:
    if used:
        raise InUseError(f"{kind} '{obj.name}' is still used by {'; '.join(used)}. Change or delete that first.")


def raise_if_backend_used(db: Session, backend) -> None:
    _raise_if_used(db, "Backend", backend, _BACKEND_REFERENCES)


def raise_if_listener_used(db: Session, listener) -> None:
    _raise_if_used(db, "Listener", listener, _LISTENER_REFERENCES)


# Every column with the id of a certificate that is needed to serve traffic. The
# database would clear those of a backend, and it does not know the list of a listener.
_CERTIFICATE_USERS = (
    ("listener", Listener, (Listener.certificate_id, Listener.certificate_ids)),
    ("backend", Backend, (Backend.upstream_tls_ca_certificate_id, Backend.upstream_tls_client_certificate_id)),
)


def certificate_uses(db: Session) -> dict[int, list[dict]]:
    """The listeners and backends that need each certificate, by certificate id."""
    uses: dict[int, list[dict]] = {}
    for kind, model, columns in _CERTIFICATE_USERS:
        for row_id, name, *values in db.query(model.id, model.name, *columns).order_by(model.id):
            ids = {i for value in values for i in (value if isinstance(value, list) else [value]) if i}
            for cert_id in ids:
                uses.setdefault(cert_id, []).append({"kind": kind, "id": row_id, "name": name})
    return uses


def raise_if_certificate_used(db: Session, cert: Certificate) -> None:
    uses = certificate_uses(db).get(cert.id, [])
    used = []
    for kind, _, _ in _CERTIFICATE_USERS:
        names = [f"'{use['name']}'" for use in uses if use["kind"] == kind]
        if names:
            used.append(_name_all(names[:_NAMED], len(names), kind, f"{kind}s"))
    _refuse_if_used("Certificate", cert, used)
