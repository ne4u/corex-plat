import re

from sqlalchemy.orm import Session, selectinload

from ..models.models import Backend, BackendRule, Server
from ..schemas.backends import (
    BackendBase,
    BackendCreate,
    BackendHealthChecks,
    BackendRuleCreate,
    BackendRuleUpdate,
    BackendUpdate,
    ServerCreate,
    ServerUpdate,
)
from .advanced_fields import (
    validate_backend_advanced_write,
    validate_backend_standby,
    validate_server_advanced_write,
    validate_server_standby,
)
from .backend_names import validate_backend_name
from .references import raise_if_backend_used
from .sticky_affinity import validate_sticky_affinity
from .upstream_tls import validate_legacy_server_tls_write, validate_upstream_tls_profile


def list_backends(db: Session):
    # Eager-load servers to avoid an N+1 query when BackendResponse serializes
    # the `servers` collection for each backend. selectinload issues one extra
    # query (SELECT ... WHERE backend_id IN (...)) instead of one per backend.
    return db.query(Backend).options(selectinload(Backend.servers)).all()


def get_backend(db: Session, bid: int):
    return db.query(Backend).filter(Backend.id == bid).first()


def _validate_backend(db: Session, backend: dict) -> None:
    """Validate that persistence-related fields are internally consistent."""
    protocol = backend.get("protocol") or "http"
    sticky_sessions = backend.get("sticky_sessions") or False
    cookie_name = backend.get("cookie_name")

    validate_sticky_affinity(
        enabled=sticky_sessions,
        protocol=protocol,
        cookie_name=cookie_name,
        options=backend.get("options") or {},
    )

    validate_upstream_tls_profile(db, backend)


def create_backend(db: Session, b_in: BackendCreate):
    servers = b_in.servers or []
    backend_data = b_in.model_dump(exclude={"servers"})
    validate_backend_advanced_write(backend_data)
    _validate_backend(db, backend_data)
    validate_backend_name(db, backend_data["name"])
    backend_protocol = backend_data.get("protocol") or "http"
    for server in servers:
        server_data = server.model_dump()
        validate_legacy_server_tls_write(server_data)
        validate_server_advanced_write(server_data, backend_protocol=backend_protocol)
        validate_server_standby(server_data, backend_data)
    backend = Backend(**backend_data)
    db.add(backend)
    db.commit()
    db.refresh(backend)
    for s in servers:
        srv = Server(backend_id=backend.id, **s.model_dump())
        db.add(srv)
    db.commit()
    db.refresh(backend)
    return backend


def update_backend(db: Session, bid: int, b_in: BackendUpdate):
    b = get_backend(db, bid)
    if not b:
        return None
    data = b_in.model_dump(exclude_unset=True, exclude={"servers"})
    current = {k: getattr(b, k, None) for k in BackendBase.model_fields.keys()}
    validate_backend_advanced_write(data, current)
    merged = {**current, **data}
    _validate_backend(db, merged)
    validate_backend_standby(merged, b.servers, current)
    # Only when the upstream changes: a backend that already clashes with
    # another one must stay editable.
    if (merged["name"], merged["protocol"]) != (b.name, b.protocol):
        validate_backend_name(db, merged["name"], backend_id=b.id)
    for k, v in data.items():
        setattr(b, k, v)
    db.commit()
    db.refresh(b)
    return b


def set_health_checks(db: Session, change: BackendHealthChecks) -> None:
    """All or nothing, so that nobody has to find out which backends changed."""
    ids = set(change.backend_ids)
    found = db.query(Backend).filter(Backend.id.in_(ids)).all()
    missing = sorted(ids - {backend.id for backend in found})
    if missing:
        raise ValueError(f"There is no backend with the ID {', '.join(map(str, missing))}.")
    for backend in found:
        backend.health_check_enabled = change.enabled
    db.commit()


def delete_backend(db: Session, bid: int):
    b = get_backend(db, bid)
    if not b:
        return False
    raise_if_backend_used(db, b)
    db.delete(b)
    db.commit()
    return True


def get_server(db: Session, sid: int):
    return db.query(Server).filter(Server.id == sid).first()


def add_server(db: Session, bid: int, s_in: ServerCreate):
    backend = get_backend(db, bid)
    if not backend:
        return None
    server_data = s_in.model_dump()
    validate_legacy_server_tls_write(server_data)
    validate_server_advanced_write(server_data, backend_protocol=backend.protocol or "http")
    validate_server_standby(server_data, backend)
    server = Server(backend_id=bid, **server_data)
    db.add(server)
    db.commit()
    db.refresh(server)
    return server


def update_server(db: Session, sid: int, s_in: ServerUpdate):
    s = get_server(db, sid)
    if not s:
        return None
    data = s_in.model_dump(exclude_unset=True)
    validate_legacy_server_tls_write(data)
    backend = get_backend(db, s.backend_id)
    validate_server_advanced_write(data, backend_protocol=(backend.protocol if backend else "http") or "http", current=s)
    validate_server_standby(data, backend, s)
    for k, v in data.items():
        setattr(s, k, v)
    db.commit()
    db.refresh(s)
    return s


def delete_server(db: Session, sid: int):
    s = get_server(db, sid)
    if not s:
        return False
    db.delete(s)
    db.commit()
    return True


def _rule_name(rule: BackendRule) -> str:
    return rule.name or f"{rule.condition_type}_{(rule.condition_name or rule.value or 'rule')}".strip()[:80]


def list_backend_rules(db: Session, listener_id: int = None):
    q = db.query(BackendRule)
    if listener_id:
        q = q.filter(BackendRule.listener_id == listener_id)
    return q.order_by(BackendRule.priority, BackendRule.id).all()


def get_backend_rule(db: Session, rid: int):
    return db.query(BackendRule).filter(BackendRule.id == rid).first()



_RULE_CONDITION_TYPES = {"path", "host", "hdr", "cookie", "url_param", "src"}
_RULE_OPERATORS = {"beg", "end", "sub", "dir", "eq", "found", "len", "reg"}
_RULE_NAMED_TYPES = {"hdr", "cookie", "url_param"}


def validate_backend_rule_condition(cond: dict, label: str = "condition") -> None:
    """Validate one routing-rule condition without silently changing semantics."""
    if not isinstance(cond, dict):
        raise ValueError(f"{label}: condition must be an object")
    ctype = cond.get("condition_type") or "path"
    op = cond.get("operator") or "beg"
    if ctype not in _RULE_CONDITION_TYPES:
        raise ValueError(f"{label}: unsupported condition_type '{ctype}'")
    if op not in _RULE_OPERATORS:
        raise ValueError(f"{label}: unsupported operator '{op}'")

    name = cond.get("condition_name")
    if ctype in _RULE_NAMED_TYPES and not (name or "").strip():
        raise ValueError(f"{label}: condition_name is required for {ctype} conditions")
    if ctype not in _RULE_NAMED_TYPES and name:
        raise ValueError(f"{label}: condition_name is only valid for hdr, cookie, and url_param conditions")
    if name and re.search(r"[\x00-\x20\x7f]", str(name)):
        raise ValueError(f"{label}: condition_name must not contain whitespace or control characters")
    if ctype == "hdr" and name and not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", str(name)):
        raise ValueError(f"{label}: condition_name is not a valid HTTP header name")

    value = cond.get("value")
    if op != "found" and value is None:
        raise ValueError(f"{label}: value is required for operator '{op}'")
    if value is not None and re.search(r"[\r\n]", str(value)):
        raise ValueError(f"{label}: value must not contain newlines")
    if op == "len":
        try:
            length = int(str(value))
        except (TypeError, ValueError):
            raise ValueError(f"{label}: len requires a numeric value") from None
        if not 0 <= length <= 65535:
            raise ValueError(f"{label}: len must be between 0 and 65535")
    if op == "dir" and not str(value or "").strip("/"):
        raise ValueError(f"{label}: dir requires a non-empty path component value")
    if op == "reg":
        try:
            re.compile(str(value or ""))
        except re.error as exc:
            raise ValueError(f"{label}: invalid regular expression: {exc}") from None


def validate_backend_rule_data(data: dict) -> None:
    """Validate the primary condition plus compound backend-rule conditions."""
    validate_backend_rule_condition(data, "primary condition")
    conditions = data.get("conditions") or []
    if not isinstance(conditions, list):
        raise ValueError("conditions must be a list")
    if len(conditions) > 4:
        raise ValueError("at most 4 additional conditions are supported")
    for idx, cond in enumerate(conditions, start=1):
        if (cond.get("join") or "and") not in {"and", "or"}:
            raise ValueError(f"additional condition {idx}: join must be 'and' or 'or'")
        validate_backend_rule_condition(cond, f"additional condition {idx}")


def create_backend_rule(db: Session, r_in: BackendRuleCreate):
    data = r_in.model_dump()
    validate_backend_rule_data(data)
    obj = BackendRule(**data)
    obj.name = _rule_name(obj)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def update_backend_rule(db: Session, rid: int, r_in: BackendRuleUpdate):
    obj = get_backend_rule(db, rid)
    if not obj:
        return None
    data = r_in.model_dump(exclude_unset=True)
    merged = {
        "condition_type": obj.condition_type,
        "condition_name": obj.condition_name,
        "operator": obj.operator,
        "value": obj.value,
        "conditions": obj.conditions or [],
    }
    merged.update(data)
    validate_backend_rule_data(merged)
    for k, v in data.items():
        setattr(obj, k, v)
    if not obj.name:
        obj.name = _rule_name(obj)
    db.commit()
    db.refresh(obj)
    return obj


def delete_backend_rule(db: Session, rid: int):
    obj = get_backend_rule(db, rid)
    if not obj:
        return False
    db.delete(obj)
    db.commit()
    return True


def reorder_backend_rules(db: Session, ordered_ids: list[int]) -> None:
    """Reassign 1..N priorities per listener from *ordered_ids*."""
    seen: set[int] = set()
    by_listener: dict[int, list[BackendRule]] = {}
    for rid in ordered_ids:
        if rid in seen:
            continue
        seen.add(rid)
        rule = db.get(BackendRule, rid)
        if rule is not None:
            by_listener.setdefault(rule.listener_id, []).append(rule)

    for listener_id, head in by_listener.items():
        head_ids = {r.id for r in head}
        tail = (
            db.query(BackendRule)
            .filter(BackendRule.listener_id == listener_id, BackendRule.id.notin_(head_ids))
            .order_by(BackendRule.priority, BackendRule.id)
            .all()
        )
        for priority, rule in enumerate([*head, *tail], start=1):
            rule.priority = priority
    if by_listener:
        db.commit()
