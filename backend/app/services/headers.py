from sqlalchemy.orm import Session

from ..models.proxy import Backend
from ..models.routing import RequestHeader, ResponseHeader
from ..schemas.headers import (
    HstsPolicy,
    RequestHeaderCreate,
    RequestHeaderUpdate,
    ResponseHeaderCreate,
    ResponseHeaderUpdate,
)
from .header_rules import compile_condition, cookie_problem, in_order, name_problem, value_problem

_ACTIONS = ("override", "set", "add", "del")
# Browsers take a site from the preload list only with at least this.
_PRELOAD_MAX_AGE = 31536000


def _http_backends(db: Session, ids: list[int]) -> list[Backend]:
    found = {backend.id: backend for backend in db.query(Backend).filter(Backend.id.in_(ids))}
    missing = [str(i) for i in ids if i not in found]
    if missing:
        raise ValueError(f"There is no backend with the ID {', '.join(missing)}.")
    for backend in found.values():
        if "tcp" in (backend.mode, backend.protocol):
            raise ValueError(f"Backend '{backend.name}' is for TCP, which has no headers.")
    return list(found.values())


def _check(db: Session, obj: ResponseHeader | RequestHeader, data: dict) -> None:
    """Raise ValueError for a new value that has no effect. One that is saved
    already does not get in the way of other changes."""
    response = isinstance(obj, ResponseHeader)

    def new(*fields: str) -> bool:
        return any(field in data and data[field] != getattr(obj, field) for field in fields)

    def value(field: str):
        return data.get(field, getattr(obj, field))

    problem = None
    if new("action") and value("action") not in _ACTIONS:
        problem = f"The action is one of {', '.join(_ACTIONS)}."
    if not problem and new("header"):
        problem = name_problem(value("header"), response)
    if not problem and new("value", "action"):
        problem = value_problem(value("action"), value("value"))
    if not problem and new("header", "action", "condition"):
        problem = cookie_problem(value("header"), value("action"), value("condition"), response)
    if problem:
        raise ValueError(problem)
    if new("condition"):
        compile_condition(value("condition"), response)
    if new("backend_ids") and value("backend_ids"):
        _http_backends(db, value("backend_ids"))


def _create(db: Session, model, r_in):
    data = r_in.model_dump()
    data["header"] = data["header"].strip()
    _check(db, model(), data)
    obj = model(**data, name=data["header"])
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def _update(db: Session, obj, r_in):
    if not obj:
        return None
    data = r_in.model_dump(exclude_unset=True)
    if "header" in data:
        data["name"] = data["header"] = data["header"].strip()
    _check(db, obj, data)
    for k, v in data.items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


def _delete(db: Session, obj) -> bool:
    if not obj:
        return False
    db.delete(obj)
    db.commit()
    return True


def list_response_headers(db: Session):
    return in_order(db.query(ResponseHeader).all())


def get_response_header(db: Session, rid: int):
    return db.get(ResponseHeader, rid)


def create_response_header(db: Session, r_in: ResponseHeaderCreate):
    return _create(db, ResponseHeader, r_in)


def update_response_header(db: Session, rid: int, r_in: ResponseHeaderUpdate):
    return _update(db, get_response_header(db, rid), r_in)


def delete_response_header(db: Session, rid: int):
    return _delete(db, get_response_header(db, rid))


def list_request_headers(db: Session):
    return in_order(db.query(RequestHeader).all())


def get_request_header(db: Session, rid: int):
    return db.get(RequestHeader, rid)


def create_request_header(db: Session, r_in: RequestHeaderCreate):
    return _create(db, RequestHeader, r_in)


def update_request_header(db: Session, rid: int, r_in: RequestHeaderUpdate):
    return _update(db, get_request_header(db, rid), r_in)


def delete_request_header(db: Session, rid: int):
    return _delete(db, get_request_header(db, rid))


def set_hsts(db: Session, policy: HstsPolicy) -> None:
    """All or nothing: half of the backends with another policy would be hard to notice."""
    if policy.preload and (policy.max_age < _PRELOAD_MAX_AGE or not policy.include_subdomains):
        raise ValueError("The preload list of browsers needs at least one year and all subdomains.")
    on = _http_backends(db, policy.backend_ids)
    off = _http_backends(db, [i for i in policy.off_backend_ids if i not in policy.backend_ids])
    for backend in on:
        backend.hsts_enabled = True
        backend.hsts_max_age = policy.max_age
        backend.hsts_include_subdomains = policy.include_subdomains
        backend.hsts_preload = policy.preload
    for backend in off:
        backend.hsts_enabled = False
    db.commit()
