import re

from sqlalchemy.orm import Session

from ..models.logging import CustomErrorPage
from ..models.routing import Redirect, Rewrite
from ..schemas.redirects import RedirectCreate, RedirectUpdate, RewriteCreate, RewriteUpdate
from .haproxy_expr import target_error

# What neither Python nor Angie can read. Python stops at the first thing that it
# does not know, and Angie knows more (`\h`, `(?|...)`): that is not an error.
_BROKEN_REGEX = (
    "missing ), unterminated subpattern",
    "unbalanced parenthesis",
    "unterminated character set",
    "nothing to repeat",
    "multiple repeat",
    "min repeat greater than max repeat",
    "bad escape (end of pattern)",
)


def _validate_error_page_id(db: Session, error_page_id: int | None):
    if not error_page_id:
        return True
    return db.get(CustomErrorPage, error_page_id) is not None


def _regex_error(pattern: str) -> str | None:
    try:
        re.compile(re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", pattern))
    except re.error as exc:
        if exc.msg in _BROKEN_REGEX:
            return f"The regular expression does not work: {exc.msg}."
    return None


def _check(db: Session, obj: Redirect | Rewrite, data: dict) -> None:
    """Raise ValueError for a new value that has no effect, or for which Angie
    would refuse the whole configuration. One that is saved already does not get
    in the way of other changes."""
    def new(*fields: str) -> bool:
        return any(field in data and data[field] != getattr(obj, field) for field in fields)

    def value(field: str):
        return data.get(field, getattr(obj, field))

    model = type(obj)
    kind = model.__name__.lower()
    if new("name"):
        if not value("name").strip():
            raise ValueError("Enter a name.")
        if db.query(model.id).filter(model.name == value("name"), model.id != (obj.id or 0)).first():
            raise ValueError(f"There is already a {kind} with the name '{value('name')}'.")

    pattern = "source_regex" if model is Rewrite else "source"
    if new(pattern, "type"):
        if not value(pattern):
            raise ValueError("Enter the path that the rule is for.")
        error = _regex_error(value(pattern)) if model is Rewrite or value("type") == "regex" else None
        if error:
            raise ValueError(error)

    if model is Redirect and value("error_page_id"):
        return
    if new("target", "type", *(["error_page_id"] if model is Redirect else [])):
        if not value("target"):
            raise ValueError("Enter a target.")
        error = target_error(value("target"), value("type") if model is Rewrite else None)
        if error:
            raise ValueError(error)


def _ordered(db: Session, model: type[Redirect] | type[Rewrite]):
    """In the order of the gateway: many rules from the API have the same priority."""
    return db.query(model).order_by(model.priority, model.id).all()


def _reorder(db: Session, model: type[Redirect] | type[Rewrite], ordered_ids: list[int]) -> None:
    """Rules that are not in the list go last, in the order they had."""
    place = {rid: i for i, rid in enumerate(ordered_ids)}
    rules = sorted(_ordered(db, model), key=lambda rule: place.get(rule.id, len(place)))
    for priority, rule in enumerate(rules):
        rule.priority = priority
    db.commit()


def list_redirects(db: Session):
    return _ordered(db, Redirect)


def get_redirect(db: Session, rid: int):
    return db.query(Redirect).filter(Redirect.id == rid).first()


def create_redirect(db: Session, r_in: RedirectCreate):
    if r_in.error_page_id and not _validate_error_page_id(db, r_in.error_page_id):
        return None
    _check(db, Redirect(), r_in.model_dump())
    obj = Redirect(**r_in.model_dump())
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def update_redirect(db: Session, rid: int, r_in: RedirectUpdate):
    obj = get_redirect(db, rid)
    if not obj:
        return None
    data = r_in.model_dump(exclude_unset=True)
    if data.get("error_page_id") and not _validate_error_page_id(db, data["error_page_id"]):
        return None
    _check(db, obj, data)
    for k, v in data.items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


def reorder_redirects(db: Session, ordered_ids: list[int]) -> None:
    _reorder(db, Redirect, ordered_ids)


def delete_redirect(db: Session, rid: int):
    obj = get_redirect(db, rid)
    if not obj:
        return False
    db.delete(obj)
    db.commit()
    return True


def list_rewrites(db: Session):
    return _ordered(db, Rewrite)


def get_rewrite(db: Session, rid: int):
    return db.query(Rewrite).filter(Rewrite.id == rid).first()


def create_rewrite(db: Session, r_in: RewriteCreate):
    _check(db, Rewrite(), r_in.model_dump())
    obj = Rewrite(**r_in.model_dump())
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def update_rewrite(db: Session, rid: int, r_in: RewriteUpdate):
    obj = get_rewrite(db, rid)
    if not obj:
        return None
    data = r_in.model_dump(exclude_unset=True)
    _check(db, obj, data)
    for k, v in data.items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


def reorder_rewrites(db: Session, ordered_ids: list[int]) -> None:
    _reorder(db, Rewrite, ordered_ids)


def delete_rewrite(db: Session, rid: int):
    obj = get_rewrite(db, rid)
    if not obj:
        return False
    db.delete(obj)
    db.commit()
    return True
