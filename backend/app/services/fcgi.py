from typing import Any

from sqlalchemy.orm import Session

from ..models.proxy import FcgiApp
from ..schemas.fcgi import FcgiAppCreate, FcgiAppUpdate

# HAProxy-only FastCGI fields with no Angie consumer. Columns remain for
# migration compatibility; new non-default writes are rejected.
_UNSUPPORTED_DEFAULTS: dict[str, Any] = {
    "log_stderr_enabled": False,
    "log_stderr_target": None,
    "mpxs_conns": False,
    "max_reqs": 1,
}


def _normalized(value: Any) -> Any:
    return None if value == "" else value


def _is_default_equivalent(value: Any, default: Any) -> bool:
    value = _normalized(value)
    default = _normalized(default)
    if value == default:
        return True
    return value is None


def _current_value(current: Any, field: str) -> Any:
    if current is None:
        return None
    if isinstance(current, dict):
        return current.get(field)
    return getattr(current, field, None)


def validate_fcgi_advanced_write(data: dict[str, Any], current: Any = None) -> None:
    """Reject new writes to FastCGI fields with no Angie consumer."""
    for field, default in _UNSUPPORTED_DEFAULTS.items():
        if field not in data:
            continue
        value = data[field]
        if _is_default_equivalent(value, default):
            continue
        if current is not None and _normalized(_current_value(current, field)) == _normalized(value):
            continue
        raise ValueError(
            f"legacy HAProxy FastCGI field '{field}' is deprecated and has no Angie consumer; "
            "new non-default writes are not supported"
        )


def list_fcgi_apps(db: Session):
    return db.query(FcgiApp).all()


def get_fcgi_app(db: Session, fid: int):
    return db.query(FcgiApp).filter(FcgiApp.id == fid).first()


def create_fcgi_app(db: Session, f_in: FcgiAppCreate):
    data = f_in.model_dump()
    validate_fcgi_advanced_write(data)
    obj = FcgiApp(**data)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def update_fcgi_app(db: Session, fid: int, f_in: FcgiAppUpdate):
    obj = get_fcgi_app(db, fid)
    if not obj:
        return None
    data = f_in.model_dump(exclude_unset=True)
    validate_fcgi_advanced_write(data, obj)
    for k, v in data.items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


def delete_fcgi_app(db: Session, fid: int):
    obj = get_fcgi_app(db, fid)
    if not obj:
        return False
    db.delete(obj)
    db.commit()
    return True
