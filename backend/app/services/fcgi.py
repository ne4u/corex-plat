import re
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


def path_info_regex(value: str) -> str | None:
    """The regex for `fastcgi_split_path_info`, which takes exactly two groups:
    the script and the path-info. The second is optional here, as in HAProxy.
    None: Angie would refuse it, and with it the whole configuration."""
    try:
        groups = re.compile(value).groups
    except re.error:
        return None
    if groups not in (1, 2) or re.search(r"[\r\n]", value):
        return None
    return value if groups == 2 else value + "()"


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
    value = data.get("path_info")
    if value and value != _current_value(current, "path_info") and not path_info_regex(value):
        raise ValueError(
            "Path Info Regex must be a valid regular expression with two groups, one for the script "
            r"and one for the path-info, for example ^(/.+\.php)(/.*)?$"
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
