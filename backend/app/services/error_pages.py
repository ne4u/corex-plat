import re

from sqlalchemy.orm import Session

from ..models.logging import CustomErrorPage
from ..schemas.error_pages import (
    CustomErrorPageCreate,
    CustomErrorPageUpdate,
)

# {{ var }} placeholders supported in custom error page bodies. The preview
# substitutes sample values; config emit maps the same names to nginx
# variables in the error-page phase (see parity.md "Error Pages").
_TEMPLATE_RE = re.compile(r"\{\{\s*(\w+)\s*\}\}")

_PREVIEW_VALUES = {
    "request_id": "0A010170:E18D_6A721294_1274:006A",
    "waf_unique_id": "0A010170:E18D_6A721294_1274:006A",
    "client_ip": "203.0.113.10",
    "client_port": "54321",
    "frontend_ip": "198.51.100.5",
    "frontend_port": "443",
    "method": "GET",
    "uri": "/path?query=1",
    "path": "/path",
    "query": "query=1",
    "host": "example.com",
    "user_agent": "Mozilla/5.0 (compatible; Browser/1.0)",
    "referer": "https://example.com/",
    "timestamp": "2024-01-01T12:00:00Z",
    "timeout": "50s",
    "haproxy_server": "web1",
    "backend_name": "ne4u.com_be",
    "frontend_name": "http_in",
    "rate_limit_window": "60",
    "rate_limit_duration": "300",
}


def render_error_page_preview(content: str) -> str:
    """Render an error page with sample values for browser preview."""
    if not content:
        return ""
    content = _TEMPLATE_RE.sub(
        lambda m: _PREVIEW_VALUES.get(m.group(1), f"[{m.group(1)}]"),
        content,
    )
    content = re.sub(r"%\[([^\]]+)\]", lambda m: f"[{m.group(1)}]", content)
    return content


def list_error_pages(db: Session):
    return db.query(CustomErrorPage).all()


def get_error_page(db: Session, rid: int):
    return db.query(CustomErrorPage).filter(CustomErrorPage.id == rid).first()


def create_error_page(db: Session, r_in: CustomErrorPageCreate):
    obj = CustomErrorPage(**r_in.model_dump())
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


def update_error_page(db: Session, rid: int, r_in: CustomErrorPageUpdate):
    obj = get_error_page(db, rid)
    if not obj:
        return None
    for k, v in r_in.model_dump(exclude_unset=True).items():
        setattr(obj, k, v)
    db.commit()
    db.refresh(obj)
    return obj


def delete_error_page(db: Session, rid: int):
    obj = get_error_page(db, rid)
    if not obj:
        return False
    db.delete(obj)
    db.commit()
    return True


def preview_error_page(db: Session, rid: int):
    obj = get_error_page(db, rid)
    if not obj:
        return None
    rendered = render_error_page_preview(obj.content)
    return rendered, obj.content_type or "text/html"
