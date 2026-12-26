from pydantic import BaseModel, ConfigDict, computed_field

from ..services.haproxy_expr import target_error
from ._base import _optional_update


class RedirectBase(BaseModel):
    listener_id: int | None = None
    listener_ids: list[int] | None = None
    priority: int = 0
    name: str
    source: str
    target: str
    type: str = "permanent"
    code: int = 301
    preserve_query: bool = True
    error_page_id: int | None = None
    error_page_query: str | None = None


class RedirectCreate(RedirectBase):
    pass


RedirectUpdate = _optional_update(RedirectBase)


class RedirectResponse(RedirectBase):
    id: int

    @computed_field(description="Why the target does not work; null if it does.")
    @property
    def target_error(self) -> str | None:
        return None if self.error_page_id else target_error(self.target)

    model_config = ConfigDict(from_attributes=True)


class RewriteBase(BaseModel):
    listener_id: int | None = None
    listener_ids: list[int] | None = None
    priority: int = 0
    name: str
    host_match: str | None = None
    source_regex: str
    target: str
    type: str = "path"


class RewriteCreate(RewriteBase):
    pass


RewriteUpdate = _optional_update(RewriteBase)


class RewriteResponse(RewriteBase):
    id: int

    @computed_field(description="Why the target does not work; null if it does.")
    @property
    def target_error(self) -> str | None:
        return target_error(self.target, self.type)

    model_config = ConfigDict(from_attributes=True)


__all__ = [
    "RedirectBase",
    "RedirectCreate",
    "RedirectResponse",
    "RedirectUpdate",
    "RewriteBase",
    "RewriteCreate",
    "RewriteResponse",
    "RewriteUpdate",
]
