from pydantic import BaseModel, ConfigDict, computed_field, model_validator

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
    @model_validator(mode="after")
    def _temporary_without_a_code(self):
        # Browsers never forget a 301. The gateway only looks at the code.
        if self.type == "temporary" and "code" not in self.model_fields_set:
            self.code = 302
        return self


RedirectUpdate = _optional_update(RedirectBase)


class RedirectResponse(RedirectBase):
    id: int

    @computed_field(description="Why the target does not work; null if it does.")
    @property
    def target_error(self) -> str | None:
        return None if self.error_page_id else target_error(self.target)

    model_config = ConfigDict(from_attributes=True)


class RedirectReorder(BaseModel):
    ordered_ids: list[int]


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


class RewriteReorder(BaseModel):
    ordered_ids: list[int]


__all__ = [
    "RedirectBase",
    "RedirectCreate",
    "RedirectReorder",
    "RedirectResponse",
    "RedirectUpdate",
    "RewriteBase",
    "RewriteCreate",
    "RewriteReorder",
    "RewriteResponse",
    "RewriteUpdate",
]
