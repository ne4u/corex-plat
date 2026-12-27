from pydantic import BaseModel, ConfigDict, Field, computed_field

from ..services.header_rules import current_syntax, rule_problem
from ._base import _optional_update

_ACTION = "override (replace the header, or set it if it is missing), add (send one more) or del (remove it)"
_CONDITION = (
    "When the rule applies, in the syntax of Security Rules, such as "
    'http.request.uri.path starts_with "/api"; empty for always. HAProxy conditions such as '
    "{ path_beg /api } work too."
)


class _Shown(BaseModel):
    @computed_field(description="The condition in the syntax of Security Rules; null without one or an equivalent.")
    @property
    def condition_text(self) -> str | None:
        return current_syntax(self.condition)


class ResponseHeaderBase(BaseModel):
    backend_ids: list[int] | None = Field(default=None, description="Only for these backends; empty for all.")
    listener_id: int | None = Field(default=None, description="Use backend_ids. Only through this listener.")
    listener_ids: list[int] | None = Field(default=None, description="Use backend_ids. Only through these listeners.")
    header: str
    value: str = ""
    action: str = Field(default="override", description=_ACTION)
    condition: str | None = Field(default=None, description=_CONDITION)


class ResponseHeaderCreate(ResponseHeaderBase):
    pass


ResponseHeaderUpdate = _optional_update(ResponseHeaderBase)


class ResponseHeaderResponse(ResponseHeaderBase, _Shown):
    id: int

    @computed_field(description="Why the rule does not work; null if it does.")
    @property
    def problem(self) -> str | None:
        return rule_problem(self, response=True)

    model_config = ConfigDict(from_attributes=True)


class RequestHeaderBase(BaseModel):
    backend_id: int | None = None
    backend_ids: list[int] | None = Field(default=None, description="Only for these backends; empty for all.")
    header: str
    value: str = ""
    action: str = Field(default="override", description=_ACTION)
    condition: str | None = Field(default=None, description=_CONDITION)


class RequestHeaderCreate(RequestHeaderBase):
    pass


RequestHeaderUpdate = _optional_update(RequestHeaderBase)


class RequestHeaderResponse(RequestHeaderBase, _Shown):
    id: int

    @computed_field(description="Why the rule does not work; null if it does.")
    @property
    def problem(self) -> str | None:
        return rule_problem(self, response=False)

    model_config = ConfigDict(from_attributes=True)


class HstsPolicy(BaseModel):
    """Strict-Transport-Security of several backends at once."""

    backend_ids: list[int] = Field(description="These backends send the header with this policy.")
    max_age: int = Field(default=31536000, ge=0, description="Seconds that browsers only use HTTPS for the site.")
    include_subdomains: bool = True
    preload: bool = False
    off_backend_ids: list[int] = Field(default_factory=list, description="These backends stop to send the header.")


__all__ = [
    "HstsPolicy",
    "RequestHeaderBase",
    "RequestHeaderCreate",
    "RequestHeaderResponse",
    "RequestHeaderUpdate",
    "ResponseHeaderBase",
    "ResponseHeaderCreate",
    "ResponseHeaderResponse",
    "ResponseHeaderUpdate",
]
