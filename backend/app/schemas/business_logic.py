import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_PATH_PARAM = re.compile(r":[A-Za-z_][A-Za-z0-9_-]*")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class LogicObjectRef(BaseModel):
    """Where a request names an object. ``param`` is the query string, the
    body or a cookie, like PHP's ``$_REQUEST``."""

    source: Literal["path", "query", "form", "param", "cookie"]
    name: str = Field(min_length=1, max_length=128)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = value.strip().removeprefix(":")
        if not value or _CONTROL.search(value):
            raise ValueError("parameter name is empty or has control characters")
        return value


class LogicCondition(LogicObjectRef):
    source: Literal["query", "form", "param", "cookie"]  # type: ignore[assignment]
    value: str = Field(min_length=1, max_length=256)


class LogicRuleBase(BaseModel):
    """``challenge`` lets anyone with a solved CAPTCHA through, so only
    ``block`` protects the object."""

    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    enabled: bool = True
    rule_type: Literal["claim_match"] = "claim_match"
    listener_ids: list[int] = Field(default_factory=list)
    backend_ids: list[int] = Field(default_factory=list)
    methods: list[str] = Field(default_factory=list)
    path: str = Field(min_length=1, max_length=512)
    conditions: list[LogicCondition] = Field(default_factory=list, max_length=10)
    object_refs: list[LogicObjectRef] = Field(min_length=1, max_length=10)
    claim: str = Field(min_length=1, max_length=200)
    missing_claim: Literal["violation", "ignore"] = "violation"
    ignore_case: bool = False
    allowed_values: list[str] = Field(default_factory=list, max_length=100)
    exempt_expression: str | None = Field(default=None, max_length=8192)
    action: Literal["log", "challenge", "block"] = "log"
    status_code: int = Field(default=403, ge=400, le=599)

    @field_validator("name", "claim")
    @classmethod
    def _stripped(cls, value: str) -> str:
        value = value.strip()
        if not value or _CONTROL.search(value):
            raise ValueError("must not be blank")
        return value

    @field_validator("listener_ids", "backend_ids", "methods", "allowed_values", mode="before")
    @classmethod
    def _null_is_empty(cls, value: Any) -> Any:
        return [] if value is None else value

    @field_validator("methods")
    @classmethod
    def _methods(cls, value: list[str]) -> list[str]:
        methods = {m.strip().upper() for m in value}
        if unknown := methods - set(_METHODS):
            raise ValueError(f"unknown method: {', '.join(sorted(unknown))}")
        return [m for m in _METHODS if m in methods]

    @field_validator("allowed_values")
    @classmethod
    def _allowed(cls, value: list[str]) -> list[str]:
        out = list(dict.fromkeys(v.strip() for v in value if v.strip()))
        if any(len(v) > 256 for v in out):
            raise ValueError("an allowed value is longer than 256 characters")
        return out

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        """Refuse templates the agent rejects or could never match."""
        value = value.strip()
        if not value.startswith("/"):
            raise ValueError("path must start with '/'")
        if _CONTROL.search(value) or any(c in value for c in "?#%;\\"):
            raise ValueError("path must be written decoded, without a query string")
        segments = [s for s in value.split("/") if s]
        seen: set[str] = set()
        for i, seg in enumerate(segments):
            if seg in (".", ".."):
                raise ValueError("path must not contain '.' or '..' segments")
            if seg == "*":
                if i != len(segments) - 1:
                    raise ValueError("'*' is only allowed as the last path segment")
            elif seg.startswith(":"):
                if not _PATH_PARAM.fullmatch(seg):
                    raise ValueError(f"invalid path parameter '{seg}'")
                if seg.lower() in seen:
                    raise ValueError(f"path parameter '{seg}' is used twice")
                seen.add(seg.lower())
        return "/" + "/".join(segments)

    @model_validator(mode="after")
    def _path_refs_exist(self) -> LogicRuleBase:
        params = {s[1:].lower() for s in self.path.split("/") if s.startswith(":")}
        for ref in self.object_refs:
            if ref.source == "path" and ref.name.lower() not in params:
                raise ValueError(f"the path has no parameter ':{ref.name}'")
        return self


class LogicRuleCreate(LogicRuleBase):
    pass


class LogicRuleWarning(BaseModel):
    code: str
    items: list[str] = Field(default_factory=list)


class LogicRuleResponse(BaseModel):
    """Stored rows as they are, without the write checks: a rule saved under
    older validation must still load so it can be fixed."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str | None = None
    enabled: bool
    rule_type: str
    listener_ids: list[int] | None = None
    backend_ids: list[int] | None = None
    methods: list[str] | None = None
    path: str
    conditions: list[dict[str, Any]] | None = None
    object_refs: list[dict[str, Any]] | None = None
    claim: str | None = None
    missing_claim: str
    ignore_case: bool
    allowed_values: list[str] | None = None
    exempt_expression: str | None = None
    action: str
    status_code: int
    created_at: datetime | None = None
    updated_at: datetime | None = None
    events_24h: int = 0
    warnings: list[LogicRuleWarning] = Field(default_factory=list)


class LogicEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    captured_at: datetime
    unique_id: str | None = None
    rule_id: int | None = None
    rule_name: str | None = None
    action: str | None = None
    reason: str | None = None
    identity: str | None = None
    issuer: str | None = None
    client_ip: str | None = None
    method: str | None = None
    host: str | None = None
    path: str | None = None
    source: str | None = None
    object: str | None = None
    status: int | None = None
    listener_id: int | None = None
    repeats: int = 0


__all__ = [
    "LogicCondition",
    "LogicEventResponse",
    "LogicObjectRef",
    "LogicRuleBase",
    "LogicRuleCreate",
    "LogicRuleResponse",
    "LogicRuleWarning",
]
