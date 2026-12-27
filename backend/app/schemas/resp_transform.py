import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..services.mcp_regex import validate_rust_compatible_regex
from ._base import _optional_update

_VALID_TRANSFORM_TYPES = {"replace", "inject", "mask"}
_VALID_INJECT_POSITIONS = {"before", "after", "replace"}
_VALID_MASK_MODES = {"regex", "detector"}
_VALID_DETECTORS = {"email", "phone", "ssn", "credit_card", "ip"}
# What visitors get instead: "***", stars with a hint, or a token that the
# gateway turns back into the value when they send it.
_VALID_TOKEN_MODES = {"hide", "partial", "tokenize", "encrypt"}
# A prefix is looked for in pages, addresses and JSON as it is.
_TOKEN_PREFIX = re.compile(r"[^\s\"'<>&%\\]{2,32}")
# The gateway holds no more than this back for the agent.
HELD_BODY_MAX = 16 * 1024 * 1024


class _Fields(BaseModel):
    backend_id: int | None = None
    backend_ids: list[int] | None = None
    priority: int = 0
    name: str
    enabled: bool = True
    transform_type: str
    content_types: str | None = None
    max_body_size: int = 1048576
    # replace / inject
    find_regex: str | None = None
    replace_string: str | None = None
    # inject mode
    inject_string: str | None = None
    inject_position: str | None = None
    # mask mode
    mask_mode: str | None = None
    detector: str | None = None
    token_mode: str | None = None
    token_prefix: str | None = None
    token_ttl: int | None = None
    encrypt_key_env: str | None = None
    detokenize_query: bool = False


class ResponseTransformBase(_Fields):
    @field_validator("max_body_size")
    @classmethod
    def _validate_size(cls, v):
        if v is not None and not 1 <= v <= HELD_BODY_MAX:
            raise ValueError(f"max_body_size must be from 1 to {HELD_BODY_MAX} bytes (16 MB). The gateway passes larger responses on unchanged")
        return v

    @field_validator("find_regex")
    @classmethod
    def _validate_regex(cls, v):
        if v:
            error, _ = validate_rust_compatible_regex(v)
            if error:
                raise ValueError(error)
        return v

    @field_validator("token_prefix")
    @classmethod
    def _validate_token_prefix(cls, v):
        if v and not _TOKEN_PREFIX.fullmatch(v):
            raise ValueError("token_prefix needs 2 to 32 characters, without spaces, quotes, <, >, &, % and \\")
        return v

    @model_validator(mode="after")
    def _validate_type_fields(self):
        tt = self.transform_type
        if tt is None:
            # Update mode: transform_type may be omitted; skip cross-field validation.
            return self
        if tt not in _VALID_TRANSFORM_TYPES:
            raise ValueError(f"transform_type must be one of {sorted(_VALID_TRANSFORM_TYPES)}")

        if tt == "replace":
            if not self.find_regex:
                raise ValueError("replace requires find_regex")
            if self.replace_string is None:
                raise ValueError("replace requires replace_string")
        elif tt == "inject":
            if not self.find_regex:
                raise ValueError("inject requires find_regex")
            if self.inject_string is None:
                raise ValueError("inject requires inject_string")
            if self.inject_position not in _VALID_INJECT_POSITIONS:
                raise ValueError(f"inject_position must be one of {sorted(_VALID_INJECT_POSITIONS)}")
        elif tt == "mask":
            if self.mask_mode not in _VALID_MASK_MODES:
                raise ValueError(f"mask_mode must be one of {sorted(_VALID_MASK_MODES)}")
            if self.mask_mode == "regex":
                if not self.find_regex:
                    raise ValueError("mask with mask_mode=regex requires find_regex")
            else:  # detector
                if self.detector not in _VALID_DETECTORS:
                    raise ValueError(f"detector must be one of {sorted(_VALID_DETECTORS)}")
            if self.token_mode not in _VALID_TOKEN_MODES:
                raise ValueError(f"token_mode must be one of {sorted(_VALID_TOKEN_MODES)}")
            # The agent has a default for all else that a token needs.
            if self.token_ttl is not None and self.token_ttl <= 0:
                raise ValueError("token_ttl must be more than 0 seconds")
        return self


class ResponseTransformCreate(ResponseTransformBase):
    pass


ResponseTransformUpdate = _optional_update(ResponseTransformBase)


class ResponseTransformResponse(_Fields):
    """Not checked: a rule from before a check was added is listed, too."""

    id: int
    # Why the rule does not work as it is set.
    problem: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class ResponseTransformReorder(BaseModel):
    ordered_ids: list[int]


class ResponseTransformValidateRequest(BaseModel):
    """A subset of ResponseTransformBase for live validation without saving."""

    transform_type: str
    find_regex: str | None = None
    replace_string: str | None = None
    inject_string: str | None = None
    inject_position: str | None = None
    mask_mode: str | None = None
    detector: str | None = None
    token_mode: str | None = None
    token_prefix: str | None = None
    token_ttl: int | None = None
    encrypt_key_env: str | None = None
    detokenize_query: bool | None = None


class ResponseTransformPreviewRequest(ResponseTransformValidateRequest):
    text: str = Field(max_length=5000)
    content_type: str = "text/html"


class ResponseTransformPreviewResponse(BaseModel):
    # False: the policy agent, which runs the rules, could not be asked.
    available: bool = True
    text: str | None = None
    error: str | None = None


class ResponseTransformValidateResponse(BaseModel):
    valid: bool
    error: str | None = None


__all__ = [
    "ResponseTransformBase",
    "ResponseTransformCreate",
    "ResponseTransformUpdate",
    "ResponseTransformResponse",
    "ResponseTransformReorder",
    "ResponseTransformPreviewRequest",
    "ResponseTransformPreviewResponse",
    "ResponseTransformValidateRequest",
    "ResponseTransformValidateResponse",
]
