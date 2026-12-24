import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

VALID_SOURCES = ("corex", "waf", "mcp")
VALID_SINK_TYPES = (
    "aws_s3",
    "azure_logs_ingestion",
    "datadog_logs",
    "elasticsearch",
    "http",
    "new_relic",
    "splunk_hec_logs",
    "victorialogs",
)

# Required option fields per sink type. Secret fields are listed separately so
# the API can encrypt them at rest and mask them on read.
REQUIRED_OPTIONS: dict[str, list[str]] = {
    "aws_s3": ["bucket", "region"],
    "azure_logs_ingestion": ["endpoint", "dcr_immutable_id", "stream_name"],
    "datadog_logs": ["api_key"],
    "elasticsearch": ["endpoints"],
    "http": ["uri"],
    "new_relic": ["account_id", "license_key"],
    "splunk_hec_logs": ["endpoint", "token"],
    "victorialogs": ["endpoint"],
}

SECRET_OPTIONS: dict[str, list[str]] = {
    "aws_s3": ["access_key_id", "secret_access_key", "session_token"],
    "azure_logs_ingestion": ["client_secret"],
    "datadog_logs": ["api_key"],
    "elasticsearch": ["password", "api_key"],
    "http": ["password", "token"],
    "new_relic": ["license_key"],
    "splunk_hec_logs": ["token"],
    "victorialogs": ["password", "token"],
}

SECRET_MASK = "********"


class VectorSinkBase(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    type: str
    source: str = "corex"
    options: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True

    @field_validator("type")
    @classmethod
    def _type_allowed(cls, v: str) -> str:
        if v not in VALID_SINK_TYPES:
            raise ValueError(f"type must be one of: {', '.join(VALID_SINK_TYPES)}")
        return v

    @field_validator("source")
    @classmethod
    def _source_allowed(cls, v: str) -> str:
        if v not in VALID_SOURCES:
            raise ValueError(f"source must be one of: {', '.join(VALID_SOURCES)}")
        return v

    @field_validator("name")
    @classmethod
    def _name_clean(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name must not be empty")
        return v

    @model_validator(mode="after")
    def _required_options(self):
        if self.enabled:
            for key in REQUIRED_OPTIONS.get(self.type, []):
                val = self.options.get(key)
                # "********" on update means "keep existing secret" — treat as present.
                if val is None or (isinstance(val, str) and not val.strip()):
                    raise ValueError(f"options.{key} is required for sink type '{self.type}'")
            for key in self._credential_options():
                if not str(self.options.get(key) or "").strip():
                    raise ValueError(f"options.{key} is required for the chosen sign-in method")
        if self.type == "victorialogs":
            # Field names go into the ingestion URL as they are.
            streams = self.options.get("stream_fields") or []
            if not isinstance(streams, (str, list)):
                raise ValueError("options.stream_fields must be a list or a comma-separated string")
            for name in streams.split(",") if isinstance(streams, str) else streams:
                if str(name).strip() and not re.fullmatch(r"[A-Za-z0-9_.@-]+", str(name).strip()):
                    raise ValueError(f"options.stream_fields has an invalid field name: {name}")
            # VictoriaLogs rejects every write whose tenant is not a uint32,
            # which would leave the sink retrying forever.
            for key in ("account_id", "project_id"):
                val = str(self.options.get(key) or "").strip()
                if val and not (val.isascii() and val.isdigit() and int(val) < 2**32):
                    raise ValueError(f"options.{key} must be a whole number from 0 to {2**32 - 1}")
        return self

    def _credential_options(self) -> tuple[str, ...]:
        """Options the sign-in method needs. Vector refuses its whole config,
        and so every sink, when an Azure credential is incomplete."""
        if self.type == "azure_logs_ingestion":
            if (self.options.get("azure_credential_kind") or "client_secret") == "client_secret":
                return ("tenant_id", "client_id", "client_secret")
        if self.type == "elasticsearch" and self.options.get("auth_strategy") == "api_key":
            return ("api_key",)
        return ()


class VectorSinkCreate(VectorSinkBase):
    pass


VectorSinkUpdate = VectorSinkBase


class VectorSinkResponse(BaseModel):
    """A stored sink, as it is. It does not share VectorSinkBase's validation:
    a row saved before a rule existed must still be readable to be repaired."""

    id: int
    name: str
    type: str
    source: str = "corex"
    options: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True

    model_config = ConfigDict(from_attributes=True)


class VectorSinkTestRequest(BaseModel):
    name: str = "test"
    type: str
    source: str = "corex"
    options: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    sink_id: int | None = None
    send_test_event: bool = False

    @field_validator("type")
    @classmethod
    def _type_allowed(cls, v: str) -> str:
        if v not in VALID_SINK_TYPES:
            raise ValueError(f"type must be one of: {', '.join(VALID_SINK_TYPES)}")
        return v

    @field_validator("source")
    @classmethod
    def _source_allowed(cls, v: str) -> str:
        if v not in VALID_SOURCES:
            raise ValueError(f"source must be one of: {', '.join(VALID_SOURCES)}")
        return v


class VectorSinkTestResponse(BaseModel):
    ok: bool
    output: str


class VectorValidateResponse(BaseModel):
    valid: bool
    output: str


class VectorPreviewResponse(BaseModel):
    config: str


class VectorPipelineResponse(BaseModel):
    sources: dict[str, bool]
    sinks: list[VectorSinkResponse]
    applied: bool
    runtime: dict[str, Any]
    vector_status: dict[str, Any] = Field(default_factory=dict)


__all__ = [
    "VectorPipelineResponse",
    "VectorPreviewResponse",
    "VectorSinkBase",
    "VectorSinkCreate",
    "VectorSinkResponse",
    "VectorSinkTestRequest",
    "VectorSinkTestResponse",
    "VectorSinkUpdate",
    "VectorValidateResponse",
]
