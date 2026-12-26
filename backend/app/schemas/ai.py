from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

ProviderName = Literal[
    "openai", "anthropic", "google", "xai", "openrouter", "mistral", "deepseek", "groq", "oneminai", "openai_compatible"
]


class AiCredentialResponse(BaseModel):
    id: int
    scope: str
    user_id: int | None = None
    provider: str
    label: str | None = None
    configured: bool = False
    key_last4: str | None = None
    base_url: str | None = None
    default_model: str | None = None
    enabled: bool = True
    last_used_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class AiCredentialCreate(BaseModel):
    provider: ProviderName
    api_key: str = Field(min_length=1, max_length=4096)
    label: str | None = Field(default=None, max_length=200)
    base_url: str | None = Field(default=None, max_length=2048)
    default_model: str | None = Field(default=None, max_length=200)
    enabled: bool = True


class AiCredentialUpdate(BaseModel):
    api_key: str | None = Field(default=None, max_length=4096)  # omit/empty = keep existing
    label: str | None = Field(default=None, max_length=200)
    base_url: str | None = Field(default=None, max_length=2048)
    default_model: str | None = Field(default=None, max_length=200)
    enabled: bool | None = None


class AiSettings(BaseModel):
    chat_enabled: bool = False
    allow_user_keys: bool = True
    chat_org_credential_id: int | None = None
    analysis_credential_id: int | None = None


class AiProviderInfo(BaseModel):
    id: str
    label: str
    default_model: str


class AiStatus(BaseModel):
    chat_enabled: bool
    allow_user_keys: bool
    available: bool
    provider: str | None = None
    model: str | None = None
    scope: str | None = None
    can_write: bool = False
    user: str = ""
    providers: list[AiProviderInfo] = Field(default_factory=list)


class AiTestResult(BaseModel):
    ok: bool
    detail: str = ""
    models: list[str] = Field(default_factory=list)


class AiModelsResponse(BaseModel):
    provider: str
    models: list[str] = Field(default_factory=list)
    default_model: str = ""


class ChatMessageIn(BaseModel):
    role: Literal["user", "assistant", "tool"]
    content: str = Field(default="", max_length=200_000)
    tool_calls: list[dict[str, Any]] | None = None
    tool_call_id: str | None = None
    name: str | None = None
    is_error: bool | None = None


class ChatConfirmation(BaseModel):
    token: str = Field(max_length=1_000_000)  # contains the arguments, such as a long pasted list
    approved: bool


class ChatRequest(BaseModel):
    messages: list[ChatMessageIn] = Field(default_factory=list, max_length=2_000)
    provider: ProviderName | None = None
    model: str | None = Field(default=None, max_length=200)
    confirmation: ChatConfirmation | None = None
