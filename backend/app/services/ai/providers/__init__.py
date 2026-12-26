"""Provider registry for bring-your-own-key AI."""

from __future__ import annotations

from .anthropic import AnthropicAdapter
from .base import ProviderAdapter, ProviderError
from .gemini import GeminiAdapter
from .hosted import DeepSeekAdapter, GroqAdapter, MistralAdapter, OneMinAiAdapter, OpenRouterAdapter
from .openai import OpenAIAdapter
from .xai import XaiAdapter

PROVIDERS: dict[str, type[ProviderAdapter]] = {
    "openai": OpenAIAdapter,
    "anthropic": AnthropicAdapter,
    "google": GeminiAdapter,
    "xai": XaiAdapter,
    "openrouter": OpenRouterAdapter,
    "mistral": MistralAdapter,
    "deepseek": DeepSeekAdapter,
    "groq": GroqAdapter,
    "oneminai": OneMinAiAdapter,
    "openai_compatible": OpenAIAdapter,
}

_DEFAULT_MODELS = {
    "openai": "gpt-5-mini",
    "anthropic": "claude-sonnet-4-5",
    "google": "gemini-2.5-flash",
    "xai": "grok-4",
    "openrouter": "openai/gpt-5-mini",
    "mistral": "mistral-large-latest",
    "deepseek": "deepseek-chat",
    "groq": "llama-3.3-70b-versatile",
    "oneminai": "gpt-4o-mini",
    "openai_compatible": "",
}

PROVIDER_LABELS = {
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "google": "Google Gemini",
    "xai": "xAI Grok",
    "openrouter": "OpenRouter",
    "mistral": "Mistral",
    "deepseek": "DeepSeek",
    "groq": "Groq",
    "oneminai": "1min.ai",
    "openai_compatible": "OpenAI-compatible / Azure OpenAI",
}


# Characters one chat request may have, below the context of the provider's
# common models (JSON takes about 2.5 to 3 characters per token). A provider that
# accepts less says so, and the chat then sends less.
_DEFAULT_REQUEST_CHARS = 300_000
_REQUEST_CHARS = {
    "anthropic": 500_000,
    "google": 1_000_000,
}


def request_chars_for(provider: str) -> int:
    return _REQUEST_CHARS.get(provider, _DEFAULT_REQUEST_CHARS)


def default_model_for(provider: str) -> str:
    return _DEFAULT_MODELS.get(provider, "")


def get_adapter(provider: str, api_key: str, base_url: str | None = None) -> ProviderAdapter:
    cls = PROVIDERS.get(provider)
    if cls is None:
        raise ProviderError(f"Unknown provider: {provider}")
    return cls(api_key, base_url if provider == "openai_compatible" else None)


__all__ = [
    "PROVIDERS",
    "PROVIDER_LABELS",
    "ProviderAdapter",
    "ProviderError",
    "default_model_for",
    "get_adapter",
    "request_chars_for",
]
