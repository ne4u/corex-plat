"""Hosted OpenAI-compatible providers with a fixed endpoint.

Each speaks the OpenAI Chat Completions protocol (streaming, function calling,
JSON mode), so they only pin the base URL. Custom base URLs are never accepted
for these providers, which keeps personal keys from being redirected.
"""

from __future__ import annotations

from .openai import OpenAIAdapter


class OpenRouterAdapter(OpenAIAdapter):
    name = "openrouter"
    default_base_url = "https://openrouter.ai/api/v1"


class MistralAdapter(OpenAIAdapter):
    name = "mistral"
    default_base_url = "https://api.mistral.ai/v1"


class DeepSeekAdapter(OpenAIAdapter):
    name = "deepseek"
    default_base_url = "https://api.deepseek.com/v1"


class GroqAdapter(OpenAIAdapter):
    name = "groq"
    default_base_url = "https://api.groq.com/openai/v1"


class OneMinAiAdapter(OpenAIAdapter):
    name = "oneminai"
    default_base_url = "https://api.1min.ai/openai/v1"
