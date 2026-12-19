"""xAI Grok adapter.

xAI exposes an OpenAI-compatible Chat Completions API (streaming, function
calling and JSON mode), so this only pins the endpoint. Custom base URLs are
not accepted for this provider.
"""

from __future__ import annotations

from .openai import OpenAIAdapter

XAI_BASE_URL = "https://api.x.ai/v1"


class XaiAdapter(OpenAIAdapter):
    name = "xai"
    default_base_url = XAI_BASE_URL
