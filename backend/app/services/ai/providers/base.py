"""Shared types and HTTP helpers for AI provider adapters.

Messages use one provider-neutral shape::

    {"role": "system" | "user" | "assistant" | "tool",
     "content": str,
     "tool_calls": [{"id", "name", "arguments": dict, "extra": dict}],  # assistant only
     "tool_call_id": str, "name": str}                                 # tool only

``stream_chat`` yields events::

    {"type": "text", "delta": str}
    {"type": "tool_call", "id": str, "name": str, "arguments": dict, "extra": dict}
    {"type": "done", "stop_reason": str | None}
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator
from typing import Any

import httpx

from ....core.config import get_settings

settings = get_settings()

Event = dict[str, Any]
Message = dict[str, Any]


# How providers say that the prompt is too long. Not for an output limit
# ("max_tokens", "completion tokens") or one field ("messages[1].id: string too
# long"): a shorter conversation does not help there.
_TOO_LARGE_RE = re.compile(
    r"context[ _-]?(?:length|window|size|limit)|\bcharacter limit"
    r"|maximum (?:prompt|input|request) (?:length|size)"
    r"|\b(?:prompt|input|request|messages?|conversation|payload)\b(?!\[).{0,80}?\btoo (?:long|large|big)\b"
    r"|\bexceed\w*\b.{0,80}?\b(?<!output )(?<!completion )(?:characters?|tokens?)\b",
    re.I | re.S,
)
_CHAR_LIMIT_RE = re.compile(r"(\d[\d,.]*)[ -]?char|character limit(?: of| is|:)? ?(\d[\d,.]*)", re.I)


class ProviderError(Exception):
    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code

    @property
    def too_large(self) -> bool:
        """The provider refused the request because of its size."""
        return self.status_code == 413 or (self.status_code == 400 and bool(_TOO_LARGE_RE.search(str(self))))

    @property
    def char_limit(self) -> int | None:
        """The limit in characters, if the message names one. It may name the size of the request too."""
        found = [int(re.sub(r"\D", "", a or b)) for a, b in _CHAR_LIMIT_RE.findall(str(self))]
        return min((n for n in found if n >= 1000), default=None)


def http_client() -> httpx.AsyncClient:
    """Return a new client for provider calls (tests monkeypatch this)."""
    return httpx.AsyncClient(
        timeout=httpx.Timeout(settings.AI_HTTP_TIMEOUT_SECONDS, connect=10.0),
        follow_redirects=False,
    )


async def raise_for_status(resp: httpx.Response) -> None:
    if resp.status_code < 400:
        return
    try:
        body = (await resp.aread()).decode("utf-8", errors="replace")
    except Exception:
        body = ""
    detail = body
    try:
        data = json.loads(body)
        err = data.get("error") if isinstance(data, dict) else None
        if isinstance(err, dict):
            detail = err.get("message") or json.dumps(err)
        elif isinstance(err, str):
            detail = err
        elif isinstance(data, list) and data and isinstance(data[0], dict):
            detail = (data[0].get("error") or {}).get("message") or body
    except (json.JSONDecodeError, AttributeError, TypeError):
        pass
    raise ProviderError(f"Provider returned HTTP {resp.status_code}: {detail[:500]}", resp.status_code)


async def iter_sse_data(resp: httpx.Response) -> AsyncIterator[str]:
    """Yield the ``data:`` payloads of a text/event-stream response."""
    buf: list[str] = []
    async for line in resp.aiter_lines():
        if line == "":
            if buf:
                yield "\n".join(buf)
                buf = []
            continue
        if line.startswith("data:"):
            buf.append(line[5:].lstrip())
    if buf:
        yield "\n".join(buf)


_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.S)


def extract_json_object(text: str) -> dict[str, Any]:
    """Parse the first JSON object from model output (tolerates code fences / prose)."""
    text = (text or "").strip()
    candidates = [text]
    m = _JSON_BLOCK_RE.search(text)
    if m:
        candidates.insert(0, m.group(1))
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        candidates.append(text[start : end + 1])
    for c in candidates:
        try:
            data = json.loads(c)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(data, dict):
            return data
    raise ProviderError("Model did not return a JSON object")


def parse_arguments(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {"_raw": str(raw)}
    return data if isinstance(data, dict) else {"_value": data}


class ProviderAdapter:
    """Base adapter. Subclasses implement the provider wire formats."""

    name = "base"

    def __init__(self, api_key: str, base_url: str | None = None):
        self.api_key = api_key
        self.base_url = base_url

    async def stream_chat(
        self, messages: list[Message], tools: list[dict[str, Any]], model: str
    ) -> AsyncIterator[Event]:  # pragma: no cover - interface
        raise NotImplementedError
        yield {}

    async def complete_json(self, system: str, user: str, model: str) -> dict[str, Any]:  # pragma: no cover
        raise NotImplementedError

    async def list_models(self) -> list[str]:  # pragma: no cover
        raise NotImplementedError

    async def check(self) -> tuple[str, list[str]]:
        """Validate the key. Returns (human detail, model suggestions). Raises on failure."""
        models = await self.list_models()
        return f"{len(models)} models available", models
