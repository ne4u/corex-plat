"""OpenAI Chat Completions adapter (also OpenAI-compatible and Azure OpenAI)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import httpx

from .base import (
    Answer,
    Event,
    Message,
    ProviderAdapter,
    ProviderError,
    http_client,
    iter_sse_data,
    parse_arguments,
    raise_for_status,
)

OPENAI_BASE_URL = "https://api.openai.com/v1"
AZURE_API_VERSION = "2024-10-21"


async def _payloads(resp: httpx.Response) -> AsyncIterator[str]:
    """The events of a stream, or the whole body of a provider that answered with plain JSON."""
    if "application/json" in resp.headers.get("content-type", ""):
        yield (await resp.aread()).decode("utf-8", errors="replace")
        return
    async for data in iter_sse_data(resp):
        yield data


def _error_detail(error: Any) -> str:
    detail = error.get("message") or json.dumps(error) if isinstance(error, dict) else str(error)
    return detail[:500]


class OpenAIAdapter(ProviderAdapter):
    name = "openai"
    default_base_url = OPENAI_BASE_URL

    def _base(self) -> str:
        return (self.base_url or self.default_base_url).rstrip("/")

    def _is_azure(self) -> bool:
        host = (urlparse(self._base()).hostname or "").lower()
        return host.endswith(".openai.azure.com") or host.endswith(".cognitiveservices.azure.com")

    def _headers(self) -> dict[str, str]:
        if self._is_azure():
            return {"api-key": self.api_key, "Content-Type": "application/json"}
        return {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}

    def _params(self) -> dict[str, str]:
        if self._is_azure() and "api-version" not in self._base():
            return {"api-version": AZURE_API_VERSION}
        return {}

    def _url(self, path: str) -> str:
        base = self._base()
        if "?" in base:
            prefix, query = base.split("?", 1)
            return f"{prefix.rstrip('/')}{path}?{query}"
        return f"{base}{path}"

    @staticmethod
    def _messages(messages: list[Message]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for m in messages:
            role = m["role"]
            if role == "tool":
                out.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m.get("content") or ""})
            elif role == "assistant" and m.get("tool_calls"):
                out.append(
                    {
                        "role": "assistant",
                        "content": m.get("content") or None,
                        "tool_calls": [
                            {
                                "id": tc["id"],
                                "type": "function",
                                "function": {"name": tc["name"], "arguments": json.dumps(tc.get("arguments") or {})},
                            }
                            for tc in m["tool_calls"]
                        ],
                    }
                )
            else:
                out.append({"role": role, "content": m.get("content") or ""})
        return out

    @staticmethod
    def _tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": (t.get("description") or "")[:1024],
                    "parameters": t.get("parameters") or {"type": "object", "properties": {}},
                },
            }
            for t in tools
        ]

    async def stream_chat(self, messages: list[Message], tools: list[dict[str, Any]], model: str) -> AsyncIterator[Event]:
        body: dict[str, Any] = {"model": model, "messages": self._messages(messages), "stream": True}
        if tools:
            body["tools"] = self._tools(tools)
        calls: list[dict[str, Any]] = []
        by_index: dict[int | None, dict[str, Any]] = {}
        stop_reason = None
        async with http_client() as client:
            async with client.stream(
                "POST", self._url("/chat/completions"), headers=self._headers(), params=self._params(), json=body
            ) as resp:
                await raise_for_status(resp)
                async for data in _payloads(resp):
                    if data == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data)
                    except json.JSONDecodeError:
                        continue
                    error = chunk.get("error")
                    if error:
                        raise ProviderError(f"Provider error: {_error_detail(error)}")
                    for choice in chunk.get("choices") or []:
                        delta = choice.get("delta") or choice.get("message") or {}
                        if delta.get("content"):
                            yield {"type": "text", "delta": delta["content"]}
                        for tc in delta.get("tool_calls") or []:
                            fn = tc.get("function") or {}
                            slot = by_index.get(tc.get("index"))
                            # Some compatible providers send no index, or 0 for every call. A new id with a
                            # function name is a new call then.
                            if slot is None or (fn.get("name") and tc.get("id") and slot["id"] not in (None, tc["id"])):
                                slot = by_index[tc.get("index")] = {"id": None, "name": "", "args": ""}
                                calls.append(slot)
                            if tc.get("id"):
                                slot["id"] = tc["id"]
                            if fn.get("name"):
                                slot["name"] += fn["name"]
                            if fn.get("arguments"):
                                slot["args"] += fn["arguments"]
                        if choice.get("finish_reason"):
                            stop_reason = choice["finish_reason"]
        for slot in calls:
            yield {
                "type": "tool_call",
                "id": slot["id"] or f"call_{uuid4().hex[:16]}",
                "name": slot["name"],
                "arguments": parse_arguments(slot["args"]),
                "extra": {},
            }
        yield {"type": "done", "stop_reason": stop_reason}

    async def _complete(self, system: str, user: str, model: str, *, json_mode: bool) -> Answer:
        body: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        if json_mode and (self.base_url is None or self._is_azure()):
            body["response_format"] = {"type": "json_object"}
        async with http_client() as client:
            resp = await client.post(
                self._url("/chat/completions"), headers=self._headers(), params=self._params(), json=body
            )
            await raise_for_status(resp)
            data = resp.json()
        try:
            choice = data["choices"][0]
            text = choice["message"].get("content") or ""
        except (KeyError, IndexError, TypeError, AttributeError) as exc:
            if isinstance(data, dict) and data.get("error"):
                raise ProviderError(f"Provider error: {_error_detail(data['error'])}") from exc
            raise ProviderError("Unexpected completion response shape") from exc
        if isinstance(text, list):
            # Parts, where the thoughts of a reasoning model have their own type.
            text = "".join(p.get("text") or "" for p in text if isinstance(p, dict) and p.get("type") == "text")
        return Answer(text, choice.get("finish_reason"))

    def _models_url(self) -> str:
        url = self._url("/models")
        if not self._is_azure():
            return url
        # Azure serves /models at /openai/models, not under /openai/deployments/<name>.
        path, sep, query = url.partition("?")
        head, marker, _ = path.partition("/deployments/")
        if marker:
            path = f"{head}/models"
        return f"{path}{sep}{query}"

    async def list_models(self) -> list[str]:
        async with http_client() as client:
            resp = await client.get(self._models_url(), headers=self._headers(), params=self._params())
            await raise_for_status(resp)
            data = resp.json()
        return sorted({m.get("id") for m in data.get("data") or [] if isinstance(m, dict) and m.get("id")})
