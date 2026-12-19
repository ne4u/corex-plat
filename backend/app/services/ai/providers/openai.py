"""OpenAI Chat Completions adapter (also OpenAI-compatible and Azure OpenAI)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

from .base import (
    Event,
    Message,
    ProviderAdapter,
    ProviderError,
    extract_json_object,
    http_client,
    iter_sse_data,
    parse_arguments,
    raise_for_status,
)

OPENAI_BASE_URL = "https://api.openai.com/v1"
AZURE_API_VERSION = "2024-10-21"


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
        pending: dict[int, dict[str, Any]] = {}
        stop_reason = None
        async with http_client() as client:
            async with client.stream(
                "POST", self._url("/chat/completions"), headers=self._headers(), params=self._params(), json=body
            ) as resp:
                await raise_for_status(resp)
                async for data in iter_sse_data(resp):
                    if data == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data)
                    except json.JSONDecodeError:
                        continue
                    for choice in chunk.get("choices") or []:
                        delta = choice.get("delta") or {}
                        if delta.get("content"):
                            yield {"type": "text", "delta": delta["content"]}
                        for tc in delta.get("tool_calls") or []:
                            slot = pending.setdefault(tc.get("index", 0), {"id": None, "name": "", "args": ""})
                            if tc.get("id"):
                                slot["id"] = tc["id"]
                            fn = tc.get("function") or {}
                            if fn.get("name"):
                                slot["name"] += fn["name"]
                            if fn.get("arguments"):
                                slot["args"] += fn["arguments"]
                        if choice.get("finish_reason"):
                            stop_reason = choice["finish_reason"]
        for idx in sorted(pending):
            slot = pending[idx]
            yield {
                "type": "tool_call",
                "id": slot["id"] or f"call_{uuid4().hex[:16]}",
                "name": slot["name"],
                "arguments": parse_arguments(slot["args"]),
                "extra": {},
            }
        yield {"type": "done", "stop_reason": stop_reason}

    async def complete_json(self, system: str, user: str, model: str) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        if self.base_url is None or self._is_azure():
            body["response_format"] = {"type": "json_object"}
        async with http_client() as client:
            resp = await client.post(
                self._url("/chat/completions"), headers=self._headers(), params=self._params(), json=body
            )
            await raise_for_status(resp)
            data = resp.json()
        try:
            text = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("Unexpected completion response shape") from exc
        return extract_json_object(text)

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
