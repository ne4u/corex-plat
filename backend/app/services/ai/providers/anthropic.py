"""Anthropic Messages API adapter."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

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

ANTHROPIC_BASE_URL = "https://api.anthropic.com/v1"
ANTHROPIC_VERSION = "2023-06-01"
MAX_TOKENS = 4096
# A whole review in one answer.
MAX_JSON_TOKENS = 16_000


class AnthropicAdapter(ProviderAdapter):
    name = "anthropic"

    def _headers(self) -> dict[str, str]:
        return {
            "x-api-key": self.api_key,
            "anthropic-version": ANTHROPIC_VERSION,
            "Content-Type": "application/json",
        }

    @staticmethod
    def _split(messages: list[Message]) -> tuple[str, list[dict[str, Any]]]:
        system_parts: list[str] = []
        out: list[dict[str, Any]] = []
        for m in messages:
            role = m["role"]
            if role == "system":
                system_parts.append(m.get("content") or "")
                continue
            if role == "tool":
                block = {
                    "type": "tool_result",
                    "tool_use_id": m["tool_call_id"],
                    "content": m.get("content") or "",
                }
                if m.get("is_error"):
                    block["is_error"] = True
                # Consecutive tool results must share one user turn.
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list) and all(
                    b.get("type") == "tool_result" for b in out[-1]["content"]
                ):
                    out[-1]["content"].append(block)
                else:
                    out.append({"role": "user", "content": [block]})
                continue
            if role == "assistant":
                blocks: list[dict[str, Any]] = []
                if m.get("content"):
                    blocks.append({"type": "text", "text": m["content"]})
                for tc in m.get("tool_calls") or []:
                    blocks.append(
                        {"type": "tool_use", "id": tc["id"], "name": tc["name"], "input": tc.get("arguments") or {}}
                    )
                out.append({"role": "assistant", "content": blocks or [{"type": "text", "text": "(no content)"}]})
                continue
            text = m.get("content") or ""
            if out and out[-1]["role"] == "user":
                # Roles must alternate, e.g. a follow-up right after tool results.
                prev = out[-1]["content"]
                merged = prev if isinstance(prev, list) else ([{"type": "text", "text": prev}] if prev else [])
                if text:
                    merged = [*merged, {"type": "text", "text": text}]
                out[-1]["content"] = merged or ""
                continue
            out.append({"role": "user", "content": text})
        return "\n\n".join(p for p in system_parts if p), out

    @staticmethod
    def _tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "name": t["name"],
                "description": (t.get("description") or "")[:1024],
                "input_schema": t.get("parameters") or {"type": "object", "properties": {}},
            }
            for t in tools
        ]

    async def stream_chat(self, messages: list[Message], tools: list[dict[str, Any]], model: str) -> AsyncIterator[Event]:
        system, msgs = self._split(messages)
        body: dict[str, Any] = {"model": model, "max_tokens": MAX_TOKENS, "messages": msgs, "stream": True}
        if system:
            body["system"] = system
        if tools:
            body["tools"] = self._tools(tools)
        blocks: dict[int, dict[str, Any]] = {}
        stop_reason = None
        async with http_client() as client:
            async with client.stream(
                "POST", f"{ANTHROPIC_BASE_URL}/messages", headers=self._headers(), json=body
            ) as resp:
                await raise_for_status(resp)
                async for data in iter_sse_data(resp):
                    try:
                        ev = json.loads(data)
                    except json.JSONDecodeError:
                        continue
                    etype = ev.get("type")
                    if etype == "content_block_start":
                        cb = ev.get("content_block") or {}
                        if cb.get("type") == "tool_use":
                            blocks[ev.get("index", 0)] = {"id": cb.get("id"), "name": cb.get("name"), "json": ""}
                    elif etype == "content_block_delta":
                        delta = ev.get("delta") or {}
                        if delta.get("type") == "text_delta" and delta.get("text"):
                            yield {"type": "text", "delta": delta["text"]}
                        elif delta.get("type") == "input_json_delta":
                            slot = blocks.get(ev.get("index", 0))
                            if slot is not None:
                                slot["json"] += delta.get("partial_json") or ""
                    elif etype == "message_delta":
                        stop_reason = (ev.get("delta") or {}).get("stop_reason") or stop_reason
                    elif etype == "error":
                        err = ev.get("error") or {}
                        raise ProviderError(err.get("message") or "Anthropic stream error")
        for idx in sorted(blocks):
            slot = blocks[idx]
            yield {
                "type": "tool_call",
                "id": slot["id"],
                "name": slot["name"],
                "arguments": parse_arguments(slot["json"]),
                "extra": {},
            }
        yield {"type": "done", "stop_reason": stop_reason}

    async def _complete(self, system: str, user: str, model: str, *, json_mode: bool) -> Answer:
        body = {
            "model": model,
            "max_tokens": MAX_JSON_TOKENS,
            "system": system + "\n\nRespond with a single JSON object and nothing else.",
            "messages": [{"role": "user", "content": user}],
        }
        async with http_client() as client:
            resp = await client.post(f"{ANTHROPIC_BASE_URL}/messages", headers=self._headers(), json=body)
            await raise_for_status(resp)
            data = resp.json()
        text = "".join(b.get("text", "") for b in data.get("content") or [] if b.get("type") == "text")
        return Answer(text, data.get("stop_reason"))

    async def list_models(self) -> list[str]:
        async with http_client() as client:
            resp = await client.get(f"{ANTHROPIC_BASE_URL}/models", headers=self._headers(), params={"limit": 100})
            await raise_for_status(resp)
            data = resp.json()
        return sorted({m.get("id") for m in data.get("data") or [] if isinstance(m, dict) and m.get("id")})
