"""1min.ai adapter (https://docs.1min.ai/docs/api/chat-with-ai-api).

The Chat with AI endpoint takes a single ``prompt`` string and returns text. It
has no system-prompt field, no function calling and no models endpoint, so:

* the system prompt, tool schemas and conversation are flattened into one
  prompt (stateless: no ``conversationId`` is used);
* tool calling is emulated: the model is told to end a reply with a
  ``<tool_calls>[...]</tool_calls>`` JSON block, which is streamed as text up
  to the marker and then converted into ``tool_call`` events;
* the model list is a static suggestion list (any model id can be typed);
* credential checks send one tiny message, which consumes a few credits.

Account memories and web search are explicitly turned off so coreX data isn't
stored in or augmented by the user's 1min.ai account.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx

from .base import (
    Event,
    Message,
    ProviderAdapter,
    ProviderError,
    extract_json_object,
    http_client,
    parse_arguments,
    raise_for_status,
)

ONEMIN_BASE_URL = "https://api.1min.ai"
SUGGESTED_MODELS = ["gpt-4o-mini", "gpt-4o", "o3-mini"]

TOOL_OPEN = "<tool_calls>"
TOOL_CLOSE = "</tool_calls>"
MAX_TOOL_CALLS = 8
TOOL_DESCRIPTION_MAX = 300

_TOOL_INSTRUCTIONS = f"""You can call tools. To call one or more tools, finish your reply with exactly one block and write nothing after it:
{TOOL_OPEN}
[{{"name": "<tool name>", "arguments": {{...}}}}]
{TOOL_CLOSE}
Rules: only use tools from the list below; arguments must match the tool's parameters; you will receive the results in the next message, so do not guess them. If no tool is needed, answer normally and do not write the block."""


def _escape(text: str) -> str:
    """Stop untrusted content from closing our delimiters or faking a tool block."""
    return (
        text.replace("</tool_result>", "<\\/tool_result>")
        .replace(TOOL_OPEN, "<tool_calls >")
        .replace(TOOL_CLOSE, "</tool_calls >")
    )


def render_tools(tools: list[dict[str, Any]]) -> str:
    compact = [
        {
            "name": t["name"],
            "description": (t.get("description") or "")[:TOOL_DESCRIPTION_MAX],
            "parameters": t.get("parameters") or {"type": "object", "properties": {}},
        }
        for t in tools
    ]
    return json.dumps(compact, separators=(",", ":"))


def render_prompt(messages: list[Message], tools: list[dict[str, Any]]) -> str:
    system = "\n\n".join(m.get("content") or "" for m in messages if m["role"] == "system").strip()
    parts: list[str] = []
    if system:
        parts.append(f"[Instructions]\n{system}")
    if tools:
        parts.append(f"[Tools]\n{_TOOL_INSTRUCTIONS}\nTools: {render_tools(tools)}")
    convo: list[str] = []
    for m in messages:
        role = m["role"]
        if role == "system":
            continue
        if role == "user":
            convo.append(f"User: {_escape(m.get('content') or '')}")
        elif role == "assistant":
            text = _escape(m.get("content") or "")
            line = f"Assistant: {text}".rstrip()
            calls = m.get("tool_calls") or []
            if calls:
                block = json.dumps(
                    [{"name": c["name"], "arguments": c.get("arguments") or {}} for c in calls], separators=(",", ":")
                )
                line += f"\n{TOOL_OPEN}\n{block}\n{TOOL_CLOSE}"
            convo.append(line)
        elif role == "tool":
            name = _escape(str(m.get("name") or "tool"))
            convo.append(
                f'<tool_result id="{_escape(str(m.get("tool_call_id") or ""))}" name="{name}">\n'
                f"{_escape(m.get('content') or '')}\n</tool_result>"
            )
    parts.append("[Conversation]\n" + "\n\n".join(convo) + "\n\nAssistant:")
    return "\n\n".join(parts)


def parse_tool_calls(raw: str) -> list[dict[str, Any]] | None:
    """Parse the JSON inside a ``<tool_calls>`` block; None if it isn't a valid call list."""
    text = raw.strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text[4:] if text.lower().startswith("json") else text
    try:
        data = json.loads(text.strip())
    except (json.JSONDecodeError, ValueError):
        return None
    if isinstance(data, dict):
        data = data.get("tool_calls") if isinstance(data.get("tool_calls"), list) else [data]
    if not isinstance(data, list) or not data:
        return None
    calls = []
    for item in data[:MAX_TOOL_CALLS]:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            return None
        calls.append({"name": item["name"], "arguments": parse_arguments(item.get("arguments"))})
    return calls


class _ToolBlockSplitter:
    """Splits streamed text into visible text and the trailing tool block."""

    def __init__(self) -> None:
        self._buf = ""
        self._in_block = False
        self.block = ""

    def feed(self, chunk: str) -> str:
        if self._in_block:
            self.block += chunk
            return ""
        self._buf += chunk
        idx = self._buf.find(TOOL_OPEN)
        if idx != -1:
            visible, self.block = self._buf[:idx], self._buf[idx + len(TOOL_OPEN) :]
            self._buf, self._in_block = "", True
            return visible
        # Hold back a tail that could be the start of the marker.
        hold = 0
        for k in range(min(len(TOOL_OPEN) - 1, len(self._buf)), 0, -1):
            if TOOL_OPEN.startswith(self._buf[-k:]):
                hold = k
                break
        visible, self._buf = self._buf[: len(self._buf) - hold], self._buf[len(self._buf) - hold :]
        return visible

    def finish(self) -> str:
        """Return held-back text when no block started."""
        visible, self._buf = self._buf, ""
        return visible

    @property
    def in_block(self) -> bool:
        return self._in_block


async def _iter_events(resp: httpx.Response) -> AsyncIterator[tuple[str, str]]:
    """Yield (event, data) pairs from a text/event-stream response."""
    event, data = "message", []
    async for line in resp.aiter_lines():
        if line == "":
            if data:
                yield event, "\n".join(data)
            event, data = "message", []
            continue
        if line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            data.append(line[5:].lstrip())
    if data:
        yield event, "\n".join(data)


class OneMinAiAdapter(ProviderAdapter):
    name = "oneminai"

    def _headers(self) -> dict[str, str]:
        return {"API-KEY": self.api_key, "Content-Type": "application/json"}

    @staticmethod
    def _body(prompt: str, model: str) -> dict[str, Any]:
        return {
            "type": "UNIFY_CHAT_WITH_AI",
            "model": model,
            "promptObject": {
                "prompt": prompt,
                "settings": {
                    "withMemories": False,
                    "webSearchSettings": {"webSearch": False},
                    "historySettings": {"isMixed": False, "historyMessageLimit": 0},
                },
            },
        }

    async def stream_chat(self, messages: list[Message], tools: list[dict[str, Any]], model: str) -> AsyncIterator[Event]:
        body = self._body(render_prompt(messages, tools), model)
        splitter = _ToolBlockSplitter()
        stream_error: str | None = None
        async with http_client() as client:
            async with client.stream(
                "POST", f"{ONEMIN_BASE_URL}/api/chat-with-ai", params={"isStreaming": "true"},
                headers=self._headers(), json=body,
            ) as resp:
                await raise_for_status(resp)
                async for event, data in _iter_events(resp):
                    if event == "content":
                        try:
                            chunk = json.loads(data).get("content") or ""
                        except (json.JSONDecodeError, AttributeError):
                            continue
                        visible = splitter.feed(chunk) if tools else chunk
                        if visible:
                            yield {"type": "text", "delta": visible}
                    elif event == "error":
                        try:
                            payload = json.loads(data)
                            err = payload.get("error", payload) if isinstance(payload, dict) else payload
                            stream_error = err.get("message") if isinstance(err, dict) else str(err)
                        except (json.JSONDecodeError, AttributeError):
                            stream_error = data
                        break
                    elif event == "done":
                        break
        if stream_error:
            raise ProviderError(f"1min.ai error: {str(stream_error)[:500]}")
        if not tools:
            yield {"type": "done", "stop_reason": "stop"}
            return
        if not splitter.in_block:
            tail = splitter.finish()
            if tail:
                yield {"type": "text", "delta": tail}
            yield {"type": "done", "stop_reason": "stop"}
            return
        block = splitter.block.split(TOOL_CLOSE, 1)[0]
        calls = parse_tool_calls(block)
        if calls is None:
            # Unparseable block: show it rather than silently dropping the model's reply.
            yield {"type": "text", "delta": TOOL_OPEN + splitter.block}
            yield {"type": "done", "stop_reason": "stop"}
            return
        for call in calls:
            yield {
                "type": "tool_call",
                "id": f"call_{uuid.uuid4().hex[:12]}",
                "name": call["name"],
                "arguments": call["arguments"],
                "extra": {},
            }
        yield {"type": "done", "stop_reason": "tool_calls"}

    async def _complete(self, prompt: str, model: str) -> str:
        async with http_client() as client:
            resp = await client.post(
                f"{ONEMIN_BASE_URL}/api/chat-with-ai", headers=self._headers(), json=self._body(prompt, model)
            )
            await raise_for_status(resp)
            data = resp.json()
        try:
            record = data["aiRecord"]
            if record.get("status") not in (None, "SUCCESS"):
                raise ProviderError(f"1min.ai request status: {record.get('status')}")
            result = record["aiRecordDetail"]["resultObject"]
        except (KeyError, TypeError, AttributeError) as exc:
            raise ProviderError("Unexpected 1min.ai response shape") from exc
        if isinstance(result, list):
            return "".join(str(p) for p in result)
        return str(result or "")

    async def complete_json(self, system: str, user: str, model: str) -> dict[str, Any]:
        prompt = (
            f"[Instructions]\n{system}\n\nRespond with a single JSON object and nothing else.\n\n"
            f"[Request]\n{user}"
        )
        return extract_json_object(await self._complete(prompt, model))

    async def list_models(self) -> list[str]:
        # No models endpoint exists; these are suggestions and any model id can be entered.
        return list(SUGGESTED_MODELS)

    async def check(self) -> tuple[str, list[str]]:
        text = await self._complete("Reply with the single word: ok", SUGGESTED_MODELS[0])
        if not text.strip():
            raise ProviderError("1min.ai accepted the key but returned an empty reply")
        return "Key accepted (a short test message was sent; it uses a few credits)", list(SUGGESTED_MODELS)
