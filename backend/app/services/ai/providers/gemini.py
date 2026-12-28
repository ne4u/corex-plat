"""Google Gemini (Generative Language API) adapter."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import quote
from uuid import uuid4

from .base import (
    Answer,
    Event,
    Message,
    ProviderAdapter,
    ProviderError,
    http_client,
    iter_sse_data,
    raise_for_status,
)

GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"

# Gemini accepts a restricted OpenAPI 3.0 schema subset for function parameters.
_ALLOWED_SCHEMA_KEYS = {"type", "description", "properties", "required", "items", "enum", "nullable", "format"}
_ALLOWED_FORMATS = {"enum", "date-time", "int32", "int64", "float", "double"}


def sanitize_schema(schema: Any, defs: dict[str, Any] | None = None, depth: int = 0) -> dict[str, Any]:
    """Inline ``$ref``s and drop keywords Gemini rejects."""
    if not isinstance(schema, dict) or depth > 8:
        return {"type": "string"}
    local_defs = schema.get("$defs")
    if isinstance(local_defs, dict) and local_defs:
        # Sub-schemas (e.g. a request body) can carry their own definitions.
        defs = {**(defs or {}), **local_defs}
    elif defs is None:
        defs = {}
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/$defs/"):
        target = defs.get(ref.rsplit("/", 1)[-1])
        merged = {**(target or {}), **{k: v for k, v in schema.items() if k != "$ref"}}
        return sanitize_schema(merged, defs, depth + 1)
    for combo in ("anyOf", "oneOf", "allOf"):
        options = schema.get(combo)
        if isinstance(options, list) and options:
            concrete = [o for o in options if isinstance(o, dict) and o.get("type") != "null"]
            base = {k: v for k, v in schema.items() if k != combo}
            if concrete:
                out = sanitize_schema({**concrete[0], **base}, defs, depth + 1)
                if len(concrete) < len(options):
                    out["nullable"] = True
                return out
    out: dict[str, Any] = {}
    for key, val in schema.items():
        if key not in _ALLOWED_SCHEMA_KEYS:
            continue
        if key == "properties" and isinstance(val, dict):
            out["properties"] = {k: sanitize_schema(v, defs, depth + 1) for k, v in val.items()}
        elif key == "items":
            out["items"] = sanitize_schema(val, defs, depth + 1)
        elif key == "type":
            if isinstance(val, list):
                non_null = [t for t in val if t != "null"]
                out["type"] = non_null[0] if non_null else "string"
                if "null" in val:
                    out["nullable"] = True
            else:
                out["type"] = val
        elif key == "format":
            if val in _ALLOWED_FORMATS:
                out["format"] = val
        elif key == "enum":
            out["enum"] = [str(v) for v in val if v is not None]
        else:
            out[key] = val
    out.setdefault("type", "object" if "properties" in out else "string")
    if out.get("type") == "object" and "properties" in out:
        req = [r for r in out.get("required") or [] if r in out["properties"]]
        if req:
            out["required"] = req
        else:
            out.pop("required", None)
    elif "required" in out:
        out.pop("required")
    return out


class GeminiAdapter(ProviderAdapter):
    name = "google"

    def _headers(self) -> dict[str, str]:
        return {"x-goog-api-key": self.api_key, "Content-Type": "application/json"}

    @staticmethod
    def _contents(messages: list[Message]) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        system_parts: list[str] = []
        contents: list[dict[str, Any]] = []
        for m in messages:
            role = m["role"]
            if role == "system":
                system_parts.append(m.get("content") or "")
                continue
            if role == "tool":
                part = {
                    "functionResponse": {
                        "name": m.get("name") or "tool",
                        "response": {"result": m.get("content") or ""},
                    }
                }
                if contents and contents[-1]["role"] == "user" and all(
                    "functionResponse" in p for p in contents[-1]["parts"]
                ):
                    contents[-1]["parts"].append(part)
                else:
                    contents.append({"role": "user", "parts": [part]})
                continue
            if role == "assistant":
                parts: list[dict[str, Any]] = []
                if m.get("content"):
                    parts.append({"text": m["content"]})
                for tc in m.get("tool_calls") or []:
                    p: dict[str, Any] = {"functionCall": {"name": tc["name"], "args": tc.get("arguments") or {}}}
                    sig = (tc.get("extra") or {}).get("thoughtSignature")
                    if sig:
                        p["thoughtSignature"] = sig
                    parts.append(p)
                contents.append({"role": "model", "parts": parts or [{"text": ""}]})
                continue
            part = {"text": m.get("content") or ""}
            if contents and contents[-1]["role"] == "user":
                contents[-1]["parts"].append(part)
            else:
                contents.append({"role": "user", "parts": [part]})
        system = {"parts": [{"text": "\n\n".join(system_parts)}]} if any(system_parts) else None
        return system, contents

    @staticmethod
    def _tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not tools:
            return []
        decls = []
        for t in tools:
            decl: dict[str, Any] = {"name": t["name"], "description": (t.get("description") or "")[:1024]}
            params = sanitize_schema(t.get("parameters") or {"type": "object", "properties": {}})
            if params.get("properties"):
                decl["parameters"] = params
            decls.append(decl)
        return [{"functionDeclarations": decls}]

    async def stream_chat(self, messages: list[Message], tools: list[dict[str, Any]], model: str) -> AsyncIterator[Event]:
        system, contents = self._contents(messages)
        body: dict[str, Any] = {"contents": contents}
        if system:
            body["systemInstruction"] = system
        if tools:
            body["tools"] = self._tools(tools)
        url = f"{GEMINI_BASE_URL}/models/{quote(model, safe='')}:streamGenerateContent"
        calls: list[Event] = []
        stop_reason = None
        async with http_client() as client:
            async with client.stream("POST", url, headers=self._headers(), params={"alt": "sse"}, json=body) as resp:
                await raise_for_status(resp)
                async for data in iter_sse_data(resp):
                    try:
                        chunk = json.loads(data)
                    except json.JSONDecodeError:
                        continue
                    # A blocked prompt gets no candidates, only this.
                    stop_reason = (chunk.get("promptFeedback") or {}).get("blockReason") or stop_reason
                    for cand in chunk.get("candidates") or []:
                        for part in (cand.get("content") or {}).get("parts") or []:
                            if part.get("thought"):
                                continue
                            if part.get("text"):
                                yield {"type": "text", "delta": part["text"]}
                            fc = part.get("functionCall")
                            if fc:
                                extra = {"thoughtSignature": part["thoughtSignature"]} if part.get("thoughtSignature") else {}
                                calls.append(
                                    {
                                        "type": "tool_call",
                                        "id": fc.get("id") or f"gemini_{uuid4().hex[:16]}",
                                        "name": fc.get("name") or "",
                                        "arguments": fc.get("args") or {},
                                        "extra": extra,
                                    }
                                )
                        if cand.get("finishReason"):
                            stop_reason = cand["finishReason"]
        for c in calls:
            yield c
        yield {"type": "done", "stop_reason": stop_reason}

    async def _complete(self, system: str, user: str, model: str, *, json_mode: bool) -> Answer:
        body: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
        }
        if json_mode:
            body["generationConfig"] = {"responseMimeType": "application/json"}
        url = f"{GEMINI_BASE_URL}/models/{quote(model, safe='')}:generateContent"
        async with http_client() as client:
            resp = await client.post(url, headers=self._headers(), json=body)
            await raise_for_status(resp)
            data = resp.json()
        try:
            candidate = data["candidates"][0]
            # No parts if the thoughts used up the output limit.
            parts = (candidate.get("content") or {}).get("parts") or []
        except (KeyError, IndexError, TypeError, AttributeError) as exc:
            raise ProviderError("Unexpected Gemini response shape") from exc
        return Answer("".join(p.get("text", "") for p in parts if not p.get("thought")), candidate.get("finishReason"))

    async def list_models(self) -> list[str]:
        async with http_client() as client:
            resp = await client.get(f"{GEMINI_BASE_URL}/models", headers=self._headers(), params={"pageSize": 200})
            await raise_for_status(resp)
            data = resp.json()
        out = set()
        for m in data.get("models") or []:
            if "generateContent" in (m.get("supportedGenerationMethods") or []):
                out.add((m.get("name") or "").removeprefix("models/"))
        return sorted(x for x in out if x)
