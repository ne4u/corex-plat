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
import logging
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import httpx

from ....core.config import get_settings

logger = logging.getLogger(__name__)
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


_HTML_TITLE_RE = re.compile(r"<title>(.*?)</title>", re.I | re.S)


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
    # A gateway in front of the provider answers with a whole web page.
    page = _HTML_TITLE_RE.search(body)
    detail = " ".join(page.group(1).split()) if page else body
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


# Reasoning models can put their thoughts before the answer, sometimes without the opening tag.
_THOUGHTS_END_RE = re.compile(r"</think(?:ing)?>", re.I)
# At the start of a line, after words as in "Here it is: {", or in a code fence.
_OBJECT_START_RE = re.compile(r"(?:^(?:[\w*#][^\"{}\n]*)?|```(?:json)?\s*)(\{)", re.M | re.I)
_LOOKS_LIKE_JSON_RE = re.compile(r'\{\s*"')
# Not strict: models write line breaks inside of strings.
_json_decoder = json.JSONDecoder(strict=False)


def extract_json_object(text: str | None) -> dict[str, Any]:
    """Parse the JSON object in model output (tolerates thoughts, code fences and prose around it).

    Thoughts without a tag at their end can have drafts of the answer. So a later
    object counts if it has all that the one before has."""
    text = _THOUGHTS_END_RE.split(text or "")[-1].strip()
    starts = [m.start(1) for m in _OBJECT_START_RE.finditer(text)]
    starts.append(text.find("{"))
    answer: dict[str, Any] | None = None
    done = 0
    for start in starts:
        # A part of an object is not the answer, nor is one of a broken object.
        if start < done:
            continue
        try:
            found, done = _json_decoder.raw_decode(text, start)
        except json.JSONDecodeError as exc:
            done = exc.pos
            # What came before was a draft, and this is the answer, but cut off.
            if _LOOKS_LIKE_JSON_RE.match(text, start):
                answer = None
            continue
        if answer is None or found.keys() >= answer.keys():
            answer = found
    if answer is None:
        raise ProviderError("Model did not return a JSON object")
    return answer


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


_OTHER_MODEL = "Choose a model that is faster or reasons less."


@dataclass
class Answer:
    """What a model said, and why it stopped."""

    text: str
    stop_reason: str | None = None

    @property
    def problem(self) -> str:
        """Why there is no JSON in it, for the user."""
        if (self.stop_reason or "").lower() in ("length", "max_tokens"):
            return f"The model reached its output limit before the answer was complete. {_OTHER_MODEL}"
        if not self.text.strip():
            reason = f" ({self.stop_reason})" if self.stop_reason else ""
            return f"The model returned an empty answer{reason}. Try again, or try a different model."
        return "The model did not answer in the requested format. Try again, or try a different model."


_ASK_AGAIN = (
    "\n\nAn earlier answer to this request was empty, incomplete or not valid JSON. "
    "Answer with the JSON object only, start with { and keep it short."
)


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

    async def _complete(self, system: str, user: str, model: str, *, json_mode: bool) -> Answer:  # pragma: no cover
        raise NotImplementedError

    async def complete_json(self, system: str, user: str, model: str) -> dict[str, Any]:
        """Return the JSON object the model answers with. Asks once more if there is none in the first answer."""
        try:
            try:
                answer = await self._complete(system, user, model, json_mode=True)
            except ProviderError as exc:
                # Not every model behind a compatible API has a JSON mode.
                if exc.status_code != 400 or "response_format" not in str(exc):
                    raise
                answer = await self._complete(system, user, model, json_mode=False)
            try:
                return extract_json_object(answer.text)
            except ProviderError:
                self._log_unusable(model, answer)
            # Without the JSON mode, as some models return nothing in it.
            answer = await self._complete(system + _ASK_AGAIN, user, model, json_mode=False)
        except httpx.TimeoutException as exc:
            raise ProviderError(
                f"No answer from the model within {settings.AI_HTTP_TIMEOUT_SECONDS} seconds. {_OTHER_MODEL}"
            ) from exc
        except ProviderError as exc:
            # 524 is the one of Cloudflare.
            if exc.status_code not in (504, 524):
                raise
            raise ProviderError(
                f"The provider ended the request before the model was done. {_OTHER_MODEL}", exc.status_code
            ) from exc
        try:
            return extract_json_object(answer.text)
        except ProviderError as exc:
            self._log_unusable(model, answer)
            raise ProviderError(answer.problem) from exc

    def _log_unusable(self, model: str, answer: Answer) -> None:
        logger.warning(
            "No JSON object from %s model %s: stop reason %s, %d characters, start %r, end %r",
            self.name,
            model,
            answer.stop_reason,
            len(answer.text),
            answer.text[:200],
            answer.text[-100:],
        )

    async def list_models(self) -> list[str]:  # pragma: no cover
        raise NotImplementedError

    async def check(self) -> tuple[str, list[str]]:
        """Validate the key. Returns (human detail, model suggestions). Raises on failure."""
        models = await self.list_models()
        return f"{len(models)} models available", models
