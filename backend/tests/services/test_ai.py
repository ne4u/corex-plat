"""Tests for the bring-your-own-key AI layer: secrets, confirm tokens, provider adapters, chat loop."""

import json
import time
from datetime import timedelta

import httpx
import pytest
from app.services import ai_secrets
from app.services.ai import chat as chat_mod
from app.services.ai import confirm, corex_mcp
from app.services.ai.chat import ChatSession, ChatUser, normalize_history, run_chat
from app.services.ai.credentials import ResolvedCredential
from app.services.ai.providers import anthropic as anthropic_mod
from app.services.ai.providers import gemini as gemini_mod
from app.services.ai.providers import openai as openai_mod
from app.services.ai.providers.anthropic import AnthropicAdapter
from app.services.ai.providers.base import ProviderError, extract_json_object
from app.services.ai.providers.gemini import GeminiAdapter, sanitize_schema
from app.services.ai.providers.openai import OpenAIAdapter


@pytest.fixture(autouse=True)
def _no_valkey(monkeypatch):
    from app.core import valkey_client

    monkeypatch.setattr(valkey_client, "_get_client", lambda: None)


@pytest.fixture(autouse=True)
def _nothing_learned(monkeypatch):
    monkeypatch.setattr(chat_mod, "_learned_chars", {})


# ---------------------------------------------------------------------------
# ai_secrets
# ---------------------------------------------------------------------------


def test_secret_roundtrip_and_masking():
    stored = ai_secrets.store_secret("sk-test-1234567890abcd")
    assert stored.startswith("enc:")
    assert "sk-test" not in stored
    assert ai_secrets.load_secret(stored) == "sk-test-1234567890abcd"
    assert ai_secrets.key_last4("sk-test-1234567890abcd") == "abcd"
    assert ai_secrets.key_last4("short") == ""


def test_load_secret_rejects_plaintext_and_tampering():
    assert ai_secrets.load_secret(None) is None
    with pytest.raises(ValueError):
        ai_secrets.load_secret("sk-plaintext")
    stored = ai_secrets.store_secret("sk-test-1234567890abcd")
    with pytest.raises(ValueError):
        ai_secrets.load_secret(stored[:-4] + "AAAA")


# ---------------------------------------------------------------------------
# Confirmation tokens
# ---------------------------------------------------------------------------


def _issue(**overrides):
    kwargs = dict(
        user_id=7,
        username="alice",
        tool="delete_backend",
        arguments={"backend_id": 3},
        call_id="call_1",
        function_name="delete_backend",
    )
    kwargs.update(overrides)
    return confirm.issue(**kwargs)


def test_confirm_token_roundtrip_and_single_use():
    token = _issue()
    payload = confirm.verify(token, user_id=7, username="alice")
    assert payload["tool"] == "delete_backend"
    assert payload["args"] == {"backend_id": 3}
    with pytest.raises(confirm.ConfirmError, match="already used"):
        confirm.verify(token, user_id=7, username="alice")


def test_confirm_token_use_is_shared_through_the_database_and_pruned(db):
    from app.models.ai import AiConfirmUse
    from app.models.base import utcnow

    db.add(AiConfirmUse(jti="old", expires_at=utcnow() - timedelta(seconds=1)))
    db.commit()
    token = _issue()
    confirm.verify(token, user_id=7, username="alice")
    jti = json.loads(confirm._unb64(token.split(".", 1)[0]))["jti"]
    db.expire_all()
    assert {row.jti for row in db.query(AiConfirmUse).all()} == {jti}


def test_confirm_token_is_refused_when_its_use_cannot_be_recorded(monkeypatch):
    from sqlalchemy.exc import OperationalError

    class _Broken:
        def query(self, *_a):
            raise OperationalError("insert", {}, Exception("db down"))

        def rollback(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr("app.core.database.SessionLocal", lambda: _Broken())
    with pytest.raises(confirm.ConfirmError, match="Could not record"):
        confirm.verify(_issue(), user_id=7, username="alice")


def test_confirm_token_rejects_tampering():
    token = _issue()
    body, sig = token.split(".", 1)
    forged_payload = json.loads(confirm._unb64(body))
    forged_payload["args"] = {"backend_id": 999}
    forged_body = confirm._b64(json.dumps(forged_payload).encode())
    with pytest.raises(confirm.ConfirmError, match="Invalid"):
        confirm.verify(f"{forged_body}.{sig}", user_id=7, username="alice")
    with pytest.raises(confirm.ConfirmError):
        confirm.verify("not-a-token", user_id=7, username="alice")
    with pytest.raises(confirm.ConfirmError):
        confirm.verify("é.é", user_id=7, username="alice")


def test_confirm_token_rejects_other_user():
    token = _issue()
    with pytest.raises(confirm.ConfirmError, match="different user"):
        confirm.verify(token, user_id=8, username="bob")


def test_confirm_token_expires(monkeypatch):
    token = _issue()
    real_time = time.time
    from app.services import signed_tokens

    monkeypatch.setattr(signed_tokens.time, "time", lambda: real_time() + 100_000)
    with pytest.raises(confirm.ConfirmError, match="expired"):
        confirm.verify(token, user_id=7, username="alice")


# ---------------------------------------------------------------------------
# Provider adapters (mocked httpx transport)
# ---------------------------------------------------------------------------


def _sse(*events) -> bytes:
    return "".join(f"data: {e if isinstance(e, str) else json.dumps(e)}\n\n" for e in events).encode()


def _mock(monkeypatch, module, handler):
    requests = []

    def wrapped(request: httpx.Request):
        requests.append(request)
        return handler(request)

    monkeypatch.setattr(module, "http_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(wrapped)))
    return requests


async def _collect(agen):
    return [ev async for ev in agen]


@pytest.mark.asyncio
async def test_openai_stream_text_and_tool_calls(monkeypatch):
    body = _sse(
        {"choices": [{"delta": {"content": "Hello "}}]},
        {"choices": [{"delta": {"content": "there"}}]},
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "call_a", "function": {"name": "list_backends", "arguments": ""}}]}}]},
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": '{"limit":'}}]}}]},
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": " 5}"}}]}, "finish_reason": "tool_calls"}]},
        "[DONE]",
    )
    reqs = _mock(monkeypatch, openai_mod, lambda r: httpx.Response(200, content=body, headers={"content-type": "text/event-stream"}))
    adapter = OpenAIAdapter("sk-test")
    events = await _collect(
        adapter.stream_chat(
            [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}],
            [{"name": "list_backends", "description": "d", "parameters": {"type": "object", "properties": {}}}],
            "gpt-5-mini",
        )
    )
    assert "".join(e["delta"] for e in events if e["type"] == "text") == "Hello there"
    calls = [e for e in events if e["type"] == "tool_call"]
    assert calls == [{"type": "tool_call", "id": "call_a", "name": "list_backends", "arguments": {"limit": 5}, "extra": {}}]
    assert events[-1] == {"type": "done", "stop_reason": "tool_calls"}
    sent = json.loads(reqs[0].content)
    assert reqs[0].headers["authorization"] == "Bearer sk-test"
    assert sent["tools"][0]["function"]["name"] == "list_backends"
    assert str(reqs[0].url) == "https://api.openai.com/v1/chat/completions"


@pytest.mark.asyncio
async def test_openai_tool_history_format_and_azure_headers(monkeypatch):
    body = _sse({"choices": [{"delta": {"content": "ok"}, "finish_reason": "stop"}]}, "[DONE]")
    reqs = _mock(monkeypatch, openai_mod, lambda r: httpx.Response(200, content=body))
    adapter = OpenAIAdapter("azure-key", base_url="https://res.openai.azure.com/openai/deployments/gpt")
    history = [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "name": "t", "arguments": {"a": 1}}]},
        {"role": "tool", "tool_call_id": "c1", "name": "t", "content": "result"},
    ]
    await _collect(adapter.stream_chat(history, [], "gpt"))
    req = reqs[0]
    assert req.headers["api-key"] == "azure-key"
    assert "authorization" not in req.headers
    assert req.url.params["api-version"] == openai_mod.AZURE_API_VERSION
    msgs = json.loads(req.content)["messages"]
    assert msgs[1]["tool_calls"][0]["function"] == {"name": "t", "arguments": '{"a": 1}'}
    assert msgs[2] == {"role": "tool", "tool_call_id": "c1", "content": "result"}


def _call_chunk(call_id, name, arguments, index=None):
    call = {"id": call_id, "function": {"name": name, "arguments": arguments}}
    return {"choices": [{"delta": {"tool_calls": [call if index is None else {**call, "index": index}]}}]}


@pytest.mark.asyncio
@pytest.mark.parametrize("index", [None, 0])
async def test_openai_calls_without_a_usable_index_stay_separate(monkeypatch, index):
    rest = {"function": {"arguments": "1}"}}
    body = _sse(
        _call_chunk("a", "add", '{"n":', index),
        {"choices": [{"delta": {"tool_calls": [rest if index is None else {**rest, "index": index}]}}]},
        _call_chunk("b", "add", '{"n":2}', index),
        "[DONE]",
    )
    _mock(monkeypatch, openai_mod, lambda r: httpx.Response(200, content=body))
    events = await _collect(OpenAIAdapter("k").stream_chat([{"role": "user", "content": "x"}], [], "m"))
    assert [(e["id"], e["name"], e["arguments"]) for e in events[:-1]] == [("a", "add", {"n": 1}), ("b", "add", {"n": 2})]


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [{"message": "Insufficient credits", "code": 402}, "Insufficient credits"])
@pytest.mark.parametrize("streamed", [True, False])
async def test_openai_error_in_a_successful_response_is_reported(monkeypatch, error, streamed):
    def handler(_request):
        return httpx.Response(200, content=_sse({"error": error})) if streamed else httpx.Response(200, json={"error": error})

    _mock(monkeypatch, openai_mod, handler)
    with pytest.raises(ProviderError, match="Insufficient credits"):
        await _collect(OpenAIAdapter("k").stream_chat([{"role": "user", "content": "x"}], [], "m"))


@pytest.mark.asyncio
async def test_openai_provider_that_does_not_stream(monkeypatch):
    message = {"role": "assistant", "content": "Hello", "tool_calls": [{"id": "a", "function": {"name": "t", "arguments": "{}"}}]}
    answer = {"choices": [{"message": message, "finish_reason": "tool_calls"}]}
    _mock(monkeypatch, openai_mod, lambda r: httpx.Response(200, json=answer))
    events = await _collect(OpenAIAdapter("k").stream_chat([{"role": "user", "content": "x"}], [], "m"))
    assert [e["type"] for e in events] == ["text", "tool_call", "done"]


@pytest.mark.asyncio
async def test_gemini_blocked_prompt_has_a_reason(monkeypatch):
    _mock(monkeypatch, gemini_mod, lambda r: httpx.Response(200, content=_sse({"promptFeedback": {"blockReason": "SAFETY"}})))
    events = await _collect(GeminiAdapter("k").stream_chat([{"role": "user", "content": "x"}], [], "m"))
    assert events == [{"type": "done", "stop_reason": "SAFETY"}]


@pytest.mark.asyncio
async def test_openai_error_surfaces_provider_message(monkeypatch):
    _mock(monkeypatch, openai_mod, lambda r: httpx.Response(401, json={"error": {"message": "Incorrect API key"}}))
    with pytest.raises(ProviderError, match="Incorrect API key"):
        await _collect(OpenAIAdapter("bad").stream_chat([{"role": "user", "content": "x"}], [], "m"))


@pytest.mark.asyncio
async def test_openai_complete_json(monkeypatch):
    reqs = _mock(
        monkeypatch,
        openai_mod,
        lambda r: httpx.Response(200, json={"choices": [{"message": {"content": '```json\n{"risk_score": 40}\n```'}}]}),
    )
    data = await OpenAIAdapter("sk").complete_json("sys", "user", "gpt-5-mini")
    assert data == {"risk_score": 40}
    assert json.loads(reqs[0].content)["response_format"] == {"type": "json_object"}


ANSWER = {"summary": "Fine.", "suggestions": [{"kind": "note", "reason": "r"}]}


@pytest.mark.parametrize(
    "text",
    [
        "{}",
        "```json\n{}\n```",
        "Here you go: {}",
        "Sure, for {{your site}}:\n\n{}\n\nReplace {{nonce}} later.",
        "Sure, for {{your site}}: ```json {} ```",
        '<think>Is {{"a": 1}} right?\n{{"summary": "a draft"}}\n</think>\n{}',
        "The opening tag is missing, {{as here}}</think>{}",
        # No tag at the end of the thoughts.
        'First try:\n{{"summary": "a draft", "suggestions": []}}\nNot good.\n{}',
        'First try: {{"summary": "a draft", "suggestions": []}}\n**Final answer:** {}',
        'It should be like\n{{"summary": "...", "suggestions": [...]}}\n{}',
        '{}\n\nFor example:\n{{"nonce": "abc"}}',
    ],
)
def test_json_is_found_in_what_models_write_around_it(text):
    assert extract_json_object(text.format(json.dumps(ANSWER))) == ANSWER


def test_json_may_have_line_breaks_in_strings():
    assert extract_json_object('{"summary": "One.\nTwo."}') == {"summary": "One.\nTwo."}


def test_a_part_of_a_broken_answer_is_not_the_answer():
    whole = '{"summary": "s", "suggestions": [\n{"kind": "note"},\n{"kind": "note"}\n]}'
    for text in (whole[:-2], whole[:-12], whole[:12], "", None, "Looks good."):
        with pytest.raises(ProviderError):
            extract_json_object(text)


def test_a_draft_is_not_the_answer_if_that_was_cut_off():
    draft = '{"summary": "a draft", "suggestions": []}'
    with pytest.raises(ProviderError):
        extract_json_object(f"{draft}\nBetter:\n{json.dumps(ANSWER)[:-20]}")


def _answers(monkeypatch, *answers):
    """An OpenAI-compatible provider that gives these answers, one after the other."""
    left = list(answers)

    def handler(request):
        answer = left.pop(0)
        if isinstance(answer, (Exception, httpx.Response)):
            if isinstance(answer, Exception):
                raise answer
            return answer
        content, reason = answer
        return httpx.Response(200, json={"choices": [{"message": {"content": content}, "finish_reason": reason}]})

    return _mock(monkeypatch, openai_mod, handler)


@pytest.mark.asyncio
@pytest.mark.parametrize("first", [("", "stop"), (None, "length"), ("Looks good to me.", "stop"), ('{"summary": "cut', "length")])
async def test_an_unusable_answer_is_asked_for_again(monkeypatch, first):
    reqs = _answers(monkeypatch, first, (json.dumps(ANSWER), "stop"))
    assert await OpenAIAdapter("sk").complete_json("sys", "user", "m") == ANSWER
    again = json.loads(reqs[1].content)
    assert "JSON object only" in again["messages"][0]["content"] and "response_format" not in again


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "answer,message",
    [
        (("", "stop"), r"empty answer \(stop\)"),
        (('{"summary": "cut', "length"), "output limit"),
        (("Looks good to me.", "stop"), "requested format"),
        (httpx.ReadTimeout(""), "No answer from the model within 120 seconds"),
    ],
)
async def test_the_error_says_what_was_wrong_with_the_answer(monkeypatch, answer, message):
    _answers(monkeypatch, answer, answer)
    with pytest.raises(ProviderError, match=message):
        await OpenAIAdapter("sk").complete_json("sys", "user", "m")


GATEWAY_PAGE = "<!DOCTYPE html>\n<html><head>\n<title>1min.ai | 504:\n Gateway time-out</title></head><body>...</body></html>"


@pytest.mark.asyncio
async def test_a_gateway_that_gives_up_is_a_reason_for_another_model(monkeypatch):
    reqs = _answers(monkeypatch, httpx.Response(504, text=GATEWAY_PAGE))
    with pytest.raises(ProviderError, match="before the model was done. Choose a model that is faster") as err:
        await OpenAIAdapter("sk").complete_json("sys", "user", "m")
    assert err.value.status_code == 504 and len(reqs) == 1


@pytest.mark.asyncio
async def test_an_error_page_is_shown_as_its_title(monkeypatch):
    _mock(monkeypatch, openai_mod, lambda r: httpx.Response(504, text=GATEWAY_PAGE))
    with pytest.raises(ProviderError) as err:
        await _collect(OpenAIAdapter("sk").stream_chat([{"role": "user", "content": "x"}], [], "m"))
    assert str(err.value) == "Provider returned HTTP 504: 1min.ai | 504: Gateway time-out"


@pytest.mark.asyncio
async def test_a_model_without_json_mode_is_asked_without_it(monkeypatch):
    refusal = httpx.Response(400, json={"error": {"message": "response_format is not supported with this model"}})
    reqs = _answers(monkeypatch, refusal, (json.dumps(ANSWER), "stop"))
    assert await OpenAIAdapter("sk").complete_json("sys", "user", "m") == ANSWER
    assert ["response_format" in json.loads(r.content) for r in reqs] == [True, False]


@pytest.mark.asyncio
async def test_other_errors_are_not_tried_again(monkeypatch):
    reqs = _answers(monkeypatch, httpx.Response(200, json={"error": {"message": "Out of credits"}}))
    with pytest.raises(ProviderError, match="Out of credits"):
        await OpenAIAdapter("sk").complete_json("sys", "user", "m")
    assert len(reqs) == 1


@pytest.mark.asyncio
async def test_answer_in_parts_with_thoughts(monkeypatch):
    parts = [{"type": "thinking", "thinking": [{"type": "text", "text": "{hm}"}]}, {"type": "text", "text": json.dumps(ANSWER)}]
    _answers(monkeypatch, (parts, "stop"))
    assert await OpenAIAdapter("sk").complete_json("sys", "user", "m") == ANSWER


@pytest.mark.asyncio
async def test_anthropic_and_gemini_say_when_the_answer_is_cut_off(monkeypatch):
    cut = '{"summary": "cut'
    _mock(
        monkeypatch,
        anthropic_mod,
        lambda r: httpx.Response(200, json={"content": [{"type": "text", "text": cut}], "stop_reason": "max_tokens"}),
    )
    _mock(monkeypatch, gemini_mod, lambda r: httpx.Response(200, json={"candidates": [{"content": {}, "finishReason": "MAX_TOKENS"}]}))
    for adapter in (AnthropicAdapter("k"), GeminiAdapter("k")):
        with pytest.raises(ProviderError, match="output limit"):
            await adapter.complete_json("s", "u", "m")


@pytest.mark.asyncio
async def test_xai_grok_uses_fixed_endpoint_and_bearer_auth(monkeypatch):
    from app.services.ai.providers import PROVIDERS, default_model_for, get_adapter
    from app.services.ai.providers.xai import XaiAdapter

    assert PROVIDERS["xai"] is XaiAdapter and default_model_for("xai") == "grok-4"
    body = _sse(
        {"choices": [{"delta": {"content": "Hi "}}]},
        {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c1", "function": {"name": "get_stats", "arguments": '{"d":1}'}}]}}]},
        {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
        "[DONE]",
    )
    reqs = _mock(monkeypatch, openai_mod, lambda r: httpx.Response(200, content=body))
    # A stored base_url must never redirect a Grok key to another host.
    adapter = get_adapter("xai", "xai-key", "https://evil.example.com/v1")
    assert isinstance(adapter, XaiAdapter)
    tool = {"name": "get_stats", "description": "d", "parameters": {"type": "object", "properties": {}}}
    events = await _collect(adapter.stream_chat([{"role": "user", "content": "hi"}], [tool], "grok-4"))
    assert str(reqs[0].url) == "https://api.x.ai/v1/chat/completions"
    assert reqs[0].headers["authorization"] == "Bearer xai-key"
    assert [e["type"] for e in events] == ["text", "tool_call", "done"]
    assert events[1]["name"] == "get_stats" and events[1]["arguments"] == {"d": 1}


HOSTED = [
    ("openrouter", "https://openrouter.ai/api/v1", "openai/gpt-5-mini"),
    ("mistral", "https://api.mistral.ai/v1", "mistral-large-latest"),
    ("deepseek", "https://api.deepseek.com/v1", "deepseek-chat"),
    ("groq", "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile"),
    ("oneminai", "https://api.1min.ai/openai/v1", "gpt-4o-mini"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("provider,base,model", HOSTED)
async def test_hosted_openai_compatible_providers(monkeypatch, provider, base, model):
    from app.services.ai.providers import PROVIDERS, default_model_for, get_adapter

    assert PROVIDERS[provider].name == provider and default_model_for(provider) == model

    def handler(request):
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": model}]})
        if json.loads(request.content).get("stream"):
            return httpx.Response(200, content=_sse({"choices": [{"delta": {"content": "ok"}, "finish_reason": "stop"}]}, "[DONE]"))
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"risk_score": 3}'}}]})

    reqs = _mock(monkeypatch, openai_mod, handler)
    adapter = get_adapter(provider, "key-123", "https://evil.example.com/v1")  # stored URL must be ignored
    events = await _collect(adapter.stream_chat([{"role": "user", "content": "hi"}], [], model))
    assert [e["type"] for e in events] == ["text", "done"]
    assert await adapter.complete_json("s", "u", model) == {"risk_score": 3}
    assert await adapter.list_models() == [model]
    assert [str(r.url) for r in reqs] == [f"{base}/chat/completions", f"{base}/chat/completions", f"{base}/models"]
    assert all(r.headers["authorization"] == "Bearer key-123" for r in reqs)
    assert json.loads(reqs[1].content)["response_format"] == {"type": "json_object"}


@pytest.mark.asyncio
async def test_xai_complete_json_and_models(monkeypatch):
    from app.services.ai.providers.xai import XaiAdapter

    def handler(request):
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "grok-4"}, {"id": "grok-code-fast-1"}]})
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"risk_score": 12}'}}]})

    reqs = _mock(monkeypatch, openai_mod, handler)
    adapter = XaiAdapter("xai-key")
    assert await adapter.complete_json("s", "u", "grok-4") == {"risk_score": 12}
    assert json.loads(reqs[0].content)["response_format"] == {"type": "json_object"}
    assert await adapter.list_models() == ["grok-4", "grok-code-fast-1"]
    assert str(reqs[1].url) == "https://api.x.ai/v1/models"


@pytest.mark.asyncio
async def test_anthropic_stream_tool_use_and_history(monkeypatch):
    body = _sse(
        {"type": "message_start", "message": {}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Checking"}},
        {"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "tu_1", "name": "get_stats"}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": '{"days"'}},
        {"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": ": 7}"}},
        {"type": "message_delta", "delta": {"stop_reason": "tool_use"}},
        {"type": "message_stop"},
    )
    reqs = _mock(monkeypatch, anthropic_mod, lambda r: httpx.Response(200, content=body))
    history = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "a", "name": "x", "arguments": {}}, {"id": "b", "name": "y", "arguments": {}}]},
        {"role": "tool", "tool_call_id": "a", "name": "x", "content": "ra"},
        {"role": "tool", "tool_call_id": "b", "name": "y", "content": "rb", "is_error": True},
    ]
    events = await _collect(AnthropicAdapter("ak").stream_chat(history, [{"name": "get_stats", "parameters": {}}], "claude"))
    assert [e["delta"] for e in events if e["type"] == "text"] == ["Checking"]
    call = next(e for e in events if e["type"] == "tool_call")
    assert call["id"] == "tu_1" and call["arguments"] == {"days": 7}
    assert events[-1]["stop_reason"] == "tool_use"
    sent = json.loads(reqs[0].content)
    assert sent["system"] == "sys"
    assert reqs[0].headers["x-api-key"] == "ak"
    # Both tool results merged into one user turn
    assert sent["messages"][-1]["role"] == "user"
    assert [b["tool_use_id"] for b in sent["messages"][-1]["content"]] == ["a", "b"]
    assert sent["messages"][-1]["content"][1]["is_error"] is True


@pytest.mark.asyncio
async def test_anthropic_stream_error_event(monkeypatch):
    body = _sse({"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}})
    _mock(monkeypatch, anthropic_mod, lambda r: httpx.Response(200, content=body))
    with pytest.raises(ProviderError, match="Overloaded"):
        await _collect(AnthropicAdapter("ak").stream_chat([{"role": "user", "content": "x"}], [], "claude"))


@pytest.mark.asyncio
async def test_gemini_stream_function_call_with_thought_signature(monkeypatch):
    body = _sse(
        {"candidates": [{"content": {"parts": [{"text": "thinking...", "thought": True}, {"text": "Sure. "}]}}]},
        {
            "candidates": [
                {
                    "content": {"parts": [{"functionCall": {"name": "list_backends", "args": {"q": "web"}}, "thoughtSignature": "sig123"}]},
                    "finishReason": "STOP",
                }
            ]
        },
    )
    reqs = _mock(monkeypatch, gemini_mod, lambda r: httpx.Response(200, content=body))
    history = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "g0", "name": "x", "arguments": {}, "extra": {"thoughtSignature": "old"}}]},
        {"role": "tool", "tool_call_id": "g0", "name": "x", "content": "r"},
    ]
    events = await _collect(GeminiAdapter("gk").stream_chat(history, [{"name": "list_backends", "parameters": {"type": "object", "properties": {"q": {"type": "string"}}}}], "gemini-2.5-flash"))
    assert [e["delta"] for e in events if e["type"] == "text"] == ["Sure. "]
    call = next(e for e in events if e["type"] == "tool_call")
    assert call["name"] == "list_backends" and call["arguments"] == {"q": "web"}
    assert call["extra"] == {"thoughtSignature": "sig123"}
    req = reqs[0]
    assert req.headers["x-goog-api-key"] == "gk"
    assert req.url.params["alt"] == "sse"
    sent = json.loads(req.content)
    assert sent["systemInstruction"]["parts"][0]["text"] == "sys"
    assert sent["contents"][1]["parts"][0]["thoughtSignature"] == "old"
    assert sent["contents"][2]["parts"][0]["functionResponse"]["name"] == "x"


def test_gemini_sanitize_schema_inlines_refs_and_drops_unsupported():
    schema = {
        "type": "object",
        "$defs": {"Mode": {"type": "string", "enum": ["a", "b"], "title": "Mode"}},
        "properties": {
            "mode": {"$ref": "#/$defs/Mode"},
            "name": {"anyOf": [{"type": "string"}, {"type": "null"}], "default": None},
            "tags": {"type": "array", "items": {"type": "string"}, "additionalProperties": False},
        },
        "required": ["mode", "missing"],
        "additionalProperties": False,
    }
    out = sanitize_schema(schema)
    assert out["properties"]["mode"] == {"type": "string", "enum": ["a", "b"]}
    assert out["properties"]["name"] == {"type": "string", "nullable": True}
    assert out["properties"]["tags"] == {"type": "array", "items": {"type": "string"}}
    assert out["required"] == ["mode"]
    assert "additionalProperties" not in out and "$defs" not in out


# ---------------------------------------------------------------------------
# Chat loop
# ---------------------------------------------------------------------------


READ_TOOL = {"name": "list_backends", "description": "List backends", "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": True}}
WRITE_TOOL = {
    "name": "delete_backend",
    "description": "Delete a backend",
    "inputSchema": {"type": "object", "properties": {"backend_id": {"type": "integer"}}},
    "annotations": {"readOnlyHint": False, "destructiveHint": True},
}


class FakeMcp:
    def __init__(self, tools=None):
        self.tools = tools if tools is not None else [READ_TOOL, WRITE_TOOL]
        self.calls = []

    async def list_tools(self):
        return self.tools

    async def call_tool(self, name, arguments):
        self.calls.append((name, arguments))
        return json.dumps({"ok": name}), False

    async def get_prompt(self, name):
        return "guide text"


class FakeAdapter:
    """Replays scripted turns; each turn is a list of events."""

    def __init__(self, turns):
        self.turns = list(turns)
        self.seen = []

    async def stream_chat(self, messages, tools, model):
        self.seen.append({"messages": messages, "tools": tools})
        turn = self.turns.pop(0) if self.turns else [{"type": "text", "delta": "done"}]
        stop_reason = None
        for ev in turn:
            if ev["type"] == "done":
                stop_reason = ev["stop_reason"]
            else:
                yield ev
        yield {"type": "done", "stop_reason": stop_reason}


def _session(role="operator", turns=(), tools=None, user_id=1):
    cred = ResolvedCredential(id=1, scope="org", provider="openai", api_key="sk", base_url=None, model="gpt-5-mini")
    mcp = FakeMcp(tools)
    session = ChatSession(ChatUser(user_id=user_id, username="alice", role=role), cred, mcp=mcp)
    session.adapter = FakeAdapter(turns)
    return session, mcp


def _tc(call_id, name, args=None):
    return {"type": "tool_call", "id": call_id, "name": name, "arguments": args or {}, "extra": {}}


async def _run(session, history, confirmation=None):
    return [ev async for ev in run_chat(session, history, confirmation)]


def _history_from(events, base):
    return base + [ev["message"] for ev in events if ev["type"] == "message"]


@pytest.mark.asyncio
async def test_chat_read_tool_runs_without_confirmation():
    session, mcp = _session(turns=[[_tc("c1", "list_backends")], [{"type": "text", "delta": "You have 2 backends."}]])
    events = await _run(session, [{"role": "user", "content": "list backends"}])
    assert mcp.calls == [("list_backends", {})]
    types = [e["type"] for e in events]
    assert types.index("tool_call") < [i for i, e in enumerate(events) if e["type"] == "message" and e["message"]["role"] == "tool"][0]
    assert events[-1] == {"type": "done", "status": "complete"}
    tool_msg = next(e["message"] for e in events if e["type"] == "message" and e["message"]["role"] == "tool")
    assert "untrusted data" in tool_msg["content"]
    # System prompt includes the MCP guide
    assert "guide text" in session.adapter.seen[0]["messages"][0]["content"]


@pytest.mark.asyncio
async def test_chat_viewer_gets_only_read_tools_and_write_is_refused():
    session, mcp = _session(role="viewer", turns=[[_tc("c1", "delete_backend", {"backend_id": 1})], []])
    events = await _run(session, [{"role": "user", "content": "delete it"}])
    offered = [t["name"] for t in session.adapter.seen[0]["tools"]]
    assert offered == ["list_backends"]
    assert mcp.calls == []
    assert not any(e["type"] == "confirm_required" for e in events)
    tool_msg = next(e["message"] for e in events if e["type"] == "message" and e["message"]["role"] == "tool")
    assert tool_msg["is_error"] and "requires the operator or admin role" in tool_msg["content"]


@pytest.mark.asyncio
async def test_chat_write_requires_confirmation_then_executes_on_approve():
    base = [{"role": "user", "content": "delete backend 3"}]
    session, mcp = _session(turns=[[_tc("c1", "delete_backend", {"backend_id": 3})]])
    events = await _run(session, base)
    assert mcp.calls == []
    pending = next(e for e in events if e["type"] == "confirm_required")
    assert pending["tool"] == "delete_backend" and pending["destructive"] is True
    assert events[-1] == {"type": "done", "status": "awaiting_confirmation"}

    history = _history_from(events, base)
    session2, mcp2 = _session(turns=[[{"type": "text", "delta": "Deleted."}]])
    events2 = await _run(session2, history, {"token": pending["token"], "approved": True})
    assert mcp2.calls == [("delete_backend", {"backend_id": 3})]
    assert events2[-1] == {"type": "done", "status": "complete"}

    # Replay of the same token is rejected
    session3, mcp3 = _session()
    events3 = await _run(session3, history, {"token": pending["token"], "approved": True})
    assert mcp3.calls == []
    assert events3[-1]["status"] == "error"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stop_reason", "expected"),
    [(None, "empty answer."), ("stop", "empty answer."), ("length", "output limit"), ("sensitive", "(reason: sensitive)")],
)
async def test_chat_says_when_the_model_answers_nothing(stop_reason, expected):
    session, _ = _session(turns=[[{"type": "text", "delta": " "}, {"type": "done", "stop_reason": stop_reason}]])
    events = await _run(session, [{"role": "user", "content": "add these networks"}])
    assert expected in next(e["message"] for e in events if e["type"] == "error")
    assert not any(e["type"] == "message" for e in events)  # nothing empty in the history
    assert events[-1] == {"type": "done", "status": "error"}


@pytest.mark.asyncio
async def test_chat_empty_answer_after_an_approved_action_says_that_it_ran():
    base = [{"role": "user", "content": "delete backend 3"}]
    session, _ = _session(turns=[[_tc("c1", "delete_backend", {"backend_id": 3})]])
    events = await _run(session, base)
    pending = next(e for e in events if e["type"] == "confirm_required")
    session2, mcp = _session(turns=[[]])
    events2 = await _run(session2, _history_from(events, base), {"token": pending["token"], "approved": True})
    assert mcp.calls == [("delete_backend", {"backend_id": 3})]
    assert next(e["message"] for e in events2 if e["type"] == "error").startswith("The approved action ran")


@pytest.mark.asyncio
async def test_chat_arguments_that_were_cut_off_run_nothing():
    session, mcp = _session(turns=[[_tc("c1", "delete_backend", {"_raw": '{"backend_id":'})]])
    events = await _run(session, [{"role": "user", "content": "delete backend 3"}])
    assert not any(e["type"] == "confirm_required" for e in events)
    assert mcp.calls == []
    assert "cut off" in next(e["message"]["content"] for e in events if e["type"] == "message" and e["message"]["role"] == "tool")


@pytest.mark.asyncio
async def test_chat_reject_records_rejection():
    base = [{"role": "user", "content": "delete backend 3"}]
    session, _ = _session(turns=[[_tc("c1", "delete_backend", {"backend_id": 3})]])
    events = await _run(session, base)
    pending = next(e for e in events if e["type"] == "confirm_required")
    session2, mcp2 = _session(turns=[[{"type": "text", "delta": "OK, not deleting."}]])
    events2 = await _run(session2, _history_from(events, base), {"token": pending["token"], "approved": False})
    assert mcp2.calls == []
    tool_msg = next(e["message"] for e in events2 if e["type"] == "message" and e["message"]["role"] == "tool")
    assert "rejected" in tool_msg["content"]


@pytest.mark.asyncio
async def test_chat_confirmation_from_other_user_or_mismatched_call_rejected():
    base = [{"role": "user", "content": "delete backend 3"}]
    session, _ = _session(turns=[[_tc("c1", "delete_backend", {"backend_id": 3})]])
    events = await _run(session, base)
    pending = next(e for e in events if e["type"] == "confirm_required")
    history = _history_from(events, base)

    other, other_mcp = _session(user_id=2)
    out = await _run(other, history, {"token": pending["token"], "approved": True})
    assert other_mcp.calls == [] and out[-1]["status"] == "error"

    forged = confirm.issue(user_id=1, username="alice", tool="delete_backend", arguments={"backend_id": 99}, call_id="other", function_name="delete_backend")
    s2, m2 = _session()
    out2 = await _run(s2, history, {"token": forged, "approved": True})
    assert m2.calls == []
    assert any("does not match" in e.get("message", "") for e in out2)


@pytest.mark.asyncio
async def test_chat_downgraded_user_cannot_execute_approved_write():
    base = [{"role": "user", "content": "delete backend 3"}]
    session, _ = _session(turns=[[_tc("c1", "delete_backend", {"backend_id": 3})]])
    events = await _run(session, base)
    pending = next(e for e in events if e["type"] == "confirm_required")
    viewer, mcp = _session(role="viewer", turns=[[{"type": "text", "delta": "ok"}]])
    await _run(viewer, _history_from(events, base), {"token": pending["token"], "approved": True})
    assert mcp.calls == []


@pytest.mark.asyncio
async def test_chat_later_calls_wait_after_pending_write():
    session, mcp = _session(turns=[[_tc("c1", "delete_backend", {"backend_id": 1}), _tc("c2", "list_backends")]])
    events = await _run(session, [{"role": "user", "content": "x"}])
    assert mcp.calls == []
    waits = [e["message"] for e in events if e["type"] == "message" and e["message"]["role"] == "tool"]
    assert len(waits) == 1 and waits[0]["tool_call_id"] == "c2" and "Not executed" in waits[0]["content"]


@pytest.mark.asyncio
async def test_chat_stops_at_max_tool_rounds(monkeypatch):
    monkeypatch.setattr(chat_mod.settings, "AI_CHAT_MAX_TOOL_ROUNDS", 2)
    session, mcp = _session(turns=[[_tc(f"c{i}", "list_backends")] for i in range(5)])
    events = await _run(session, [{"role": "user", "content": "loop"}])
    assert len(mcp.calls) == 2
    assert events[-1] == {"type": "done", "status": "max_rounds"}


@pytest.mark.asyncio
async def test_chat_meta_tools_when_catalog_is_large():
    tools = [
        {"name": f"list_thing_{i}", "description": f"List thing {i}", "inputSchema": {}, "annotations": {"readOnlyHint": True}}
        for i in range(chat_mod.DIRECT_TOOL_LIMIT + 5)
    ]
    session, mcp = _session(
        tools=tools,
        turns=[
            [_tc("c1", "search_tools", {"query": "thing 3"})],
            [_tc("c2", "call_tool", {"name": "list_thing_3", "arguments": {}})],
            [{"type": "text", "delta": "done"}],
        ],
    )
    events = await _run(session, [{"role": "user", "content": "find"}])
    assert [t["name"] for t in session.adapter.seen[0]["tools"]] == ["search_tools", "describe_tool", "call_tool"]
    assert mcp.calls == [("list_thing_3", {})]
    assert events[-1]["status"] == "complete"


def _app_tool(name, read_only, properties, required):
    return {
        "name": name,
        "description": name,
        "inputSchema": {"type": "object", "properties": properties, "required": required},
        "annotations": {"readOnlyHint": read_only},
    }


GET_APP = _app_tool("get_fcgi_app", True, {"fid": {"type": "integer"}}, ["fid"])
UPDATE_APP = _app_tool(
    "update_fcgi_app", False, {"fid": {"type": "integer"}, "body": {"type": "object"}}, ["fid", "body"]
)
GET_MEMBER = _app_tool(
    "get_member", True, {"sid": {"type": "integer"}, "mid": {"type": "integer"}}, ["sid", "mid"]
)


def _tool_messages(events):
    return [e["message"] for e in events if e["type"] == "message" and e["message"]["role"] == "tool"]


@pytest.mark.asyncio
@pytest.mark.parametrize("meta", [True, False])
async def test_chat_plain_id_reaches_the_id_argument_of_the_tool(meta):
    filler = [_app_tool(f"list_thing_{i}", True, {}, []) for i in range(chat_mod.DIRECT_TOOL_LIMIT if meta else 0)]
    call = _tc("c1", "call_tool", {"name": "get_fcgi_app", "arguments": {"id": 1}}) if meta else _tc("c1", "get_fcgi_app", {"id": 1})
    session, mcp = _session(tools=[GET_APP, *filler], turns=[[call]])
    events = await _run(session, [{"role": "user", "content": "show app 1"}])
    assert session.meta is meta
    assert mcp.calls == [("get_fcgi_app", {"fid": 1})]
    assert not _tool_messages(events)[0]["is_error"]


@pytest.mark.asyncio
async def test_chat_asks_approval_for_the_corrected_id():
    session, _ = _session(tools=[UPDATE_APP], turns=[[_tc("c1", "update_fcgi_app", {"id": 1, "body": {"name": "a"}})]])
    events = await _run(session, [{"role": "user", "content": "rename app 1"}])
    pending = next(e for e in events if e["type"] == "confirm_required")
    assert pending["arguments"] == {"fid": 1, "body": {"name": "a"}}


@pytest.mark.asyncio
async def test_chat_never_asks_approval_for_a_call_without_its_required_arguments():
    session, mcp = _session(tools=[UPDATE_APP], turns=[[_tc("c1", "update_fcgi_app", {"id": 1, "name": "a"})]])
    events = await _run(session, [{"role": "user", "content": "rename app 1"}])
    assert not any(e["type"] == "confirm_required" for e in events)
    assert mcp.calls == []
    msg = _tool_messages(events)[0]
    assert msg["is_error"] and "missing required argument: body." in msg["content"]
    assert "fid (integer, required), body (object, required)" in msg["content"]


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        ({"id": 5}, {"id": 5}),  # two IDs are missing: it could mean either
        ({"sid": 3, "id": 5}, {"sid": 3, "mid": 5}),
        ({"sid": 3, "mid": 5, "id": 9}, {"sid": 3, "mid": 5, "id": 9}),
        ({"id": 5, "sid": 3, "mid": None}, {"mid": 5, "sid": 3}),
    ],
)
def test_plain_id_is_moved_only_when_it_can_mean_one_thing(args, expected):
    assert chat_mod._name_the_id(GET_MEMBER, args) == expected


def test_plain_id_stays_when_the_tool_has_that_argument():
    tool = _app_tool("t", True, {"id": {"type": "integer"}, "fid": {"type": "integer"}}, ["fid"])
    assert chat_mod._name_the_id(tool, {"id": 1}) == {"id": 1}


def test_tool_search_shows_the_arguments():
    hit = chat_mod._search([GET_APP], "fcgi app", 5)[0]
    assert hit["arguments"] == "fid (integer, required)"


@pytest.mark.asyncio
async def test_chat_provider_error_is_reported():
    class Boom:
        async def stream_chat(self, *a, **k):
            raise ProviderError("Provider returned HTTP 429: slow down", 429)
            yield {}

    session, _ = _session()
    session.adapter = Boom()
    events = await _run(session, [{"role": "user", "content": "x"}])
    assert events[-2]["type"] == "error" and "429" in events[-2]["message"]
    assert events[-1]["status"] == "error"


def test_normalize_history_drops_leading_non_user_and_bad_calls():
    out = normalize_history(
        [
            {"role": "assistant", "content": "orphan"},
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "", "tool_calls": [{"id": "a", "name": "t", "arguments": "nope"}, {"name": "missing-id"}]},
            {"role": "tool", "content": "no id"},
        ]
    )
    assert out[0] == {"role": "user", "content": "hi"}
    assert out[1]["tool_calls"] == [{"id": "a", "name": "t", "arguments": {}, "extra": {}}]
    assert len(out) == 2


def _call(cid, name="t"):
    return {"id": cid, "name": name, "arguments": {}}


def _result(cid, content="r"):
    return {"role": "tool", "tool_call_id": cid, "name": "t", "content": content}


def test_normalize_history_closes_interrupted_calls_and_orders_results():
    out = normalize_history(
        [
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": "", "tool_calls": [_call("a"), _call("b"), _call("c")]},
            _result("c", "third"),
            _result("a", "first"),
            _result("zz", "orphan"),
            {"role": "user", "content": "next"},
        ]
    )
    assert [m["role"] for m in out] == ["user", "assistant", "tool", "tool", "tool", "user"]
    assert [m["tool_call_id"] for m in out[2:5]] == ["a", "b", "c"]
    assert out[3]["is_error"] and chat_mod.INTERRUPTED_RESULT in out[3]["content"]
    assert out[2]["content"] == "first" and out[4]["content"] == "third"


def test_normalize_history_keeps_trailing_pending_call_and_merges_user_turns():
    out = normalize_history(
        [
            {"role": "user", "content": "one"},
            {"role": "user", "content": "two"},
            {"role": "assistant", "content": "", "tool_calls": [_call("w"), _call("r")]},
            _result("r", "waiting"),
        ]
    )
    assert out[0] == {"role": "user", "content": "one\n\ntwo"}
    assert [m.get("tool_call_id") for m in out[2:]] == ["r"]


@pytest.mark.asyncio
async def test_chat_after_expired_confirmation_continues_with_closed_call():
    base = [{"role": "user", "content": "delete backend 3"}]
    session, _ = _session(turns=[[_tc("c1", "delete_backend", {"backend_id": 3})]])
    events = await _run(session, base)
    history = [*_history_from(events, base), {"role": "user", "content": "never mind, list them"}]
    session2, _ = _session(turns=[[{"type": "text", "delta": "Here."}]])
    out = await _run(session2, history)
    assert out[-1] == {"type": "done", "status": "complete"}
    sent = session2.adapter.seen[0]["messages"]
    assert [m["role"] for m in sent[1:]] == ["user", "assistant", "tool", "user"]
    assert sent[3]["tool_call_id"] == "c1" and sent[3]["is_error"]


@pytest.mark.asyncio
async def test_chat_confirmed_result_is_sent_in_call_order():
    base = [{"role": "user", "content": "x"}]
    session, _ = _session(turns=[[_tc("c1", "delete_backend", {"backend_id": 1}), _tc("c2", "list_backends")]])
    events = await _run(session, base)
    pending = next(e for e in events if e["type"] == "confirm_required")
    session2, _ = _session(turns=[[{"type": "text", "delta": "done"}]])
    await _run(session2, _history_from(events, base), {"token": pending["token"], "approved": True})
    sent = session2.adapter.seen[0]["messages"]
    assert [m.get("tool_call_id") for m in sent if m["role"] == "tool"] == ["c1", "c2"]


def test_anthropic_merges_user_text_into_tool_result_turn():
    _, msgs = AnthropicAdapter._split(
        [
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": "", "tool_calls": [_call("a")]},
            _result("a"),
            {"role": "user", "content": "continue"},
        ]
    )
    assert [m["role"] for m in msgs] == ["user", "assistant", "user"]
    assert [b["type"] for b in msgs[2]["content"]] == ["tool_result", "text"]


def test_gemini_merges_user_text_into_function_response_turn():
    _, contents = GeminiAdapter._contents(
        [
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": "", "tool_calls": [_call("a")]},
            _result("a"),
            {"role": "user", "content": "continue"},
        ]
    )
    assert [c["role"] for c in contents] == ["user", "model", "user"]
    assert "functionResponse" in contents[2]["parts"][0] and contents[2]["parts"][1] == {"text": "continue"}


def test_gemini_sanitize_schema_resolves_nested_defs():
    schema = {
        "type": "object",
        "properties": {
            "body": {
                "$defs": {"Item": {"type": "object", "properties": {"name": {"type": "string"}}}},
                "type": "object",
                "properties": {"item": {"$ref": "#/$defs/Item"}},
            }
        },
    }
    out = sanitize_schema(schema)
    assert out["properties"]["body"]["properties"]["item"]["properties"]["name"] == {"type": "string"}


@pytest.mark.asyncio
async def test_gemini_tool_call_ids_are_unique_across_rounds(monkeypatch):
    body = _sse({"candidates": [{"content": {"parts": [{"functionCall": {"name": "t", "args": {}}}]}, "finishReason": "STOP"}]})
    _mock(monkeypatch, gemini_mod, lambda r: httpx.Response(200, content=body))
    adapter = GeminiAdapter("k")
    ids = []
    for _ in range(2):
        events = await _collect(adapter.stream_chat([{"role": "user", "content": "x"}], [], "gemini-2.5-flash"))
        ids += [e["id"] for e in events if e["type"] == "tool_call"]
    assert len(ids) == 2 and len(set(ids)) == 2


@pytest.mark.asyncio
async def test_azure_deployment_lists_models_at_resource_level(monkeypatch):
    reqs = _mock(monkeypatch, openai_mod, lambda r: httpx.Response(200, json={"data": [{"id": "gpt-4o"}]}))
    adapter = OpenAIAdapter("azure-key", base_url="https://res.openai.azure.com/openai/deployments/gpt")
    assert await adapter.list_models() == ["gpt-4o"]
    assert reqs[0].url.path == "/openai/models"
    assert reqs[0].url.params["api-version"] == openai_mod.AZURE_API_VERSION


# ---------------------------------------------------------------------------
# Long chats
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_chat_survives_many_approvals_in_one_request():
    """The request that started a long chain of approvals must not fall out of the history."""
    history = [{"role": "user", "content": "create 60 backends"}]
    confirmation = None
    for i in range(60):
        session, _ = _session(turns=[[_tc(f"c{i}", "delete_backend", {"backend_id": i})]])
        events = await _run(session, history, confirmation)
        assert [e for e in events if e["type"] == "error"] == [], f"approval {i}"
        history = _history_from(events, history)
        confirmation = {"token": next(e for e in events if e["type"] == "confirm_required")["token"], "approved": True}
    assert len(history) > chat_mod.MAX_HISTORY_MESSAGES
    assert session.adapter.seen[0]["messages"][1] == {"role": "user", "content": "create 60 backends"}


def _turn(n, steps=1, content="r"):
    out = [{"role": "user", "content": f"question {n}"}]
    for s in range(steps):
        out += [{"role": "assistant", "content": "", "tool_calls": [_call(f"{n}-{s}")]}, _result(f"{n}-{s}", content)]
    return [*out, {"role": "assistant", "content": f"answer {n}"}]


def test_normalize_history_drops_whole_old_turns_only():
    history = [m for n in range(40) for m in _turn(n)]
    out = normalize_history(history)
    assert len(out) == chat_mod.MAX_HISTORY_MESSAGES
    assert out[0]["content"] == "question 20" and out[-1]["content"] == "answer 39"


def test_normalize_history_keeps_the_turn_that_continue_refers_to():
    history = [*_turn(0), *_turn(1, steps=60), {"role": "user", "content": "continue"}]
    out = normalize_history(history)
    assert out[0]["content"] == "question 1" and out[-1]["content"] == "continue"
    # A message that got no answer belongs to the same turn as the next one.
    out = normalize_history([*history, {"role": "user", "content": "please"}])
    assert out[0]["content"] == "question 1" and out[-1]["content"] == "continue\n\nplease"


def test_normalize_history_shortens_old_results_but_keeps_the_newest():
    out = normalize_history([*_turn(0, steps=30, content="x" * 16_000), {"role": "user", "content": "next"}])
    results = [m["content"] for m in out if m["role"] == "tool"]
    assert len(results) == 30
    assert results[-1] == "x" * 16_000 and results[0].endswith("[older result shortened]")
    assert sum(len(r) for r in results) < chat_mod.HISTORY_RESULT_CHARS + 30 * 400


def test_chat_request_accepts_a_long_history():
    from app.schemas.ai import ChatRequest

    assert len(ChatRequest(messages=[{"role": "user", "content": "x"}] * 500).messages) == 500


def test_interrupted_result_does_not_claim_that_nothing_ran():
    assert "Not executed" not in chat_mod.INTERRUPTED_RESULT
    assert "check the current state" in chat_mod.INTERRUPTED_RESULT


@pytest.mark.asyncio
async def test_tool_calls_ask_for_a_result_that_fits_the_chat(monkeypatch):
    sent = {}

    async def rpc(self, method, params=None):
        sent.update(params)
        return {"content": [{"type": "text", "text": "ok"}]}

    monkeypatch.setattr(corex_mcp.CorexMcpClient, "_rpc", rpc)
    await corex_mcp.CorexMcpClient("alice", "admin").call_tool("list_backends", {})
    assert sent["_meta"] == {"corex/maxChars": chat_mod.settings.AI_CHAT_TOOL_RESULT_MAX_CHARS}


# ---------------------------------------------------------------------------
# Request size
# ---------------------------------------------------------------------------

LIMIT_ERROR = "Messages, tools and response format exceed the 100,000 character limit."


def _chars(messages):
    return len(json.dumps(messages, ensure_ascii=False, separators=(",", ":")))


def _assert_calls_have_results(messages):
    """Each tool call is followed by exactly its results, in order."""
    i = 0
    while i < len(messages):
        assert messages[i]["role"] != "tool", "a result without its call"
        ids = [tc["id"] for tc in messages[i].get("tool_calls") or []]
        i += 1
        assert [m.get("tool_call_id") for m in messages[i : i + len(ids)]] == ids
        i += len(ids)


def _limited_openai(monkeypatch, session, turns, limit=100_000, error=LIMIT_ERROR):
    """The real OpenAI adapter against a server that refuses long requests, as the provider does."""
    turns = list(turns)

    def handler(request):
        if len(request.content.decode()) > limit:
            return httpx.Response(400, json={"error": {"message": error}})
        return httpx.Response(200, content=_sse(turns.pop(0), "[DONE]"), headers={"content-type": "text/event-stream"})

    session.adapter = OpenAIAdapter("sk")
    return _mock(monkeypatch, openai_mod, handler)


def _says(text):
    return {"choices": [{"delta": {"content": text}, "finish_reason": "stop"}]}


def _calls_tool(call_id, name):
    call = {"index": 0, "id": call_id, "function": {"name": name, "arguments": "{}"}}
    return {"choices": [{"delta": {"tool_calls": [call]}, "finish_reason": "tool_calls"}]}


def test_fit_messages_leaves_a_short_conversation_alone():
    history = normalize_history([*_turn(0), {"role": "user", "content": "next"}])
    assert chat_mod.fit_messages(history, 10_000) == history


def test_fit_messages_shortens_the_oldest_results_first():
    history = normalize_history([*_turn(0, steps=6, content='{"a":"b"}' * 1_000), {"role": "user", "content": "next"}])
    before = json.dumps(history)
    out = chat_mod.fit_messages(history, 40_000)
    results = [m["content"] for m in out if m["role"] == "tool"]
    whole = '{"a":"b"}' * 1_000
    assert _chars(out) <= 40_000
    assert results[-1] == results[-2] == whole
    assert len(results[0]) < 400 and results[0].endswith(chat_mod._CUT_NOTE)
    # Between the two, one result is cut only as far as needed.
    assert any(400 < len(r) < len(whole) for r in results)
    assert len(out) == len(history)
    _assert_calls_have_results(out)
    assert json.dumps(history) == before  # the caller's messages stay whole


def test_fit_messages_drops_whole_old_turns_last():
    history = normalize_history(
        [
            {"role": "user", "content": "old"},
            {"role": "assistant", "content": "a" * 30_000},
            *_turn(1, steps=2, content="x" * 5_000),
            {"role": "user", "content": "latest question"},
        ]
    )
    out = chat_mod.fit_messages(history, 20_000)
    assert out[0]["content"] == "question 1" and out[-1]["content"] == "latest question"
    # The room of the dropped turn goes to the results that stay.
    assert [m["content"] for m in out if m["role"] == "tool"] == ["x" * 5_000] * 2
    _assert_calls_have_results(out)
    assert chat_mod.fit_messages(history, 10) == [{"role": "user", "content": "latest question"}]


@pytest.mark.asyncio
async def test_chat_stays_below_the_limit_between_rounds(monkeypatch):
    session, mcp = _session(turns=[[_tc(f"c{i}", "list_backends"), _tc(f"d{i}", "list_backends")] for i in range(6)])

    async def big(name, arguments):
        mcp.calls.append((name, arguments))
        return "x" * 16_000, False

    mcp.call_tool = big
    cred = session.credential
    learned = {(cred.provider, cred.base_url, cred.model): (60_000, time.monotonic() + 60)}
    monkeypatch.setattr(chat_mod, "_learned_chars", learned)
    events = await _run(session, [{"role": "user", "content": "review everything"}])
    assert events[-1] == {"type": "done", "status": "complete"}
    assert len(session.adapter.seen) == 7 and len(mcp.calls) == 12
    for request in session.adapter.seen:
        assert _chars(request["messages"]) + _chars(request["tools"]) <= 60_000
        assert request["messages"][1]["content"] == "review everything"
        _assert_calls_have_results(request["messages"][1:])
    assert "x" * 16_000 in session.adapter.seen[-1]["messages"][-1]["content"]
    # The browser gets every result whole.
    stored = [e["message"] for e in events if e["type"] == "message" and e["message"]["role"] == "tool"]
    assert len(stored) == 12 and all("x" * 16_000 in m["content"] for m in stored)


@pytest.mark.asyncio
async def test_chat_continues_after_the_provider_refused_the_size(monkeypatch):
    """The conversation that was stuck: "continue" sent the same long history again."""
    history = [*_turn(0, steps=12, content='{"value":"10.0.0.0/8"},' * 700), {"role": "user", "content": "continue"}]
    session, _ = _session()
    requests = _limited_openai(monkeypatch, session, [_says("Here is the review."), _says("More.")])
    events = await _run(session, history)
    assert not [e for e in events if e["type"] == "error"]
    assert events[-1] == {"type": "done", "status": "complete"}
    sizes = [len(r.content.decode()) for r in requests]
    assert len(sizes) == 2 and sizes[0] > 100_000 >= sizes[1] > 80_000
    # The next message starts below the limit.
    events = await _run(session, _history_from(events, history) + [{"role": "user", "content": "go on"}])
    assert events[-1] == {"type": "done", "status": "complete"} and len(requests) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize(("seconds", "refusals"), [(3600, 1), (0, 2)])
async def test_chat_tries_the_usual_size_again_later(monkeypatch, seconds, refusals):
    """Without a limit in the error, half the size is a guess. It must not stay until a restart."""
    monkeypatch.setattr(chat_mod, "LEARNED_SECONDS", seconds)
    history = [*_turn(0, steps=12, content="x" * 15_000), {"role": "user", "content": "continue"}]
    session, _ = _session()
    requests = _limited_openai(
        monkeypatch, session, [_says("One."), _says("Two.")], error="This model's maximum context length is 8192 tokens."
    )
    for _ in range(2):
        events = await _run(session, history)
        assert events[-1] == {"type": "done", "status": "complete"}
    sizes = [len(r.content.decode()) for r in requests]
    assert sum(size > 100_000 for size in sizes) == refusals and len(sizes) == 2 + refusals


@pytest.mark.asyncio
async def test_chat_runs_no_tool_twice_when_it_sends_less(monkeypatch):
    session, mcp = _session()

    async def big(name, arguments):
        mcp.calls.append((name, arguments))
        return "x" * 16_000, False

    mcp.call_tool = big
    requests = _limited_openai(
        monkeypatch, session, [*(_calls_tool(f"c{i}", "list_backends") for i in range(4)), _says("Done.")], limit=40_000,
        error="This model's maximum context length is 8192 tokens.",
    )
    events = await _run(session, [{"role": "user", "content": "x"}])
    assert events[-1] == {"type": "done", "status": "complete"}
    assert len(mcp.calls) == 4
    assert len(requests) == 6  # five answers and one refusal


@pytest.mark.asyncio
async def test_chat_gives_up_when_shorter_does_not_help(monkeypatch):
    session, _ = _session()
    requests = _limited_openai(monkeypatch, session, [], limit=0)
    events = await _run(session, [*_turn(0, steps=20, content="x" * 16_000), {"role": "user", "content": "continue"}])
    error = next(e["message"] for e in events if e["type"] == "error")
    assert "too long" in error and "new chat" in error and "HTTP 400" not in error
    assert events[-1] == {"type": "done", "status": "error"}
    assert len(requests) == 1 + chat_mod.MAX_SIZE_RETRIES
    assert chat_mod._learned_chars == {}


@pytest.mark.asyncio
async def test_chat_does_not_repeat_a_request_that_cannot_get_shorter(monkeypatch):
    base = [{"role": "user", "content": "delete backend 3"}]
    session, _ = _session(turns=[[_tc("c1", "delete_backend", {"backend_id": 3})]])
    events = await _run(session, base)
    pending = next(e for e in events if e["type"] == "confirm_required")
    session2, mcp = _session()
    requests = _limited_openai(monkeypatch, session2, [], limit=0)
    out = await _run(session2, _history_from(events, base), {"token": pending["token"], "approved": True})
    assert mcp.calls == [("delete_backend", {"backend_id": 3})] and len(requests) == 1
    error = next(e["message"] for e in out if e["type"] == "error")
    assert error.startswith("The approved action ran") and "too long" in error


@pytest.mark.asyncio
async def test_chat_does_not_retry_other_refusals(monkeypatch):
    session, _ = _session()
    requests = _limited_openai(monkeypatch, session, [], limit=0, error="Unsupported parameter: 'max_tokens'")
    events = await _run(session, [*_turn(0, content="x" * 16_000), {"role": "user", "content": "x"}])
    assert len(requests) == 1
    assert "Unsupported parameter" in next(e["message"] for e in events if e["type"] == "error")


@pytest.mark.asyncio
async def test_chat_does_not_retry_once_text_was_shown():
    class Breaks:
        requests = 0

        async def stream_chat(self, *a, **k):
            self.requests += 1
            yield {"type": "text", "delta": "Here is"}
            raise ProviderError(f"Provider returned HTTP 400: {LIMIT_ERROR}", 400)

    session, _ = _session()
    session.adapter = Breaks()
    events = await _run(session, [*_turn(0, steps=9, content="x" * 16_000), {"role": "user", "content": "x"}])
    assert session.adapter.requests == 1
    assert [e["type"] for e in events] == ["text", "error", "done"]


@pytest.mark.parametrize(
    ("status", "text", "too_large", "char_limit"),
    [
        (400, LIMIT_ERROR, True, 100_000),
        (400, "Request has 250000 characters, more than the character limit of 120,000", True, 120_000),
        (400, "This model's maximum context length is 128000 tokens. However, your messages resulted in 130000 tokens.", True, None),
        (400, "prompt is too long: 210000 tokens > 200000 maximum", True, None),
        (400, "The input token count (1200000) exceeds the maximum number of tokens allowed (1048576).", True, None),
        (400, "Input tokens exceed the configured limit of 272000 tokens.", True, None),
        (400, "This model's maximum prompt length is 131072 but the request contains 200000 tokens.", True, None),
        (413, "Request Entity Too Large", True, None),
        (400, "max_tokens is too large: 5000. This model supports at most 4096 completion tokens.", False, None),
        (400, "Invalid 'messages[1].tool_calls[0].id': string too long. Expected a string with maximum length 40.", False, None),
        (429, "Rate limit reached: too many tokens per minute, context length 8192", False, None),
        (401, "Invalid API key", False, None),
    ],
)
def test_provider_error_recognizes_a_size_limit(status, text, too_large, char_limit):
    exc = ProviderError(f"Provider returned HTTP {status}: {text}", status)
    assert exc.too_large is too_large
    assert exc.char_limit == char_limit
