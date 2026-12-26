"""Minimal JSON-RPC client for the built-in coreX MCP server.

Every call carries a short-lived JWT minted for the chatting user in
``X-Corex-Delegated-Token`` so mcp-server forwards it to the API as that
user (role/team checks and audit attribution apply). The MCP server URL is
deployment config (compose service name or the Helm sidecar on loopback), so
the gateway's upstream SSRF filter is intentionally not applied here.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import logging
import time
from datetime import timedelta
from typing import Any

import httpx

from ...core.config import get_settings
from ...core.security import create_access_token

settings = get_settings()
logger = logging.getLogger(__name__)

DELEGATED_TOKEN_HEADER = "X-Corex-Delegated-Token"
_CATALOG_TTL_SECONDS = 300.0
_PROMPT_TTL_SECONDS = 3600.0

_ids = itertools.count(1)
_catalog_cache: tuple[float, list[dict[str, Any]]] | None = None
_prompt_cache: dict[str, tuple[float, str]] = {}


class McpError(Exception):
    pass


def mcp_url() -> str:
    return f"http://{settings.MCP_SERVER_INTERNAL_HOST}:{settings.MCP_SERVER_INTERNAL_PORT}/mcp"


def http_client() -> httpx.AsyncClient:
    """Return a new client for mcp-server calls (tests monkeypatch this)."""
    return httpx.AsyncClient(
        timeout=httpx.Timeout(90.0, connect=5.0),
        follow_redirects=False,
        # Below uvicorn's 5 s keep-alive, so we never reuse a connection the
        # server is about to close.
        limits=httpx.Limits(keepalive_expiry=3.0),
    )


_client: httpx.AsyncClient | None = None
_client_loop: asyncio.AbstractEventLoop | None = None


def _shared_client() -> httpx.AsyncClient:
    """Return this event loop's client.

    It is shared by all chat users, so credentials go in per-request headers
    and never on the client.
    """
    global _client, _client_loop
    loop = asyncio.get_running_loop()
    if _client is None or _client.is_closed or _client_loop is not loop:
        _client = http_client()
        _client_loop = loop
    return _client


async def close_client() -> None:
    global _client, _client_loop
    client, _client, _client_loop = _client, None, None
    if client is not None:
        await client.aclose()


def mint_delegated_token(username: str, role: str, pwd_exp: bool = False) -> str:
    """Delegation token from the CoreX agent issuer (``sub`` = user,
    ``act`` = the chat agent); the legacy HS256 session-shaped token is used
    until agent governance has an issuer key."""
    ttl = int(settings.AI_CHAT_DELEGATED_TOKEN_MINUTES) * 60
    try:
        from ...core.database import SessionLocal
        from ..agent_tokens import mint_chat_token

        db = SessionLocal()
        try:
            token = mint_chat_token(db, username, role, pwd_exp, ttl)
        finally:
            db.close()
        if token:
            return token
    except Exception:
        logger.warning("agent issuer unavailable; using legacy chat token", exc_info=True)
    return create_access_token(
        {"sub": username, "role": role, "pwd_exp": pwd_exp, "chat": True},
        expires_delta=timedelta(minutes=settings.AI_CHAT_DELEGATED_TOKEN_MINUTES),
    )


class CorexMcpClient:
    def __init__(self, username: str, role: str, pwd_exp: bool = False):
        self.username = username
        self.role = role
        self.pwd_exp = pwd_exp

    def _headers(self) -> dict[str, str]:
        token = (settings.COREX_MCP_TOKEN or "").strip()
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            DELEGATED_TOKEN_HEADER: mint_delegated_token(self.username, self.role, self.pwd_exp),
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    async def _rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        body = {"jsonrpc": "2.0", "id": next(_ids), "method": method, "params": params or {}}
        try:
            resp = await _shared_client().post(mcp_url(), json=body, headers=self._headers())
        except httpx.HTTPError as exc:
            raise McpError(f"coreX MCP server unreachable: {type(exc).__name__}") from exc
        if resp.status_code == 401:
            raise McpError("coreX MCP server rejected the api credentials (check COREX_MCP_TOKEN)")
        if resp.status_code != 200:
            raise McpError(f"coreX MCP server returned HTTP {resp.status_code}")
        text = resp.text
        if "text/event-stream" in resp.headers.get("content-type", ""):
            lines = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:")]
            text = lines[-1] if lines else ""
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise McpError("coreX MCP server returned invalid JSON") from exc
        if "error" in data:
            raise McpError((data.get("error") or {}).get("message") or "MCP error")
        return data.get("result") or {}

    async def list_tools(self) -> list[dict[str, Any]]:
        global _catalog_cache
        now = time.monotonic()
        if _catalog_cache and now - _catalog_cache[0] < _CATALOG_TTL_SECONDS:
            return _catalog_cache[1]
        result = await self._rpc("tools/list")
        tools = [t for t in result.get("tools") or [] if isinstance(t, dict) and t.get("name")]
        _catalog_cache = (now, tools)
        return tools

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        params = {
            "name": name,
            "arguments": arguments or {},
            "_meta": {"corex/maxChars": settings.AI_CHAT_TOOL_RESULT_MAX_CHARS},
        }
        try:
            result = await self._rpc("tools/call", params)
        except McpError as exc:
            return str(exc), True
        parts = [c.get("text", "") for c in result.get("content") or [] if c.get("type") == "text"]
        return "\n".join(parts), bool(result.get("isError"))

    async def get_prompt(self, name: str) -> str:
        cached = _prompt_cache.get(name)
        now = time.monotonic()
        if cached and now - cached[0] < _PROMPT_TTL_SECONDS:
            return cached[1]
        try:
            result = await self._rpc("prompts/get", {"name": name})
        except McpError:
            return ""
        chunks = []
        for msg in result.get("messages") or []:
            content = msg.get("content")
            if isinstance(content, dict) and content.get("type") == "text":
                chunks.append(content.get("text") or "")
            elif isinstance(content, list):
                chunks.extend(c.get("text", "") for c in content if isinstance(c, dict))
        text = "\n\n".join(c for c in chunks if c)
        _prompt_cache[name] = (now, text)
        return text


def clear_caches() -> None:
    global _catalog_cache
    _catalog_cache = None
    _prompt_cache.clear()
