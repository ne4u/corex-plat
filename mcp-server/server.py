"""coreX Manager MCP Server — Streamable HTTP JSON-RPC endpoint.

Implements MCP spec 2025-11-25:
- POST /mcp: JSON-RPC request/notification/response (Streamable HTTP)
- GET /mcp: 405 (no unsolicited server messages in v1)
- GET /healthz: liveness check
- GET /.well-known/oauth-protected-resource: RFC 9728 metadata

Tools are auto-generated from the backend OpenAPI surface (scoped/allowlisted)
and executed by proxying to the api service over internal HTTPS.
The skill guidance is served as the `corex-manager-guide` MCP prompt.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

try:
    from . import prompts, resources, tools
except ImportError:
    import prompts
    import resources
    import tools

logger = logging.getLogger(__name__)

PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = frozenset({PROTOCOL_VERSION, "2025-06-18", "2024-11-05"})
SERVER_NAME = "corex-manager"
SERVER_VERSION = "1.0.0"

_MAX_BODY_BYTES = int(os.environ.get("MCP_MAX_BODY_BYTES", str(1 * 1024 * 1024)))
_TOOLS_CACHE_TTL = float(os.environ.get("MCP_TOOLS_CACHE_TTL", "300"))
_PUBLIC_BASE_URL = os.environ.get("MCP_PUBLIC_BASE_URL", "").rstrip("/")

# ---------------------------------------------------------------------------
# Auth / host config (re-read from env so reloads and tests stay correct)
# ---------------------------------------------------------------------------


def _allow_anonymous() -> bool:
    return os.environ.get("COREX_MCP_ALLOW_ANONYMOUS", "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def _mcp_token() -> str:
    return os.environ.get("COREX_MCP_TOKEN", "").strip()


def _allowed_hosts() -> set[str]:
    raw = os.environ.get(
        "MCP_ALLOWED_HOSTS",
        "127.0.0.1,localhost,mcp-server",
    )
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _validate_startup_config() -> None:
    token = _mcp_token()
    if not token and not _allow_anonymous():
        raise RuntimeError(
            "COREX_MCP_TOKEN is required (set COREX_MCP_ALLOW_ANONYMOUS=true to opt in to open access)"
        )
    if not os.environ.get("MCP_SERVICE_TOKEN", "").strip() and not _allow_anonymous():
        raise RuntimeError(
            "MCP_SERVICE_TOKEN is required for backend calls "
            "(set COREX_MCP_ALLOW_ANONYMOUS=true only for local tests that stub the backend)"
        )
    tools.validate_backend_url()


# ---------------------------------------------------------------------------
# Tool cache
# ---------------------------------------------------------------------------

_tools_cache: list[dict] | None = None
_tools_cache_at: float = 0.0
_tools_lock = asyncio.Lock()
# Delegated (per-user JWT) requests see the full read+write catalog; the API
# enforces the delegated user's role on every call.
_delegated_tools_cache: list[dict] | None = None
_delegated_tools_cache_at: float = 0.0

DELEGATED_TOKEN_HEADER = "x-corex-delegated-token"
_MAX_DELEGATED_TOKEN_LEN = 8192


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _tools_cache, _tools_cache_at
    logger.info("coreX Manager MCP Server starting")
    _validate_startup_config()
    try:
        await tools.ensure_backend_ready()
    except Exception as e:
        logger.warning("Backend readiness check deferred: %s", e)
    try:
        async with _tools_lock:
            _tools_cache = await tools.discover_tools()
            _tools_cache_at = time.monotonic()
        logger.info("Discovered %d tools", len(_tools_cache or []))
    except Exception as e:
        logger.warning("Tool discovery at startup failed (will retry on first call): %s", e)
    yield
    logger.info("coreX Manager MCP Server shutting down")
    await tools.close_client()


app = FastAPI(
    title="coreX Manager MCP Server",
    description="MCP server exposing the coreX Manager control plane.",
    version=SERVER_VERSION,
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# Auth / Origin helpers
# ---------------------------------------------------------------------------

def _consteq(a: str, b: str) -> bool:
    """Constant-time string compare that tolerates length mismatch."""
    if len(a) != len(b):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _check_auth(request: Request) -> bool:
    """Validate bearer token unless anonymous mode is explicitly enabled."""
    expected = _mcp_token()
    if not expected:
        return _allow_anonymous()
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return False
    provided = auth.split(" ", 1)[1].strip()
    return _consteq(provided, expected)


def _host_allowed(request: Request) -> bool:
    allowed = _allowed_hosts()
    if not allowed:
        return True
    host = request.headers.get("host", "").split(":")[0].strip().lower()
    if host and host not in allowed:
        return False
    origin = request.headers.get("origin")
    if origin:
        try:
            origin_host = urlparse(origin).hostname
        except Exception:
            return False
        if origin_host and origin_host.lower() not in allowed:
            return False
    return True


def _unauthorized() -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content={"jsonrpc": "2.0", "error": {"code": -32001, "message": "Unauthorized"}},
        headers={"WWW-Authenticate": 'Bearer realm="mcp", charset="UTF-8"'},
    )


# ---------------------------------------------------------------------------
# JSON-RPC helpers
# ---------------------------------------------------------------------------

def _error_response(msg_id: Any, code: int, message: str, data: Any = None) -> dict:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": err}


def _result_response(msg_id: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _is_request(msg: dict) -> bool:
    return "method" in msg


def _is_notification(msg: dict) -> bool:
    return "method" in msg and "id" not in msg


# JSON-RPC error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


async def _get_tools() -> list[dict]:
    global _tools_cache, _tools_cache_at, _delegated_tools_cache, _delegated_tools_cache_at
    now = time.monotonic()
    if tools.delegated_token():
        if _delegated_tools_cache is not None and (now - _delegated_tools_cache_at) < _TOOLS_CACHE_TTL:
            return _delegated_tools_cache
        async with _tools_lock:
            now = time.monotonic()
            if _delegated_tools_cache is not None and (now - _delegated_tools_cache_at) < _TOOLS_CACHE_TTL:
                return _delegated_tools_cache
            _delegated_tools_cache = await tools.discover_tools(scope="write")
            _delegated_tools_cache_at = time.monotonic()
            return _delegated_tools_cache
    if _tools_cache is not None and (now - _tools_cache_at) < _TOOLS_CACHE_TTL:
        return _tools_cache
    async with _tools_lock:
        now = time.monotonic()
        if _tools_cache is not None and (now - _tools_cache_at) < _TOOLS_CACHE_TTL:
            return _tools_cache
        _tools_cache = await tools.discover_tools()
        _tools_cache_at = time.monotonic()
        return _tools_cache


async def _find_tool(name: str) -> dict | None:
    return next((t for t in await _get_tools() if t["name"] == name), None)


# ---------------------------------------------------------------------------
# Method handlers
# ---------------------------------------------------------------------------

def _handle_initialize(params: dict, msg_id: Any, request: Request) -> dict:
    client_version = (params or {}).get("protocolVersion")
    header_version = request.headers.get("mcp-protocol-version")
    # Negotiate like the gateway: accept a supported client version, otherwise
    # offer PROTOCOL_VERSION so multi-version clients can continue.
    if client_version and client_version in SUPPORTED_PROTOCOL_VERSIONS:
        chosen = client_version
    elif header_version and header_version in SUPPORTED_PROTOCOL_VERSIONS and not client_version:
        chosen = header_version
    else:
        chosen = PROTOCOL_VERSION

    result = {
        "protocolVersion": chosen,
        "capabilities": {
            "tools": {"listChanged": False},
            "resources": {"listChanged": False, "subscribe": False},
            "prompts": {"listChanged": False},
        },
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION,
        },
    }
    return _result_response(msg_id, result)


async def _handle_tools_list(params: dict, msg_id: Any) -> dict:
    tool_list = []
    for t in await _get_tools():
        entry = {
            "name": t["name"],
            "description": t["description"],
            "inputSchema": t["inputSchema"],
        }
        if t.get("annotations"):
            entry["annotations"] = t["annotations"]
        tool_list.append(entry)
    return _result_response(msg_id, {"tools": tool_list})


def _requested_max_chars(params: dict) -> int | None:
    """How long a result the caller can take, from ``_meta``. The chat sends it."""
    meta = params.get("_meta")
    wanted = meta.get("corex/maxChars") if isinstance(meta, dict) else None
    return wanted if isinstance(wanted, int) and not isinstance(wanted, bool) and wanted > 0 else None


async def _handle_tools_call(params: dict, msg_id: Any) -> dict:
    name = params.get("name", "")
    args = params.get("arguments", {}) or {}
    tool = await _find_tool(name)
    if not tool:
        return _error_response(msg_id, METHOD_NOT_FOUND, f"Unknown tool: {name}")
    try:
        text, is_error = await tools.call_tool(tool, args, max_chars=_requested_max_chars(params))
    except ValueError as e:
        return _error_response(msg_id, INVALID_PARAMS, str(e))
    except Exception:
        logger.exception("Tool execution failed: %s", name)
        return _error_response(msg_id, INTERNAL_ERROR, "Tool execution failed")
    return _result_response(msg_id, {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    })


def _handle_resources_list(params: dict, msg_id: Any) -> dict:
    return _result_response(msg_id, {"resources": resources.list_resources()})


async def _handle_resources_read(params: dict, msg_id: Any) -> dict:
    uri = params.get("uri", "")
    result = await resources.read_resource(uri)
    if result is None:
        return _error_response(msg_id, METHOD_NOT_FOUND, f"Unknown resource: {uri}")
    return _result_response(msg_id, result)


def _handle_resources_templates(params: dict, msg_id: Any) -> dict:
    return _result_response(msg_id, {"resourceTemplates": []})


def _handle_prompts_list(params: dict, msg_id: Any) -> dict:
    return _result_response(msg_id, {"prompts": prompts.list_prompts()})


def _handle_prompts_get(params: dict, msg_id: Any) -> dict:
    name = params.get("name", "")
    args = params.get("arguments", {}) or {}
    result = prompts.get_prompt(name, args)
    if result is None:
        return _error_response(msg_id, METHOD_NOT_FOUND, f"Unknown prompt: {name}")
    return _result_response(msg_id, result)


# ---------------------------------------------------------------------------
# Main POST /mcp handler
# ---------------------------------------------------------------------------

async def _handle_message(msg: dict, request: Request) -> dict | None:
    """Handle a single JSON-RPC message. Returns a response dict or None."""
    if not isinstance(msg, dict):
        return _error_response(None, INVALID_REQUEST, "Message must be an object")

    msg_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params", {}) or {}

    if _is_notification(msg):
        if method == "notifications/initialized":
            pass
        return None

    if not _is_request(msg):
        return _error_response(msg_id, INVALID_REQUEST, "Not a valid request")

    if method == "initialize":
        return _handle_initialize(params, msg_id, request)
    if method == "ping":
        return _result_response(msg_id, {})
    if method == "tools/list":
        return await _handle_tools_list(params, msg_id)
    if method == "tools/call":
        return await _handle_tools_call(params, msg_id)
    if method == "resources/list":
        return _handle_resources_list(params, msg_id)
    if method == "resources/read":
        return await _handle_resources_read(params, msg_id)
    if method == "resources/templates/list":
        return _handle_resources_templates(params, msg_id)
    if method == "prompts/list":
        return _handle_prompts_list(params, msg_id)
    if method == "prompts/get":
        return _handle_prompts_get(params, msg_id)

    return _error_response(msg_id, METHOD_NOT_FOUND, f"Unknown method: {method}")


@app.api_route("/mcp", methods=["POST"])
async def mcp_post(request: Request):
    if not _host_allowed(request):
        return JSONResponse(
            status_code=403,
            content={"jsonrpc": "2.0", "error": {"code": -32001, "message": "Forbidden host"}},
        )

    if not _check_auth(request):
        return _unauthorized()

    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > _MAX_BODY_BYTES:
                return JSONResponse(
                    status_code=413,
                    content=_error_response(None, INVALID_REQUEST, "Request body too large"),
                )
        except ValueError:
            return JSONResponse(
                status_code=400,
                content=_error_response(None, INVALID_REQUEST, "Invalid Content-Length"),
            )

    # Stream with a hard cap so missing/lying Content-Length cannot unbounded-buffer.
    chunks: list[bytes] = []
    total = 0
    try:
        async for chunk in request.stream():
            total += len(chunk)
            if total > _MAX_BODY_BYTES:
                return JSONResponse(
                    status_code=413,
                    content=_error_response(None, INVALID_REQUEST, "Request body too large"),
                )
            chunks.append(chunk)
    except Exception:
        logger.exception("Failed reading MCP request body")
        return JSONResponse(
            status_code=400,
            content=_error_response(None, PARSE_ERROR, "Invalid request body"),
        )
    body_bytes = b"".join(chunks)

    try:
        body = json.loads(body_bytes)
    except Exception:
        return JSONResponse(
            status_code=200,
            content=_error_response(None, PARSE_ERROR, "Invalid JSON"),
        )

    # MCP Streamable HTTP (2025-06-18+) drops JSON-RPC batches.
    if isinstance(body, list):
        return JSONResponse(
            status_code=400,
            content=_error_response(None, INVALID_REQUEST, "JSON-RPC batches are not supported"),
        )

    delegated = request.headers.get(DELEGATED_TOKEN_HEADER, "").strip()
    if len(delegated) > _MAX_DELEGATED_TOKEN_LEN:
        return JSONResponse(
            status_code=400,
            content=_error_response(None, INVALID_REQUEST, "Delegated token too large"),
        )
    ctx_token = tools.set_delegated_token(delegated or None)
    try:
        resp = await _handle_message(body, request)
    except Exception:
        logger.exception("Unhandled error processing message")
        resp = _error_response(
            body.get("id") if isinstance(body, dict) else None,
            INTERNAL_ERROR,
            "Internal error",
        )
    finally:
        tools.reset_delegated_token(ctx_token)

    if resp is None:
        return Response(status_code=202)

    return JSONResponse(status_code=200, content=resp)


@app.api_route("/mcp", methods=["GET"])
async def mcp_get():
    return Response(status_code=405)


@app.api_route("/mcp", methods=["DELETE"])
async def mcp_delete(request: Request):
    if not _check_auth(request):
        return _unauthorized()
    return Response(status_code=200)


@app.get("/healthz")
async def healthz():
    return {"status": "ok", "server": SERVER_NAME, "version": SERVER_VERSION}


@app.get("/.well-known/oauth-protected-resource")
async def oauth_protected_resource(request: Request):
    """RFC 9728 Protected Resource Metadata."""
    if _PUBLIC_BASE_URL:
        base_url = _PUBLIC_BASE_URL
    else:
        host = request.headers.get("host", "127.0.0.1:8082")
        # Prefer configured public URL; do not trust X-Forwarded-Proto alone.
        scheme = "https" if request.url.scheme == "https" else "http"
        if host.split(":")[0].lower() not in _allowed_hosts() and _allowed_hosts():
            host = "127.0.0.1:8082"
            scheme = "http"
        base_url = f"{scheme}://{host}"
    return {
        "resource": f"{base_url}/mcp",
        "authorization_servers": [],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [],
    }
