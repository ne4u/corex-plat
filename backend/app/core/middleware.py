import hmac
import ipaddress
import json
import logging

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import StreamingResponse
from starlette.types import Scope

from ..core.config import get_settings
from ..services.audit import (
    derive_action,
    is_config_change,
    should_capture_payload,
    truncate_payload,
    write_audit_event,
)
from .security import decode_access_token

logger = logging.getLogger(__name__)
settings = get_settings()


def _is_service_call(request: Request) -> bool:
    """True if this is an MCP service call authenticated by X-MCP-Service-Token."""
    expected = settings.MCP_SERVICE_TOKEN
    if not expected:
        return False
    provided = request.headers.get("x-mcp-service-token") or ""
    if len(provided) != len(expected):
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def _is_trusted_proxy(host: str | None) -> bool:
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def access_token_payload_from_scope(scope: Scope) -> dict | None:
    """Decode the Bearer JWT once per HTTP request; cached on ``scope['state']``."""
    state = scope.setdefault("state", {})
    if "_access_token_payload" in state:
        return state["_access_token_payload"]
    payload = None
    headers = {
        k.decode("latin-1").lower(): v.decode("latin-1")
        for k, v in scope.get("headers") or []
    }
    auth = headers.get("authorization")
    if auth and auth.lower().startswith("bearer "):
        payload = decode_access_token(auth.split(" ", 1)[1])
    state["_access_token_payload"] = payload
    return payload


def access_token_payload(request: Request) -> dict | None:
    return access_token_payload_from_scope(request.scope)


def _get_forwarded_client(request: Request) -> str | None:
    if not _is_trusted_proxy(request.client.host if request.client else None):
        return None
    x_forwarded_for = request.headers.get("x-forwarded-for")
    if x_forwarded_for:
        # The leftmost address is the original client (first trusted proxy in the chain).
        return x_forwarded_for.split(",")[0].strip()
    x_real_ip = request.headers.get("x-real-ip")
    if x_real_ip:
        return x_real_ip.strip()
    return None


class ProxyHeadersMiddleware:
    """Rewrite request.client from X-Forwarded-For/X-Real-IP when behind a trusted reverse proxy.

    Plain ASGI (not BaseHTTPMiddleware) to avoid an extra task per request.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            # Build a temporary Request only to reuse header helpers.
            request = Request(scope, receive)
            forwarded = _get_forwarded_client(request)
            if forwarded:
                port = scope["client"][1] if scope.get("client") else 0
                scope = dict(scope)
                scope["client"] = (forwarded, port)
        await self.app(scope, receive, send)


async def _buffer_response_body(response: StreamingResponse) -> bytes:
    """Consume a StreamingResponse body iterator and return the bytes."""
    chunks = []
    async for chunk in response.body_iterator:
        if isinstance(chunk, str):
            chunks.append(chunk.encode("utf-8"))
        else:
            chunks.append(chunk)
    return b"".join(chunks)


class AuditEventMiddleware(BaseHTTPMiddleware):
    """Logs config mutations, auth events, and config lifecycle actions to audit_events."""

    async def dispatch(self, request: Request, call_next):
        method = request.method
        path = request.url.path

        # Only audit mutating requests on API paths
        if method not in ("POST", "PUT", "DELETE", "PATCH"):
            return await call_next(request)
        if not path.startswith("/api/v1") or path == "/api/v1/health":
            return await call_next(request)
        # The chat stream must not be buffered, and prompts must not land in the
        # audit log. Tool calls it makes are audited as the user by the API.
        if path == "/api/v1/ai/chat":
            return await call_next(request)

        # Read request body before handler runs (Starlette caches it)
        body_bytes = await request.body()
        content_type = request.headers.get("content-type")

        # Identify user from bearer token or MCP service credential
        username = None
        service_call = _is_service_call(request)
        if service_call:
            username = "mcp-service"
        else:
            payload = access_token_payload(request)
            if payload:
                username = payload.get("sub")

        ip = request.client.host if request.client else None

        request.state.signed_in = None
        response = await call_next(request)
        # A sign-in has no token yet.
        username = username or request.state.signed_in

        # Derive semantic action and resource info
        action, resource_type, resource_id = derive_action(method, path)

        # For POST creates, try to extract resource_id from response body
        is_post = method == "POST"
        response_body_bytes: bytes | None = None
        if is_post and resource_id is None and response.status_code < 400:
            try:
                response_body_bytes = await _buffer_response_body(response)
                try:
                    resp_json = json.loads(response_body_bytes.decode("utf-8"))
                    if isinstance(resp_json, dict) and "id" in resp_json:
                        resource_id = str(resp_json["id"])
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass
            except Exception:
                logger.debug("Could not buffer POST response body for audit", exc_info=True)

        # Build payload
        audit_payload = None
        if should_capture_payload(path, content_type):
            audit_payload = truncate_payload(body_bytes, settings.AUDIT_PAYLOAD_MAX_BYTES)

        # Assemble the audit event data and enqueue for async writing.
        # Falls back to synchronous write when the worker isn't running
        # (e.g. in tests) or Valkey is unavailable.
        config_change = is_config_change(method, path)
        if service_call:
            # Tag MCP service mutations so audit trails show actor=mcp-service.
            tag = {"actor": "mcp-service"}
            if isinstance(audit_payload, dict):
                audit_payload = {**audit_payload, **tag}
            elif audit_payload is None:
                audit_payload = tag
            else:
                audit_payload = {"actor": "mcp-service", "body": audit_payload}

        audit_data = {
            "username": username,
            "action": action,
            "method": method,
            "path": path,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "status_code": response.status_code,
            "ip_address": ip,
            "payload": audit_payload,
            "config_change": config_change,
        }
        # Straight to the database: a queue in Valkey could lose events.
        # In a thread, so that the event loop is not blocked.
        import anyio

        await anyio.to_thread.run_sync(write_audit_event, audit_data)

        if config_change:
            # Bust the cached /config/status flag so the next poll reflects
            # this mutation instead of waiting out the TTL. Invalidation is
            # unconditional — a failed request costs one extra regeneration,
            # which is cheaper than a missed invalidation.
            from ..services.config import invalidate_config_status

            invalidate_config_status()

        # If we buffered the response body, re-wrap it
        if response_body_bytes is not None:
            return Response(
                content=response_body_bytes,
                status_code=response.status_code,
                headers=dict(response.headers),
                media_type=response.media_type,
            )
        return response
