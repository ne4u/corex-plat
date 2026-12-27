"""Tool discovery and execution — proxies MCP tools to the backend API over HTTP.

Tools are generated from the backend's OpenAPI spec (GET {backend}/openapi.json)
and executed by forwarding requests to the api service over its internal HTTPS
endpoint with the X-MCP-Service-Token service credential. All route logic,
validation, and middleware run in the api container.

Requests that carry a delegated user JWT (the in-UI AI chat) are forwarded
with ``Authorization: Bearer <jwt>`` instead, so the API enforces that user's
role and team access and the audit log records the real username.
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import os
import re
import ssl
import time
from typing import Any
from urllib.parse import quote, urlparse

import httpx

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Backend connection
# ---------------------------------------------------------------------------

_BACKEND_URL = os.environ.get("MCP_BACKEND_URL", "https://api:8000").rstrip("/")
_BACKEND_CA = os.environ.get("MCP_BACKEND_CA", "/app/certs/internal/api.crt")
_MAX_RESPONSE_CHARS = int(os.environ.get("MCP_MAX_RESPONSE_CHARS", "262144"))
_CALL_CONCURRENCY = int(os.environ.get("MCP_CALL_CONCURRENCY", "16"))
_CA_WAIT_SECONDS = float(os.environ.get("MCP_CA_WAIT_SECONDS", "60"))


def _tool_scope() -> str:
    return os.environ.get("MCP_TOOL_SCOPE", "read").strip().lower() or "read"

_call_semaphore = asyncio.Semaphore(max(1, _CALL_CONCURRENCY))

# Paths / prefixes never exposed as MCP tools
_EXCLUDE_PATHS = {
    "/openapi.json",
    "/docs",
    "/redoc",
    "/healthz",
    # Browser-uploaded asset bodies are attacker-influenced; keep them out
    # of agent tool results (the UI shows them behind an untrusted banner).
    "/api/v1/page-protect/scripts/{sid}/client-content",
    "/api/v1/page-protect/scripts/{sid}/changes",
}
_DENY_PREFIXES = (
    "/api/v1/auth",
    "/api/v1/users",
    "/api/v1/system/export",
    "/api/v1/settings",
    # Whoever sets this decides where data about the sites is sent
    "/api/v1/page-protect/alerts",
    "/api/v1/valkey",
    "/api/v1/mcp",
    "/api/v1/ai",
)

_HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH")
_READ_METHODS = frozenset({"GET", "HEAD"})

# ---------------------------------------------------------------------------
# Service credential
# ---------------------------------------------------------------------------


def _get_service_token() -> str | None:
    """Return MCP_SERVICE_TOKEN (required for backend calls)."""
    token = os.environ.get("MCP_SERVICE_TOKEN", "").strip()
    return token or None


_delegated_token: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "corex_delegated_token", default=None
)


def set_delegated_token(token: str | None) -> contextvars.Token:
    """Bind a delegated user JWT to the current request context."""
    return _delegated_token.set(token or None)


def reset_delegated_token(token: contextvars.Token) -> None:
    _delegated_token.reset(token)


def delegated_token() -> str | None:
    return _delegated_token.get()


def _backend_headers() -> dict[str, str]:
    delegated = _delegated_token.get()
    if delegated:
        return {"Authorization": f"Bearer {delegated}"}
    token = _get_service_token()
    if not token:
        raise RuntimeError("MCP_SERVICE_TOKEN is not configured")
    return {"X-MCP-Service-Token": token}


# ---------------------------------------------------------------------------
# HTTP client (to the api service)
# ---------------------------------------------------------------------------

# Longer than the request timeout, so calls in flight finish on the old client.
_RETIRE_SECONDS = 120.0
_PEER_FETCH_TIMEOUT = 5.0

_client: httpx.AsyncClient | None = None
_client_source: Any = None
_retired: dict[httpx.AsyncClient, asyncio.TimerHandle] = {}
_closing: set[asyncio.Task] = set()


def validate_backend_url(url: str | None = None) -> str:
    """Require an https:// backend URL. Raises ValueError otherwise."""
    raw = (url if url is not None else _BACKEND_URL).strip()
    parsed = urlparse(raw)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(
            f"MCP_BACKEND_URL must be an https:// URL (got {raw!r})"
        )
    return raw.rstrip("/")


# TLS context pinned to the certificate the API presented, used while the CA
# file is missing. Kept in memory because the container filesystem is read-only.
_peer_context: ssl.SSLContext | None = None
_peer_pem: str | None = None
_peer_lock = asyncio.Lock()


def _fetch_peer_pem() -> str:
    """Fetch the certificate the API presents.

    Used when the shared host cert path is empty on this node (common in Swarm
    when mcp-server and api land on different nodes with bind-mounted DATA_DIR).
    """
    parsed = urlparse(_BACKEND_URL)
    host = parsed.hostname
    if not host:
        raise RuntimeError(f"Cannot derive host from MCP_BACKEND_URL={_BACKEND_URL!r}")
    port = parsed.port or 443
    return ssl.get_server_certificate((host, port), timeout=_PEER_FETCH_TIMEOUT)


def _pin_peer(pem: str) -> ssl.SSLContext:
    global _peer_context, _peer_pem
    _peer_context = ssl.create_default_context(cadata=pem)
    _peer_pem = pem
    logger.info("Pinned the certificate presented by %s", _BACKEND_URL)
    return _peer_context


def _tls_verify(*, wait: bool = False) -> str | ssl.SSLContext:
    """Resolve TLS trust for the backend client. Fail closed if missing.

    Explicit off/false/none/disabled is rejected — verification is mandatory.
    Prefer the configured CA file; if absent (e.g. Swarm multi-node), fetch the
    API's presented certificate once over the overlay network and pin it. When
    wait=True, retry until a CA is available or the deadline expires.
    """
    ca = _BACKEND_CA.strip()
    if ca.lower() in ("", "off", "false", "none", "disabled"):
        raise RuntimeError(
            "MCP_BACKEND_CA must point to the internal API certificate; "
            "disabling TLS verification is not allowed"
        )
    deadline = time.monotonic() + (_CA_WAIT_SECONDS if wait else 0)
    last_error: Exception | None = None
    while True:
        if os.path.isfile(ca):
            return ca
        if _peer_context is not None:
            return _peer_context
        try:
            return _pin_peer(_fetch_peer_pem())
        except Exception as exc:  # noqa: BLE001 — retry until deadline
            last_error = exc
            logger.warning("Backend CA unavailable (%s): %s", ca, exc)
        if not wait or time.monotonic() >= deadline:
            raise RuntimeError(
                f"MCP_BACKEND_CA {ca} not found and peer certificate fetch failed"
            ) from last_error
        time.sleep(0.5)


def _ca_mtime(ca_path: str) -> float:
    try:
        return os.path.getmtime(ca_path)
    except OSError:
        return 0.0


def _close_retired(client: httpx.AsyncClient) -> None:
    _retired.pop(client, None)
    task = asyncio.get_running_loop().create_task(client.aclose())
    _closing.add(task)
    task.add_done_callback(_closing.discard)


def _get_client() -> httpx.AsyncClient:
    """Return the shared httpx client, rebuilding it when TLS trust changes."""
    global _client, _client_source
    verify = _tls_verify(wait=False)
    source = (verify, _ca_mtime(verify)) if isinstance(verify, str) else verify
    if _client is not None and _client_source == source:
        return _client
    validate_backend_url()
    fresh = httpx.AsyncClient(
        base_url=_BACKEND_URL,
        verify=verify,
        timeout=60.0,
    )
    if _client is not None:
        # Other calls may still be using the old client; close it later.
        loop = asyncio.get_running_loop()
        _retired[_client] = loop.call_later(_RETIRE_SECONDS, _close_retired, _client)
    _client = fresh
    _client_source = source
    return _client


async def _renew_peer_context(stale: ssl.SSLContext) -> bool:
    """Pin the API's current certificate; return whether the pin changed.

    An unchanged certificate failed for another reason, such as expiry or a
    wrong host name, so the pin and the client are left alone.
    """
    async with _peer_lock:
        if _peer_context is not stale:
            return True
        pem = await asyncio.to_thread(_fetch_peer_pem)
        if pem == _peer_pem:
            return False
        _pin_peer(pem)
        return True


def _is_cert_failure(exc: BaseException | None) -> bool:
    seen: set[int] = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, ssl.SSLCertVerificationError):
            return True
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return False


async def backend_request(method: str, path: str, **kwargs: Any) -> httpx.Response:
    """Send a request to the API over the shared client.

    While the CA file is missing, a failed certificate check means the API may
    have rotated its certificate: pin the new one and retry once. The TLS
    handshake failed, so the API never saw the first attempt.
    """
    ca = _BACKEND_CA.strip()
    if _peer_context is None and not os.path.isfile(ca):
        # Fetch off the event loop; calls that queue here share the result.
        async with _peer_lock:
            await asyncio.to_thread(_tls_verify)
    client = _get_client()
    pinned = _peer_context
    try:
        return await client.request(method, path, **kwargs)
    except httpx.ConnectError as exc:
        if pinned is None or os.path.isfile(ca) or not _is_cert_failure(exc):
            raise
        if not await _renew_peer_context(pinned):
            raise
    return await _get_client().request(method, path, **kwargs)


async def close_client() -> None:
    global _client, _client_source, _peer_context, _peer_pem
    for client, timer in list(_retired.items()):
        timer.cancel()
        await client.aclose()
    _retired.clear()
    if _client is not None:
        await _client.aclose()
    _client = None
    _client_source = None
    _peer_context = None
    _peer_pem = None


async def ensure_backend_ready() -> None:
    """Validate URL and wait for the CA cert before accepting traffic."""
    validate_backend_url()
    # Run blocking wait off the event loop.
    await asyncio.to_thread(_tls_verify, wait=True)
    _get_client()


async def _fetch_openapi() -> dict:
    """Fetch the backend's OpenAPI spec (public endpoint)."""
    resp = await backend_request("GET", "/openapi.json")
    resp.raise_for_status()
    return resp.json()


# ---------------------------------------------------------------------------
# OpenAPI → MCP tool transform
# ---------------------------------------------------------------------------


def _path_denied(path: str) -> bool:
    if path in _EXCLUDE_PATHS:
        return True
    return any(path == p or path.startswith(p + "/") or path.startswith(p) for p in _DENY_PREFIXES)


def _method_allowed(method: str, scope: str | None = None) -> bool:
    if (scope or _tool_scope()) == "write":
        return method in _HTTP_METHODS
    return method in _READ_METHODS


# Not DELETE, but they still throw something away, replace it as a whole or
# interrupt traffic, so clients should warn the way they do for a deletion.
_DESTRUCTIVE_TOOLS = frozenset({
    "approve_page_protect_script",
    "approve_page_protect_scripts",
    "clear_all_caches",
    "clear_backend_cache",
    "purge_page_protect_exclusions",
    "reset_discovery",
    "reset_page_protect_script_hash",
    "restart_service",
    "restart_vector",
    "restore_waf_rule",
    "revert_config",
    "rollback_config_snapshot",
    "rollback_crs",
    "rotate_cap_key_secret",
    "rotate_issuer",
    "update_asn_list",
    "update_dns_nameservers",
    "update_geo_list",
    "update_ja4_list",
    "update_network_list",
    "update_pattern_list",
})


def _tool_annotations(method: str, name: str) -> dict[str, bool]:
    return {
        "readOnlyHint": method in _READ_METHODS,
        "destructiveHint": method == "DELETE" or name in _DESTRUCTIVE_TOOLS,
        "idempotentHint": method in ("GET", "HEAD", "PUT"),
        "openWorldHint": False,
    }


def _clean_tool_name(endpoint_name: str) -> str:
    """Derive a clean MCP tool name from an endpoint function name."""
    name = endpoint_name
    for suffix in ("_endpoint", "_route"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return name


def _tool_name(operation_id: str, path: str, method: str) -> str:
    """Recover the endpoint function name from a FastAPI operationId."""
    if operation_id:
        suffix = re.sub(r"\W", "_", path) + "_" + method.lower()
        if operation_id.endswith(suffix):
            name = operation_id[: -len(suffix)]
            if name:
                return name
        return operation_id
    return re.sub(r"_+", "_", re.sub(r"\W", "_", f"{method.lower()}_{path}")).strip("_")


def _rewrite_component_refs(node: Any) -> Any:
    """Copy the schema, rewriting #/components/schemas/X refs to #/$defs/X.

    An OpenAPI ``discriminator`` is dropped: JSON Schema has no such keyword,
    and its mapping points at components too.
    """
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if k == "discriminator" and isinstance(v, dict) and isinstance(v.get("propertyName"), str):
                continue
            if k == "$ref" and isinstance(v, str) and v.startswith("#/components/schemas/"):
                out[k] = "#/$defs/" + v.rsplit("/", 1)[-1]
            else:
                out[k] = _rewrite_component_refs(v)
        return out
    if isinstance(node, list):
        return [_rewrite_component_refs(v) for v in node]
    return node


def _collect_component_refs(node: Any, out: set) -> None:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
            out.add(ref.rsplit("/", 1)[-1])
        for v in node.values():
            _collect_component_refs(v, out)
    elif isinstance(node, list):
        for v in node:
            _collect_component_refs(v, out)


def _standalone_schema(schema: dict, components: dict) -> dict:
    """Return a self-contained copy of an OpenAPI schema with $defs."""
    needed: set = set()
    _collect_component_refs(schema, needed)
    resolved: set = set()
    queue = list(needed)
    while queue:
        name = queue.pop()
        if name in resolved:
            continue
        resolved.add(name)
        comp = components.get(name)
        if isinstance(comp, dict):
            nested: set = set()
            _collect_component_refs(comp, nested)
            queue.extend(nested - resolved)

    out = _rewrite_component_refs(schema)
    if resolved:
        defs = {n: _rewrite_component_refs(components[n]) for n in resolved if n in components}
        if defs:
            out["$defs"] = defs
    return out


def _has_file_field(schema: dict, components: dict, _depth: int = 0) -> bool:
    """True if a form schema (or its $ref'd components) contains a binary field."""
    if _depth > 10 or not isinstance(schema, dict):
        return False
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
        comp = components.get(ref.rsplit("/", 1)[-1])
        return _has_file_field(comp, components, _depth + 1) if isinstance(comp, dict) else False
    if schema.get("format") == "binary" or schema.get("contentMediaType"):
        return True
    for v in schema.values():
        if _has_file_field(v, components, _depth + 1):
            return True
    return False


def _simplify_schema_type(pschema: dict) -> dict[str, Any]:
    """Normalize OpenAPI parameter schemas, including anyOf Optional forms."""
    prop: dict[str, Any] = {}
    schema = pschema or {}
    # Unwrap anyOf: [{type: X}, {type: null}] → type X + nullable
    any_of = schema.get("anyOf")
    if isinstance(any_of, list) and any_of:
        non_null = [s for s in any_of if isinstance(s, dict) and s.get("type") != "null"]
        if len(non_null) == 1:
            schema = {**schema, **non_null[0]}
            schema.pop("anyOf", None)
            prop["nullable"] = True
        elif non_null:
            # Keep first concrete type as a best-effort fallback
            schema = {**schema, **non_null[0]}
            schema.pop("anyOf", None)
    for key in ("type", "default", "enum", "format", "items", "minimum", "maximum", "minLength", "maxLength", "pattern"):
        if key in schema:
            prop[key] = schema[key]
    if "type" not in prop:
        prop["type"] = "string"
    return prop


def _unique_tool_name(base: str, method: str, path: str, seen: dict[str, int]) -> str:
    """Dedup tool names with method then path-hash suffixes to avoid collisions."""
    if base not in seen:
        seen[base] = 1
        return base
    seen[base] += 1
    candidate = f"{base}_{method.lower()}"
    if candidate not in seen:
        seen[candidate] = 1
        return candidate
    seen[candidate] += 1
    suffix = re.sub(r"_+", "_", re.sub(r"\W", "_", path)).strip("_")[-24:]
    candidate2 = f"{base}_{method.lower()}_{suffix}"
    n = seen.get(candidate2, 0) + 1
    seen[candidate2] = n
    return candidate2 if n == 1 else f"{candidate2}_{n}"


def _merge_parameters(path_item: dict, operation: dict) -> list:
    """Combine path-item and operation parameters (operation wins on name+in)."""
    merged: dict[tuple[str, str], dict] = {}
    for p in (path_item.get("parameters") or []) + (operation.get("parameters") or []):
        if isinstance(p, dict) and p.get("name") and p.get("in"):
            merged[(p["name"], p["in"])] = p
    return list(merged.values())


def _response_is_binary(operation: dict) -> bool:
    """True if any 2xx response is explicitly binary/octet-stream."""
    responses = operation.get("responses") or {}
    for code, resp in responses.items():
        if not str(code).startswith("2") or not isinstance(resp, dict):
            continue
        content = resp.get("content") or {}
        for ct, meta in content.items():
            if "octet-stream" in ct or "zip" in ct or ct.startswith("image/"):
                return True
            schema = (meta or {}).get("schema") or {}
            if schema.get("format") == "binary" or schema.get("type") == "string" and schema.get("format") == "binary":
                return True
    return False


async def discover_tools(spec: dict | None = None, scope: str | None = None) -> list[dict]:
    """Build MCP tool definitions from the backend OpenAPI spec.

    Each tool dict has: name, description, inputSchema, annotations, and private
    fields (_method, _path, _body_kind, _path_params, _query_params, _body_param)
    used by call_tool. Pass `spec` to inject a spec document (tests). ``scope``
    overrides MCP_TOOL_SCOPE (delegated requests use ``write`` because the API
    enforces the delegated user's role).
    """
    if spec is None:
        spec = await _fetch_openapi()

    components = spec.get("components", {}).get("schemas", {})
    tools: list[dict] = []
    seen_names: dict[str, int] = {}

    for path, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict) or _path_denied(path):
            continue

        for method_key, operation in path_item.items():
            if method_key.lower() == "parameters":
                continue
            method = method_key.upper()
            if method not in _HTTP_METHODS or not isinstance(operation, dict):
                continue
            if not _method_allowed(method, scope):
                continue
            if _response_is_binary(operation):
                continue

            base_name = _clean_tool_name(_tool_name(operation.get("operationId", ""), path, method))
            name = _unique_tool_name(base_name, method, path, seen_names)

            summary = operation.get("summary") or ""
            op_desc = operation.get("description") or ""
            if summary and op_desc:
                description = f"{summary}: {op_desc[:200]}"
            else:
                description = summary or op_desc or f"{method} {path}"

            properties: dict[str, Any] = {}
            required: list[str] = []
            path_params: list[str] = []
            query_params: list[str] = []

            for p in _merge_parameters(path_item, operation):
                loc = p.get("in")
                pname = p.get("name")
                if not pname or loc not in ("path", "query"):
                    continue
                prop = _simplify_schema_type(p.get("schema") or {})
                prop["description"] = p.get("description") or (
                    f"{'Path' if loc == 'path' else 'Query'} parameter: {pname}"
                )
                properties[pname] = prop
                if loc == "path":
                    path_params.append(pname)
                    required.append(pname)
                else:
                    query_params.append(pname)
                    if p.get("required"):
                        required.append(pname)

            body_kind: str | None = None
            body_param = "request_body"
            request_body = operation.get("requestBody") or {}
            content = request_body.get("content") or {}
            if "application/json" in content:
                body_schema = _standalone_schema(
                    content["application/json"].get("schema") or {}, components
                )
                body_schema.setdefault("description", "Request body")
                # Avoid colliding with a path/query param named "body"
                if "body" in properties:
                    body_param = "request_body"
                elif "request_body" in properties:
                    body_param = "json_body"
                else:
                    body_param = "body"
                properties[body_param] = body_schema
                body_kind = "json"
            else:
                form_ct = next(
                    (
                        ct
                        for ct in ("application/x-www-form-urlencoded", "multipart/form-data")
                        if ct in content
                    ),
                    None,
                )
                if form_ct:
                    form_schema = content[form_ct].get("schema") or {}
                    if _has_file_field(form_schema, components):
                        continue
                    body_schema = _standalone_schema(form_schema, components)
                    body_schema.setdefault("type", "object")
                    body_schema.setdefault("description", "Form fields")
                    if "body" in properties:
                        body_param = "request_body"
                    else:
                        body_param = "body"
                    properties[body_param] = body_schema
                    body_kind = "form"

            if body_kind and request_body.get("required", False):
                required.append(body_param)

            tools.append({
                "name": name,
                "description": description,
                "inputSchema": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                },
                "annotations": _tool_annotations(method, base_name),
                "_method": method,
                "_path": path,
                "_body_kind": body_kind,
                "_body_param": body_param if body_kind else None,
                "_path_params": path_params,
                "_query_params": query_params,
            })

    return tools


# ---------------------------------------------------------------------------
# Argument validation & path substitution
# ---------------------------------------------------------------------------

_FORBIDDEN_PATH_RE = re.compile(r"(?i)(%2f|/|\.\.)")


def _validate_path_param(name: str, val: Any) -> str:
    """Validate and percent-encode a path parameter value."""
    if val is None:
        raise ValueError(f"Missing required path parameter: {name}")
    s = str(val)
    if _FORBIDDEN_PATH_RE.search(s):
        raise ValueError(f"Invalid path parameter {name!r}: contains forbidden characters")
    if "?" in s or "#" in s:
        raise ValueError(f"Invalid path parameter {name!r}: contains query/fragment delimiters")
    return quote(s, safe="")


def _json_type_name(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "boolean"
    if isinstance(val, int) and not isinstance(val, bool):
        return "integer"
    if isinstance(val, float):
        return "number"
    if isinstance(val, str):
        return "string"
    if isinstance(val, list):
        return "array"
    if isinstance(val, dict):
        return "object"
    return type(val).__name__


def _type_matches(expected: str | None, val: Any) -> bool:
    if expected is None:
        return True
    actual = _json_type_name(val)
    if expected == "number" and actual in ("integer", "number"):
        return True
    if expected == "integer" and actual == "integer":
        return True
    return actual == expected


def _validate_args(tool: dict, args: dict) -> None:
    """Validate arguments against the tool inputSchema (required + basic types)."""
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    if not isinstance(args, dict):
        raise ValueError("Tool arguments must be an object")
    for key in required:
        if key not in args or args[key] is None:
            raise ValueError(f"Missing required argument: {key}")
    for key, val in args.items():
        if key not in props:
            continue
        prop = props[key] or {}
        expected = prop.get("type")
        if prop.get("nullable") and val is None:
            continue
        if not _type_matches(expected, val):
            raise ValueError(
                f"Argument {key!r}: expected type {expected}, got {_json_type_name(val)}"
            )


def compact_json(value: Any) -> str:
    """Serialize without padding or escapes: models read every character."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)


def _truncate_text(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    note = f"\n... [truncated, {len(text)} chars total]"
    return text[: max(limit - len(note), 0)] + note


_SHORTENED_NOTE = (
    "\n[Shortened to fit. \"... N more not shown\" stands for left out items; never write a shortened list back.]"
)


def _shorten(value: Any, inner: int, chars: int, outer: int | None, in_list: bool = False) -> Any:
    """Copy with at most ``inner`` items in a list that sits inside another
    list, ``outer`` in any other list (None: all), and ``chars`` characters in a text."""
    if isinstance(value, str):
        return value if len(value) <= chars else f"{value[:chars]}... [cut, {len(value)} characters in total]"
    if isinstance(value, dict):
        return {k: _shorten(v, inner, chars, outer, in_list) for k, v in value.items()}
    if isinstance(value, list):
        keep = inner if in_list else outer
        kept = value if keep is None else value[:keep]
        out = [_shorten(v, inner, chars, outer, True) for v in kept]
        if len(kept) < len(value):
            out.append(f"... {len(value) - len(kept)} more not shown")
        return out
    return value


def fit_json(value: Any, limit: int) -> str:
    """Serialize within ``limit`` characters.

    Cutting the text off would hide every item after a long one. This shortens
    what is inside the items first, so each item of the result stays visible,
    and leaves out whole items only when that is not enough.
    """
    text = compact_json(value)
    if len(text) <= limit:
        return text
    room = max(limit - len(_SHORTENED_NOTE), 0)
    steps = [(50, room // 2), (20, room // 4), (10, room // 8), (5, room // 16), (3, 500), (1, 200), (0, 100)]
    for inner, chars in steps:
        short = compact_json(_shorten(value, inner, chars, None))
        if len(short) <= room:
            return short + _SHORTENED_NOTE
    best = None
    low, high = 1, room // 2
    while low <= high:
        outer = (low + high) // 2
        short = compact_json(_shorten(value, 1, 200, outer))
        if len(short) <= room:
            best, low = short, outer + 1
        else:
            high = outer - 1
    return best + _SHORTENED_NOTE if best is not None else _truncate_text(text, limit)


# ---------------------------------------------------------------------------
# Tool execution
# ---------------------------------------------------------------------------

async def call_tool(tool: dict, args: dict, max_chars: int | None = None) -> tuple[str, bool]:
    """Execute a tool by forwarding the request to the backend API.

    Returns (text, is_error). text is the response body as a JSON string
    (or plain text), shortened to ``max_chars`` when the caller asks for less
    than the server limit. is_error is True when the backend returned >= 400.
    """
    _validate_args(tool, args)
    limit = min(max_chars or _MAX_RESPONSE_CHARS, _MAX_RESPONSE_CHARS)

    method = tool["_method"]
    path = tool["_path"]
    path_params = tool.get("_path_params", [])
    query_params = tool.get("_query_params", [])
    body_kind = tool.get("_body_kind")
    body_param = tool.get("_body_param") or "body"

    url_path = path
    for pp in path_params:
        encoded = _validate_path_param(pp, args.get(pp))
        url_path = url_path.replace(f"{{{pp}}}", encoded)
    if "{" in url_path and "}" in url_path:
        raise ValueError(f"Unresolved path parameters in {url_path}")

    params = {}
    for qp in query_params:
        val = args.get(qp)
        if val is not None:
            params[qp] = val

    json_body = None
    form_body = None
    if body_kind and body_param in args:
        if body_kind == "form":
            form_body = args[body_param]
        else:
            json_body = args[body_param]

    headers = _backend_headers()
    started = time.monotonic()
    async with _call_semaphore:
        try:
            resp = await backend_request(
                method,
                url_path,
                params=params or None,
                json=json_body,
                data=form_body,
                headers=headers,
            )
        except Exception:
            logger.exception("Tool call failed: %s %s", method, path)
            return json.dumps({"error": "Backend request failed"}), True

    duration_ms = int((time.monotonic() - started) * 1000)
    logger.info(
        "mcp_tool_call tool=%s method=%s path=%s status=%s duration_ms=%s",
        tool.get("name"),
        method,
        path,
        resp.status_code,
        duration_ms,
    )

    content_type = resp.headers.get("content-type", "")
    if "octet-stream" in content_type or "zip" in content_type:
        text = json.dumps({
            "error": "Binary response not supported via MCP tools",
            "content_type": content_type,
            "status_code": resp.status_code,
        })
        return text, True

    is_error = resp.status_code >= 400
    prefix = f"HTTP {resp.status_code}: " if is_error else ""
    limit -= len(prefix)
    if "application/json" in content_type:
        try:
            text = fit_json(resp.json(), limit)
        except Exception:
            text = _truncate_text(resp.text, limit)
    else:
        text = _truncate_text(resp.text, limit)
    return prefix + text, is_error
