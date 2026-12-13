"""Curated read-only MCP resources — each maps to a backend GET endpoint.

Resources are fetched via the shared HTTPS client and MCP service credential.
"""
import json
import logging

logger = logging.getLogger(__name__)

# Each resource: (uri, name, description, backend_path, mime_type)
_RESOURCES = [
    {
        "uri": "corex://config/preview",
        "name": "config-preview",
        "description": "Preview the generated nginx/Angie configuration without applying it.",
        "path": "/api/v1/config/preview",
        "mimeType": "text/plain",
    },
    {
        "uri": "corex://config/status",
        "name": "config-status",
        "description": "Current config apply status (applied vs pending changes).",
        "path": "/api/v1/config/status",
        "mimeType": "application/json",
    },
    {
        "uri": "corex://config/snapshots",
        "name": "config-snapshots",
        "description": "List of config snapshots (applied config history).",
        "path": "/api/v1/config/snapshots",
        "mimeType": "application/json",
    },
    {
        "uri": "corex://system/stats",
        "name": "system-stats",
        "description": "Angie status summary (version, config generation, connections, requests, bytes).",
        "path": "/api/v1/stats",
        "mimeType": "application/json",
    },
    {
        "uri": "corex://system/proxy-stats",
        "name": "proxy-stats",
        "description": "Angie dataplane metrics (listener/upstream/server statistics).",
        "path": "/api/v1/haproxy-stats",
        "mimeType": "application/json",
    },
    {
        "uri": "corex://audit-events",
        "name": "audit-events",
        "description": "Recent audit events (config mutations, auth events).",
        "path": "/api/v1/audit-events",
        "mimeType": "application/json",
    },
    {
        "uri": "corex://health",
        "name": "health",
        "description": "Backend health check.",
        "path": "/api/v1/health",
        "mimeType": "application/json",
    },
]


def list_resources() -> list[dict]:
    """Return MCP resource descriptors for resources/list."""
    return [
        {
            "uri": r["uri"],
            "name": r["name"],
            "description": r["description"],
            "mimeType": r["mimeType"],
        }
        for r in _RESOURCES
    ]


async def read_resource(uri: str) -> dict | None:
    """Read a resource by URI. Returns the MCP resource-read result or None."""
    res = next((r for r in _RESOURCES if r["uri"] == uri), None)
    if not res:
        return None

    try:
        from .tools import _backend_headers, _get_client
    except ImportError:
        from tools import _backend_headers, _get_client

    client = _get_client()
    try:
        headers = _backend_headers()
    except RuntimeError as e:
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "text/plain",
                    "text": f"Error reading resource: {e}",
                }
            ]
        }

    try:
        resp = await client.get(res["path"], headers=headers)
    except Exception:
        logger.exception("Resource read failed: %s", uri)
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "text/plain",
                    "text": "Error reading resource: backend request failed",
                }
            ]
        }

    if resp.status_code >= 400:
        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "text/plain",
                    "text": f"HTTP {resp.status_code}: backend resource error",
                }
            ]
        }

    content_type = resp.headers.get("content-type", "")
    if "application/json" in content_type:
        try:
            text = json.dumps(resp.json(), indent=2, default=str)
        except Exception:
            text = resp.text
    else:
        text = resp.text

    return {
        "contents": [
            {
                "uri": uri,
                "mimeType": res["mimeType"],
                "text": text,
            }
        ]
    }
