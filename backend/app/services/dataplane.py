"""Remote dataplane-node client — Angie HA config push + health.

In HAProxy Manager this talked to the HAProxy Data Plane API. OSS Angie has
no runtime write API, so each remote node runs a config receiver (the
policy-agent's admin endpoint, Phase 4) exposing a deliberately tiny HTTP
contract:

  POST /config   body: raw angie.conf -> validate (`angie -t`), write, reload
  POST /reload   -> SIGHUP the dataplane
  GET  /info     -> {"version", "status", "current_connections", ...}
  GET  /stats    -> pseudo-CSV rows (services/stats.py translation shape)

Keepalived (VIP failover) is unchanged; zone/stick-table replication moved to
the policy-agent's shared Valkey state, so there is no `peers` section to emit.
"""

import logging
import re
from typing import Any

import httpx

from ..core.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()


def _client(
    base_url: str | None = None,
    user: str | None = None,
    password: str | None = None,
) -> httpx.Client:
    """Build an httpx client for a remote dataplane node.

    When ``base_url`` is provided (HA multi-instance mode), the caller's
    overrides take precedence; otherwise the global settings are used.
    """
    verify = getattr(settings, "REMOTE_NODE_API_CA_BUNDLE", None)
    user = user or settings.REMOTE_NODE_API_USER or ""
    password = (password if password is not None else settings.REMOTE_NODE_API_PASSWORD) or ""
    return httpx.Client(
        base_url=base_url or settings.REMOTE_NODE_API_URL,
        # The receiver asks for no login if it has neither. httpx takes no None.
        auth=(user, password) if user or password else None,
        timeout=30.0,
        verify=verify if verify else False,
    )


def _enabled() -> bool:
    return getattr(settings, "REMOTE_NODE_API_ENABLED", True)


def get_info(
    base_url: str | None = None,
    user: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Get dataplane process info from a remote node's receiver."""
    if not _enabled():
        return {"enabled": False}
    try:
        with _client(base_url, user, password) as c:
            r = c.get("/info")
            r.raise_for_status()
            return r.json()
    except Exception as e:
        return {"status": "error", "message": str(e)}


def get_stats(
    base_url: str | None = None,
    user: str | None = None,
    password: str | None = None,
) -> list[dict[str, Any]]:
    """Get pseudo-CSV stats rows from a remote node (HA mode)."""
    if not _enabled():
        return []
    try:
        with _client(base_url, user, password) as c:
            r = c.get("/stats")
            r.raise_for_status()
            data = r.json()
            return data.get("data", data) if isinstance(data, dict) else data
    except Exception:
        return []


def get_runtime_texts() -> dict[str, str]:
    """What HAProxy's runtime socket on a remote node says, by the command."""
    if not _enabled():
        return {}
    try:
        with _client(None, None, None) as c:
            r = c.get("/runtime")
            r.raise_for_status()
            return r.json()["texts"]
    except Exception as e:
        logger.warning("HAProxy's statistics are not available: %s", e)
        return {}


def _refusal(e: httpx.HTTPStatusError, what: str) -> dict[str, Any]:
    """The receiver's own words. `rejected`: the node still runs its old config."""
    try:
        body = e.response.json()
        detail = ": ".join(filter(None, [body["message"], body.get("output")]))
    except Exception:
        return {"status": "error", "message": f"{what}: {e.response.text or e}"}
    if missing := re.search(r'dlopen\(\) "[^"]*/(\w+)\.so" failed', detail):
        what += f": the Angie image of this node has no {missing[1]}; update it to the version of the control plane"
    result = {"status": "error", "message": f"{what}: {detail}"}
    if body.get("rejected"):
        result["rejected"] = True
    return result


def push_config(
    config_text: str,
    base_url: str | None = None,
    user: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Push a raw Angie configuration to a remote node.

    The receiver runs `angie -t`, writes the config and reloads — the same
    apply lifecycle the local runtime performs, just over HTTP.
    """
    if not _enabled():
        return {"status": "ok", "message": "Remote node API is disabled; config not pushed"}
    try:
        from .proxy_engine import refuse_mixed_peer

        refuse_mixed_peer(get_info(base_url, user, password))
    except ValueError as exc:
        return {"status": "error", "message": str(exc)}
    try:
        with _client(base_url, user, password) as c:
            r = c.post(
                "/config",
                content=config_text,
                headers={"Content-Type": "text/plain"},
            )
            r.raise_for_status()
            body = None
            if r.content:
                try:
                    body = r.json()
                except Exception:
                    body = r.text
            return {
                "status": "ok",
                "message": "Config pushed to remote node",
                "response": body,
            }
    except httpx.HTTPStatusError as e:
        return _refusal(e, "Remote node error")
    except Exception as e:
        return {"status": "error", "message": f"Remote node error: {str(e)}"}


def push_bundle(
    bundle_text: str,
    base_url: str | None = None,
    user: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Push a policy-agent bundle to a remote node.

    The receiver writes it atomically; the agent's mtime watcher picks
    it up without needing a signal.
    """
    if not _enabled():
        return {"status": "ok", "message": "Remote node API is disabled; bundle not pushed"}
    try:
        with _client(base_url, user, password) as c:
            r = c.post(
                "/bundle",
                content=bundle_text,
                headers={"Content-Type": "application/json"},
            )
            r.raise_for_status()
            body = None
            if r.content:
                try:
                    body = r.json()
                except Exception:
                    body = r.text
            return {
                "status": "ok",
                "message": "Bundle pushed to remote node",
                "response": body,
            }
    except httpx.HTTPStatusError as e:
        detail = ""
        try:
            detail = e.response.text
        except Exception:
            pass
        return {"status": "error", "message": f"Remote node error: {detail or str(e)}"}
    except Exception as e:
        return {"status": "error", "message": f"Remote node error: {str(e)}"}


def reload_remote(
    base_url: str | None = None,
    user: str | None = None,
    password: str | None = None,
) -> dict[str, Any]:
    """Trigger a dataplane reload on a remote node."""
    if not _enabled():
        return {"status": "ok", "message": "Remote node API is disabled"}
    try:
        with _client(base_url, user, password) as c:
            r = c.post("/reload")
            r.raise_for_status()
            body = None
            if r.content:
                try:
                    body = r.json()
                except Exception:
                    body = r.text
            result = {"status": "ok", "message": "Remote node reloaded", "response": body}
            if isinstance(body, dict) and body.get("notice"):
                result["notice"] = body["notice"]
            return result
    except httpx.HTTPStatusError as e:
        return _refusal(e, "Remote node reload failed")
    except Exception as e:
        return {"status": "error", "message": f"Remote node reload failed: {str(e)}"}
