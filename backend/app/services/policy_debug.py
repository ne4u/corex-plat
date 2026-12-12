"""Shared bearer token for the policy-agent debug API.

The debug API exposes ban tables, rate-limit keys and — critically —
trust seeding/clearing that replicates cluster-wide in HA mode. It binds
on the pod/compose network, so a static shared secret is required for all
callers. The token is emitted into the agent bundle and attached to every
control-plane call by the backend.

Resolution precedence:
1. ``POLICY_AGENT_DEBUG_TOKEN`` environment variable (explicit operator config).
2. ``policy_agent_debug_token`` DB setting (auto-generated on first use).
3. Generate a random token and persist it (first boot).
"""

import logging
import secrets
import threading
import time

from sqlalchemy.orm import Session

from ..core.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()

# Short-lived cache for outbound-call token reads: generating or reading
# the token must not add a settings query to every debug-API call, and a
# few seconds of staleness only affects the moments right after first
# bundle generation.
_CACHE_TTL = 5.0
_cache_lock = threading.Lock()
_cached_token: tuple[float, str] = (0.0, "")


def resolve_debug_token(db: Session) -> str:
    """Resolve the token for bundle generation, creating it on first use."""
    token = getattr(settings, "POLICY_AGENT_DEBUG_TOKEN", "") or ""
    if token:
        return token

    from .settings import get_setting, set_setting

    token = get_setting(db, "policy_agent_debug_token", "") or ""
    if token:
        return token

    token = secrets.token_urlsafe(32)
    try:
        set_setting(db, "policy_agent_debug_token", token)
        logger.info("Generated and persisted policy_agent_debug_token")
    except Exception:
        # Another worker won the generation race — use the persisted value.
        try:
            db.rollback()
        except Exception:
            pass
        existing = get_setting(db, "policy_agent_debug_token", "") or ""
        if existing:
            return existing
    return token


def get_debug_token() -> str:
    """Read-only resolution for outbound calls — never generates.

    If no token exists yet the agent is running a legacy bundle without
    authentication anyway, so returning empty (no header) is correct.
    """
    token = getattr(settings, "POLICY_AGENT_DEBUG_TOKEN", "") or ""
    if token:
        return token

    now = time.monotonic()
    with _cache_lock:
        if now - _cached_token[0] < _CACHE_TTL:
            return _cached_token[1]

    token = ""
    try:
        from ..core.database import SessionLocal
        from ..models.auth import Setting

        with SessionLocal() as db:
            row = db.query(Setting).filter(Setting.key == "policy_agent_debug_token").first()
            if row and row.value:
                token = row.value
    except Exception:
        pass

    with _cache_lock:
        globals()["_cached_token"] = (now, token)
    return token


def debug_auth_headers() -> dict[str, str]:
    """Headers the control plane attaches to every debug-API call."""
    token = get_debug_token()
    return {"Authorization": f"Bearer {token}"} if token else {}
