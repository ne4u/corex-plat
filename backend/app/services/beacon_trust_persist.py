"""Beacon Trust persistence — exports the agent's trusted-IP set to Valkey
and re-seeds it after a policy-agent restart.

The policy-agent keeps the beacon-trust table in memory. Unlike HAProxy
stick tables it survives dataplane reloads, but an agent restart drops it —
so this service periodically snapshots the trusted IPs to Valkey and pushes
them back via the agent debug API on startup.

Two functions:
- ``export_trust_table()`` — reads ``GET /debug/page_protect`` from the
  agent, parses the trusted IPs, and stores them in Valkey.
- ``seed_beacon_trust_table()`` — reads the trusted IPs from Valkey and
  POSTs them to ``/debug/page_protect/seed``. Called on startup.
"""

import logging
import threading
import time

import httpx

from ..core import valkey_client
from ..core.config import get_settings
from .policy_debug import debug_auth_headers

logger = logging.getLogger(__name__)
settings = get_settings()

VALKEY_KEY = "beacon_trust:ips"


def _agent_url() -> str:
    return getattr(settings, "POLICY_AGENT_DEBUG_URL", "http://policy-agent:9200").rstrip("/")


def _shared_policy_state_active() -> bool:
    """True when agents hydrate/replicate trust through the shared state
    store. Legacy snapshots must not overwrite one arbitrary replica or
    extend central TTLs in that mode."""
    try:
        from ..core.database import SessionLocal
        from .policy_agent import shared_policy_state_enabled

        with SessionLocal() as db:
            return shared_policy_state_enabled(db)
    except Exception:
        return False


def export_trust_table() -> list[str]:
    """Export the agent's trusted-IP set to Valkey.

    Returns the list of trusted IPs (for testing/logging).
    """
    if _shared_policy_state_active():
        logger.debug("beacon_trust export skipped: shared HA policy state is authoritative")
        return []
    try:
        with httpx.Client(base_url=_agent_url(), timeout=3.0) as c:
            r = c.get("/debug/page_protect", headers=debug_auth_headers())
            r.raise_for_status()
            body = r.json()
    except Exception as e:
        logger.debug("beacon_trust export: agent unreachable: %s", e)
        return []

    ips = [ip for ip, _ttl in body.get("trusted_ips") or []]
    if not ips:
        logger.debug("beacon_trust export: no trusted IPs in table")
        return []

    # Store in Valkey with a TTL slightly longer than the trust TTL + export
    # interval so the snapshot survives between exports.
    trust_ttl = getattr(settings, "BEACON_TRUST_TTL_SECONDS", 900)
    persist_interval = getattr(settings, "BEACON_TRUST_PERSIST_INTERVAL_SECONDS", 60)
    valkey_ttl = trust_ttl + persist_interval + 120
    valkey_client.cache_set(VALKEY_KEY, ips, ttl=valkey_ttl)
    logger.debug("beacon_trust export: stored %d trusted IPs in Valkey", len(ips))
    return ips


def seed_beacon_trust_table() -> int:
    """Re-seed the agent's trusted-IP set from Valkey after a restart.

    Returns the number of IPs re-seeded.
    """
    if _shared_policy_state_active():
        logger.debug("beacon_trust re-seed skipped: shared HA policy state is authoritative")
        return 0
    ips = valkey_client.cache_get(VALKEY_KEY)
    if not ips or not isinstance(ips, list):
        logger.debug("beacon_trust re-seed: no IPs in Valkey")
        return 0

    try:
        with httpx.Client(base_url=_agent_url(), timeout=3.0) as c:
            r = c.post("/debug/page_protect/seed", json={"ips": ips}, headers=debug_auth_headers())
            r.raise_for_status()
            seeded = int(r.json().get("seeded", 0))
    except Exception as e:
        logger.warning("beacon_trust re-seed: agent unreachable: %s", e)
        return 0

    logger.info("beacon_trust re-seed: restored %d trusted IPs", seeded)
    return seeded


def _persist_loop() -> None:
    """Background loop that exports the trust table to Valkey periodically."""
    while True:
        try:
            time.sleep(settings.BEACON_TRUST_PERSIST_INTERVAL_SECONDS)
            export_trust_table()
        except Exception as exc:
            logger.exception("beacon_trust persist loop error: %s", exc)


def start_beacon_trust_persist() -> None:
    """Start the background persistence thread."""
    thread = threading.Thread(target=_persist_loop, daemon=True)
    thread.start()
    logger.info("beacon_trust persist thread started")
