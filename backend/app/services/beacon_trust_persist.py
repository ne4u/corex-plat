"""Beacon Trust persistence — exports the agent's trusted-IP set to Valkey
and re-seeds it after a policy-agent restart.

The policy-agent keeps the beacon-trust table in memory. Unlike HAProxy
stick tables it survives dataplane reloads, but an agent restart drops it —
so this service periodically snapshots the trusted IPs (with remaining TTL)
to Valkey and pushes them back via the agent debug API on startup / when
the agent boot-id changes.

Two functions:
- ``export_trust_table()`` — reads ``GET /debug/page_protect`` from the
  agent, parses the trusted IPs + remaining TTLs, and stores them in Valkey.
  An empty table deletes the Valkey key so cleared IPs stay cleared.
- ``seed_beacon_trust_table()`` — reads the snapshot from Valkey and
  POSTs ``entries: [[ip, remaining_ttl], ...]`` to ``/debug/page_protect/seed``.
"""

import json
import logging
import threading
import time

import httpx

from ..core import leader, valkey_client
from ..core.config import get_settings
from .policy_debug import debug_auth_headers

logger = logging.getLogger(__name__)
settings = get_settings()

VALKEY_KEY = "beacon_trust:ips"
_last_boot_id: str | None = None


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


def _trust_ttl_seconds() -> int:
    """Prefer the Page Protect DB setting so Valkey TTL matches the agent."""
    try:
        from ..core.database import SessionLocal
        from .page_protect import get_page_protect_settings

        with SessionLocal() as db:
            pp = get_page_protect_settings(db)
            return int(
                pp.get("beacon_trust_ttl_seconds")
                or getattr(settings, "BEACON_TRUST_TTL_SECONDS", 900)
            )
    except Exception:
        return int(getattr(settings, "BEACON_TRUST_TTL_SECONDS", 900))


def _fetch_page_protect() -> dict | None:
    try:
        with httpx.Client(base_url=_agent_url(), timeout=3.0) as c:
            r = c.get("/debug/page_protect", headers=debug_auth_headers())
            r.raise_for_status()
            return r.json()
    except Exception as e:
        logger.debug("beacon_trust: agent unreachable: %s", e)
        return None


def _fetch_boot_id() -> str | None:
    """Agent process identity from ``/debug/stats`` — changes on restart."""
    try:
        with httpx.Client(base_url=_agent_url(), timeout=3.0) as c:
            r = c.get("/debug/stats", headers=debug_auth_headers())
            r.raise_for_status()
            body = r.json()
            return str(body.get("boot_id") or body.get("bundle_version") or "")
    except Exception:
        return None


def export_trust_table() -> list[list]:
    """Export the agent's trusted-IP set (with remaining TTL) to Valkey.

    Returns the list of ``[ip, remaining_ttl]`` entries (for testing/logging).
    An empty agent table deletes the Valkey key so a prior clear is not
    resurrected on the next re-seed.
    """
    if _shared_policy_state_active():
        logger.debug("beacon_trust export skipped: shared HA policy state is authoritative")
        return []
    body = _fetch_page_protect()
    if body is None:
        return []

    entries: list[list] = []
    for item in body.get("trusted_ips") or []:
        if not isinstance(item, (list, tuple)) or len(item) < 2:
            continue
        ip, ttl = item[0], item[1]
        age = item[2] if len(item) >= 3 else 0
        try:
            ttl_i = int(ttl)
            age_i = int(age)
        except (TypeError, ValueError):
            continue
        if not ip or ttl_i <= 0:
            continue
        entries.append([str(ip), ttl_i, max(0, age_i)])

    if not entries:
        # Empty export must clear Valkey — otherwise /debug/clear followed by
        # an agent restart resurrects previously trusted IPs.
        try:
            valkey_client.cache_delete(VALKEY_KEY)
        except Exception:
            # cache_delete may not exist — fall back to short-TTL empty set.
            try:
                valkey_client.cache_set(VALKEY_KEY, [], ttl=1)
            except Exception:
                pass
        logger.debug("beacon_trust export: no trusted IPs — cleared Valkey snapshot")
        return []

    trust_ttl = _trust_ttl_seconds()
    persist_interval = getattr(settings, "BEACON_TRUST_PERSIST_INTERVAL_SECONDS", 60)
    valkey_ttl = trust_ttl + persist_interval + 120
    valkey_client.cache_set(VALKEY_KEY, entries, ttl=valkey_ttl)
    logger.debug("beacon_trust export: stored %d trusted IPs in Valkey", len(entries))
    return entries


def seed_beacon_trust_table() -> int:
    """Re-seed the agent's trusted-IP set from Valkey after a restart.

    Posts remaining TTLs so seed does not inflate every IP to a full window.
    Returns the number of IPs re-seeded.
    """
    if _shared_policy_state_active():
        logger.debug("beacon_trust re-seed skipped: shared HA policy state is authoritative")
        return 0
    raw = valkey_client.cache_get(VALKEY_KEY)
    if not raw or not isinstance(raw, list):
        logger.debug("beacon_trust re-seed: no IPs in Valkey")
        return 0

    # Support legacy `[ip, ...]`, `[[ip, ttl], ...]`, and
    # `[[ip, ttl, granted_age], ...]` snapshots.
    entries: list[list] = []
    default_ttl = _trust_ttl_seconds()
    for item in raw:
        if isinstance(item, (list, tuple)) and len(item) >= 3:
            entries.append([str(item[0]), int(item[1]), int(item[2])])
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            entries.append([str(item[0]), int(item[1]), 0])
        elif isinstance(item, str):
            entries.append([item, default_ttl, 0])

    if not entries:
        return 0

    # Debug reader caps bodies at 64 KiB. Batch by serialized size so large
    # [[ip, ttl], ...] snapshots still restore instead of truncating to
    # invalid JSON and seeding zero IPs.
    max_body = 48 * 1024
    batches: list[list[list]] = []
    current: list[list] = []
    current_size = 16  # {"entries":[]} overhead
    for entry in entries:
        piece = len(json.dumps(entry)) + 1
        if current and current_size + piece > max_body:
            batches.append(current)
            current = []
            current_size = 16
        current.append(entry)
        current_size += piece
    if current:
        batches.append(current)

    seeded = 0
    try:
        with httpx.Client(base_url=_agent_url(), timeout=3.0) as c:
            for batch in batches:
                r = c.post(
                    "/debug/page_protect/seed",
                    json={"entries": batch},
                    headers=debug_auth_headers(),
                )
                r.raise_for_status()
                body = r.json()
                if body.get("status") == "error":
                    raise RuntimeError(body.get("message") or "seed rejected")
                seeded += int(body.get("seeded", 0))
    except Exception as e:
        logger.warning("beacon_trust re-seed: agent unreachable: %s", e)
        return 0

    logger.info("beacon_trust re-seed: restored %d trusted IPs", seeded)
    return seeded


def _persist_loop() -> None:
    """Background loop that exports the trust table and re-seeds on agent restart."""
    global _last_boot_id
    while True:
        try:
            time.sleep(settings.BEACON_TRUST_PERSIST_INTERVAL_SECONDS)
            leader.pause_while_lost()
            boot_id = _fetch_boot_id()
            if boot_id and _last_boot_id and boot_id != _last_boot_id:
                logger.info(
                    "beacon_trust: agent boot-id changed (%s → %s); re-seeding",
                    _last_boot_id,
                    boot_id,
                )
                seed_beacon_trust_table()
            if boot_id:
                _last_boot_id = boot_id
            export_trust_table()
        except Exception as exc:
            logger.exception("beacon_trust persist loop error: %s", exc)


def start_beacon_trust_persist() -> None:
    """Start the background persistence thread."""
    global _last_boot_id
    _last_boot_id = _fetch_boot_id()
    thread = threading.Thread(target=_persist_loop, daemon=True)
    thread.start()
    logger.info("beacon_trust persist thread started")
