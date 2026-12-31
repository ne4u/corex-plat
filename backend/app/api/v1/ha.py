"""High Availability (HA) API routes.

Provides endpoints for viewing/updating HA configuration and monitoring
the health of all HA instances (Angie, Valkey, policy-agent).
"""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...core.valkey_client import cache_get, cache_set
from ...schemas.ha import (
    HaApplyResponse,
    HaConfigResponse,
    HaConfigUpdate,
    HaHealthSummary,
)
from ...services import ha as ha_service
from ..deps import get_current_user, get_db, rate_limit, require_admin

router = APIRouter(prefix="/ha", tags=["ha"])


@router.get("/config", response_model=HaConfigResponse)
def get_ha_config(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Return the current HA configuration.

    Available to any authenticated user. Includes HA enabled state, topology,
    replica counts, HAProxy instance inventory, keepalived settings, and
    Valkey Sentinel settings.
    """
    return ha_service.get_ha_config(db)


@router.put("/config", response_model=HaConfigResponse)
def update_ha_config(
    update: HaConfigUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Update HA configuration (admin only).

    Accepts a partial update — only the provided fields are written to the
    DB settings table. After updating, regenerates keepalived configs and
    returns the new full config.
    """
    try:
        ha_service.update_ha_config(db, update.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    # Sentinel topology may have changed: the backend Valkey client must
    # reconnect through the same effective topology the agent bundle uses,
    # otherwise CAPTCHA contexts split across two stores.
    from ...core import valkey_client

    valkey_client.refresh_topology()
    # Regenerate keepalived configs with the new settings
    ha_service.write_keepalived_configs(db)
    return ha_service.get_ha_config(db)


@router.get("/health", response_model=HaHealthSummary)
def get_ha_health(
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """Return aggregated health across all HA instances.

    Available to any authenticated user. Cached in Valkey for 5 seconds
    (key ``ha:health``) to avoid hammering the Data Plane API on rapid
    auto-refresh polls.
    """
    cached = cache_get("ha:health")
    if cached is not None:
        return cached
    result = ha_service.get_ha_health(db)
    cache_set("ha:health", result, ttl=5)
    return result


@router.post("/apply", response_model=HaApplyResponse)
def apply_ha_config(
    db: Session = Depends(get_db),
    user=Depends(require_admin),
    _=Depends(rate_limit),
):
    """Push the current configuration to all HAProxy instances (admin only).

    Triggers ``write_config`` which generates the config, validates it,
    writes files to disk, and pushes to every instance's Data Plane API.
    Returns per-instance push results.
    """
    from ...services.proxy_engine import applied_config, apply_locked, undo_apply, write_config

    try:
        from ...services import ha as _ha
        from ...services import node_sync

        with apply_locked():
            before = applied_config(db)
            written = {}
            config = write_config(db, created_by=getattr(user, "username", None), written=written)
            # write_config already pushed to all instances; collect results
            swarm = getattr(_ha.settings, "SWARM_MODE", False)
            # A node without the files must not get the config.
            failed = written.get("files_failed", {}) if swarm else node_sync.send_files(db)
            push_results = _ha.push_config_to_all_instances(db, config, failed)
            results = [r for name, r in push_results.items() if name not in failed]
            if results and all(r.get("rejected") for r in results):
                undo_apply(db, before, written)
            elif not swarm:
                # The policy bundle, for the nodes that took the config.
                skip = {name for name, r in push_results.items() if r.get("status") != "ok"}
                for name, error in node_sync.sync_nodes(db, in_apply=True, skip=skip).items():
                    push_results[name] = {"status": "error", "message": error}
        return HaApplyResponse(
            status="ok",
            results=push_results,
        )
    except Exception as e:
        return HaApplyResponse(
            status="error",
            error=str(e),
        )
