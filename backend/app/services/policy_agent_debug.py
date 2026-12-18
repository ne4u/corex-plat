"""Aggregate policy-agent debug/stats for the System → Policy Agent UI.

Proxies the agent's authenticated ``/debug/*`` surface so the browser never
talks to ``POLICY_AGENT_DEBUG_URL`` directly (token stays server-side).
"""

from __future__ import annotations

import logging
from typing import Any

from .stick_tables import _agent_get

logger = logging.getLogger(__name__)


def get_policy_agent_overview() -> dict[str, Any]:
    """Return a single payload for the Policy Agent system tab.

    ``stats`` is the enriched ``/debug/stats`` document (bundle, bans,
    XNAP counters, health summary). Additional endpoints fill gaps when
    the agent is older or a section failed independently.
    """
    stats = _agent_get("/debug/stats")
    if not isinstance(stats, dict):
        return {
            "available": False,
            "error": "policy-agent debug API unreachable",
            "stats": None,
            "health": None,
            "state": None,
        }

    health = _agent_get("/debug/health")
    state = _agent_get("/debug/state")

    # Prefer inline bundle/health summaries from stats; fall back to
    # dedicated endpoints for older agents that only expose those paths.
    if not isinstance(stats.get("bundle"), dict):
        bundle = _agent_get("/debug/bundle")
        if isinstance(bundle, dict):
            stats["bundle"] = bundle

    xdp = _agent_get("/debug/xdp")

    return {
        "available": True,
        "error": None,
        "stats": stats,
        "health": health if isinstance(health, dict) else None,
        "state": state if isinstance(state, dict) else None,
        "xdp": xdp if isinstance(xdp, dict) else None,
    }
