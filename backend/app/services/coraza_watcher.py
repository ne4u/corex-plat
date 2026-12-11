"""Restart helper for the policy-agent workload.

Renamed from coraza_watcher.restart_coraza_spoa — coraza_config.py calls this
after writing a fresh WAF config. Under the unified agent, the config is the
policy bundle and "restart" bounces the policy-agent container/pod.
"""

import logging

from ..core.config import get_settings
from .runtime import get_runtime

logger = logging.getLogger(__name__)
settings = get_settings()


def restart_policy_agent() -> bool:
    """Restart the policy-agent container/pod via the runtime backend."""
    if not getattr(settings, "POLICY_AGENT_AUTO_RESTART", True):
        logger.info("policy-agent auto-restart is disabled")
        return False
    runtime = get_runtime()
    return runtime.restart_agent()
