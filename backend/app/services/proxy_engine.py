"""Which data-plane proxy this install runs, and the calls that follow it.

The engine is chosen at install (`COREX_PROXY_ENGINE`, default Angie) and is
read-only afterwards. Generate, write, apply, validate, reload, stats, health,
and runtime commands go through this module so the rest of the control plane
does not import one proxy by name.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from sqlalchemy.orm import Session

from ..core.config import get_settings

logger = logging.getLogger(__name__)

ENGINES = ("angie", "haproxy")
DEFAULT_ENGINE = "angie"
SETTING_KEY = "proxy_engine"


def normalize_engine(value: str | None) -> str:
    """`angie` or `haproxy`. Empty and unknown values are Angie."""
    text = (value or "").strip().lower()
    return text if text in ENGINES else DEFAULT_ENGINE


def installed_engine(db: Session | None = None) -> str:
    """The engine this process was installed with.

    The settings table wins when it has a value, then the environment.
    Missing both means Angie, which is every existing install.
    """
    if db is not None:
        try:
            from .settings import get_setting

            stored = get_setting(db, SETTING_KEY)
            if stored:
                return normalize_engine(stored)
        except Exception:
            logger.debug("proxy_engine setting unreadable", exc_info=True)
    env = os.environ.get("COREX_PROXY_ENGINE") or getattr(get_settings(), "COREX_PROXY_ENGINE", "")
    return normalize_engine(env)


def is_haproxy(db: Session | None = None) -> bool:
    return installed_engine(db) == "haproxy"


def engine_label(engine: str | None = None) -> str:
    return "HAProxy" if (engine or installed_engine()) == "haproxy" else "Angie"


def config_filename(db: Session | None = None) -> str:
    return "haproxy.cfg" if is_haproxy(db) else "angie.conf"


def config_path(db: Session | None = None) -> str:
    settings = get_settings()
    if is_haproxy(db):
        return settings.HAPROXY_CONFIG_PATH
    return settings.ANGIE_CONFIG_PATH


def container_name() -> str:
    """Docker / host service that runs the installed proxy."""
    settings = get_settings()
    named = os.environ.get("DATAPLANE_CONTAINER_NAME") or getattr(settings, "DATAPLANE_CONTAINER_NAME", "")
    if named:
        return named
    if is_haproxy():
        return os.environ.get("HAPROXY_CONTAINER_NAME") or getattr(settings, "HAPROXY_CONTAINER_NAME", "dataplane")
    return os.environ.get("ANGIE_CONTAINER_NAME") or getattr(settings, "ANGIE_CONTAINER_NAME", "angie")


def k8s_container_name() -> str:
    settings = get_settings()
    named = getattr(settings, "K8S_DATAPLANE_CONTAINER", "") or ""
    if named:
        return named
    return getattr(settings, "K8S_ANGIE_CONTAINER", "angie")


def host_service_name() -> str:
    """Bare-host service. `dataplane` is the slot; `angie` stays the Angie alias."""
    settings = get_settings()
    named = getattr(settings, "DATAPLANE_HOST_SERVICE", "") or ""
    if named:
        return named
    return "dataplane"


def validate_command(config_path_value: str) -> list[str]:
    if is_haproxy():
        return ["haproxy", "-c", "-f", config_path_value]
    return ["angie", "-t", "-c", config_path_value]


def version_command() -> list[str]:
    return ["haproxy", "-vv"] if is_haproxy() else ["angie", "-V"]


def reload_signal() -> str:
    """HAProxy master reload is SIGUSR2; Angie reloads on SIGHUP."""
    return "USR2" if is_haproxy() else "HUP"


def generate_config(db: Session) -> str:
    if is_haproxy(db):
        from . import haproxy

        return haproxy.generate_config(db)
    from .angie import generate_config as generate_angie

    return generate_angie(db)


def write_config(db: Session, **kwargs: Any) -> str:
    if is_haproxy(db):
        from . import haproxy

        return haproxy.write_config(db, **kwargs)
    from .angie import write_config as write_angie

    return write_angie(db, **kwargs)


def apply_config(db: Session, **kwargs: Any) -> dict[str, Any]:
    if is_haproxy(db):
        from . import haproxy

        return haproxy.apply_config(db, **kwargs)
    from .angie import apply_config as apply_angie

    return apply_angie(db, **kwargs)


def validate_config_text(config_text: str, db: Session | None = None) -> tuple[bool, str]:
    if is_haproxy(db):
        from . import haproxy

        return haproxy.validate_config_text(config_text)
    from .angie import validate_config_text as validate_angie

    return validate_angie(config_text)


def reload_proxy(*, reload_agent: bool = True, db: Session | None = None) -> dict[str, Any]:
    if is_haproxy(db):
        from . import haproxy

        return haproxy.reload_haproxy(reload_agent=reload_agent)
    from .angie import reload_angie

    return reload_angie(reload_agent=reload_agent)


def applied_config(db: Session):
    if is_haproxy(db):
        from . import haproxy

        return haproxy.applied_config(db)
    from .angie import applied_config as angie_applied

    return angie_applied(db)


def apply_locked(db: Session | None = None):
    if is_haproxy(db):
        from . import haproxy

        return haproxy.apply_locked()
    from .angie import apply_locked as angie_locked

    return angie_locked()


def reload_angie(*, reload_agent: bool = True) -> dict[str, Any]:
    """Name kept for callers that still say reload_angie."""
    return reload_proxy(reload_agent=reload_agent)


def revert_to_applied_config(db: Session, created_by: str | None = None) -> dict[str, Any]:
    from . import snapshots

    snapshots.load_config_snapshot(db)
    return apply_config(db, created_by=created_by)


def rollback_to_snapshot(db: Session, snapshot_id: int, created_by: str | None = None) -> dict[str, Any]:
    from ..models.models import ConfigSnapshot
    from . import snapshots

    snap = db.get(ConfigSnapshot, snapshot_id)
    if not snap:
        raise ValueError(f"Snapshot {snapshot_id} not found")
    if not snap.snapshot_path:
        raise ValueError(
            f"Snapshot {snapshot_id} is only kept as a history entry. Its configuration is gone, "
            "because there were more than the maximum number of snapshots, or because the "
            "history came from a backup without secrets."
        )
    snapshots.load_config_snapshot(db, snap.snapshot_path)
    return apply_config(db, created_by=created_by, comment=f"Rollback to snapshot {snapshot_id}")


def left_out_listeners(db: Session) -> list[str]:
    if is_haproxy(db):
        return []
    from .angie import left_out_listeners as angie_left_out

    return angie_left_out(db)


def undo_apply(db: Session, before: Any, written: dict[str, Any]) -> None:
    if is_haproxy(db):
        from . import haproxy

        haproxy.undo_apply(db, before, written)
        return
    from .angie import undo_apply as angie_undo

    angie_undo(db, before, written)


def record_install_engine(db: Session) -> str:
    """Copy the install choice into settings on first boot. Never changes it."""
    from .settings import get_setting, set_setting

    env_engine = normalize_engine(
        os.environ.get("COREX_PROXY_ENGINE") or getattr(get_settings(), "COREX_PROXY_ENGINE", DEFAULT_ENGINE)
    )
    stored = get_setting(db, SETTING_KEY)
    if stored:
        current = normalize_engine(stored)
        if current != env_engine and os.environ.get("COREX_PROXY_ENGINE"):
            logger.error(
                "Install engine is %s but COREX_PROXY_ENGINE is %s; keeping the recorded engine",
                current,
                env_engine,
            )
        return current
    set_setting(db, SETTING_KEY, env_engine)
    return env_engine


def refuse_engine_change(requested: str | None, db: Session | None = None) -> None:
    """Raise ValueError if `requested` would switch a live install."""
    if requested is None or str(requested).strip() == "":
        return
    wanted = str(requested).strip().lower()
    if wanted not in ENGINES:
        raise ValueError("proxy_engine must be angie or haproxy")
    current = installed_engine(db)
    if wanted != current:
        raise ValueError(
            f"This install runs {engine_label(current)}. "
            "Changing the proxy is a new install, not a setting."
        )


def peer_engine_from_info(info: dict[str, Any] | None) -> str | None:
    """Engine a remote receiver reports, or None if it does not say."""
    if not info:
        return None
    raw = info.get("proxy_engine") or info.get("proxy")
    if isinstance(raw, str) and raw.strip().lower() in ENGINES:
        return raw.strip().lower()
    path = str(info.get("config_path") or "")
    if path.endswith("haproxy.cfg"):
        return "haproxy"
    if path.endswith("angie.conf"):
        return "angie"
    return None


def refuse_mixed_peer(info: dict[str, Any] | None, db: Session | None = None) -> None:
    peer = peer_engine_from_info(info)
    if peer is None:
        return
    current = installed_engine(db)
    if peer != current:
        raise ValueError(
            f"HA peer runs {engine_label(peer)}; this install runs {engine_label(current)}. "
            "Mixed engines are not allowed."
        )
