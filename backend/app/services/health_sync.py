"""Keep Angie upstream ``down`` flags aligned with policy-agent health checks.

OSS Angie cannot mark a peer up or down at runtime. Config generation writes
``down`` from the current probe snapshot, but a later recovery or failure does
not rewrite the applied config on its own. This watcher patches only those
runtime flags on the last applied config and reloads Angie, leaving pending
user changes unapplied.
"""

from __future__ import annotations

import logging
import os
import re
import tempfile
import threading
from pathlib import Path

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import SessionLocal
from ..models.proxy import Backend
from .angie import (
    _agent_health_snapshot,
    _config_write_locked,
    _down_servers_from_snapshot,
    _safe_name,
    reload_angie,
    validate_config_text,
)

logger = logging.getLogger(__name__)
settings = get_settings()

HEALTH_SYNC_INTERVAL_SECONDS = 2.0

_stop = threading.Event()
_thread: threading.Thread | None = None
_reload_pending = False

_UPSTREAM_START = re.compile(r"(?m)^(?P<indent>[ \t]*)upstream\s+(?P<name>\S+)\s*\{")


def _server_tokens(line: str) -> tuple[str, list[str], str] | None:
    stripped = line.strip()
    if not stripped.startswith("server ") or not stripped.endswith(";"):
        return None
    indent = line[: len(line) - len(line.lstrip())]
    newline = "\n" if line.endswith("\n") else ""
    tokens = stripped[:-1].split()
    return indent, tokens, newline


def set_server_line_down(line: str, down: bool) -> str:
    parsed = _server_tokens(line)
    if parsed is None:
        return line
    indent, tokens, newline = parsed
    tokens = [token for token in tokens if token != "down"]
    if down:
        tokens.append("down")
    return f"{indent}{' '.join(tokens)};{newline}"


def normalize_angie_runtime_health(text: str) -> str:
    """Drop runtime ``down`` flags so health flaps are not treated as user edits."""
    return "".join(
        set_server_line_down(line, False) if _server_tokens(line) else line
        for line in text.splitlines(keepends=True)
    )


def _upstream_spans(config: str) -> list[tuple[str, int, int]]:
    spans: list[tuple[str, int, int]] = []
    for match in _UPSTREAM_START.finditer(config):
        depth = 0
        for index in range(match.end() - 1, len(config)):
            char = config[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    spans.append((match.group("name"), match.start(), index + 1))
                    break
    return spans


def _patch_upstream_block(block: str, servers: list, backend_name: str, down_keys: set[str]) -> str:
    lines = block.splitlines(keepends=True)
    server_indexes = [i for i, line in enumerate(lines) if _server_tokens(line)]
    if not server_indexes:
        return block

    assigned: dict[int, bool] = {}
    if len(server_indexes) == len(servers):
        for index, server in zip(server_indexes, servers):
            assigned[index] = f"{backend_name}/{server.name}" in down_keys
    else:
        unused = list(servers)
        for index in server_indexes:
            parsed = _server_tokens(lines[index])
            if parsed is None:
                continue
            address = parsed[1][1] if len(parsed[1]) > 1 else ""
            match = next(
                (
                    server for server in unused
                    if f"{server.address}:{server.port}" == address
                ),
                None,
            )
            if match is None:
                continue
            unused.remove(match)
            assigned[index] = f"{backend_name}/{match.name}" in down_keys

    for index, down in assigned.items():
        lines[index] = set_server_line_down(lines[index], down)
    return "".join(lines)


def apply_health_down_flags(config: str, backends: list[Backend], down_keys: set[str]) -> str:
    """Return ``config`` with each backend server's ``down`` flag matching ``down_keys``."""
    by_upstream = {_safe_name(backend.name): backend for backend in backends}
    pieces: list[str] = []
    cursor = 0
    for name, start, end in _upstream_spans(config):
        pieces.append(config[cursor:start])
        block = config[start:end]
        backend = by_upstream.get(name)
        if backend is not None:
            block = _patch_upstream_block(block, list(backend.servers), backend.name, down_keys)
        pieces.append(block)
        cursor = end
    pieces.append(config[cursor:])
    return "".join(pieces)


def _read_applied_config() -> str:
    path = Path(settings.ANGIE_CONFIG_PATH)
    applied = Path(f"{path}.applied")
    source = applied if applied.exists() else path
    if not source.exists():
        return ""
    return source.read_text()


def _atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    with os.fdopen(fd, "w") as handle:
        handle.write(text)
    os.replace(tmp, path)


def sync_health_down_flags(db: Session) -> bool:
    """Patch applied Angie config when probe state disagrees with ``down`` flags.

    Returns True when the applied config or dataplane was updated.
    """
    global _reload_pending

    snapshot = _agent_health_snapshot()
    if snapshot is None:
        return False

    down_keys = _down_servers_from_snapshot(snapshot)
    backends = db.query(Backend).all()
    changed = False

    with _config_write_locked():
        current = _read_applied_config()
        if not current:
            return False
        patched = apply_health_down_flags(current, backends, down_keys)
        if patched != current:
            ok, output = validate_config_text(patched)
            if not ok:
                logger.warning("Health-driven Angie config failed validation: %s", output)
                return False
            cfg_path = Path(settings.ANGIE_CONFIG_PATH)
            _atomic_write(cfg_path, patched)
            _atomic_write(Path(f"{cfg_path}.applied"), patched)
            if getattr(settings, "SWARM_MODE", False):
                from . import ha as ha_service

                for name, result in ha_service.push_config_to_all_instances(db, patched).items():
                    if result.get("status") == "error":
                        logger.warning("health config push to %s failed: %s", name, result.get("message"))
            changed = True
            _reload_pending = True
            logger.info("Updated Angie down flags from health checks: %s", sorted(down_keys) or "none down")

    if _reload_pending:
        result = reload_angie(reload_agent=False)
        if result.get("status") == "ok":
            _reload_pending = False
            changed = True
        else:
            logger.warning("Health-driven Angie reload failed: %s", result.get("message"))
    return changed


def _loop() -> None:
    while not _stop.wait(HEALTH_SYNC_INTERVAL_SECONDS):
        db = SessionLocal()
        try:
            sync_health_down_flags(db)
        except Exception:
            logger.exception("Health-driven Angie sync failed")
        finally:
            db.close()


def start_health_sync() -> None:
    """Start the leader watcher that applies probe up/down transitions."""
    global _thread
    if _thread is not None and _thread.is_alive():
        return
    _stop.clear()
    db = SessionLocal()
    try:
        sync_health_down_flags(db)
    except Exception:
        logger.exception("Initial health-driven Angie sync failed")
    finally:
        db.close()
    _thread = threading.Thread(target=_loop, daemon=True, name="health-sync")
    _thread.start()


def stop_health_sync() -> None:
    global _thread
    _stop.set()
    thread = _thread
    if thread is not None and thread.is_alive():
        thread.join(timeout=HEALTH_SYNC_INTERVAL_SECONDS + 1)
    _thread = None
