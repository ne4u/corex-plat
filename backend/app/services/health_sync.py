"""Keep Angie stream{} upstream ``down`` flags aligned with policy-agent probes.

HTTP upstreams in ``http{}`` are taken in and out of rotation at runtime via
xngin ``peer-down`` / ``peer-up`` CONTROL ops without rewriting ``angie.conf``
or reloading Angie (and must NOT carry config-level ``down``, which xngin
treats as administratively down and refuses to lift). L4 TCP upstreams in
``stream{}`` have no xngin group, so this watcher patches ``down`` flags inside
``stream{}`` only (and clears any legacy runtime ``down`` left in ``http{}``).
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import SessionLocal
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
_STREAM_START = re.compile(r"(?m)^[ \t]*stream\s*\{")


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


def _check_key(check: dict[str, Any]) -> str:
    return f"{check.get('backend')}/{check.get('server_name')}"


def _check_hostport(check: dict[str, Any]) -> str:
    return f"{check.get('address')}:{check.get('port')}"


def _address_host(address: str) -> str:
    if address.startswith("["):
        end = address.find("]")
        return address[1:end] if end != -1 else address
    if address.count(":") == 1:
        return address.rsplit(":", 1)[0]
    return address


def _match_check(address: str, unused: list[dict[str, Any]]) -> dict[str, Any] | None:
    exact = next((check for check in unused if _check_hostport(check) == address), None)
    if exact is not None:
        return exact
    host = _address_host(address)
    host_matches = [check for check in unused if str(check.get("address") or "") == host]
    if len(host_matches) == 1:
        return host_matches[0]
    return None


def _patch_upstream_block(block: str, checks: list[dict[str, Any]], down_keys: set[str]) -> str:
    lines = block.splitlines(keepends=True)
    server_indexes = [i for i, line in enumerate(lines) if _server_tokens(line)]
    if not server_indexes or not checks:
        return block

    assigned: dict[int, bool] = {}
    if len(server_indexes) == len(checks):
        for index, check in zip(server_indexes, checks):
            assigned[index] = _check_key(check) in down_keys
    else:
        unused = list(checks)
        for index in server_indexes:
            parsed = _server_tokens(lines[index])
            if parsed is None:
                continue
            address = parsed[1][1] if len(parsed[1]) > 1 else ""
            match = _match_check(address, unused)
            if match is None:
                continue
            unused.remove(match)
            assigned[index] = _check_key(match) in down_keys

    for index, down in assigned.items():
        lines[index] = set_server_line_down(lines[index], down)
    return "".join(lines)


def _stream_spans(config: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for match in _STREAM_START.finditer(config):
        depth = 0
        for index in range(match.end() - 1, len(config)):
            char = config[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    spans.append((match.start(), index + 1))
                    break
    return spans


def apply_health_down_flags(config: str, checks: list[dict[str, Any]], down_keys: set[str]) -> str:
    """Return ``config`` with ``stream{}`` probed servers' ``down`` flags matching ``down_keys``.

    ``http{}`` upstreams use xngin ``peer-down``/``peer-up`` at runtime, so
    their config-level ``down`` flags are always cleared (never set).
    ``checks`` must be the applied policy-agent health_checks, not pending
    database rows. Probe keys are ``backend/server_name`` from that bundle.
    """
    by_upstream: dict[str, list[dict[str, Any]]] = {}
    for check in checks:
        backend = str(check.get("backend") or "")
        if not backend or not check.get("server_name"):
            continue
        by_upstream.setdefault(_safe_name(backend), []).append(check)
    stream_ranges = _stream_spans(config)
    pieces: list[str] = []
    cursor = 0
    for name, start, end in _upstream_spans(config):
        pieces.append(config[cursor:start])
        block = config[start:end]
        upstream_checks = by_upstream.get(name)
        if upstream_checks:
            in_stream = any(s_start <= start and end <= s_end for s_start, s_end in stream_ranges)
            effective_down = down_keys if in_stream else set()
            block = _patch_upstream_block(block, upstream_checks, effective_down)
        pieces.append(block)
        cursor = end
    pieces.append(config[cursor:])
    return "".join(pieces)


def _read_applied_health_checks() -> list[dict[str, Any]] | None:
    """Applied probe identities. None means the applied bundle is missing."""
    applied = Path(f"{settings.POLICY_AGENT_CONFIG_PATH}.applied")
    if not applied.exists():
        return None
    try:
        payload = json.loads(applied.read_text())
    except (OSError, ValueError, TypeError):
        return None
    checks = payload.get("health_checks") if isinstance(payload, dict) else None
    if not isinstance(checks, list):
        return []
    return [check for check in checks if isinstance(check, dict)]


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
    """Patch applied Angie config when stream{} probe state disagrees with ``down`` flags.

    Returns True when the applied config or dataplane was updated.
    """
    global _reload_pending

    if not _reload_pending:
        preview = _read_applied_config()
        if not preview or (not _stream_spans(preview) and " down;" not in preview):
            return False

    snapshot = _agent_health_snapshot()
    if snapshot is None:
        return False

    down_keys = _down_servers_from_snapshot(snapshot)
    checks = _read_applied_health_checks()
    if checks is None:
        return False
    changed = False

    with _config_write_locked():
        current = _read_applied_config()
        if not current:
            return False
        patched = apply_health_down_flags(current, checks, down_keys)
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
