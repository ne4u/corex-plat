"""Keep the nodes that have a data folder of their own up to date.

An Apply writes angie.conf, the policy bundle and the files they refer to (WAF
rules, lists, GeoIP databases) next to this API. Nodes that do not share that
folder get them through their receiver (angie/receiver.py): right after an
Apply, and from a background job that compares checksums. The job also catches
up a node that was down, and sends files that change without an Apply.

On Kubernetes all pods share the folder, and each has an API that can apply.
There is nothing to send then, but the Angie of the other pods has to reload.

Certificates are not sent: they include private keys, and the receiver usually
has no TLS. Nodes need CERT_DIR on shared storage.
"""

import hashlib
import json
import logging
import os
import re
import threading
import time
import uuid
from collections.abc import Collection
from contextlib import nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy.orm import Session

from ..core import leader
from ..core.config import get_settings
from ..core.database import SessionLocal
from . import dataplane
from . import ha as ha_service
from .settings import get_setting, set_setting

logger = logging.getLogger(__name__)
settings = get_settings()

INTERVAL_SECONDS = 30
# A config that a node rejected is not sent again before this, unless it or
# another file changes: every try costs a config test.
RETRY_REJECTED_SECONDS = 600
# What the receiver takes next to the config (its SYNC_FILES).
SYNC_FILES = re.compile(r"[\w-][\w.-]*\.mmdb|page-protect-beacon\.js")

# Settings: when Angie was last reloaded here without a new config, and up to
# which of these reloads each node has done them (JSON). Any API worker can
# reload, and the job runs in only one.
RELOAD_WANTED = "node_reload_wanted"
RELOAD_DONE = "node_reload_done"

_stop = threading.Event()
_wake = threading.Event()
_thread: threading.Thread | None = None

# Of the background job and the Applies in this process, by node name.
_rejected: dict[str, tuple[str, float, dict[str, Any]]] = {}
_reported: dict[str, str | None] = {}
_not_sent: set[Path] = set()  # logged already
_loaded: dict[str, str] = {}  # the config with which a pod last reloaded

_hashes: dict[str, tuple[tuple[int, int, int], str]] = {}


class NodeError(Exception):
    pass


def _swarm() -> bool:
    return bool(getattr(settings, "SWARM_MODE", False))


def active(db: Session) -> bool:
    return dataplane._enabled() and (_swarm() or ha_service.is_ha_enabled(db))


# ---------------------------------------------------------------------------
# Local files
# ---------------------------------------------------------------------------


def _config_file() -> Path:
    """Config of the installed engine, from this module's settings object."""
    from .proxy_engine import is_haproxy

    path = settings.HAPROXY_CONFIG_PATH if is_haproxy() else settings.ANGIE_CONFIG_PATH
    return Path(path)


def _data_dir() -> Path:
    return Path(os.path.abspath(_config_file())).parent


def _sha256(path: Path) -> str:
    """Files are only read again when they change."""
    st = path.stat()
    stamp = (st.st_mtime_ns, st.st_ino, st.st_size)
    known = _hashes.get(str(path))
    if known and known[0] == stamp:
        return known[1]
    with open(path, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    _hashes[str(path)] = (stamp, digest)
    return digest


def _local_files() -> dict[str, Path]:
    """What a node needs besides config and bundle, by its path there."""
    files: dict[str, Path] = {}
    # The bundle names these folders as they are called on a node.
    for name, folder in (
        ("crs", settings.CRS_DIR),
        ("custom-rules", settings.CUSTOM_RULES_DIR),
        ("lists", settings.SECURITY_LISTS_DIR),
    ):
        root = Path(os.path.abspath(folder))
        for parent, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            for n in names:
                path = Path(parent, n)
                if not n.startswith(".") and path.is_file() and not path.is_symlink():
                    files[f"{name}/{path.relative_to(root).as_posix()}"] = path
    # And these files by their full path here.
    for file in (
        settings.GEOIP_DB_PATH,
        settings.GEOIP_CITY_DB_PATH,
        settings.ASN_DB_PATH,
        settings.PAGE_PROTECT_BEACON_JS_PATH,
    ):
        path = Path(os.path.abspath(file))
        if not path.is_file() or not path.stat().st_size:
            continue
        if path.parent == _data_dir() and SYNC_FILES.fullmatch(path.name):
            files[path.name] = path
        elif path not in _not_sent:
            _not_sent.add(path)
            logger.warning("%s is not sent to other nodes: only files directly in %s are", path, _data_dir())
    return files


# ---------------------------------------------------------------------------
# One node
# ---------------------------------------------------------------------------


def _client(node: ha_service.HaproxyInstance) -> httpx.Client:
    client = dataplane._client(node.url, node.user, node.password)
    # An Apply waits for this: do not let a node that is down hold it up.
    client.timeout = httpx.Timeout(30.0, connect=5.0)
    return client


def _checked(response: httpx.Response, what: str) -> httpx.Response:
    if response.is_success:
        return response
    try:
        detail = response.json()["message"]
    except Exception:
        detail = f"HTTP {response.status_code}"
    raise NodeError(f"{what}: {detail}")


def _node_state(client: httpx.Client) -> dict[str, Any]:
    """The checksums of the node's files, or `shared` if it uses our folder."""
    probe = uuid.uuid4().hex
    mark = _data_dir() / f".node-probe-{probe}"
    mark.touch()
    try:
        response = client.get("/files", params={"probe": probe})
    finally:
        mark.unlink(missing_ok=True)
    if response.status_code == 404:
        raise NodeError("its Angie image is too old to receive files; update it")
    return _checked(response, "could not list its files").json()


def _send_files(client: httpx.Client, there: dict[str, str]) -> tuple[int, list[str]]:
    """Returns how many were sent, and what the node has too many. `there` must
    be from before this call: a file that is added meanwhile is not too many."""
    here = _local_files()
    sent = 0
    for name, path in here.items():
        try:
            digest = _sha256(path)
            if there.get(name) == digest:
                continue
            with open(path, "rb") as f:
                response = client.put(f"/files/{quote(name)}", content=f, headers={"X-Sha256": digest})
        except FileNotFoundError:
            continue  # deleted meanwhile
        _checked(response, f"could not send {name}")
        sent += 1
    return sent, [name for name in there if "/" in name and name not in here]


def _send_config(node: ha_service.HaproxyInstance, state: dict[str, Any], retry: bool) -> bool:
    """Send angie.conf and then the bundle, if they differ. Returns whether
    Angie was reloaded."""
    reloaded = False
    to = {"base_url": node.url, "user": node.user, "password": node.password}
    config = _config_file()
    if config.exists() and (digest := _sha256(config)) != state.get("config"):
        known = _rejected.get(node.name)
        if known and not retry and known[0] == digest and time.monotonic() - known[1] < RETRY_REJECTED_SECONDS:
            result = known[2]
        else:
            result = dataplane.push_config(config.read_bytes().decode(), **to)
            _rejected.pop(node.name, None)
            if result.get("rejected"):
                _rejected[node.name] = (digest, time.monotonic(), result)
        if result.get("status") == "error":
            # Its bundle stays too: the two belong together.
            raise NodeError(result["message"])
        reloaded = True
    bundle = Path(settings.POLICY_AGENT_CONFIG_PATH)
    if bundle.exists() and _sha256(bundle) != state.get("bundle"):
        result = dataplane.push_bundle(bundle.read_bytes().decode(), **to)
        if result.get("status") == "error":
            raise NodeError(result["message"])
    return reloaded


def _reload_pod(node: ha_service.HaproxyInstance, reload: bool) -> None:
    """Reload a pod that uses our folder, if the config changed. Without
    Kubernetes, such a node is our own Angie, which the Apply has reloaded."""
    pod, config = settings.COREX_POD_NAME, _config_file()
    if not pod or _swarm() or not config.exists():
        return
    digest = _sha256(config)
    if reload or (node.name != pod and _loaded.get(node.name) != digest):
        result = dataplane.reload_remote(node.url, node.user, node.password)
        if result.get("status") == "error":
            raise NodeError(result["message"])
        _loaded[node.name] = digest


def _sync_node(node: ha_service.HaproxyInstance, *, in_apply: bool, reload: bool) -> None:
    from .proxy_engine import apply_locked, refuse_mixed_peer

    try:
        refuse_mixed_peer(dataplane.get_info(node.url, node.user, node.password))
    except ValueError as exc:
        raise NodeError(str(exc)) from exc

    with _client(node) as client:
        state = _node_state(client)
        if state.get("shared"):
            _reload_pod(node, reload)
            return
        sent, extra = _send_files(client, state["files"])
        # Files that an Apply is still trying out may go back.
        with nullcontext() if in_apply else apply_locked():
            reloaded = _send_config(node, state, retry=in_apply or bool(sent))
            # After it: until now the node's policy could refer to them. And
            # before the next Apply, which can drop files that this one needs.
            here = _local_files()
            for name in extra:
                if name not in here:
                    _checked(client.delete(f"/files/{quote(name)}"), f"could not delete {name}")
        if reload and not reloaded:
            result = dataplane.reload_remote(node.url, node.user, node.password)
            if result.get("status") == "error":
                raise NodeError(result["message"])


# ---------------------------------------------------------------------------
# All nodes
# ---------------------------------------------------------------------------


def _each(nodes: list[ha_service.HaproxyInstance], work) -> dict[str, str]:
    """Returns the errors by node name. Logs an error once, not every time."""
    errors: dict[str, str] = {}
    for node in nodes:
        try:
            work(node)
        except Exception as e:
            errors[node.name] = str(e) or type(e).__name__
        error = errors.get(node.name)
        if error and _reported.get(node.name) != error:
            logger.warning("Node %s is not up to date: %s", node.name, error)
        elif not error and _reported.get(node.name):
            logger.info("Node %s is up to date again", node.name)
        _reported[node.name] = error
    return errors


def sync_nodes(db: Session, *, in_apply: bool = False, skip: Collection[str] = ()) -> dict[str, str]:
    """Bring all nodes, but not those in `skip`, to what is applied here.
    Returns the errors by node name. `in_apply`: the caller holds
    `apply_locked`."""
    if not active(db):
        return {}
    nodes = [node for inst in ha_service.get_haproxy_instances(db) if inst.name not in skip
             for node in ha_service.replicas(inst)]
    # From before the nodes reload: a later request is for the next time.
    wanted = get_setting(db, RELOAD_WANTED)
    done = json.loads(get_setting(db, RELOAD_DONE) or "{}")
    if not in_apply:
        db.rollback()  # do not hold a transaction while files are sent
    errors = _each(nodes, lambda node: _sync_node(
        node, in_apply=in_apply, reload=bool(wanted) and done.get(node.name) != wanted))
    now_done = done | {node.name: wanted for node in nodes if node.name not in errors}
    if wanted and now_done != done:
        set_setting(db, RELOAD_DONE, json.dumps(now_done))
    return errors


def send_files(db: Session) -> dict[str, str]:
    """Only the files that config and bundle refer to, before these are sent.
    Returns the errors by the name of the configured instance."""
    def work(node: ha_service.HaproxyInstance) -> None:
        with _client(node) as client:
            state = _node_state(client)
            if not state.get("shared"):
                _send_files(client, state["files"])

    if not active(db):
        return {}
    failed = {inst.name: _each(ha_service.replicas(inst), work) for inst in ha_service.get_haproxy_instances(db)}
    return {name: "; ".join(errors.values()) for name, errors in failed.items() if errors}


def request_reload() -> None:
    """Angie was reloaded here without an Apply, for example for a new
    certificate: the other nodes need that too."""
    with SessionLocal() as db:
        if active(db):
            set_setting(db, RELOAD_WANTED, datetime.now(UTC).isoformat())
    _wake.set()


def _loop() -> None:
    while not _stop.is_set():
        _wake.wait(INTERVAL_SECONDS)
        _wake.clear()
        leader.pause_while_lost(_stop)
        if _stop.is_set():
            return
        try:
            with SessionLocal() as db:
                sync_nodes(db)
        except Exception:
            logger.exception("Node sync failed")


def start_node_sync() -> None:
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, daemon=True, name="node-sync")
    _thread.start()


def stop_node_sync() -> None:
    _stop.set()
    _wake.set()
    if _thread:
        _thread.join(timeout=5)
