"""Config lifecycle and preview helpers."""

import difflib
import logging
import os
import threading
from collections.abc import Callable
from typing import Any

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.models import Setting
from ..models.tasks import ConfigSnapshot
from ..schemas.config import (
    ConfigApplyResponse,
    ConfigRevertResponse,
    ConfigSnapshotResponse,
    ConfigSnapshotRollbackResponse,
)
from ..services.angie import generate_config
from ..services.health_sync import normalize_angie_runtime_health
from ..services.policy_agent import generate_bundle
from ..services.settings import get_setting, set_setting
from ..services.tasks import get_task, queue_task

logger = logging.getLogger(__name__)


def _artifact_texts_differ(label: str, left: str, right: str) -> bool:
    if label == "angie.conf":
        return normalize_angie_runtime_health(left) != normalize_angie_runtime_health(right)
    return left != right


def _applied_snapshot_path(path: str) -> str:
    return f"{path}.applied"


def _ensure_applied_snapshot(path: str, generated: str) -> None:
    applied_path = _applied_snapshot_path(path)
    if os.path.exists(applied_path):
        return
    os.makedirs(os.path.dirname(applied_path), exist_ok=True)
    with open(applied_path, "w") as f:
        f.write(generated)


def _read_current_config(path: str) -> str:
    applied_path = _applied_snapshot_path(path)
    if os.path.exists(applied_path):
        with open(applied_path, encoding="utf-8", errors="replace") as f:
            return f.read()
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    return ""


def _config_status_data(db: Session) -> tuple[bool, dict[str, str], dict[str, str]]:
    cfg = get_settings()
    # Two generated artifacts replace the old haproxy.cfg/coraza.cfg/
    # coraza-spoa.yaml/risk_rules_data.lua/varnish.vcl set: the policy-agent
    # bundle carries WAF profiles, security rules, lists, rate limits, and
    # risk config as JSON; angie.conf carries caching (proxy_cache zones).
    files: list[tuple[str, str, Any]] = [
        ("angie.conf", cfg.ANGIE_CONFIG_PATH, generate_config),
        ("policy-agent.json", cfg.POLICY_AGENT_CONFIG_PATH, generate_bundle),
    ]

    # MCP Gateway config bundle — compared as decrypted plaintext because
    # Fernet uses a random IV (ciphertext comparison would always show a diff).
    # Wrapped in try/except so MCP failures don't break the entire config
    # status/diff system (e.g. MCP_SECRETS_KEY not set, bundle build error).
    mcp_on = get_setting(db, "mcp_gateway_enabled", str(cfg.MCP_GATEWAY_ENABLED)).lower() in ("true", "1", "yes")
    mcp_current = ""
    mcp_generated = ""
    mcp_failed = False
    if mcp_on:
        try:
            from ..services.mcp_config import generate_mcp_bundle_text, read_applied_mcp_bundle

            mcp_generated = generate_mcp_bundle_text(db)
            mcp_current = read_applied_mcp_bundle()
        except Exception:
            mcp_failed = True

    # Vector log pipeline — compared on full text for the unapplied flag (a
    # changed credential still triggers the banner), but only the redacted
    # text is surfaced in diffs/previews so secrets never leak. Skipped
    # entirely when the pipeline is not configured (no sources enabled and
    # no sinks) so the banner doesn't fire on installs that never use it.
    v_current_raw = ""
    v_generated_raw = ""
    vector_failed = False
    vector_active = False
    try:
        from ..services.vector_pipeline import generate_vector_toml, redact_vector_text, vector_pipeline_active

        vector_active = vector_pipeline_active(db)
        if vector_active:
            v_generated_raw, _v_secrets = generate_vector_toml(db)
            v_current_raw = _read_current_config(cfg.VECTOR_CONFIG_PATH)
    except Exception:
        vector_failed = True

    current: dict[str, str] = {}
    generated: dict[str, str] = {}
    unapplied = False

    for label, path, generator in files:
        gen = generator(db)
        generated[label] = gen
        cur = _read_current_config(path)
        current[label] = cur
        if _artifact_texts_differ(label, cur, gen):
            unapplied = True

    # The policy-agent bundle embeds Valkey/Sentinel credentials and
    # internal tokens. Compare raw text for the unapplied flag (already
    # done above) but only expose redacted copies in status/diff payloads.
    from ..services.policy_agent import redact_bundle_text

    for store in (current, generated):
        if store.get("policy-agent.json"):
            store["policy-agent.json"] = redact_bundle_text(store["policy-agent.json"])

    if vector_active and not vector_failed:
        current["vector.toml"] = redact_vector_text(v_current_raw)
        generated["vector.toml"] = redact_vector_text(v_generated_raw)
        if v_current_raw != v_generated_raw:
            unapplied = True

    # MCP bundle comparison (decrypted plaintext). If bundle generation failed,
    # treat as unapplied so the banner shows (the user needs to apply or fix
    # the MCP config), but don't include a broken diff entry.
    if mcp_on:
        if mcp_failed:
            unapplied = True
        else:
            current["mcp-bundle.json"] = mcp_current
            generated["mcp-bundle.json"] = mcp_generated
            if mcp_current != mcp_generated:
                unapplied = True

    # Security list files (.lst) — compared so that list edits and dynamic
    # feed refreshes show as unapplied and trigger the change banner. Both
    # generated content and on-disk applied snapshots are keyed by a
    # "lists/{subdir}/{name}.lst" label. Deleted lists (applied file exists
    # but no generated content) are also detected as unapplied.
    try:
        from ..services.security_lists import generate_security_list_file_contents

        sec_base = cfg.SECURITY_LISTS_DIR
        sec_gen = generate_security_list_file_contents(db)
        # Discover applied files on disk (including orphans from deleted lists).
        applied_rels: set = set()
        for sub in ("network", "asn", "geo", "ja4", "pattern"):
            sub_dir = os.path.join(sec_base, sub)
            if not os.path.isdir(sub_dir):
                continue
            for fn in os.listdir(sub_dir):
                if fn.endswith(".lst.applied"):
                    applied_rels.add(f"{sub}/{fn[: -len('.applied')]}")
        for rel in set(sec_gen) | applied_rels:
            label = f"lists/{rel}"
            gen = sec_gen.get(rel, "")
            cur = _read_current_config(os.path.join(sec_base, rel))
            generated[label] = gen
            current[label] = cur
            if cur != gen:
                unapplied = True
    except Exception:
        pass  # security lists not configured — skip

    # Response transform per-backend JSON configs — compared so that adding,
    # editing, or deleting a ResponseTransform (or Page Protect beacon settings)
    # shows as unapplied and triggers the change banner. The on-disk files are
    # only written during apply (write_resp_transform_files), so they reflect
    # the last-applied state. Deleted backends/transforms leave orphaned .json
    # files which are also detected as unapplied.
    try:
        from ..services.resp_transform import generate_resp_transform_file_contents

        rt_base = cfg.RESP_TRANSFORM_DIR
        rt_gen = generate_resp_transform_file_contents(db)
        # Discover on-disk files (including orphans from deleted backends/transforms).
        rt_applied: set = set()
        if os.path.isdir(rt_base):
            for fn in os.listdir(rt_base):
                if fn.endswith(".json"):
                    rt_applied.add(fn)
        for fn in set(rt_gen) | rt_applied:
            label = f"resp-transform/{fn}"
            gen = rt_gen.get(fn, "")
            cur = _read_current_config(os.path.join(rt_base, fn))
            generated[label] = gen
            current[label] = cur
            if cur != gen:
                unapplied = True
    except Exception:
        pass  # resp transform not configured — skip

    return unapplied, current, generated


def cert_path_changes_state(db: Session, dir_swaps: list[tuple[str, str]]) -> tuple[bool, bool]:
    """Inspect applied vs generated config after certificate directory changes.

    ``dir_swaps`` is a list of ``(previous_cert_dir, new_cert_dir)`` pairs for
    renewed certificates whose directory changed (e.g. after a domain edit).

    Returns ``(needs_config_apply, can_auto_apply)``:
    - ``needs_config_apply``: True when the currently applied ``angie.conf``
      still references at least one ``previous_cert_dir``, meaning an Angie
      reload alone would leave the old certificate active.
    - ``can_auto_apply``: True when ``needs_config_apply`` is True AND no
      unrelated config changes are staged (replacing ``previous_cert_dir/``
      with ``new_cert_dir/`` in the applied ``angie.conf`` yields the full
      generated ``angie.conf``, and every other config artifact matches its
      applied state).
    """
    swaps: list[tuple[str, str]] = []
    for old_dir, new_dir in dir_swaps:
        if old_dir and new_dir and old_dir != new_dir:
            swaps.append((old_dir.rstrip("/") + "/", new_dir.rstrip("/") + "/"))
    if not swaps:
        return (False, False)
    unapplied, current, generated = _config_status_data(db)
    applied_angie = current.get("angie.conf", "")
    if not applied_angie or not any(old_prefix in applied_angie for old_prefix, _ in swaps):
        return (False, False)
    if not unapplied:
        return (False, False)
    if any(current[lbl] != generated[lbl] for lbl in current if lbl != "angie.conf"):
        return (True, False)
    patched = applied_angie
    for old_prefix, new_prefix in swaps:
        patched = patched.replace(old_prefix, new_prefix)
    return (
        True,
        not _artifact_texts_differ("angie.conf", patched, generated.get("angie.conf", "")),
    )


def security_list_files_unapplied(db: Session) -> tuple[bool, bool]:
    """Return ``(security_list_unapplied, other_unapplied)``.

    Used by the dynamic feed updater to decide whether to auto-apply after a
    feed refresh. Auto-apply only fires when the *sole* pending changes are
    security list files — unrelated pending config edits (backends, listeners,
    WAF rules, …) are never swept up by an automatic apply.
    """
    unapplied, current, generated = _config_status_data(db)
    if not unapplied:
        return (False, False)
    changed = {lbl for lbl in current if _artifact_texts_differ(lbl, current[lbl], generated[lbl])}
    sec = any(lbl.startswith("lists/") for lbl in changed)
    other = {lbl for lbl in changed if not lbl.startswith("lists/")}
    # The bundle embeds every list's entries, so a feed refresh changes it too.
    if "policy-agent.json" in other and _bundle_diff_is_feed_lists_only(db):
        other.discard("policy-agent.json")
        sec = True
    return (sec, bool(other))


def _bundle_diff_is_feed_lists_only(db: Session) -> bool:
    """True when the applied and generated bundles differ only in the entries
    of lists that a dynamic feed owns (compared unredacted, so a secret change
    is never mistaken for a feed refresh)."""
    import json

    from ..models.models import DynamicFeed
    from ..services.security_lists import _list_model

    try:
        applied = json.loads(_read_current_config(get_settings().POLICY_AGENT_CONFIG_PATH))
        pending = json.loads(generate_bundle(db))
    except (ValueError, TypeError):
        return False
    owned: set[str] = set()
    for feed in db.query(DynamicFeed).all():
        model = _list_model(feed.list_type)
        target = db.get(model, feed.target_list_id) if model else None
        if target is not None:
            owned.add(f"{feed.list_type}:{target.name}")
            if feed.list_type == "ja4":
                owned.add(f"ja4t:{target.name}")
    for bundle in (applied, pending):
        lists = bundle.get("lists") if isinstance(bundle, dict) else None
        if isinstance(lists, dict):
            for key in owned:
                lists.pop(key, None)
    return applied == pending


def _queue_and_wait(task_name: str, payload: dict, db: Session, error_detail: str):
    task_id = queue_task(task_name, payload=payload)
    task = get_task(db, task_id)
    if task and task.status in ("success", "failed"):
        if task.status == "failed":
            raise RuntimeError(task.result or task.error or error_detail)
        return {"status": "ok", "message": task.result.get("message", error_detail), "task_id": task_id}
    return {"status": "ok", "message": "Queued for background processing", "task_id": task_id}


def apply_config(db: Session, username: str, comment: str) -> ConfigApplyResponse:
    result = _queue_and_wait(
        "apply_config",
        {"created_by": username, "comment": comment},
        db,
        "Apply failed",
    )
    return ConfigApplyResponse(**result)


def revert_config(db: Session, username: str, confirmed: bool) -> ConfigRevertResponse:
    if not confirmed:
        raise RuntimeError("Reversion not confirmed")
    result = _queue_and_wait(
        "revert_config",
        {"created_by": username},
        db,
        "Revert failed",
    )
    return ConfigRevertResponse(**result)


def list_config_snapshots(db: Session) -> list[ConfigSnapshotResponse]:
    from .policy_agent import redact_bundle_diff

    history = [ConfigSnapshotResponse.model_validate(snap)
               for snap in db.query(ConfigSnapshot).order_by(ConfigSnapshot.created_at.desc())]
    for entry in history:
        if entry.diff:
            entry.diff = redact_bundle_diff(entry.diff)
    return history


def get_max_snapshots_row(db: Session):
    value = get_setting(db, "max_snapshots", "10")
    row = db.query(Setting).filter(Setting.key == "max_snapshots").first()
    if not row:
        row = Setting(key="max_snapshots", value=value)
    return row


def set_max_snapshots(db: Session, value: str) -> Setting:
    try:
        val = max(1, int(value))
    except TypeError, ValueError:
        raise RuntimeError("max_snapshots must be a positive integer")
    return set_setting(db, "max_snapshots", str(val))


def rollback_config_snapshot(db: Session, snapshot_id: int, username: str) -> ConfigSnapshotRollbackResponse:
    snap = db.get(ConfigSnapshot, snapshot_id)
    if not snap:
        raise RuntimeError("Snapshot not found")
    result = _queue_and_wait(
        "rollback_snapshot",
        {"snapshot_id": snapshot_id, "created_by": username},
        db,
        "Rollback failed",
    )
    return ConfigSnapshotRollbackResponse(**result)


def preview_config(db: Session) -> str:
    return generate_config(db)


def preview_all_configs(db: Session) -> dict[str, str]:
    """Return all generated config files as {label: content}.

    Only includes configs that are actually generated (e.g. Varnish VCL
    only if disk cache is enabled, MCP bundle only if MCP gateway is enabled).
    """
    cfg = get_settings()
    configs: dict[str, str] = {}
    configs["angie.conf"] = generate_config(db)
    from ..services.policy_agent import redact_bundle_text

    configs["policy-agent.json"] = redact_bundle_text(generate_bundle(db))
    mcp_on = get_setting(db, "mcp_gateway_enabled", str(cfg.MCP_GATEWAY_ENABLED)).lower() in ("true", "1", "yes")
    if mcp_on:
        try:
            from ..services.mcp_config import generate_mcp_bundle_text

            configs["mcp-bundle.json"] = generate_mcp_bundle_text(db)
        except Exception:
            pass  # MCP bundle generation failed — skip it
    try:
        from ..services.vector_pipeline import generate_vector_toml, redact_vector_text

        configs["vector.toml"] = redact_vector_text(generate_vector_toml(db)[0])
    except Exception:
        pass
    return configs


# ---------------------------------------------------------------------------
# Lightweight /config/status via generation counters.
#
# Mutations bump ``_config_generation``. Successful Apply records
# ``_applied_generation`` (also persisted under settings so a restart
# does not falsely report unapplied). Status polls compare the two
# integers — no angie.conf / policy-agent.json regeneration.
#
# Full ``_config_status_data`` remains for Diff / Preview / Apply.
# ---------------------------------------------------------------------------
_config_gen_lock = threading.Lock()
_applied_generation: int | None = None
_APPLIED_GENERATION_SETTING = "config_applied_generation"
_generation_seeded = False


def _generation_file_path() -> str:
    cfg = get_settings()
    base = os.path.dirname(os.path.abspath(cfg.ANGIE_CONFIG_PATH))
    return os.path.join(base, ".config_generation")


def _read_generation() -> int:
    path = _generation_file_path()
    try:
        with open(path, encoding="utf-8") as fh:
            return int((fh.read() or "0").strip() or 0)
    except OSError, ValueError:
        return 0


def _write_generation(value: int) -> None:
    path = _generation_file_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(str(value))
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def invalidate_config_status() -> None:
    """Bump the config generation so status polls report unapplied."""
    with _config_gen_lock:
        n = _read_generation() + 1
        _write_generation(n)


def mark_config_applied(db: Session | None = None) -> None:
    """Record that the current generation has been applied to disk."""
    global _applied_generation
    applied = _read_generation()
    _applied_generation = applied
    if db is not None:
        try:
            set_setting(db, _APPLIED_GENERATION_SETTING, str(applied))
        except Exception:
            pass


def _ensure_generation_seeded(db: Session) -> None:
    """Initialize generation file + in-memory applied counter once per process."""
    global _applied_generation, _generation_seeded
    if _generation_seeded:
        return
    try:
        applied = int(get_setting(db, _APPLIED_GENERATION_SETTING, "0") or 0)
    except Exception:
        applied = 0
    path = _generation_file_path()
    if not os.path.exists(path):
        _write_generation(applied)
    with _config_gen_lock:
        _applied_generation = applied
        _generation_seeded = True


def get_config_status(db: Session) -> bool:
    _ensure_generation_seeded(db)
    pending = _read_generation()
    with _config_gen_lock:
        applied = _applied_generation if _applied_generation is not None else 0
    return pending != applied


def has_unapplied_changes(db: Session) -> bool:
    """Like `get_config_status`, but compares the files, as the diff does. Slow."""
    return _config_status_data(db)[0]


def flag_outdated_config(db: Session) -> None:
    """When the API starts: show the live angie.conf as unapplied if this
    version generates another one.

    Only an Apply writes it, so after an upgrade the proxy keeps what the
    version before generated, and the counters do not know that it is outdated.
    """
    path = get_settings().ANGIE_CONFIG_PATH
    if not os.path.exists(path) or get_config_status(db):
        return
    if _artifact_texts_differ("angie.conf", _read_current_config(path), generate_config(db)):
        logger.warning("The live Angie config is from another version of coreX; apply the configuration to update it")
        invalidate_config_status()


def apply_unless_pending(
    db: Session, pending: bool, undo: Callable[[], None], *, created_by: str | None, comment: str,
) -> tuple[bool, str | None]:
    """Apply a change that was just made, unless others were `pending` before
    it: those must not go live with it, so it waits for the next Apply.
    `undo` takes it back if it is rejected. → (does it run, why it was rejected)"""
    from . import angie

    if pending:
        invalidate_config_status()
        return False, None
    try:
        result = angie.apply_config(db, created_by=created_by, comment=comment)
    except Exception as exc:
        logger.exception("%s failed", comment)
        db.rollback()
        result = {"rejected": True, "message": str(exc)}
    if not result.get("rejected"):
        if result.get("status") != "ok":
            logger.error("%s: %s", comment, result.get("message"))
        return True, None
    undo()
    if not has_unapplied_changes(db):
        mark_config_applied(db)  # the rollback had marked the change as pending
    return False, result["message"]


def get_config_diff(db: Session) -> dict:
    unapplied, current, generated = _config_status_data(db)
    parts: list[str] = []

    for label in current:
        left, right = current[label], generated[label]
        if label == "angie.conf":
            left = normalize_angie_runtime_health(left)
            right = normalize_angie_runtime_health(right)
        if left == right:
            continue
        diff = "\n".join(
            difflib.unified_diff(
                left.splitlines(),
                right.splitlines(),
                fromfile=f"{label}.applied",
                tofile=f"{label}",
                lineterm="",
            )
        )
        if diff:
            parts.append(f"--- {label} ---\n{diff}")
    return {
        "unapplied": unapplied,
        "diff": "\n\n".join(parts),
        "current": current.get("angie.conf", ""),
        "generated": generated.get("angie.conf", ""),
    }
