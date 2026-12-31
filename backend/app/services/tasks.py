import logging
import threading
import time
import traceback
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger(__name__)

from sqlalchemy.orm.exc import ObjectDeletedError, StaleDataError

from ..core import leader
from ..core.config import get_settings
from ..core.database import SessionLocal
from ..core.valkey_client import (
    cache_delete,
    cache_get,
    cache_set,
    dequeue,
    enqueue,
    is_available,
    queue_length,
    queued_task_ids,
)
from ..models.models import Certificate, Task
from . import certificates
from . import angie


def _proxy():
    """The installed engine. Angie tests patch this module's `angie` name."""
    from .proxy_engine import is_haproxy

    if is_haproxy():
        from . import proxy_engine

        return proxy_engine
    return angie
from .scheduler import PeriodicTask

settings = get_settings()
QUEUE_NAME = "corex_tasks"

# Track task IDs that should be cancelled. The worker checks this set
# before and after long-running operations (e.g. acme.sh subprocess).
# The in-process set is a fast-path cache; the authoritative signal lives
# in Valkey (key: task:cancel:{id}) so a cancel request landing on a
# non-leader worker is still seen by the leader's task worker. When Valkey
# is unavailable, tasks run synchronously on the same worker that received
# the cancel request, so the in-process set alone suffices.
_cancelled_tasks: set[int] = set()
_cancelled_lock = threading.Lock()
_CANCEL_KEY_PREFIX = "task:cancel"
_CANCEL_TTL = 3600  # 1 hour — long enough for the task to check, auto-cleans


def _cancel_key(task_id: int) -> str:
    return f"{_CANCEL_KEY_PREFIX}:{task_id}"


def _utcnow() -> str:
    return datetime.now(UTC).isoformat()


def cancel_task(task_id: int) -> bool:
    """Mark a task for cancellation. Returns True if the task was running.

    Sets both an in-process flag (fast path for same-worker cancels) and a
    Valkey key (cross-worker signal so the leader's task worker sees it).
    """
    with _cancelled_lock:
        _cancelled_tasks.add(task_id)
    cache_set(_cancel_key(task_id), "1", ttl=_CANCEL_TTL)
    db = SessionLocal()
    try:
        task = db.query(Task).filter(Task.id == task_id).first()
        if task and task.status in ("running", "pending"):
            task.status = "cancelled"
            task.result = {"status": "error", "message": "Task cancelled by user."}
            task.error = None
            db.commit()
            return True
        return False
    finally:
        db.close()


def _is_cancelled(task_id: int) -> bool:
    """Check whether a task has been cancelled.

    Checks the in-process set first (fast path). If not found locally,
    checks Valkey — the cancel request may have landed on a different
    worker. Caches a Valkey hit in the in-process set so subsequent
    checks are fast. Returns False when Valkey is unavailable (in that
    case tasks run synchronously on the same worker, so the in-process
    set is authoritative).
    """
    with _cancelled_lock:
        if task_id in _cancelled_tasks:
            return True
    if cache_get(_cancel_key(task_id)) is not None:
        with _cancelled_lock:
            _cancelled_tasks.add(task_id)
        return True
    return False


def _clear_cancelled(task_id: int) -> None:
    """Clear the cancellation flag for a task from both in-process and Valkey."""
    with _cancelled_lock:
        _cancelled_tasks.discard(task_id)
    cache_delete(_cancel_key(task_id))


def queue_task(task_type: str, payload: dict[str, Any] | None = None) -> int:
    """Create a task record and optionally enqueue it for the background worker.

    Returns the task id. If the task queue is available, the task is queued for
    background processing; otherwise it is processed synchronously before returning.
    """
    db = SessionLocal()
    try:
        task = Task(
            task_type=task_type,
            payload=payload or {},
            status="pending",
        )
        db.add(task)
        db.commit()
        db.refresh(task)

        if settings.TASK_QUEUE_ENABLED and is_available():
            item = {
                "task_id": task.id,
                "task": task_type,
                "payload": payload or {},
                "queued_at": _utcnow(),
            }
            if not enqueue(QUEUE_NAME, item):
                # Valkey became unavailable; process in background thread
                # for issue_certificate (long-running), synchronously otherwise.
                print(f"[TASK] Task {task.id}: Valkey enqueue failed, dispatching synchronously", flush=True)
                _dispatch_task(task, db)
            else:
                print(f"[TASK] Task {task.id}: enqueued to Valkey worker", flush=True)
        else:
            print(f"[TASK] Task {task.id}: task queue disabled, dispatching synchronously", flush=True)
            _dispatch_task(task, db)

        return task.id
    finally:
        db.close()


def _dispatch_task(task: Task, db) -> None:
    """Run a task either synchronously or in a background thread.

    issue_certificate runs in a separate thread (acme.sh can take minutes).
    All other task types run synchronously.
    """
    if task.task_type == "issue_certificate":
        task_id = task.id

        def _run_in_thread():
            tdb = SessionLocal()
            try:
                t = tdb.query(Task).filter(Task.id == task_id).first()
                if t:
                    _run_task(t, tdb)
            finally:
                tdb.close()

        thread = threading.Thread(target=_run_in_thread, daemon=True)
        thread.start()
    else:
        _run_task(task, db)


_DROP = object()


def _json_safe(value: Any) -> Any:
    """Task results go into a JSON column: keep JSON values, drop the rest (e.g. ORM objects)."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            v = _json_safe(v)
            if v is not _DROP:
                out[str(k)] = v
        return out
    if isinstance(value, (list, tuple)):
        return [v for v in (_json_safe(item) for item in value) if v is not _DROP]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    return _DROP


def _renew_and_reload(db) -> dict[str, Any]:
    """Renew due certificates and activate replacements in Angie.

    In-place renewals keep their paths, so an Angie reload activates them
    without touching unrelated staged config edits. When a certificate's
    domain was edited before renewal and its directory changed, we auto-apply
    ``angie.conf`` if and only if no unrelated config changes are staged;
    otherwise we report that applying configuration is required.
    """
    from .config import cert_path_changes_state, invalidate_config_status

    renew_result = certificates.renew_certificates(db)
    if renew_result.get("status") != "ok":
        return renew_result
    results = renew_result.get("results", [])
    renewed = [r for r in results if r.get("result", {}).get("status") == "ok"]
    errors = [r for r in results if r.get("result", {}).get("status") == "error"]
    skipped = [r for r in results if r.get("result", {}).get("status") == "skipped"]
    summary = {
        "renewed": [r["cert"] for r in renewed],
        "errors": [{"cert": r["cert"], "message": r["result"].get("message")} for r in errors],
        "skipped": [r["cert"] for r in skipped],
        # For the status of each certificate, by its id.
        "outcomes": {
            str(r["cert_id"]): {
                "status": "success" if r["result"]["status"] == "ok" else "failed",
                "message": r["result"].get("message"),
            }
            for r in renewed + errors
            if "cert_id" in r
        },
    }
    if renewed:
        path_changed_entries = [r for r in renewed if r["result"].get("path_changed")]
        dir_swaps = [
            (r["result"].get("previous_cert_dir"), r["result"].get("cert_dir"))
            for r in path_changed_entries
            if r["result"].get("previous_cert_dir") and r["result"].get("cert_dir")
        ]
        needs_apply = False
        can_auto_apply = False
        if path_changed_entries:
            invalidate_config_status()
            if dir_swaps:
                needs_apply, can_auto_apply = cert_path_changes_state(db, dir_swaps)

        if needs_apply and can_auto_apply:
            reload_result = _proxy().apply_config(
                db, created_by="system", comment="Auto-apply: renewed certificate path update")
            message = (
                f"Renewed {len(renewed)} certificate(s); applied updated certificate path(s); "
                f"reload: {reload_result.get('message')}"
            )
            if errors:
                message += f"; failed to renew {len(errors)} certificate(s)"
            status = "ok" if reload_result.get("status") == "ok" and not errors else "error"
            return {"status": status, "message": message, "reload_result": reload_result, **summary}

        if needs_apply and not can_auto_apply:
            pending_apply = [r["cert"] for r in path_changed_entries]
            reload_result = None
            if any(r["result"].get("in_place") for r in renewed):
                reload_result = _proxy().reload_angie()
            message = (
                f"Renewed {len(renewed)} certificate(s), but {', '.join(pending_apply)} changed path while "
                "other unapplied config changes exist — apply configuration to activate"
            )
            if errors:
                message += f"; failed to renew {len(errors)} certificate(s)"
            out: dict[str, Any] = {
                "status": "error",
                "message": message,
                "pending_apply": pending_apply,
                **summary,
            }
            if reload_result is not None:
                out["reload_result"] = reload_result
            return out

        reload_result = _proxy().reload_angie()
        message = f"Renewed {len(renewed)} certificate(s); reload: {reload_result.get('message')}"
        if errors:
            message += f"; failed to renew {len(errors)} certificate(s)"
        status = "ok" if reload_result.get("status") == "ok" and not errors else "error"
        return {"status": status, "message": message, "reload_result": reload_result, **summary}
    if errors:
        return {"status": "error", "message": f"Failed to renew {len(errors)} certificate(s)", **summary}
    return {"status": "ok", "message": "No certificates due for renewal", **summary}


def _run_task(task: Task, db) -> None:
    """Execute the task and update the DB record with the result."""
    # Queue entries can outlive the process that created them. Startup
    # reconciliation or a user cancellation may already have changed the DB
    # state before the worker pops the entry; never execute such stale work.
    if task.status != "pending":
        if task.status == "cancelled":
            _clear_cancelled(task.id)
        logger.info("Skipping task %s because its status is %s", task.id, task.status)
        return

    # Check if the task was cancelled before we started
    if _is_cancelled(task.id):
        _clear_cancelled(task.id)
        task.status = "cancelled"
        task.result = {"status": "error", "message": "Task cancelled by user."}
        db.commit()
        return

    task.status = "running"
    db.commit()

    # Deleting a certificate also deletes its task, also while that is running.
    task_id, task_type = task.id, task.task_type

    try:
        result: dict[str, Any] = {}
        if task.task_type == "apply_config":
            print(f"[TASK] Task {task.id}: starting apply_config", flush=True)
            logger.info("Task %s: starting apply_config", task.id)
            result = _proxy().apply_config(
                db, created_by=task.payload.get("created_by"), comment=task.payload.get("comment"))
            print(f"[TASK] Task {task.id}: apply_config complete: {result.get('status')}", flush=True)
            logger.info("Task %s: apply_config complete: %s", task.id, result.get("status"))
        elif task.task_type == "revert_config":
            result = _proxy().revert_to_applied_config(db, created_by=task.payload.get("created_by"))
        elif task.task_type == "rollback_snapshot":
            result = _proxy().rollback_to_snapshot(
                db,
                task.payload.get("snapshot_id"),
                created_by=task.payload.get("created_by"),
            )
        elif task.task_type in ("renew_certificates", "auto_renew"):
            result = _renew_and_reload(db)
        elif task.task_type == "issue_certificate":
            cert_id = (task.payload or {}).get("cert_id")
            # Check if the cert was deleted (cancelled) before we start
            if _is_cancelled(task.id):
                _clear_cancelled(task.id)
                result = {"status": "error", "message": "Task cancelled by user."}
                task.status = "cancelled"
                task.result = result
                db.commit()
                return
            cert = db.query(Certificate).filter(Certificate.id == cert_id).first()
            if cert:
                had_files = certificates.certificate_files_exist(cert)
                # Asked now: once the certificate is deleted, it cannot tell any more.
                storage_names = certificates.certificate_storage_names(cert, db)
                try:
                    result = certificates.generate_certificate(cert, db, cancelled=lambda: _is_cancelled(task_id))
                except (ObjectDeletedError, StaleDataError):
                    db.rollback()  # Deleted while acme.sh was running.
                    result = {"status": "error", "message": f"Certificate {cert_id} not found"}
                if _is_cancelled(task_id):
                    _clear_cancelled(task_id)
                    db.rollback()  # A new transaction, to see what others did meanwhile.
                    if not db.query(Certificate.id).filter(Certificate.id == cert_id).first():
                        for storage_name in storage_names:
                            certificates.delete_cert_files(storage_name)
                        logger.info("Cert %s was deleted during issue; cleaned up orphaned files", cert_id)
                        return
                    # Cancelled by the user: the certificate and its files stay. When
                    # the new one had already arrived, it is used like any other.
                    if result.get("status") != "ok":
                        return
                if result.get("status") == "ok":
                    if result.get("path_changed"):
                        from .config import invalidate_config_status

                        invalidate_config_status()
                        if had_files:
                            result["message"] = (
                                f"{result.get('message')}; apply configuration to activate new certificate path"
                            )
                    elif result.get("in_place"):
                        # The rendered config already points at these paths;
                        # a reload makes Angie pick up the new files. A first
                        # issue shows up as an unapplied config change instead.
                        reload_result = _proxy().reload_angie()
                        if reload_result.get("status") != "ok":
                            result["message"] = (
                                f"{result.get('message')}; Angie reload failed: {reload_result.get('message')}"
                            )
            else:
                result = {"status": "error", "message": f"Certificate {cert_id} not found"}
        else:
            result = {"status": "error", "message": f"Unknown task type {task.task_type}"}

        if task.task_type in ("apply_config", "revert_config", "rollback_snapshot") and result.get("status") == "ok":
            if left_out := _proxy().left_out_listeners(db):
                notice = f"Left out of the configuration: {'; '.join(left_out)}."
                result["notice"] = " ".join(filter(None, [result.get("notice"), notice]))

        task.status = "success" if result.get("status") == "ok" else "failed"
        task.result = _json_safe(result)
    except Exception as e:
        logger.error("Task %s failed: %s", task_type, e, exc_info=True)
        # On PostgreSQL, a failed DB operation (e.g. FK violation) puts the
        # transaction in an aborted state — all subsequent commands fail with
        # "current transaction is aborted" until ROLLBACK is issued. Without
        # this rollback, the task.status update below would silently fail and
        # the task would be stuck in "running" forever.
        db.rollback()
        task = db.query(Task).filter(Task.id == task_id).first()
        if task:
            task.status = "failed"
            task.result = {"status": "error", "message": str(e)}
            task.error = traceback.format_exc()

    try:
        db.commit()
    except Exception:
        # The task record may have been deleted (e.g. cert was deleted while
        # issue was running). Roll back and move on — nothing to update.
        db.rollback()
        logger.info("Task %s record no longer exists; skipping status update", task_id)


def process_task(item: dict[str, Any]) -> None:
    """Worker entry point: load the Task row and run it.

    issue_certificate tasks are run in a separate thread so they don't block
    the worker loop (acme.sh can take minutes). All other task types run
    synchronously in the worker thread.
    """
    task_id = item.get("task_id")
    task_type = item.get("task")

    if task_type == "issue_certificate":
        # Run in a separate thread with its own DB session so the worker
        # loop can continue processing apply_config and other tasks.
        def _run_in_thread():
            db = SessionLocal()
            try:
                task = db.query(Task).filter(Task.id == task_id).first() if task_id else None
                if not task:
                    logger.warning("Task %s not found in database", task_id)
                    return
                _run_task(task, db)
            finally:
                db.close()

        thread = threading.Thread(target=_run_in_thread, daemon=True)
        thread.start()
        return

    db = SessionLocal()
    try:
        task = db.query(Task).filter(Task.id == task_id).first() if task_id else None
        if not task:
            logger.warning("Task %s not found in database", task_id)
            return
        _run_task(task, db)
    finally:
        db.close()


def _worker_loop() -> None:
    while True:
        leader.pause_while_lost()
        if not settings.TASK_QUEUE_ENABLED or not is_available():
            time.sleep(5)
            continue
        try:
            item = dequeue(QUEUE_NAME, timeout=2)
            if item:
                logger.info("Processing task: %s", item.get("task"))
                process_task(item)
        except Exception as e:
            logger.error("Task queue worker error: %s", e, exc_info=True)


def start_task_worker() -> None:
    cleanup_stale_tasks()
    thread = threading.Thread(target=_worker_loop, daemon=True)
    thread.start()


def cleanup_stale_tasks() -> None:
    """Reconcile tasks left in 'running' or 'pending' state after a restart.

    Running tasks were interrupted with the process and are marked failed
    (or successful when they had already written the certificate). Pending tasks
    are different: their Valkey queue entries usually survive an API restart,
    so they remain pending and are consumed normally. If a pending row has no
    queue entry — the process died in the small window between DB commit and
    enqueue — reconstruct that entry so it cannot remain pending forever.
    """
    db = SessionLocal()
    try:
        stale = db.query(Task).filter(Task.status.in_(["running", "pending"])).order_by(Task.id).all()
        queue_available = settings.TASK_QUEUE_ENABLED and is_available()
        queued_ids = queued_task_ids(QUEUE_NAME) if queue_available else set()
        changed = 0
        requeued = 0

        for task in stale:
            if task.status == "pending":
                # Pending tasks were not interrupted execution-wise: their
                # queue entries commonly survive the API process in Valkey.
                # Leave those queued. If the process died between writing the
                # DB row and enqueueing it, reconstruct the missing entry.
                if task.id in queued_ids:
                    continue
                if queue_available:
                    item = {
                        "task_id": task.id,
                        "task": task.task_type,
                        "payload": task.payload or {},
                        "queued_at": _utcnow(),
                    }
                    if enqueue(QUEUE_NAME, item):
                        queued_ids.add(task.id)
                        requeued += 1
                continue

            if task.task_type == "issue_certificate":
                cert_id = (task.payload or {}).get("cert_id")
                cert = db.query(Certificate).filter(Certificate.id == cert_id).first() if cert_id else None
                if cert and certificates.certificate_written_since(cert, task.created_at):
                    # The issue succeeded before the process died; the task
                    # just never got its status updated.
                    task.status = "success"
                    task.result = {
                        "status": "ok",
                        "message": "Certificate was issued successfully "
                        "(task status reconciled on startup — the process restarted "
                        "before the task record was updated).",
                    }
                    task.error = None
                    changed += 1
                    continue
            task.status = "failed"
            task.result = {
                "status": "error",
                "message": "Task was interrupted by a process restart. "
                "The operation may have partially completed — please retry.",
            }
            task.error = None
            changed += 1
        if changed:
            db.commit()
        if changed or requeued:
            logger.info("Reconciled %d stale task(s) on startup; requeued %d pending task(s)", changed, requeued)
    finally:
        db.close()


class AutoRenewScheduler(PeriodicTask):
    """Restart-safe ACME.sh auto-renew scheduler.

    On startup, if a previous ``auto_renew_last_run_at`` is recent (within
    ``AUTO_RENEW_INTERVAL_SECONDS``), the scheduler sleeps for the remaining
    time instead of resetting the interval. The actual renewal work runs
    asynchronously through the task queue; ``renew_certificates`` has its own
    per-cert expiry check (a third of the lifetime, at most 30 days) that
    prevents redundant ACME calls.
    """

    def __init__(self):
        super().__init__(
            name="auto_renew",
            interval_seconds=settings.AUTO_RENEW_INTERVAL_SECONDS,
        )

    def _tick(self) -> bool:
        if not settings.AUTO_RENEW_ENABLED or settings.AUTO_RENEW_INTERVAL_SECONDS <= 0:
            # Disabled: stamp to avoid re-checking on every interval.
            return True
        queue_task("auto_renew")
        return True


def get_queue_length() -> int:
    return queue_length(QUEUE_NAME)


def get_task(db, task_id: int) -> Task | None:
    return db.query(Task).filter(Task.id == task_id).first()
