"""Task queue recovery and stale-entry regression tests."""

import os
import time

import pytest
from app.models.models import Certificate, Task
from app.services import tasks as tasks_mod


def _add_task(db, task_type="apply_config", status="pending", payload=None):
    task = Task(task_type=task_type, status=status, payload=payload or {})
    db.add(task)
    db.commit()
    db.refresh(task)
    return task


def test_run_task_skips_non_pending_stale_queue_entry(db, monkeypatch):
    """A queue entry must not execute after reconciliation/cancellation changed the row."""
    task = _add_task(db, status="failed")
    calls = []
    monkeypatch.setattr(tasks_mod.angie, "write_config", lambda *a, **k: calls.append((a, k)))

    tasks_mod._run_task(task, db)

    assert calls == []
    assert task.status == "failed"


def test_cleanup_keeps_pending_task_that_is_still_queued(db, monkeypatch):
    task = _add_task(db)
    enqueue_calls = []

    monkeypatch.setattr(tasks_mod.settings, "TASK_QUEUE_ENABLED", True)
    monkeypatch.setattr(tasks_mod, "is_available", lambda: True)
    monkeypatch.setattr(tasks_mod, "queued_task_ids", lambda queue: {task.id})
    monkeypatch.setattr(tasks_mod, "enqueue", lambda queue, item: enqueue_calls.append((queue, item)) or True)

    tasks_mod.cleanup_stale_tasks()
    db.refresh(task)

    assert task.status == "pending"
    assert enqueue_calls == []


def test_cleanup_requeues_pending_task_missing_from_queue(db, monkeypatch):
    task = _add_task(db, payload={"created_by": "admin", "comment": "x"})
    enqueue_calls = []

    monkeypatch.setattr(tasks_mod.settings, "TASK_QUEUE_ENABLED", True)
    monkeypatch.setattr(tasks_mod, "is_available", lambda: True)
    monkeypatch.setattr(tasks_mod, "queued_task_ids", lambda queue: set())
    monkeypatch.setattr(tasks_mod, "enqueue", lambda queue, item: enqueue_calls.append((queue, item)) or True)

    tasks_mod.cleanup_stale_tasks()
    db.refresh(task)

    assert task.status == "pending"
    assert len(enqueue_calls) == 1
    queue, item = enqueue_calls[0]
    assert queue == tasks_mod.QUEUE_NAME
    assert item["task_id"] == task.id
    assert item["task"] == task.task_type
    assert item["payload"] == task.payload


def test_cleanup_marks_interrupted_running_task_failed(db, monkeypatch):
    task = _add_task(db, status="running")

    monkeypatch.setattr(tasks_mod.settings, "TASK_QUEUE_ENABLED", True)
    monkeypatch.setattr(tasks_mod, "is_available", lambda: True)
    monkeypatch.setattr(tasks_mod, "queued_task_ids", lambda queue: set())

    tasks_mod.cleanup_stale_tasks()
    db.refresh(task)

    assert task.status == "failed"
    assert "interrupted by a process restart" in task.result["message"]


@pytest.mark.parametrize("file_age, status", [(3600, "failed"), (-1, "success")])
def test_cleanup_only_trusts_files_newer_than_the_task(db, monkeypatch, tmp_path, file_age, status):
    path = tmp_path / "haproxy.pem"
    path.write_text("pem")
    os.utime(path, (time.time() - file_age,) * 2)
    cert = Certificate(name="site", domain="site.example", provider="letsencrypt", cert_path=str(path))
    db.add(cert)
    db.commit()
    task = _add_task(db, "issue_certificate", "running", {"cert_id": cert.id})

    tasks_mod.cleanup_stale_tasks()
    db.refresh(task)

    assert task.status == status
