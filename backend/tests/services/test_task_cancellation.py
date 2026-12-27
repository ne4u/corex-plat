"""Tests for cross-worker task cancellation.

The cancellation signal lives in Valkey (key: ``task:cancel:{id}``) so a
cancel request on a non-leader worker is seen by the leader's task worker.
The in-process ``_cancelled_tasks`` set is a fast-path cache.
"""

import fcntl
import os
from unittest.mock import patch

import pytest
from app.core.database import SessionLocal
from app.models.models import Certificate, Task
from app.services import certificates, tasks


def test_cancel_task_sets_valkey_flag(db):
    """cancel_task must set the Valkey cross-worker flag, not just the
    in-process set."""
    with patch("app.services.tasks.cache_set") as mock_set:
        tasks.cancel_task(999)
    mock_set.assert_called_once()
    key = mock_set.call_args[0][0]
    assert key == "task:cancel:999"
    assert mock_set.call_args[0][1] == "1"


def test_is_cancelled_checks_valkey_when_not_in_process():
    """A cancel from another worker sets only the Valkey flag; _is_cancelled
    must see it via the Valkey check."""
    with patch("app.services.tasks.cache_get", return_value="1"):
        assert tasks._is_cancelled(42) is True
    # The Valkey hit should be cached in-process for subsequent fast checks.
    assert 42 in tasks._cancelled_tasks
    tasks._clear_cancelled(42)


def test_is_cancelled_returns_false_when_neither_set():
    """No in-process flag and no Valkey flag → not cancelled."""
    with patch("app.services.tasks.cache_get", return_value=None):
        assert tasks._is_cancelled(777) is False


def test_is_cancelled_in_process_fast_path_skips_valkey():
    """If the in-process set has the flag, Valkey is not queried."""
    tasks._cancelled_tasks.add(123)
    try:
        with patch("app.services.tasks.cache_get") as mock_get:
            assert tasks._is_cancelled(123) is True
            mock_get.assert_not_called()
    finally:
        tasks._cancelled_tasks.discard(123)


def test_clear_cancelled_removes_from_both():
    """_clear_cancelled must remove the in-process flag and delete the Valkey key."""
    tasks._cancelled_tasks.add(555)
    with patch("app.services.tasks.cache_delete") as mock_del:
        tasks._clear_cancelled(555)
    assert 555 not in tasks._cancelled_tasks
    mock_del.assert_called_once_with("task:cancel:555")


def test_is_cancelled_returns_false_when_valkey_down():
    """When Valkey is unavailable (cache_get returns None), _is_cancelled
    falls back to the in-process set only — correct for synchronous mode
    where the task runs on the same worker as the cancel request."""
    with patch("app.services.tasks.cache_get", return_value=None):
        assert tasks._is_cancelled(888) is False


def _issue(db, monkeypatch, during, result):
    """Run an issue task; `during` happens while acme.sh is running."""
    cert = Certificate(name="site", domain="site.example", provider="letsencrypt", acme_challenge="http")
    db.add(cert)
    db.flush()
    task = Task(task_type="issue_certificate", status="pending", payload={"cert_id": cert.id})
    db.add(task)
    db.commit()
    removed = []

    def generate(cert, db, cancelled):
        with SessionLocal() as other:
            during(other, cert.id, task.id)
        if result["status"] == "ok":
            cert.subject_cn = "site.example"
            db.commit()
        return dict(result)

    monkeypatch.setattr(certificates, "generate_certificate", generate)
    monkeypatch.setattr(certificates, "delete_cert_files", removed.append)
    monkeypatch.setattr(tasks.angie, "reload_angie", lambda: {"status": "ok"})
    task_id = task.id
    tasks._run_task(task, db)
    db.expire_all()
    task = db.get(Task, task_id)
    return removed, task.status if task else None


def _cancel(other, cert_id, task_id):
    tasks.cancel_task(task_id)


def _delete(other, cert_id, task_id):
    tasks.cancel_task(task_id)
    other.query(Task).filter(Task.id == task_id).delete()
    other.query(Certificate).filter(Certificate.id == cert_id).delete()
    other.commit()


def test_cancelling_an_issue_keeps_the_files_of_the_certificate(db, monkeypatch):
    assert _issue(db, monkeypatch, _cancel, {"status": "error", "message": "x"}) == ([], "cancelled")


def test_a_certificate_that_arrives_after_the_cancel_counts(db, monkeypatch):
    assert _issue(db, monkeypatch, _cancel, {"status": "ok", "message": "issued", "in_place": True}) == ([], "success")


@pytest.mark.parametrize("status", ["ok", "error"])
def test_deleting_a_certificate_during_its_issue_removes_the_files(db, monkeypatch, status):
    assert _issue(db, monkeypatch, _delete, {"status": status, "message": "x"}) == (["site.example"], None)


@pytest.mark.parametrize("acme_sh", [True, False])
def test_a_cancelled_issue_that_still_waits_never_runs(db, monkeypatch, tmp_path, acme_sh):
    """Another run holds the lock. A later issue may get it first, and must not be overwritten."""
    monkeypatch.setattr(certificates.settings, "ACME_SH_ENABLED", acme_sh)
    for name in ("ACME_SH_HOME", "CERT_DIR", "ACME_WEBROOT_PATH"):
        monkeypatch.setattr(certificates.settings, name, str(tmp_path / name))
    monkeypatch.setattr(certificates, "_run_acme_client", lambda *_: pytest.fail("requested a certificate"))
    cert = Certificate(
        name="site", domain="site.example", provider="letsencrypt", acme_challenge="http", email="a@b.co"
    )
    db.add(cert)
    db.flush()
    task = Task(task_type="issue_certificate", status="pending", payload={"cert_id": cert.id})
    db.add(task)
    db.commit()
    task_id = task.id
    state_dir = certificates.settings.ACME_SH_HOME if acme_sh else certificates._certbot_config_dir()
    waited = []

    def cancel_meanwhile(_seconds):
        waited.append(1)
        tasks.cancel_task(task_id)
        other_run.close()  # Lets go of the lock.

    monkeypatch.setattr(certificates.time, "sleep", cancel_meanwhile)
    os.makedirs(state_dir, exist_ok=True)
    other_run = open(os.path.join(state_dir, ".corex.lock"), "a")
    fcntl.flock(other_run, fcntl.LOCK_EX)
    tasks._run_task(task, db)

    db.expire_all()
    assert waited == [1]
    assert db.get(Task, task_id).status == "cancelled"
    assert not tasks._is_cancelled(task_id)
