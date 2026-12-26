"""Tests for the full-system export/restore backup service."""

import io
import json
import os
import stat
import zipfile
from datetime import datetime

import pytest
from app.models.models import Backend, Certificate, ConfigSnapshot, Setting, User
from app.services.backup import (
    _ENC_MAGIC,
    _extract_file_from_zip,
    _serialize_db,
    create_export,
    restore_export,
)
from tests.factories import make_backend, make_server


def _export_to_bytes(db, **kwargs):
    """Helper: call create_export and read the temp file into bytes, cleaning up."""
    tmp_path, encrypted = create_export(db, **kwargs)
    try:
        with open(tmp_path, "rb") as f:
            return f.read()
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------


def test_serialize_db_includes_config_tables(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    assert "backends" in snapshot
    assert "servers" in snapshot
    assert any(r["name"] == "web" for r in snapshot["backends"])


def test_serialize_db_excludes_users_without_secrets(db):
    db.add(User(username="admin", hashed_password="x", role="admin", is_admin=True))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=False, include_metrics=False)
    assert "users" not in snapshot


def test_serialize_db_includes_users_with_secrets(db):
    db.add(User(username="admin", hashed_password="secret_hash", role="admin", is_admin=True))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    assert "users" in snapshot
    assert any(r["username"] == "admin" for r in snapshot["users"])


def test_serialize_db_redacts_secret_fields(db):
    db.add(
        Certificate(
            name="test-cert",
            domain="example.com",
            provider="custom",
            dns_provider="cloudflare",
            dns_credentials={"CF_API_TOKEN": "super-secret-token"},
        )
    )
    db.commit()
    # Without secrets — dns_credentials should be redacted to None.
    snapshot = _serialize_db(db, include_secrets=False, include_metrics=False)
    cert_rows = snapshot.get("certificates", [])
    assert len(cert_rows) == 1
    assert cert_rows[0]["dns_credentials"] is None


def test_serialize_db_redacts_dns_account_credentials(db):
    from app.models.models import DnsAccount
    from app.services.dns_accounts import set_account_credentials

    account = DnsAccount(name="cf", provider="cloudflare")
    set_account_credentials(account, {"CF_Token": "super-secret-token"})
    db.add(account)
    db.commit()
    snapshot = _serialize_db(db, include_secrets=False, include_metrics=False)
    rows = snapshot.get("dns_accounts", [])
    assert len(rows) == 1
    assert rows[0]["credentials_enc"] is None
    kept = _serialize_db(db, include_secrets=True, include_metrics=False)
    assert kept["dns_accounts"][0]["credentials_enc"].startswith("enc:")
    assert "super-secret-token" not in str(kept["dns_accounts"][0]["credentials_enc"])


def test_serialize_db_preserves_secret_fields_with_secrets(db):
    db.add(
        Certificate(
            name="test-cert",
            domain="example.com",
            provider="custom",
            dns_provider="cloudflare",
            dns_credentials={"CF_API_TOKEN": "super-secret-token"},
        )
    )
    db.commit()
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    cert_rows = snapshot.get("certificates", [])
    assert len(cert_rows) == 1
    assert cert_rows[0]["dns_credentials"] == {"CF_API_TOKEN": "super-secret-token"}


def test_serialize_db_filters_secret_settings(db):
    db.add(Setting(key="maxmind_license_key", value="ABC123_secret"))
    db.add(Setting(key="max_snapshots", value="10"))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=False, include_metrics=False)
    setting_keys = {r["key"] for r in snapshot.get("settings", [])}
    assert "maxmind_license_key" not in setting_keys
    assert "max_snapshots" in setting_keys


def test_serialize_db_includes_secret_settings_with_secrets(db):
    db.add(Setting(key="maxmind_license_key", value="ABC123_secret"))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    setting_keys = {r["key"] for r in snapshot.get("settings", [])}
    assert "maxmind_license_key" in setting_keys


def test_serialize_db_redacts_vector_sink_secrets(db):
    """enc:-prefixed options in vector_sinks must be stripped when secrets
    are excluded, but the sink row itself is kept (topology preserved)."""
    from app.models.logging import VectorSink
    from app.services import vector_pipeline as vp

    opts = vp.encrypt_sink_options("splunk_hec_logs", {"endpoint": "https://splunk:8088", "token": "hec-secret"})
    assert opts["token"].startswith("enc:")
    db.add(VectorSink(name="hec", type="splunk_hec_logs", source="corex", options=opts))
    db.commit()

    snapshot = _serialize_db(db, include_secrets=False, include_metrics=False)
    rows = snapshot.get("vector_sinks", [])
    assert len(rows) == 1
    assert rows[0]["name"] == "hec"
    assert "token" not in rows[0]["options"]
    assert rows[0]["options"]["endpoint"] == "https://splunk:8088"

    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    rows = snapshot.get("vector_sinks", [])
    assert rows[0]["options"]["token"].startswith("enc:")


def test_export_without_secrets_excludes_vector_toml(db, tmp_path, monkeypatch):
    """vector.toml embeds plaintext sink credentials — it must not appear in
    a backup that excludes secrets."""
    from app.core.config import get_settings

    s = get_settings()
    vpath = tmp_path / "vector" / "vector.toml"
    vpath.parent.mkdir(parents=True)
    vpath.write_text('default_token = "plaintext-secret"')
    (vpath.parent / "vector.toml.applied").write_text("x")
    monkeypatch.setattr(s, "VECTOR_CONFIG_PATH", str(vpath))

    archive = _export_to_bytes(db, include_secrets=False, include_metrics=False)
    names = zipfile.ZipFile(io.BytesIO(archive)).namelist()
    assert "config/vector.toml" not in names
    assert "config/vector.toml.applied" not in names

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)
    zf = zipfile.ZipFile(io.BytesIO(archive))
    assert "config/vector.toml" in zf.namelist()


def test_serialize_db_excludes_metrics_by_default(db):
    from app.models.models import AuditEvent, MetricSnapshot, WafMetric

    db.add(MetricSnapshot(process_info={}, stats=[]))
    db.add(WafMetric(action="deny"))
    db.add(AuditEvent(action="test", method="POST", path="/api/v1/test"))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    assert "metric_snapshots" not in snapshot
    assert "waf_metrics" not in snapshot
    assert "audit_events" not in snapshot


def test_serialize_db_includes_metrics_when_requested(db):
    from app.models.models import MetricSnapshot, WafMetric

    db.add(MetricSnapshot(process_info={}, stats=[]))
    db.add(WafMetric(action="deny"))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=True)
    assert "metric_snapshots" in snapshot
    assert "waf_metrics" in snapshot


# ---------------------------------------------------------------------------
# Export / Restore roundtrip
# ---------------------------------------------------------------------------


def test_export_returns_valid_zip(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)
    assert isinstance(archive, bytes)
    zf = zipfile.ZipFile(io.BytesIO(archive), "r")
    assert "manifest.json" in zf.namelist()
    assert "db.json" in zf.namelist()
    manifest = json.loads(zf.read("manifest.json"))
    assert manifest["version"] == 1
    assert manifest["include_secrets"] is True
    assert manifest["include_metrics"] is False
    assert manifest["encrypted"] is False


def test_export_db_json_uses_zip64(db, monkeypatch):
    """db.json can exceed the 4 GiB classic-ZIP entry limit on installs with
    large tables. The streaming zf.open() must pass force_zip64=True so the
    local header reserves the 64-bit size field up front."""
    original_open = zipfile.ZipFile.open
    seen: dict[str, bool] = {}

    def _spy(self, name, mode="r", pwd=None, *, force_zip64=False):
        if name == "db.json" and "w" in mode:
            seen["force_zip64"] = force_zip64
        return original_open(self, name, mode, pwd, force_zip64=force_zip64)

    monkeypatch.setattr(zipfile.ZipFile, "open", _spy)
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)
    assert seen.get("force_zip64") is True
    # Archive is still a valid, readable zip.
    zf = zipfile.ZipFile(io.BytesIO(archive), "r")
    assert "db.json" in zf.namelist()


def test_export_roundtrip_restores_db(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id, name="s1", address="10.0.0.1")
    db.add(Setting(key="max_snapshots", value="15"))
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)

    # Mutate the DB so we can verify restore overwrites.
    db.query(Backend).delete()
    db.query(Setting).filter(Setting.key == "max_snapshots").delete()
    db.commit()
    assert db.query(Backend).count() == 0

    # Restore (without applying config — no HAProxy in test env).
    result = restore_export(db, archive, apply_config=False)
    assert result["status"] == "ok"
    assert result["tables_restored"] > 0

    # Verify data was restored.
    restored_backend = db.query(Backend).filter(Backend.name == "web").first()
    assert restored_backend is not None
    restored_setting = db.query(Setting).filter(Setting.key == "max_snapshots").first()
    assert restored_setting is not None
    assert restored_setting.value == "15"


def test_export_without_secrets_excludes_users(db):
    db.add(User(username="admin", hashed_password="x", role="admin", is_admin=True))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=False, include_metrics=False)
    zf = zipfile.ZipFile(io.BytesIO(archive), "r")
    db_snapshot = json.loads(zf.read("db.json"))
    assert "users" not in db_snapshot


def test_export_with_secrets_includes_users(db):
    db.add(User(username="admin", hashed_password="x", role="admin", is_admin=True))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)
    zf = zipfile.ZipFile(io.BytesIO(archive), "r")
    db_snapshot = json.loads(zf.read("db.json"))
    assert "users" in db_snapshot


# ---------------------------------------------------------------------------
# Password encryption
# ---------------------------------------------------------------------------


def test_password_encryption_roundtrip(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False, password="my-secret-pass")
    # Should start with the encryption magic header.
    assert archive[: len(_ENC_MAGIC)] == _ENC_MAGIC

    # Restore with correct password.
    result = restore_export(db, archive, password="my-secret-pass", apply_config=False)
    assert result["status"] == "ok"
    assert db.query(Backend).filter(Backend.name == "web").first() is not None


def test_password_encryption_wrong_password_fails(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False, password="correct-pass")
    with pytest.raises(ValueError, match="Invalid password"):
        restore_export(db, archive, password="wrong-pass", apply_config=False)


def test_encrypted_archive_without_password_fails(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False, password="correct-pass")
    with pytest.raises(ValueError, match="password-protected"):
        restore_export(db, archive, password=None, apply_config=False)


def test_unencrypted_archive_with_password_ignored(db):
    """Providing a password for an unencrypted archive should not error."""
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False, password=None)
    # Should NOT start with magic header.
    assert archive[: len(_ENC_MAGIC)] != _ENC_MAGIC
    result = restore_export(db, archive, password="unused-password", apply_config=False)
    assert result["status"] == "ok"


# ---------------------------------------------------------------------------
# Restore replaces config
# ---------------------------------------------------------------------------


def test_restore_replaces_config(db):
    backend1 = make_backend(db, name="web1")
    make_server(db, backend1.id, name="s1", address="10.0.0.1")
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)

    # Add a second backend after export.
    backend2 = make_backend(db, name="web2")
    make_server(db, backend2.id, name="s2", address="10.0.0.2")
    db.commit()
    assert db.query(Backend).count() == 2

    # Restore — web2 should be gone, only web1 should remain.
    result = restore_export(db, archive, apply_config=False)
    assert result["status"] == "ok"
    assert db.query(Backend).count() == 1
    assert db.query(Backend).filter(Backend.name == "web1").first() is not None
    assert db.query(Backend).filter(Backend.name == "web2").first() is None


def test_restore_clears_dependent_rows_not_in_snapshot(db):
    """Regression: a no-metrics archive must restore cleanly when metrics-gated
    tables hold FKs into snapshot tables. On Postgres, audit_events rows
    referencing users caused DELETE FROM users to fail with a
    ForeignKeyViolation. Dependent non-snapshot tables are emptied because
    their rows would dangle after the restore."""
    from app.models.models import AuditEvent

    db.add(User(username="admin", hashed_password="x", role="admin", is_admin=True))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)

    # Post-export activity the archive does not capture.
    uid = db.query(User.id).filter_by(username="admin").scalar()
    db.add(AuditEvent(user_id=uid, username="admin", action="login", method="POST", path="/api/v1/auth/login"))
    db.commit()

    result = restore_export(db, archive, apply_config=False)
    assert result["status"] == "ok"
    assert db.query(AuditEvent).count() == 0
    assert db.query(User).filter_by(username="admin").first() is not None


def test_restore_clears_waf_rule_versions_not_in_snapshot(db):
    """waf_rule_versions -> waf_rules is another metrics-gated FK chain that
    must not block restoring a no-metrics archive."""
    from app.models.waf import WafRule, WafRuleVersion

    rule = WafRule(name="r1")
    db.add(rule)
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)

    db.add(WafRuleVersion(waf_rule_id=rule.id, version="v1", snapshot={}))
    db.commit()

    result = restore_export(db, archive, apply_config=False)
    assert result["status"] == "ok"
    assert db.query(WafRuleVersion).count() == 0
    assert db.query(WafRule).filter_by(name="r1").first() is not None


def test_restore_preserves_non_snapshot_tables_without_fks(db):
    """Runtime tables with no FKs into the snapshot (e.g. metric_snapshots)
    keep their rows across a restore — they are telemetry, not config."""
    from app.models.models import MetricSnapshot

    db.add(MetricSnapshot(process_info={}, stats=[]))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)

    db.add(MetricSnapshot(process_info={}, stats=[{"x": 1}]))
    db.commit()

    result = restore_export(db, archive, apply_config=False)
    assert result["status"] == "ok"
    assert db.query(MetricSnapshot).count() == 2


# ---------------------------------------------------------------------------
# File extraction
# ---------------------------------------------------------------------------


def _zip_with(name: str, data: bytes) -> zipfile.ZipFile:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, data)
    return zipfile.ZipFile(buf)


def test_extract_file_replaces_instead_of_overwriting(tmp_path):
    dest = tmp_path / "GeoLite2-City.mmdb"
    dest.write_bytes(b"old database")
    dest.chmod(0o600)
    with open(dest, "rb") as in_use:
        assert _extract_file_from_zip(_zip_with("db", b"new"), "db", str(dest))
        assert in_use.read() == b"old database"
    assert dest.read_bytes() == b"new"
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600
    assert os.listdir(tmp_path) == [dest.name]


def test_extract_file_failure_keeps_the_old_file(tmp_path, monkeypatch):
    dest = tmp_path / "GeoLite2-City.mmdb"
    dest.write_bytes(b"old database")

    def disk_full(src, dst):
        dst.write(b"ne")
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("app.services.backup.shutil.copyfileobj", disk_full)
    with pytest.raises(OSError):
        _extract_file_from_zip(_zip_with("db", b"new"), "db", str(dest))
    assert dest.read_bytes() == b"old database"
    assert os.listdir(tmp_path) == [dest.name]


# ---------------------------------------------------------------------------
# HA passwords and config snapshots
# ---------------------------------------------------------------------------

INSTANCES = "corex=http://angie:9100,admin,STATS-PASS;corex2=http://angie2:9100,admin,SECOND-PASS"


@pytest.fixture
def ha_with_snapshot(db, tmp_path, monkeypatch):
    """HA settings with passwords, saved in one config snapshot."""
    from app.services import snapshots

    folder = tmp_path / "snapshots"
    monkeypatch.setattr(snapshots, "_snapshots_dir", lambda: str(folder))
    monkeypatch.setattr(snapshots, "_snapshot_path", lambda: str(tmp_path / "config_snapshot.json"))
    db.add(Setting(key="keepalived_auth_password", value="VRRP-PASS"))
    db.add(Setting(key="haproxy_instances", value=INSTANCES))
    db.commit()
    snapshots.save_config_snapshot(db, {}, created_by="alice", comment="first")
    return folder


def _files_with(archive, *words):
    zf = zipfile.ZipFile(io.BytesIO(archive), "r")
    return sorted(n for n in zf.namelist() if any(w.encode() in zf.read(n) for w in words))


def _instances(db):
    db.expire_all()
    return db.query(Setting).filter(Setting.key == "haproxy_instances").one().value


def test_export_without_secrets_has_no_ha_password_in_any_file(db, ha_with_snapshot):
    archive = _export_to_bytes(db, include_secrets=False, include_metrics=True)
    assert _files_with(archive, "STATS-PASS", "SECOND-PASS", "VRRP-PASS") == []
    rows = json.loads(zipfile.ZipFile(io.BytesIO(archive)).read("db.json"))
    value = next(r["value"] for r in rows["settings"] if r["key"] == "haproxy_instances")
    assert value == "corex=http://angie:9100,admin;corex2=http://angie2:9100,admin"
    assert [r["comment"] for r in rows["config_snapshots"]] == ["first"]


def test_export_without_secrets_masks_the_requests_in_the_audit_log(db):
    from app.models.models import AuditEvent

    payload = {"keepalived": {"auth_password": "VRRP-PASS", "vip": "10.0.0.1"}}
    db.add(AuditEvent(action="update_ha_config", method="PUT", path="/api/v1/ha/config", payload=payload))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=False, include_metrics=True)
    assert _files_with(archive, "VRRP-PASS") == [] and _files_with(archive, "10.0.0.1") == ["db.json"]
    assert _serialize_db(db, include_secrets=False, include_metrics=True)["audit_events"][0]["payload"] == {
        "keepalived": {"auth_password": "***", "vip": "10.0.0.1"}
    }
    assert _files_with(_export_to_bytes(db, include_secrets=True, include_metrics=True), "VRRP-PASS") == ["db.json"]
    db.expire_all()
    assert db.query(AuditEvent).one().payload == payload


def test_export_with_secrets_restores_ha_passwords_and_snapshots(db, ha_with_snapshot):
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)
    saved = next(ha_with_snapshot.iterdir())
    assert _files_with(archive, "STATS-PASS") == [f"data/snapshots/{saved.name}", "db.json"]
    db.query(Setting).delete()
    db.commit()
    saved.unlink()
    restore_export(db, archive, apply_config=False)
    assert _instances(db) == INSTANCES
    assert saved.exists() and db.query(ConfigSnapshot).one().snapshot_path == str(saved)


def test_restore_without_secrets_keeps_what_this_server_has(db, ha_with_snapshot):
    from app.services import snapshots

    archive = _export_to_bytes(db, include_secrets=False, include_metrics=False)
    first = next(ha_with_snapshot.iterdir())
    # Taken after the export, so the archive does not know it.
    second = snapshots.save_config_snapshot(db, {}, comment="second").snapshot_path
    restore_export(db, archive, apply_config=False)
    assert _instances(db) == INSTANCES
    assert sorted(map(str, ha_with_snapshot.iterdir())) == sorted([str(first), second])
    history = [(s.comment, s.snapshot_path) for s in db.query(ConfigSnapshot).order_by(ConfigSnapshot.id)]
    assert history == [("first", str(first)), ("second", second)]


@pytest.mark.parametrize("include_secrets", [True, False])
def test_restore_finds_the_snapshot_files_in_another_folder(db, ha_with_snapshot, include_secrets):
    snap = db.query(ConfigSnapshot).one()
    here = snap.snapshot_path
    snap.snapshot_path = f"/another/install/snapshots/{os.path.basename(here)}"
    db.commit()
    archive = _export_to_bytes(db, include_secrets=include_secrets, include_metrics=False)
    restore_export(db, archive, apply_config=False)
    assert os.path.exists(here)
    assert db.query(ConfigSnapshot).one().snapshot_path == here


def test_restore_without_secrets_from_another_server_keeps_the_files_here(db, ha_with_snapshot):
    from app.services import snapshots

    here = db.query(ConfigSnapshot).one().snapshot_path
    db.query(ConfigSnapshot).delete()
    db.add(ConfigSnapshot(comment="elsewhere", snapshot_path="/another/install/snapshots/snapshot_1.json"))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=False, include_metrics=False)
    db.query(ConfigSnapshot).delete()
    db.add(ConfigSnapshot(comment="here", snapshot_path=here))
    db.commit()
    restore_export(db, archive, apply_config=False)
    assert os.path.exists(here)
    history = {s.comment: s for s in db.query(ConfigSnapshot)}
    assert {comment: s.snapshot_path for comment, s in history.items()} == {"elsewhere": "", "here": here}
    # And it still works.
    db.query(Setting).filter(Setting.key == "haproxy_instances").one().value = "corex=http://changed:9100"
    db.commit()
    snapshots.load_config_snapshot(db, history["here"].snapshot_path)
    assert _instances(db) == INSTANCES


@pytest.mark.parametrize("include_secrets", [True, False])
def test_restore_keeps_the_name_servers_to_switch_back_to(db, include_secrets):
    from app.models.models import DnsNameserverChange
    from app.services.dns_registrars import _last_change

    def change(day, previous, nameservers):
        db.add(DnsNameserverChange(
            domain="example.com", previous=previous, nameservers=nameservers, created_at=datetime(2026, 12, day)
        ))
        db.commit()

    change(1, ["a.example"], ["b.example"])
    archive = _export_to_bytes(db, include_secrets=include_secrets, include_metrics=False)
    change(2, ["b.example"], ["c.example"])
    # The registrar still has the servers of the second change.
    restore_export(db, archive, apply_config=False)
    assert db.query(DnsNameserverChange).count() == 2
    assert _last_change(db, "example.com").previous == ["b.example"]

    # On another server the change from the archive comes after its own, but is older.
    db.query(DnsNameserverChange).filter(DnsNameserverChange.created_at == datetime(2026, 12, 1)).delete()
    db.commit()
    restore_export(db, archive, apply_config=False)
    assert db.query(DnsNameserverChange).count() == 2
    assert _last_change(db, "example.com").previous == ["b.example"]


@pytest.mark.parametrize("password", ["PART1;PART2", "PART1;PART2=x", "PART1;PART2=x,PART3,PART4", "PART1,PART2", "PART1,PART2=x"])
def test_export_without_secrets_has_no_rest_of_a_password(db, password):
    """Saved by an earlier version, which did not refuse the separators of the setting."""
    db.add(Setting(key="haproxy_instances", value=f"corex=http://angie:9100,admin,{password};b=http://b:9100"))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=False, include_metrics=True)
    assert _files_with(archive, "PART") == []
    assert _files_with(archive, "corex=http://angie:9100,admin;b=http://b:9100") == ["db.json"]


def test_restore_without_secrets_keeps_the_saved_secret_settings(db, ha_with_snapshot):
    db.add(Setting(key="max_snapshots", value="7"))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=False, include_metrics=False)
    db.query(Setting).filter(Setting.key == "max_snapshots").one().value = "9"
    db.add(Setting(key="turnstile_secret", value="SAVED-LATER"))
    db.commit()
    restore_export(db, archive, apply_config=False)
    db.expire_all()
    values = {s.key: s.value for s in db.query(Setting)}
    assert values["keepalived_auth_password"] == "VRRP-PASS" and values["turnstile_secret"] == "SAVED-LATER"
    assert values["max_snapshots"] == "7"
    # New settings still get a free id.
    db.add(Setting(key="added_after_restore", value="x"))
    db.commit()


def test_restore_with_secrets_replaces_the_saved_secret_settings(db, ha_with_snapshot):
    db.query(Setting).filter(Setting.key == "haproxy_instances").one().value = "corex=http://angie:9100,admin"
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)
    db.query(Setting).filter(Setting.key == "haproxy_instances").one().value = INSTANCES
    db.add(Setting(key="turnstile_secret", value="SAVED-LATER"))
    db.commit()
    restore_export(db, archive, apply_config=False)
    # The archive is complete: what it does not have, was not set.
    assert _instances(db) == "corex=http://angie:9100,admin"
    assert db.query(Setting).filter(Setting.key == "turnstile_secret").count() == 0


def test_restore_without_secrets_on_another_server(db, ha_with_snapshot):
    archive = _export_to_bytes(db, include_secrets=False, include_metrics=False)
    next(ha_with_snapshot.iterdir()).unlink()
    db.query(Setting).filter(Setting.key == "haproxy_instances").one().value = "corex=http://elsewhere:9100,admin,OTHER"
    db.commit()
    restore_export(db, archive, apply_config=False)
    # Same name, but another address: its password must not be sent there.
    assert _instances(db) == "corex=http://angie:9100,admin;corex2=http://angie2:9100,admin"
    # The entry stays in the history, marked as no longer available.
    assert [(s.comment, s.snapshot_path) for s in db.query(ConfigSnapshot)] == [("first", "")]


def test_restore_of_an_older_archive_brings_its_snapshots_back(db, ha_with_snapshot):
    """Archives without secrets used to contain the snapshot files."""
    archive = io.BytesIO(_export_to_bytes(db, include_secrets=False, include_metrics=False))
    saved = next(ha_with_snapshot.iterdir())
    with zipfile.ZipFile(archive, "a") as zf:
        zf.write(saved, f"data/snapshots/{saved.name}")
    saved.unlink()
    restore_export(db, archive.getvalue(), apply_config=False)
    assert saved.exists() and db.query(ConfigSnapshot).one().snapshot_path == str(saved)


def test_restore_of_an_older_archive_masks_its_audit_log(db):
    from app.models.models import AuditEvent

    db.add(AuditEvent(action="create_user", method="POST", path="/api/v1/users", payload={"password": "OLD-PASS"}))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=True)
    assert _files_with(archive, "OLD-PASS") == ["db.json"]
    restore_export(db, archive, apply_config=False)
    db.expire_all()
    assert db.query(AuditEvent).one().payload == {"password": "***"}
