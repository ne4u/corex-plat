"""Tests for client-side hash ingest and the hasher's hybrid comparison."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from app.models.models import PageProtectAssetContent, PageProtectHashObservation
from app.services import page_protect_ingest as ingest
from app.services.page_protect import is_beacon_self_report, update_page_protect_settings
from app.services.page_protect_hasher import (
    FetchResult,
    apply_client_hash,
    check_script,
    reset_script_hash,
)
from tests.factories import make_page_protect_script

URL = "https://cdn.example.com/script.js"
BODY = b"console.log('hello');"
H = hashlib.sha256(BODY).hexdigest()
OTHER = "b" * 64


def _uk(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()[:16]


class FakeValkey:
    """Just enough of a decode_responses=True client for the ingest worker."""

    def __init__(self):
        self.kv: dict[str, object] = {}
        self.sets: dict[str, set] = {}
        self.lists: dict[str, list] = {}
        self.hll: dict[str, set] = {}
        self.ttls: dict[str, int | None] = {}

    def spop(self, key, count):
        s = self.sets.get(key, set())
        return [s.pop() for _ in range(min(count, len(s)))]

    def get(self, key):
        v = self.kv.get(key)
        return v.decode() if isinstance(v, bytes) else v

    def execute_command(self, cmd, key, NEVER_DECODE=False):  # noqa: N803
        assert cmd == "GET" and NEVER_DECODE
        v = self.kv.get(key)
        return v.encode() if isinstance(v, str) else v

    def pfcount(self, key):
        return len(self.hll.get(key, set()))

    def rpop(self, key):
        items = self.lists.get(key)
        return items.pop() if items else None

    def set(self, key, value, ex=None):
        self.kv[key] = value
        self.ttls[key] = ex

    def delete(self, *keys):
        for k in keys:
            self.kv.pop(k, None)

    def pipeline(self, transaction=False):
        return self

    def execute(self):
        return []

    # Helpers mirroring what the agent's Lua scripts write.
    def report(self, content_hash, url, reporters):
        uk = _uk(url)
        self.hll.setdefault(f"pp:rep:{content_hash}:{uk}", set()).update(reporters)
        self.kv[f"pp:u:{uk}"] = url
        self.sets.setdefault(ingest.OBS_SET, set()).add(f"{content_hash}:{uk}")

    def stage(self, body, url, content_hash=None):
        h = content_hash or hashlib.sha256(body).hexdigest()
        self.kv[f"pp:upload:{h}"] = body
        self.kv[f"pp:upmeta:{h}"] = json.dumps({"h": h, "uk": _uk(url), "ct": "text/javascript"})
        self.kv[f"pp:claim:{h}"] = "203.0.113.9"
        self.lists.setdefault(ingest.UPLOAD_QUEUE, []).insert(0, h)
        return h


@pytest.fixture
def fake():
    return FakeValkey()


@pytest.fixture
def active(db):
    update_page_protect_settings(
        db,
        {
            "monitoring_enabled": True,
            "beacon_injection_enabled": True,
            "beacon_trust_enabled": True,
            "client_hash_enabled": True,
            "client_min_reporters": 3,
        },
    )
    db.commit()


def _nets(n):
    return {f"4:198.51.{i}" for i in range(n)}


# ── Observations and corroboration ────────────────────────────────────────


def test_ingest_noop_when_inactive(db, fake):
    make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(5))
    assert ingest.ingest_once(db, fake) == {"observations": 0, "uploads": 0}
    assert fake.sets[ingest.OBS_SET]


def test_uncorroborated_observation_does_not_touch_script(db, fake, active):
    script = make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(2))
    assert ingest.ingest_once(db, fake)["observations"] == 1
    obs = db.query(PageProtectHashObservation).one()
    assert obs.reporter_count == 2
    assert obs.corroborated_at is None
    db.refresh(script)
    assert script.client_hash is None


def test_unknown_url_is_ignored(db, fake, active):
    fake.report(H, "https://evil.example/x.js", _nets(10))
    assert ingest.ingest_once(db, fake)["observations"] == 0
    assert db.query(PageProtectHashObservation).count() == 0


def test_ignored_script_is_skipped(db, fake, active):
    make_page_protect_script(db, url=URL, ignored=True)
    fake.report(H, URL, _nets(10))
    assert ingest.ingest_once(db, fake)["observations"] == 0


def test_corroboration_sets_client_baseline_when_server_cannot_fetch(db, fake, active):
    script = make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(3))
    ingest.ingest_once(db, fake)
    db.refresh(script)
    assert script.client_hash == H
    assert script.client_hash_at is not None
    assert script.first_hash == H
    assert script.last_hash == H
    assert script.hash_changed is False
    assert script.client_hash_mismatch is False
    # last_hash_at stays a server-only timestamp.
    assert script.last_hash_at is None
    obs = db.query(PageProtectHashObservation).one()
    assert obs.corroborated_at is not None


def test_reporters_accumulate_across_cycles(db, fake, active):
    script = make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(2))
    ingest.ingest_once(db, fake)
    fake.report(H, URL, {"4:203.0.113"})
    ingest.ingest_once(db, fake)
    db.refresh(script)
    assert script.client_hash == H
    assert db.query(PageProtectHashObservation).one().reporter_count == 3


def test_client_driven_change_detection(db, fake, active):
    script = make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(3))
    ingest.ingest_once(db, fake)
    fake.report(OTHER, URL, _nets(4))
    ingest.ingest_once(db, fake)
    db.refresh(script)
    assert script.first_hash == H
    assert script.last_hash == OTHER
    assert script.hash_changed is True


# ── Hybrid comparison with the server hash ────────────────────────────────


def _server_ok_script(db, last_hash):
    now = datetime.now(UTC).replace(tzinfo=None)
    script = make_page_protect_script(
        db, url=URL, last_hash=last_hash, last_hash_at=now, hash_checked_at=now
    )
    script.first_hash = last_hash
    db.flush()
    return script


def test_agreeing_client_hash_clears_mismatch(db):
    script = _server_ok_script(db, H)
    script.client_hash_mismatch = True
    apply_client_hash(db, script, H)
    assert script.client_hash_mismatch is False
    assert script.last_hash == H


def test_disagreeing_client_hash_rechecks_then_flags_mismatch(db):
    script = _server_ok_script(db, H)
    update_page_protect_settings(db, {"change_detection_enabled": True})
    server = FetchResult(hash=H, content="x", content_type="text/javascript", size=1)
    with patch("app.services.page_protect_hasher.hash_script", return_value=server) as hs:
        apply_client_hash(db, script, OTHER)
    hs.assert_called_once()
    assert script.client_hash == OTHER
    assert script.client_hash_mismatch is True
    # Server hash stays the baseline.
    assert script.last_hash == H
    assert script.hash_changed is False


def test_disagreement_resolved_by_recheck_is_not_a_mismatch(db):
    script = _server_ok_script(db, H)
    update_page_protect_settings(db, {"change_detection_enabled": True})
    deployed = FetchResult(hash=OTHER, content="y", content_type="text/javascript", size=1)
    with patch("app.services.page_protect_hasher.hash_script", return_value=deployed):
        apply_client_hash(db, script, OTHER)
    assert script.client_hash_mismatch is False
    assert script.last_hash == OTHER


def test_recheck_failure_falls_back_to_client_baseline(db):
    script = _server_ok_script(db, H)
    update_page_protect_settings(db, {"change_detection_enabled": True})
    with patch("app.services.page_protect_hasher.hash_script", return_value=None):
        apply_client_hash(db, script, OTHER)
    assert script.client_hash_mismatch is False
    assert script.last_hash == OTHER
    assert script.hash_changed is True


def test_server_check_matching_client_hash_clears_mismatch(db):
    script = _server_ok_script(db, H)
    script.client_hash = OTHER
    script.client_hash_mismatch = True
    db.flush()
    result = FetchResult(hash=OTHER, content="y", content_type="text/javascript", size=1)
    with (
        patch("app.services.page_protect_hasher.hash_script", return_value=result),
        patch("app.services.page_protect_ingest.mark_known") as mk,
    ):
        check_script(db, script)
    assert script.client_hash_mismatch is False
    mk.assert_called_once_with(OTHER)


def test_server_check_stores_content_and_promotes_client_row(db):
    script = _server_ok_script(db, H)
    db.add(
        PageProtectAssetContent(
            hash=H, content="c", size=1, source="client", url=URL, created_at=datetime.now(UTC)
        )
    )
    db.flush()
    result = FetchResult(hash=H, content="c", content_type="text/javascript", size=1)
    with (
        patch("app.services.page_protect_hasher.hash_script", return_value=result),
        patch("app.services.page_protect_ingest.mark_known"),
    ):
        check_script(db, script)
    assert db.get(PageProtectAssetContent, H).source == "server"


def test_reset_clears_client_state_and_corroboration(db, fake, active):
    script = make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(3))
    ingest.ingest_once(db, fake)
    db.refresh(script)
    reset_script_hash(db, script)
    assert script.client_hash is None
    assert script.first_hash is None
    obs = db.query(PageProtectHashObservation).one()
    db.refresh(obs)
    assert obs.corroborated_at is None
    # The next report re-applies the corroborated hash.
    fake.report(H, URL, {"4:192.0.2"})
    ingest.ingest_once(db, fake)
    db.refresh(script)
    assert script.client_hash == H
    assert script.first_hash == H


# ── Uploads ───────────────────────────────────────────────────────────────


def test_upload_for_corroborated_hash_is_stored_and_marked_known(db, fake, active):
    make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(3))
    fake.stage(BODY, URL)
    assert ingest.ingest_once(db, fake) == {"observations": 1, "uploads": 1}
    row = db.get(PageProtectAssetContent, H)
    assert row.source == "client"
    assert row.content == BODY.decode()
    assert row.size == len(BODY)
    assert row.url == URL
    assert row.content_type == "text/javascript"
    assert fake.kv[f"pp:known:{H}"] == "1"
    assert fake.ttls[f"pp:known:{H}"] == ingest.KNOWN_TTL_SECONDS
    for key in (f"pp:upload:{H}", f"pp:upmeta:{H}", f"pp:claim:{H}"):
        assert key not in fake.kv


def test_upload_without_corroboration_is_dropped(db, fake, active):
    make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(1))
    fake.stage(BODY, URL)
    assert ingest.ingest_once(db, fake)["uploads"] == 0
    assert db.get(PageProtectAssetContent, H) is None
    assert f"pp:known:{H}" not in fake.kv
    assert f"pp:upload:{H}" not in fake.kv


def test_upload_with_wrong_body_is_dropped(db, fake, active):
    make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(3))
    fake.stage(b"tampered", URL, content_hash=H)
    assert ingest.ingest_once(db, fake)["uploads"] == 0
    assert db.get(PageProtectAssetContent, H) is None
    assert f"pp:known:{H}" not in fake.kv


def test_binary_upload_stores_no_text(db, fake, active):
    body = b"\xff\xfe\x00binary"
    h = hashlib.sha256(body).hexdigest()
    make_page_protect_script(db, url=URL)
    fake.report(h, URL, _nets(3))
    fake.stage(body, URL)
    ingest.ingest_once(db, fake)
    row = db.get(PageProtectAssetContent, h)
    assert row.content is None
    assert row.size == len(body)


# ── Re-seeding and pruning ────────────────────────────────────────────────


def test_reseed_known_publishes_stored_hashes(db, fake):
    db.add(PageProtectAssetContent(hash=H, size=1, source="client", created_at=datetime.now(UTC)))
    make_page_protect_script(db, url=URL, last_hash=OTHER, content="x")
    make_page_protect_script(db, url="https://cdn.example.com/b.js", last_hash="c" * 64)
    db.flush()
    assert ingest.reseed_known(db, fake) == 2
    assert f"pp:known:{H}" in fake.kv
    assert f"pp:known:{OTHER}" in fake.kv
    # Hashes without stored content are not published.
    assert f"pp:known:{'c' * 64}" not in fake.kv


def test_prune_drops_only_stale_uncorroborated(db):
    script = make_page_protect_script(db, url=URL)
    old = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=10)
    db.add_all(
        [
            PageProtectHashObservation(
                script_id=script.id, hash="1" * 64, reporter_count=1, first_seen=old, last_seen=old
            ),
            PageProtectHashObservation(
                script_id=script.id,
                hash="2" * 64,
                reporter_count=5,
                first_seen=old,
                last_seen=old,
                corroborated_at=old,
            ),
            PageProtectHashObservation(script_id=script.id, hash="3" * 64, reporter_count=1),
        ]
    )
    db.flush()
    assert ingest.prune_observations(db) == 1
    assert {o.hash[0] for o in db.query(PageProtectHashObservation).all()} == {"2", "3"}


# ── CSP noise filter ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "report,expected",
    [
        ({"effective_directive": "connect-src", "source_file": "https://shop.example/_cx-assets.js?v=1"}, True),
        ({"violated_directive": "connect-src 'self'", "source_file": "https://shop.example/_cx-assets.js"}, True),
        ({"effective_directive": "script-src", "source_file": "https://shop.example/_cx-assets.js"}, False),
        ({"effective_directive": "connect-src", "source_file": "https://shop.example/app.js"}, False),
        ({"effective_directive": "connect-src"}, False),
    ],
)
def test_is_beacon_self_report(report, expected):
    assert is_beacon_self_report(report, "/_cx-assets.js") is expected


# ── Agent bundle wiring ───────────────────────────────────────────────────


def test_agent_bundle_carries_client_hash_config(db, active):
    from app.services.policy_agent import _page_protect

    cfg = _page_protect(db)["client_hash"]
    assert cfg["enabled"] is True
    assert cfg["query_path"] == "/_cx-assets/q"
    assert cfg["upload_path"] == "/_cx-assets/c"
    assert cfg["min_reporters"] == 3
    assert cfg["upload_max_bytes"] == 1_048_576
    assert cfg["tickets_per_ip_per_hour"] == 20


def test_agent_bundle_client_hash_off_without_trust(db):
    from app.services.policy_agent import _page_protect

    update_page_protect_settings(
        db, {"monitoring_enabled": True, "beacon_injection_enabled": True, "client_hash_enabled": True}
    )
    assert _page_protect(db)["client_hash"]["enabled"] is False
