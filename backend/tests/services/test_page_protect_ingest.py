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
        self.zsets: dict[str, dict[str, float]] = {}
        self.hashes: dict[str, dict[str, str]] = {}
        self.ttls: dict[str, int | None] = {}

    def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)

    def expire(self, key, seconds):
        self.ttls[key] = seconds

    def rename(self, src, dst):
        self.sets[dst] = self.sets.pop(src)
        self.ttls[dst] = self.ttls.pop(src, None)

    def hget(self, key, field):
        return self.hashes.get(key, {}).get(field)

    def hdel(self, key, field):
        return 1 if self.hashes.get(key, {}).pop(field, None) is not None else 0

    def decrby(self, key, amount):
        self.kv[key] = str(int(self.kv.get(key) or 0) - amount)
        return int(self.kv[key])

    def zadd(self, key, mapping, nx=False):
        z = self.zsets.setdefault(key, {})
        for m, score in mapping.items():
            if not (nx and m in z):
                z[m] = score

    def zrange(self, key, start, end):
        items = sorted(self.zsets.get(key, {}).items(), key=lambda kv: kv[1])
        return [m for m, _ in items[start : end + 1]]

    def zrem(self, key, member):
        self.zsets.get(key, {}).pop(member, None)

    def zcard(self, key):
        return len(self.zsets.get(key, {}))

    def zremrangebyscore(self, key, lo, hi):
        z = self.zsets.get(key, {})
        for m in [m for m, sc in z.items() if sc <= hi]:
            del z[m]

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
            self.sets.pop(k, None)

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
        self.hashes.setdefault(ingest.UPLOAD_SIZES, {})[h] = str(len(body))
        self.zsets.setdefault(ingest.UPLOAD_STAGE, {})[h] = 1e12
        self.kv[ingest.UPLOAD_BYTES] = str(int(self.kv.get(ingest.UPLOAD_BYTES) or 0) + len(body))
        self.lists.setdefault(ingest.UPLOAD_QUEUE, []).insert(0, h)
        return h

    def staged_bytes(self):
        return int(self.kv.get(ingest.UPLOAD_BYTES) or 0)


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


def test_unknown_url_is_deferred_not_stored(db, fake, active):
    fake.report(H, "https://evil.example/x.js", _nets(10))
    assert ingest.ingest_once(db, fake)["observations"] == 0
    assert db.query(PageProtectHashObservation).count() == 0
    assert fake.zcard(ingest.DEFER_SET) == 1


def test_deferred_report_applies_once_url_is_inventoried(db, fake, active):
    fake.report(H, URL, _nets(3))
    ingest.ingest_once(db, fake)
    assert db.query(PageProtectHashObservation).count() == 0
    # The inventory beacon is sampled after the hash report.
    script = make_page_protect_script(db, url=URL)
    assert ingest.ingest_once(db, fake)["observations"] == 1
    db.refresh(script)
    assert script.client_hash == H
    assert fake.zcard(ingest.DEFER_SET) == 0


def test_deferred_report_expires(db, fake, active):
    fake.report(H, URL, _nets(3))
    ingest.ingest_once(db, fake)
    for m in fake.zsets[ingest.DEFER_SET]:
        fake.zsets[ingest.DEFER_SET][m] -= ingest.DEFER_SECONDS + 1
    make_page_protect_script(db, url=URL)
    assert ingest.ingest_once(db, fake)["observations"] == 0
    assert fake.zcard(ingest.DEFER_SET) == 0


def test_ignored_script_is_skipped(db, fake, active):
    make_page_protect_script(db, url=URL, ignored=True)
    fake.report(H, URL, _nets(10))
    assert ingest.ingest_once(db, fake)["observations"] == 0
    assert fake.zcard(ingest.DEFER_SET) == 0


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


def test_disagreement_not_judged_without_change_detection(db):
    script = _server_ok_script(db, H)
    with patch("app.services.page_protect_hasher.hash_script") as hs:
        apply_client_hash(db, script, OTHER)
    hs.assert_not_called()
    assert script.client_hash == OTHER
    assert script.client_hash_mismatch is False
    assert script.last_hash == H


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
    with patch("app.services.page_protect_hasher.hash_script", return_value=result):
        check_script(db, script)
    assert script.client_hash_mismatch is False


def test_server_contradicting_client_baseline_flags_mismatch(db, fake, active):
    script = make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(3))
    ingest.ingest_once(db, fake)
    db.refresh(script)
    assert script.last_hash == H and script.last_hash_at is None
    result = FetchResult(hash=OTHER, content="y", content_type="text/javascript", size=1)
    with patch("app.services.page_protect_hasher.hash_script", return_value=result):
        check_script(db, script)
    assert script.client_hash_mismatch is True
    assert script.last_hash == OTHER
    # A source disagreement, not a code change.
    assert script.hash_changed is False


def test_stale_client_hash_is_not_a_mismatch_after_deploy(db):
    script = _server_ok_script(db, H)
    script.client_hash = H
    script.client_hash_at = script.last_hash_at - timedelta(hours=1)
    db.flush()
    deployed = FetchResult(hash=OTHER, content="y", content_type="text/javascript", size=1)
    with patch("app.services.page_protect_hasher.hash_script", return_value=deployed):
        check_script(db, script)
    assert script.client_hash_mismatch is False
    assert script.hash_changed is True


def test_newer_disagreeing_client_hash_flags_mismatch_on_server_check(db):
    script = _server_ok_script(db, H)
    script.client_hash = OTHER
    script.client_hash_at = script.last_hash_at + timedelta(minutes=5)
    db.flush()
    same = FetchResult(hash=H, content="x", content_type="text/javascript", size=1)
    with patch("app.services.page_protect_hasher.hash_script", return_value=same):
        check_script(db, script)
    assert script.client_hash_mismatch is True


def test_known_published_only_after_commit(db):
    script = _server_ok_script(db, H)
    result = FetchResult(hash=OTHER, content="y", content_type="text/javascript", size=1)
    with (
        patch("app.services.page_protect_hasher.hash_script", return_value=result),
        patch("app.services.page_protect_ingest.mark_known") as mk,
    ):
        check_script(db, script)
        mk.assert_not_called()
        db.commit()
        mk.assert_called_once_with(OTHER, None)


def test_known_not_published_on_rollback(db):
    script = _server_ok_script(db, H)
    db.commit()
    result = FetchResult(hash=OTHER, content="y", content_type="text/javascript", size=1)
    with (
        patch("app.services.page_protect_hasher.hash_script", return_value=result),
        patch("app.services.page_protect_ingest.mark_known") as mk,
    ):
        check_script(db, script)
        db.rollback()
        db.commit()
    mk.assert_not_called()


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
    assert fake.staged_bytes() == 0
    assert H not in fake.hashes[ingest.UPLOAD_SIZES]
    assert H not in fake.zsets[ingest.UPLOAD_STAGE]


def test_upload_without_corroboration_is_dropped(db, fake, active):
    make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(1))
    fake.stage(BODY, URL)
    assert ingest.ingest_once(db, fake)["uploads"] == 0
    assert db.get(PageProtectAssetContent, H) is None
    assert f"pp:known:{H}" not in fake.kv
    assert f"pp:upload:{H}" not in fake.kv
    assert fake.staged_bytes() == 0
    # The claim stays so the hash is not re-requested until it expires.
    assert f"pp:claim:{H}" in fake.kv


def test_upload_rolled_back_is_not_marked_known(db, fake, active):
    make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(3))
    ingest.drain_observations(db, fake, 3)
    fake.stage(BODY, URL)
    assert ingest.drain_uploads(db, fake) == 1
    db.rollback()
    assert f"pp:known:{H}" not in fake.kv
    db.commit()
    assert f"pp:known:{H}" not in fake.kv
    assert fake.staged_bytes() == len(BODY), "budget held until the body is ingested"


def test_upload_with_wrong_body_is_dropped(db, fake, active):
    make_page_protect_script(db, url=URL)
    fake.report(H, URL, _nets(3))
    fake.stage(b"tampered", URL, content_hash=H)
    assert ingest.ingest_once(db, fake)["uploads"] == 0
    assert db.get(PageProtectAssetContent, H) is None
    assert f"pp:known:{H}" not in fake.kv
    assert fake.staged_bytes() == 0


def test_staged_bytes_released_once(fake):
    fake.stage(BODY, URL)
    ingest._release_staged(fake, H)
    ingest._release_staged(fake, H)
    assert fake.staged_bytes() == 0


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


# ── Inventory publishing ──────────────────────────────────────────────────


def test_publish_inventory_lists_tracked_unignored_urls(db, fake):
    make_page_protect_script(db, url=URL)
    make_page_protect_script(db, url="https://cdn.example.com/ignored.js", ignored=True)
    db.flush()
    assert ingest.publish_inventory(db, fake) == 1
    assert fake.sets[ingest.INVENTORY_SET] == {_uk(URL)}
    assert fake.ttls[ingest.INVENTORY_SET] == ingest.INVENTORY_TTL_SECONDS
    assert f"{ingest.INVENTORY_SET}:tmp" not in fake.sets


def test_publish_inventory_clears_when_empty(db, fake):
    fake.sets[ingest.INVENTORY_SET] = {"0" * 16}
    assert ingest.publish_inventory(db, fake) == 0
    assert ingest.INVENTORY_SET not in fake.sets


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
        # Third-party scripts at the beacon path are not the beacon.
        ({"effective_directive": "connect-src", "source_file": "https://evil.example/_cx-assets.js"}, False),
        ({"effective_directive": "connect-src", "source_file": "http://shop.example/_cx-assets.js"}, False),
        ({"effective_directive": "connect-src", "source_file": "/_cx-assets.js"}, False),
    ],
)
def test_is_beacon_self_report(report, expected):
    report = {"document_uri": "https://shop.example/checkout", **report}
    assert is_beacon_self_report(report, "/_cx-assets.js") is expected


def test_is_beacon_self_report_requires_document_origin():
    report = {"effective_directive": "connect-src", "source_file": "https://shop.example/_cx-assets.js"}
    assert is_beacon_self_report(report, "/_cx-assets.js") is False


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


def _beacon_csp(db, directives):
    from app.services.policy_agent import _page_protect
    from tests.factories import make_page_protect_policy

    make_page_protect_policy(db, mode="enforce", directives=directives)
    db.flush()
    (entry,) = _page_protect(db)["policies"]
    value = entry.get("value_beacon", entry["value"])
    return {
        part.split(" ")[0]: part.split(" ")[1:] for part in value.split("; ") if part
    }


def test_hash_refetch_allowed_by_connect_src(db, active):
    csp = _beacon_csp(
        db,
        {
            "default-src": ["'self'"],
            "script-src": [
                "'self'",
                "https://cdn.example.com",
                "https:",
                "*",
                "https://*",
                "http://*",
                "*.example.net",
                "https://*.example.org",
                "https://",
                "'unsafe-inline'",
            ],
            "style-src": ["https://fonts.example.com"],
            "connect-src": ["'self'", "https://api.example.com"],
        },
    )
    assert csp["connect-src"] == [
        "'self'",
        "https://api.example.com",
        "https://cdn.example.com",
        "https://fonts.example.com",
    ]


def test_hash_refetch_connect_src_inherits_default_src(db, active):
    csp = _beacon_csp(
        db, {"default-src": ["'self'", "https://static.example.com"], "script-src": ["https://cdn.example.com"]}
    )
    assert csp["connect-src"] == ["'self'", "https://static.example.com", "https://cdn.example.com"]


def test_connect_src_untouched_without_client_hashing(db):
    update_page_protect_settings(db, {"monitoring_enabled": True, "beacon_injection_enabled": True})
    csp = _beacon_csp(
        db, {"script-src": ["https://cdn.example.com"], "connect-src": ["https://api.example.com"]}
    )
    assert csp["connect-src"] == ["https://api.example.com", "'self'"]
