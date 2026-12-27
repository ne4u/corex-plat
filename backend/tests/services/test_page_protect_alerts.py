"""Page Protect alerts: stored with their cause, sent as one signed message."""

import json
from datetime import timedelta

import httpx
import pytest
from app.models.models import PageProtectAlert, PageProtectExclusion
from app.services import page_protect_alerts as alerts
from app.services.agent_approvals import sign_webhook
from app.services.page_protect import update_page_protect_settings
from app.services.page_protect_grouping import upsert_inventory
from app.services.page_protect_hasher import _flag_change, _flag_mismatch
from app.services.page_protect_pages import record_page
from app.services.settings import get_setting, set_setting
from tests.factories import make_page_protect_script

HOOK = "https://hooks.example.com/T0/s3cret"


@pytest.fixture(autouse=True)
def _safe(monkeypatch):
    monkeypatch.setattr("app.services.mcp_upstream.ssrf.is_url_safe", lambda url: (True, ""))


class _Receiver:
    def __init__(self):
        self.calls = []
        self.status = 200

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return httpx.Response(self.status)


@pytest.fixture
def sent(monkeypatch):
    receiver = _Receiver()
    monkeypatch.setattr(httpx, "post", receiver.post)
    return receiver


@pytest.fixture
def hook(db):
    update_page_protect_settings(db, {"monitoring_enabled": True})
    return alerts.save_settings(db, url=HOOK)


def _types(db):
    return [t for (t,) in db.query(PageProtectAlert.type).order_by(PageProtectAlert.id)]


def _new(db, client=None, url="https://cdn.example.com/a.js", kind="script"):
    return upsert_inventory(db, url, kind, "cdn.example.com", "beacon", client_ip=client)


@pytest.mark.parametrize("client", [None, "192.0.2."])
def test_a_script_that_an_exclusion_covers_by_now_stays_quiet(db, hook, client):
    """Its count stays at 1, which must not look like a first sighting each time."""
    _new(db, client and client + "1")
    before = _types(db)
    db.add(PageProtectExclusion(match_type="domain", pattern="cdn.example.com", action="ignore"))
    db.commit()
    for n in range(2, 5):
        _new(db, client and client + str(n))
    assert _types(db) == before == ([] if client else ["script.new"])


def test_nothing_is_stored_without_a_webhook(db):
    _new(db)
    _flag_change(db, make_page_protect_script(db), "old")
    assert _types(db) == []


def test_the_webhook_and_its_secret_are_stored_encrypted(db, hook):
    assert hook
    assert "s3cret" not in get_setting(db, alerts.URL_KEY, "")
    assert hook not in get_setting(db, alerts.SECRET_KEY, "")
    assert alerts.webhook_url(db) == HOOK
    # Only the first time: another URL keeps the secret.
    assert alerts.save_settings(db, url=HOOK + "2") is None
    status = alerts.status(db)
    assert status["webhook_host"] == "hooks.example.com"
    assert "s3cret" not in json.dumps(status, default=str)


@pytest.mark.parametrize("url", ["ftp://example.com/x", "example.com/x", "https://"])
def test_an_address_that_cannot_work_is_refused(db, url):
    with pytest.raises(ValueError, match="http"):
        alerts.save_settings(db, url=url)
    assert get_setting(db, alerts.URL_KEY, "") == ""


def test_an_internal_address_is_refused(db, monkeypatch):
    monkeypatch.setattr("app.services.mcp_upstream.ssrf.is_url_safe", lambda url: (False, "link-local"))
    with pytest.raises(ValueError, match="link-local"):
        alerts.save_settings(db, url=HOOK)


def test_one_visitor_is_not_enough_for_a_new_script(db, hook):
    """Extensions and adware add scripts to the pages of single visitors."""
    _new(db, "192.0.2.1")
    _new(db, "192.0.2.1")
    assert _types(db) == []
    for client in ("192.0.2.2", "192.0.2.3", "192.0.2.4"):
        _new(db, client)
    assert _types(db) == ["script.new"]


def test_without_addresses_the_first_sighting_has_to_do(db, hook):
    _new(db)
    _new(db)
    assert _types(db) == ["script.new"]


def test_images_and_approved_scripts_raise_nothing(db, hook):
    _new(db, url="https://cdn.example.com/a.png", kind="img")
    row = _new(db, "192.0.2.1")
    row.review_status = "approved"
    _new(db, "192.0.2.2")
    assert _types(db) == []


def test_a_known_bad_domain_is_reported_at_once(db, hook):
    from app.services.page_protect_domain_rules import create_user_rule

    create_user_rule(db, pattern="evil.example.net", category="suspicious", trust="bad")
    _new(db, "192.0.2.1", url="https://evil.example.net/x.js")
    row = db.query(PageProtectAlert).one()
    assert (row.kind, row.type, row.detail) == ("risk", "script.known_bad", {"domain_rule": "evil.example.net"})


def test_a_change_is_reported_once_until_somebody_looked(db, hook):
    row = make_page_protect_script(db)
    _flag_change(db, row, "a")
    _flag_change(db, row, "b")
    _flag_mismatch(db, row)
    _flag_mismatch(db, row)
    assert _types(db) == ["script.changed", "script.mismatch"]
    assert row.previous_hash == "a"


def test_a_high_risk_is_reported_once_per_level(db, hook):
    row = make_page_protect_script(db)
    for level in ("medium", "high", "high", "critical", "high", "critical"):
        row.analysis_risk_level, row.analysis_risk_score = level, 70
        alerts.raise_risk_alert(db, row)
    assert [a.detail["risk_level"] for a in db.query(PageProtectAlert).order_by(PageProtectAlert.id)] == ["high", "critical"]


def test_kinds_can_be_turned_off(db, hook):
    alerts.save_settings(db, events=["changed"])
    _new(db)
    _flag_change(db, make_page_protect_script(db, url="https://cdn.example.com/b.js"), "old")
    assert _types(db) == ["script.changed"]
    alerts.save_settings(db, events=[])
    assert alerts.enabled_kinds(db) == []


def test_a_flood_does_not_fill_the_table(db, hook, monkeypatch):
    monkeypatch.setattr(alerts, "MAX_WAITING", 3)
    for n in range(6):
        _new(db, url=f"https://cdn{n}.example.com/a.js")
    assert len(_types(db)) == 3


def test_waiting_alerts_go_out_as_one_signed_message(db, hook, sent):
    row = _new(db)
    record_page(db, [row], "https://shop.example.com/checkout")
    _flag_change(db, row, "old")
    db.commit()
    assert alerts.send_waiting(db) == 2
    [(url, request)] = sent.calls
    assert url == HOOK
    assert request["follow_redirects"] is False
    headers, body = request["headers"], request["content"]
    assert headers["X-Corex-Signature"] == sign_webhook(hook, headers["X-Corex-Timestamp"], body)
    message = json.loads(body)
    assert message["event"] == "page_protect.alerts"
    assert [a["type"] for a in message["alerts"]] == ["script.new", "script.changed"]
    assert message["alerts"][0]["pages"] == ["shop.example.com/checkout"]
    assert "Script changed: https://cdn.example.com/a.js on shop.example.com/checkout" in message["text"]
    assert alerts.send_waiting(db) == 0
    assert len(sent.calls) == 1
    assert alerts.status(db)["last_sent_at"] is not None


def test_slack_gets_only_the_text(db, hook, sent):
    alerts.save_settings(db, url="https://hooks.slack.com/services/T0/B0/x")
    _new(db)
    alerts.send_waiting(db)
    assert set(json.loads(sent.calls[0][1]["content"])) == {"text"}


def test_a_failure_is_tried_again_later_and_given_up_in_the_end(db, hook, sent):
    sent.status = 500
    _new(db)
    row = db.query(PageProtectAlert).one()
    assert alerts.send_waiting(db) == 0
    assert row.error == "The webhook answered with status 500"
    assert row.next_attempt_at > alerts._now()
    assert alerts.send_waiting(db) == 0
    assert len(sent.calls) == 1  # not due yet
    assert alerts.status(db)["last_error"] == row.error
    for _ in alerts.RETRY_AFTER:
        row.next_attempt_at = alerts._now() - timedelta(seconds=1)
        db.commit()
        alerts.send_waiting(db)
    assert row.next_attempt_at is None
    assert len(sent.calls) == 1 + len(alerts.RETRY_AFTER)
    assert alerts.status(db)["waiting"] == 0


def test_an_error_does_not_show_the_url(db, hook, monkeypatch):
    def post(url, **kwargs):
        raise httpx.ConnectError(f"cannot connect to {url}")

    monkeypatch.setattr(httpx, "post", post)
    _new(db)
    alerts.send_waiting(db)
    assert db.query(PageProtectAlert).one().error == "Could not reach the webhook (ConnectError)"


def test_nothing_is_sent_while_page_protect_is_off(db, hook, sent):
    _new(db)
    update_page_protect_settings(db, {"monitoring_enabled": False})
    assert alerts.send_waiting(db) == 0
    assert sent.calls == []


def test_removing_the_webhook_drops_what_waits(db, hook):
    _new(db)
    alerts.save_settings(db, url="")
    assert _types(db) == []
    assert alerts.status(db)["webhook_host"] is None


def test_a_secret_from_another_instance_does_not_break_the_page(db, hook):
    set_setting(db, alerts.URL_KEY, "enc:broken")
    assert alerts.status(db)["webhook_host"] in (None, "")


def test_old_alerts_are_deleted(db, hook):
    _new(db)
    row = db.query(PageProtectAlert).one()
    row.created_at -= timedelta(days=alerts.KEEP_DAYS + 1)
    db.commit()
    alerts.prune_alerts(db)
    assert _types(db) == []
