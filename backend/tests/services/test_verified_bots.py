"""Verified bots — core pack seeding, feed wiring, validation, candidate
selection, backend-side IP-feed/rDNS checks and the bundle section."""

import json
import socket
from pathlib import Path
from unittest.mock import patch

import pytest
from app.models.models import DynamicFeed, NetworkList, NetworkListEntry, VerifiedBot
from app.services import threat_feed_catalog as catalog
from app.services import verified_bots as vb
from app.services.feed_fetch import FeedFetchResult

FETCH = "app.services.security_list_feeds.fetch_feed_url"
_RANGES = '{"creationTime": "2026-12-01T00:00:00Z", "prefixes": [{"ipv4Prefix": "66.249.64.0/27"}, {"ipv6Prefix": "2001:4860:4801:10::/64"}]}'


def _fetch_ok():
    return patch(FETCH, side_effect=lambda url, **kw: FeedFetchResult(text=_RANGES))


def test_core_pack_feeds_exist_in_catalog():
    for spec in vb.CORE_BOTS:
        assert spec["category"] in vb.CATEGORIES
        for fid in spec["feed_catalog_ids"]:
            entry = catalog.get_entry(fid)
            assert entry and entry["list_type"] == "network", fid
        for p in spec["user_agent_patterns"]:
            vb.validate_ua_pattern(p)
        for s in spec["rdns_suffixes"]:
            assert vb.validate_rdns_suffix(s) == s
        for o in spec["signature_agents"]:
            assert vb.validate_signature_agent(o) == o


def test_seed_is_idempotent_disabled_and_refreshes_definitions(db):
    assert vb.seed_core_pack(db) == len(vb.CORE_BOTS)
    assert vb.seed_core_pack(db) == 0
    rows = db.query(VerifiedBot).all()
    assert len(rows) == len(vb.CORE_BOTS)
    assert all(r.source == "core" and not r.enabled for r in rows)

    g = db.query(VerifiedBot).filter_by(slug="googlebot").one()
    g.enabled = True
    g.notes = "ours"
    g.user_agent_patterns = ["stale"]
    db.commit()
    vb.seed_core_pack(db)
    db.refresh(g)
    assert g.enabled and g.notes == "ours"
    assert g.user_agent_patterns == ["Googlebot"]


def test_seed_leaves_custom_slug_collisions_alone(db):
    db.add(VerifiedBot(slug="gptbot", name="Mine", category="custom", source="custom",
                       user_agent_patterns=["X"], rdns_suffixes=[], feed_catalog_ids=[], signature_agents=[]))
    db.commit()
    vb.seed_core_pack(db)
    row = db.query(VerifiedBot).filter_by(slug="gptbot").one()
    assert row.name == "Mine" and row.user_agent_patterns == ["X"]


def test_ensure_feeds_subscribes_then_reuses(db):
    vb.seed_core_pack(db)
    claude = db.query(VerifiedBot).filter_by(slug="claudebot").one()
    with _fetch_ok():
        first = vb.ensure_feeds(db, claude)
    assert first[0]["catalog_id"] == "anthropic" and first[0]["created"] and first[0]["refresh_ok"]
    feed = db.query(DynamicFeed).filter_by(catalog_id="anthropic").one()
    assert feed.enabled

    feed.enabled = False
    db.commit()
    user = db.query(VerifiedBot).filter_by(slug="claude-user").one()
    second = vb.ensure_feeds(db, user)
    assert second[0]["created"] is False
    db.refresh(feed)
    assert feed.enabled
    assert db.query(DynamicFeed).filter_by(catalog_id="anthropic").count() == 1


def test_ensure_feeds_reports_conflicts_without_raising(db):
    vb.seed_core_pack(db)
    lst = NetworkList(name="corex_googlebot", description="hand-made")
    lst.entries.append(NetworkListEntry(value="10.0.0.0/8"))
    db.add(lst)
    db.commit()
    g = db.query(VerifiedBot).filter_by(slug="googlebot").one()
    out = vb.ensure_feeds(db, g)
    assert out[0]["ok"] is False and "already exists" in out[0]["error"]


@pytest.mark.parametrize("bad", ["(?=x)", "(?<!a)b", r"(a)\1", "a++", "(?P=n)", "(", "", r"^UptimeProbe/1\.0\Z"])
def test_ua_pattern_rejects_non_portable_regex(bad):
    with pytest.raises(vb.VerifiedBotError):
        vb.validate_ua_pattern(bad)


def test_validators_normalize():
    assert vb.validate_rdns_suffix("Search.MSN.com") == ".search.msn.com"
    assert vb.validate_signature_agent("https://ChatGPT.com/") == "https://chatgpt.com"
    for bad in ["http://chatgpt.com", "https://chatgpt.com/path", "https://u@chatgpt.com", "chatgpt.com"]:
        with pytest.raises(vb.VerifiedBotError):
            vb.validate_signature_agent(bad)
    with pytest.raises(vb.VerifiedBotError):
        vb.validate_rdns_suffix("..bad")
    with pytest.raises(vb.VerifiedBotError):
        vb.validate_feed_ids(["tor_exits_does_not_exist"])


def test_page_says_what_each_core_bot_is_for():
    pages = Path(__file__).parents[3] / "frontend/public/locales/en/pages.json"
    about = json.loads(pages.read_text(encoding="utf-8"))["verifiedBots"]["about"]
    assert set(about) == {spec["slug"] for spec in vb.CORE_BOTS}


def _bots(db, enable=()):
    vb.seed_core_pack(db)
    for slug in enable:
        db.query(VerifiedBot).filter_by(slug=slug).one().enabled = True
    db.commit()
    return db.query(VerifiedBot).order_by(VerifiedBot.id).all()


def test_candidate_selection_ua_then_signature_agent(db):
    bots = _bots(db)
    ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    assert vb.select_candidate(bots, ua, "").slug == "googlebot"
    # UA-matching bot wins even when a Signature-Agent is present
    assert vb.select_candidate(bots, "Mozilla/5.0 ChatGPT-User/1.0", '"https://chatgpt.com"').slug == "chatgpt-user"
    # browser UA + Signature-Agent → the UA-less WBA-only entry
    assert vb.select_candidate(bots, "Mozilla/5.0 Chrome/131", '"https://chatgpt.com"').slug == "chatgpt-agent"
    assert vb.select_candidate(bots, "Mozilla/5.0 Chrome/131", "") is None


@pytest.mark.parametrize("header", [
    'sig1="https://chatgpt.com"',
    '"https://chatgpt.com"',
    'a="https://evil.example", b="https://ChatGPT.com/.well-known/http-message-signatures-directory"',
])
def test_candidate_selection_signature_agent_forms(db, header):
    assert vb.select_candidate(_bots(db), "Mozilla/5.0 Chrome/131", header).slug == "chatgpt-agent"


def test_signature_agent_origins_rejects_non_https():
    assert vb.signature_agent_origins('sig1="http://chatgpt.com", "https://u@x.example"') == []


def test_candidate_skips_patterns_the_agent_cannot_compile(db):
    legacy = VerifiedBot(slug="legacy", name="Legacy", category="custom", source="custom",
                         user_agent_patterns=[r"^UptimeProbe/1\.0\Z"], rdns_suffixes=[".probe.example"],
                         feed_catalog_ids=[], signature_agents=[])
    db.add(legacy)
    db.commit()
    assert vb.select_candidate([legacy], "UptimeProbe/1.0", "") is None


def test_snapshot_without_bots_restores_core_pack(db, tmp_path):
    from app.services.snapshots import load_config_snapshot

    vb.seed_core_pack(db)
    db.query(VerifiedBot).filter_by(slug="googlebot").one().enabled = True
    db.commit()
    old = tmp_path / "snap.json"
    old.write_text("{}")
    load_config_snapshot(db, str(old))
    rows = db.query(VerifiedBot).all()
    assert len(rows) == len(vb.CORE_BOTS) and not any(r.enabled for r in rows)


def test_check_request_spoofed_ua_vs_feed_ip(db, monkeypatch):
    _bots(db, enable=("googlebot",))
    g = db.query(VerifiedBot).filter_by(slug="googlebot").one()
    with _fetch_ok():
        vb.ensure_feeds(db, g)
    monkeypatch.setattr(vb, "_reverse_lookup", lambda ip: (_ for _ in ()).throw(OSError("nxdomain")))
    ua = "Mozilla/5.0 (compatible; Googlebot/2.1)"

    real = vb.check_request(db, ua, "66.249.64.5", {}, include_disabled=False)
    assert real["verified"] and real["method"] == "ip_feed"
    assert real["checks"]["ip_feed"]["matched_list"] == "corex_googlebot"

    spoof = vb.check_request(db, ua, "203.0.113.9", {}, include_disabled=False)
    assert spoof["matched"] and not spoof["verified"] and spoof["method"] is None
    assert spoof["checks"]["rdns"]["confirmed"] is False

    # disabled bots are invisible unless asked for
    assert not vb.check_request(db, "GPTBot/1.1", "1.2.3.4", {}, include_disabled=False)["matched"]
    assert vb.check_request(db, "GPTBot/1.1", "1.2.3.4", {}, include_disabled=True)["enabled"] is False


def _raise(exc):
    def lookup(*_):
        raise exc
    return lookup


NO_NAME = socket.herror(1, "Unknown host")


def test_verdict_says_when_a_check_could_not_be_made(db, monkeypatch):
    _bots(db, enable=("googlebot",))
    ua = "Mozilla/5.0 (compatible; Googlebot/2.1)"

    def verdict(ip="203.0.113.9"):
        return vb.check_request(db, ua, ip, {}, include_disabled=False)["verdict"]

    monkeypatch.setattr(vb, "_reverse_lookup", _raise(NO_NAME))
    # Nobody has loaded the list yet. DNS answers for it, unless the name server does not.
    assert verdict() == "failed"
    monkeypatch.setattr(vb, "_reverse_lookup", _raise(TimeoutError()))
    assert verdict() == "unknown"
    monkeypatch.setattr(vb, "_reverse_lookup", _raise(NO_NAME))
    with _fetch_ok():
        vb.ensure_feeds(db, db.query(VerifiedBot).filter_by(slug="googlebot").one())
    assert verdict() == "failed"
    assert verdict("66.249.64.5") == "verified"
    for no_answer in (TimeoutError(), socket.herror(2, "Host name lookup failure"), socket.gaierror(socket.EAI_AGAIN, "")):
        monkeypatch.setattr(vb, "_reverse_lookup", _raise(no_answer))
        assert verdict() == "unknown"
    monkeypatch.setattr(vb, "_reverse_lookup", lambda ip: "host.evil.example")
    assert verdict() == "failed"
    monkeypatch.setattr(vb, "_reverse_lookup", lambda ip: "crawl.googlebot.com")
    monkeypatch.setattr(vb, "_forward_lookup", _raise(socket.gaierror(socket.EAI_NONAME, "")))
    assert verdict() == "failed"


@pytest.mark.parametrize("ip, works, verdict", [
    ("203.0.113.9", socket.AF_INET6, "unknown"),
    ("203.0.113.9", socket.AF_INET, "failed"),
    ("2001:db8::9", socket.AF_INET, "unknown"),
    ("2001:db8::9", socket.AF_INET6, "failed"),
])
def test_only_the_address_family_of_the_visitor_counts(db, monkeypatch, ip, works, verdict):
    """The query for the other family may work, but it says nothing about the visitor."""
    def getaddrinfo(host, port, family=0, *_):
        if family not in (0, works):
            raise socket.gaierror(socket.EAI_AGAIN, "")
        return [(works, 0, 0, "", ("198.51.100.1" if works == socket.AF_INET else "2001:db8::1", 0))]

    _bots(db, enable=("googlebot",))
    monkeypatch.setattr(vb, "_reverse_lookup", lambda ip: "crawl.googlebot.com")
    monkeypatch.setattr(vb.socket, "getaddrinfo", getaddrinfo)
    assert vb.check_request(db, "Googlebot/2.1", ip, {}, include_disabled=False)["verdict"] == verdict


def test_verdict_without_the_list_of_a_bot_that_has_no_dns_names(db):
    _bots(db, enable=("gptbot",))
    bot = db.query(VerifiedBot).filter_by(slug="gptbot").one()
    assert not bot.rdns_suffixes and bot.feed_catalog_ids
    assert vb.check_request(db, "GPTBot/1.1", "203.0.113.9", {}, include_disabled=False)["verdict"] == "unknown"


def test_verdict_of_a_signed_request_is_left_to_the_agent(db):
    _bots(db, enable=("chatgpt-agent",))
    named = {"Signature-Agent": '"https://chatgpt.com"'}
    signed = {**named, "Signature": "sig1=:x:", "Signature-Input": "sig1=()"}
    verdicts = [vb.check_request(db, "Mozilla/5.0", "1.2.3.4", h, include_disabled=False)["verdict"] for h in ({}, named, signed)]
    assert verdicts == [None, "failed", "unknown"]


def test_a_bot_that_is_off_does_not_hide_one_that_is_on(db, monkeypatch):
    monkeypatch.setattr(vb, "_reverse_lookup", _raise(NO_NAME))
    _bots(db)
    db.add(VerifiedBot(slug="own", name="Own", category="custom", source="custom", enabled=True, user_agent_patterns=["Googlebot"],
                       rdns_suffixes=[".own.example"], feed_catalog_ids=[], signature_agents=[]))
    db.commit()
    assert vb.check_request(db, "Googlebot/2.1", "1.2.3.4", {}, include_disabled=True)["slug"] == "own"


def test_check_request_wants_an_address(db):
    with pytest.raises(vb.VerifiedBotError, match="not an IP address"):
        vb.check_request(db, "Googlebot", "example.com", {}, include_disabled=True)


def test_ensure_feeds_loads_an_empty_list_again(db):
    _bots(db, enable=("googlebot",))
    g = db.query(VerifiedBot).filter_by(slug="googlebot").one()
    with patch(FETCH, side_effect=OSError("no route")):
        assert vb.ensure_feeds(db, g)[0]["refresh_ok"] is False
        again = vb.ensure_feeds(db, g)[0]
    assert again["refresh_ok"] is False and "no route" in again["error"]
    with _fetch_ok():
        assert vb.ensure_feeds(db, g)[0]["refresh_ok"] is True
    with patch(FETCH) as fetch:
        assert vb.ensure_feeds(db, g)[0]["ok"] is True
    fetch.assert_not_called()  # it has addresses, and is loaded on schedule


def test_rdns_forward_confirm(monkeypatch):
    monkeypatch.setattr(vb, "_reverse_lookup", lambda ip: "crawl-66-249-66-1.googlebot.com.")
    monkeypatch.setattr(vb, "_forward_lookup", lambda host, version: {"66.249.66.1"})
    assert vb.check_rdns("66.249.66.1", [".googlebot.com"]) == (True, "crawl-66-249-66-1.googlebot.com", True)
    # PTR points at the right suffix but forward lookup doesn't come back
    monkeypatch.setattr(vb, "_forward_lookup", lambda host, version: {"10.9.9.9"})
    assert vb.check_rdns("66.249.66.1", [".googlebot.com"])[0] is False
    # wrong suffix — attacker-controlled PTR
    monkeypatch.setattr(vb, "_reverse_lookup", lambda ip: "googlebot.com.evil.example")
    assert vb.check_rdns("66.249.66.1", [".googlebot.com"])[0] is False


def test_rdns_timeout_fails_open(monkeypatch):
    import time

    monkeypatch.setattr(vb, "RDNS_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(vb, "_reverse_lookup", lambda ip: time.sleep(1.0) or "x.googlebot.com")
    start = time.monotonic()
    assert vb.check_rdns("66.249.66.1", [".googlebot.com"]) == (False, None, False)
    assert time.monotonic() - start < 0.5


def test_bundle_section_enabled_only_with_list_names(db):
    _bots(db, enable=("googlebot", "chatgpt-agent"))
    g = db.query(VerifiedBot).filter_by(slug="googlebot").one()
    with _fetch_ok():
        vb.ensure_feeds(db, g)
    section = {b["slug"]: b for b in vb.bundle_section(db)}
    assert set(section) == {"googlebot", "chatgpt-agent"}
    assert section["googlebot"]["list_names"] == ["corex_googlebot"]
    assert section["googlebot"]["rdns_suffixes"] == [".googlebot.com", ".google.com"]
    assert section["chatgpt-agent"] == {
        "slug": "chatgpt-agent", "name": "ChatGPT agent", "category": "ai_agent",
        "ua_patterns": [], "rdns_suffixes": [], "list_names": [], "lists_missing": False,
        "signature_agents": ["https://chatgpt.com"],
    }
    assert section["googlebot"]["lists_missing"] is False
    # a disabled feed drops out of list_names, and the agent has to know
    db.query(DynamicFeed).filter_by(catalog_id="googlebot").one().enabled = False
    db.commit()
    google = {b["slug"]: b for b in vb.bundle_section(db)}["googlebot"]
    assert (google["list_names"], google["lists_missing"]) == ([], True)


def test_bundle_section_says_which_bots_lack_a_list(db):
    _bots(db, enable=("googlebot",))
    g = db.query(VerifiedBot).filter_by(slug="googlebot").one()
    section = lambda: {k: vb.bundle_section(db)[0][k] for k in ("list_names", "lists_missing")}
    # Never subscribed.
    assert section() == {"list_names": [], "lists_missing": True}
    # One of two.
    with _fetch_ok():
        vb.ensure_feeds(db, g)
    g.feed_catalog_ids = ["googlebot", "bingbot"]
    db.commit()
    assert section() == {"list_names": ["corex_googlebot"], "lists_missing": True}
    with _fetch_ok():
        vb.ensure_feeds(db, g)
    assert section() == {"list_names": ["corex_bingbot", "corex_googlebot"], "lists_missing": False}
