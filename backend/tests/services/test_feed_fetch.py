"""Tests for the SSRF-safe feed fetcher, structured feed parsing, and the
refresh safety valve / backoff in security_list_feeds."""

import gzip
import json
from datetime import timedelta

import pytest
from app.services import feed_fetch
from app.services.feed_fetch import FeedFetchError, FeedFetchResult, fetch_feed_url
from app.services.security_lists import parse_feed_text


class FakeResp:
    def __init__(self, status=200, body=b"", headers=None):
        self.status_code = status
        self._body = body
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.closed = False

    def iter_content(self, chunk_size=1024, decode_unicode=False):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i : i + chunk_size]

    def close(self):
        self.closed = True


PUBLIC = "http://93.184.216.34/feed.txt"


def _route(monkeypatch, responses):
    calls = []

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        return responses[url] if not callable(responses) else responses(url, kwargs)

    monkeypatch.setattr(feed_fetch.requests, "get", fake_get)
    return calls


# --- SSRF ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/feed",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/feed",
        "file:///etc/passwd",
        "gopher://93.184.216.34/",
        "http://user:pw@93.184.216.34/feed",
    ],
)
def test_fetch_rejects_unsafe_urls(monkeypatch, url):
    calls = _route(monkeypatch, {})
    with pytest.raises(FeedFetchError):
        fetch_feed_url(url)
    assert calls == []


def test_fetch_rejects_redirect_to_private_address(monkeypatch):
    calls = _route(
        monkeypatch,
        {PUBLIC: FakeResp(302, headers={"Location": "http://169.254.169.254/latest/"})},
    )
    with pytest.raises(FeedFetchError, match="Refusing"):
        fetch_feed_url(PUBLIC)
    assert [c[0] for c in calls] == [PUBLIC]
    assert calls[0][1]["allow_redirects"] is False


def test_fetch_follows_safe_redirect(monkeypatch):
    target = "http://93.184.216.35/real.txt"
    _route(
        monkeypatch,
        {
            PUBLIC: FakeResp(301, headers={"Location": target}),
            target: FakeResp(200, b"10.0.0.1\n", {"ETag": '"abc"'}),
        },
    )
    res = fetch_feed_url(PUBLIC)
    assert res.text == "10.0.0.1\n"
    assert res.etag == '"abc"'


def test_fetch_too_many_redirects(monkeypatch):
    _route(monkeypatch, lambda url, kw: FakeResp(302, headers={"Location": PUBLIC}))
    with pytest.raises(FeedFetchError, match="redirect"):
        fetch_feed_url(PUBLIC)


def test_fetch_rejects_https_to_http_redirect_downgrade(monkeypatch):
    origin = "https://93.184.216.34/feed.txt"
    calls = _route(
        monkeypatch,
        {origin: FakeResp(302, headers={"Location": "http://93.184.216.35/feed.txt"})},
    )
    with pytest.raises(FeedFetchError, match="HTTPS is required"):
        fetch_feed_url(origin)
    assert [c[0] for c in calls] == [origin]
    with pytest.raises(FeedFetchError, match="HTTPS is required"):
        fetch_feed_url(PUBLIC, require_https=True)


# --- limits / conditional -----------------------------------------------------


def test_fetch_byte_cap_streaming(monkeypatch):
    _route(monkeypatch, {PUBLIC: FakeResp(200, b"x" * 5000)})
    with pytest.raises(FeedFetchError, match="exceeds limit"):
        fetch_feed_url(PUBLIC, max_bytes=1000)


def test_fetch_byte_cap_declared_length(monkeypatch):
    _route(monkeypatch, {PUBLIC: FakeResp(200, b"", {"Content-Length": "999999"})})
    with pytest.raises(FeedFetchError, match="too large"):
        fetch_feed_url(PUBLIC, max_bytes=1000)


def test_fetch_http_error(monkeypatch):
    _route(monkeypatch, {PUBLIC: FakeResp(503)})
    with pytest.raises(FeedFetchError, match="HTTP 503"):
        fetch_feed_url(PUBLIC)


def test_fetch_conditional_304(monkeypatch):
    calls = _route(monkeypatch, {PUBLIC: FakeResp(304)})
    res = fetch_feed_url(PUBLIC, etag='"v1"', last_modified="Mon, 01 Jan 2026 00:00:00 GMT")
    assert res.not_modified is True
    assert res.etag == '"v1"'
    headers = calls[0][1]["headers"]
    assert headers["If-None-Match"] == '"v1"'
    assert headers["If-Modified-Since"] == "Mon, 01 Jan 2026 00:00:00 GMT"


def test_fetch_gzip_body_is_not_double_decoded(monkeypatch):
    # requests decodes Content-Encoding inside iter_content; the fetcher must
    # not trust the compressed Content-Length for the cap.
    raw = gzip.compress(b"1.2.3.4\n")
    _route(
        monkeypatch,
        {PUBLIC: FakeResp(200, b"1.2.3.4\n", {"Content-Encoding": "gzip", "Content-Length": str(len(raw))})},
    )
    assert fetch_feed_url(PUBLIC).text == "1.2.3.4\n"


# --- structured parsing ---------------------------------------------------------


SPAMHAUS = (
    '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n'
    '{"cidr":"1.19.0.0/16","sblid":"SBL434604","rir":"apnic"}\n'
    '{"type":"metadata","timestamp":1765000000,"size":2,"records":2,"copyright":"(c) 2026 Spamhaus"}\n'
)


def test_parse_spamhaus_jsonl():
    rows = parse_feed_text(SPAMHAUS, "network", {"format": "jsonl", "field": "cidr", "note_fields": ["sblid"]})
    assert rows == [("1.10.16.0/20", "SBL256894"), ("1.19.0.0/16", "SBL434604")]


def test_parse_spamhaus_asndrop_jsonl_int_values():
    text = '{"asn":245,"rir":"arin","asname":"PRC-AS"}\n{"type":"metadata"}\n'
    rows = parse_feed_text(text, "asn", {"format": "jsonl", "field": "asn", "note_fields": ["asname"]})
    assert rows == [("245", "PRC-AS")]


def test_parse_aws_json_paths():
    doc = {
        "prefixes": [
            {"ip_prefix": "3.5.140.0/22", "region": "ap-northeast-2", "service": "AMAZON"},
            {"ip_prefix": "3.5.140.0/22", "region": "ap-northeast-2", "service": "S3"},
        ],
        "ipv6_prefixes": [{"ipv6_prefix": "2600:1f00::/40", "region": "us-east-1", "service": "AMAZON"}],
    }
    rows = parse_feed_text(
        json.dumps(doc),
        "network",
        {
            "format": "json",
            "json_paths": ["prefixes[].ip_prefix", "ipv6_prefixes[].ipv6_prefix"],
            "note_fields": ["service", "region"],
        },
    )
    assert rows[0] == ("3.5.140.0/22", "AMAZON | ap-northeast-2")
    assert rows[-1] == ("2600:1f00::/40", "AMAZON | us-east-1")
    assert len(rows) == 3


def test_parse_nested_json_paths_and_missing_keys():
    oracle = {"regions": [{"region": "r1", "cidrs": [{"cidr": "129.146.0.0/21"}, {"cidr": "134.70.24.0/21"}]}]}
    rows = parse_feed_text(json.dumps(oracle), "network", {"format": "json", "json_paths": ["regions[].cidrs[].cidr"]})
    assert [r[0] for r in rows] == ["129.146.0.0/21", "134.70.24.0/21"]
    google = {"prefixes": [{"ipv4Prefix": "66.249.64.0/27"}, {"ipv6Prefix": "2001:4860:4801:10::/64"}]}
    rows = parse_feed_text(
        json.dumps(google),
        "network",
        {"format": "json", "json_paths": ["prefixes[].ipv4Prefix", "prefixes[].ipv6Prefix"]},
    )
    assert [r[0] for r in rows] == ["66.249.64.0/27", "2001:4860:4801:10::/64"]


def test_parse_json_invalid_raises():
    with pytest.raises(ValueError):
        parse_feed_text("<html>oops</html>", "network", {"format": "json", "json_paths": ["a[].b"]})


def test_parse_ja4_mapping_csv_row_filter():
    text = (
        "Application,Library,Device,OS,ja4,ja4s,ja4h,ja4x,ja4t,ja4tscan,Notes\n"
        ",Python,,,t13d181000_85036bcba153_d41ae481755e,,,,,,\n"
        "Sliver Agent,,,,t13d190900_9dc949149365_97f8aa674fd9,,,,,,\n"
        "Chromium Browser,,,,t13d1516h2_8daaf6152771_02713d6af862,,,,,,\n"
        "Cobalt Strike beacon,,,,,t130200_1301_a56c5b993250,,,,,\n"
    )
    rows = parse_feed_text(
        text,
        "ja4",
        {
            "format": "csv",
            "csv_column": "ja4",
            "row_filter": {"column": "Application", "regex": "Sliver|Cobalt Strike"},
            "note_fields": ["Application"],
        },
    )
    assert rows == [("t13d190900_9dc949149365_97f8aa674fd9", "Sliver Agent")]


def test_parse_text_parser_config_keeps_legacy_behavior():
    assert parse_feed_text("# c\n1.2.3.4\n", "network", {"format": "text"}) == [("1.2.3.4", None)]


# --- refresh safety valve and backoff ---------------------------------------------


def _feed(db, values, **kw):
    from app.models.models import DynamicFeed, NetworkList, NetworkListEntry

    lst = NetworkList(name=kw.pop("list_name", "feedlist"))
    db.add(lst)
    db.flush()
    for v in values:
        db.add(NetworkListEntry(list_id=lst.id, value=v))
    feed = DynamicFeed(
        name=kw.pop("name", "f"),
        list_type="network",
        url=kw.pop("url", PUBLIC),
        target_list_id=lst.id,
        update_interval_hours=kw.pop("update_interval_hours", 24),
        enabled=True,
        auto_apply=False,
        **kw,
    )
    db.add(feed)
    db.commit()
    return feed, lst


def _patch_fetch(monkeypatch, fn):
    monkeypatch.setattr("app.services.security_list_feeds.fetch_feed_url", fn)


def test_refresh_rejects_empty_result(db, monkeypatch):
    from app.services.security_list_feeds import refresh_feed

    feed, lst = _feed(db, ["10.0.0.1", "10.0.0.2"])
    _patch_fetch(monkeypatch, lambda *a, **k: FeedFetchResult(text="<html>error</html>"))
    res = refresh_feed(db, feed)
    assert res["ok"] is False
    assert "no valid entries" in feed.last_error
    db.refresh(lst)
    assert sorted(e.value for e in lst.entries) == ["10.0.0.1", "10.0.0.2"]


def test_refresh_rejects_large_shrink(db, monkeypatch):
    from app.services.security_list_feeds import refresh_feed

    feed, lst = _feed(db, [f"10.0.0.{i}" for i in range(1, 21)])
    _patch_fetch(monkeypatch, lambda *a, **k: FeedFetchResult(text="10.0.0.1\n10.0.0.2\n"))
    res = refresh_feed(db, feed)
    assert res["ok"] is False
    assert "shrink by 90%" in feed.last_error
    db.refresh(lst)
    assert len(lst.entries) == 20


def test_refresh_shrink_guard_disabled_at_100(db, monkeypatch):
    from app.services.security_list_feeds import refresh_feed

    feed, lst = _feed(db, [f"10.0.0.{i}" for i in range(1, 21)], max_shrink_pct=100)
    _patch_fetch(monkeypatch, lambda *a, **k: FeedFetchResult(text="10.0.0.1\n"))
    assert refresh_feed(db, feed)["ok"] is True
    db.refresh(lst)
    assert [e.value for e in lst.entries] == ["10.0.0.1"]


def test_refresh_failure_backs_off_and_success_resets(db, monkeypatch):
    from app.services.security_list_feeds import _utcnow, feed_is_due, refresh_feed

    feed, _ = _feed(db, [])

    def boom(*a, **k):
        raise FeedFetchError("HTTP 503 fetching x")

    _patch_fetch(monkeypatch, boom)
    refresh_feed(db, feed)
    first = feed.next_attempt_at - feed.last_attempt_at
    assert feed.consecutive_failures == 1
    assert first == timedelta(minutes=15)
    assert feed.last_updated_at is None
    assert not feed_is_due(feed, _utcnow())
    refresh_feed(db, feed)
    assert feed.consecutive_failures == 2
    assert feed.next_attempt_at - feed.last_attempt_at == timedelta(minutes=30)
    assert feed_is_due(feed, feed.next_attempt_at)

    _patch_fetch(monkeypatch, lambda *a, **k: FeedFetchResult(text="10.0.0.9\n"))
    assert refresh_feed(db, feed)["ok"] is True
    assert feed.consecutive_failures == 0
    assert feed.next_attempt_at is None
    assert feed.last_error is None


def test_refresh_not_modified_keeps_entries_and_stamps(db, monkeypatch):
    from app.services.security_list_feeds import refresh_feed

    feed, lst = _feed(db, ["10.0.0.1"], etag='"v1"', last_entry_count=1)
    seen = {}

    def fake(url, **kw):
        seen.update(kw)
        return FeedFetchResult(text=None, not_modified=True, etag='"v1"')

    _patch_fetch(monkeypatch, fake)
    res = refresh_feed(db, feed)
    assert res == {"ok": True, "entry_count": 1, "skipped": 0, "changed": False, "not_modified": True}
    assert seen["etag"] == '"v1"'
    assert feed.last_updated_at is not None
    db.refresh(lst)
    assert [e.value for e in lst.entries] == ["10.0.0.1"]


def test_refresh_merges_multiple_urls_without_conditional(db, monkeypatch):
    from app.services.security_list_feeds import refresh_feed

    feed, lst = _feed(db, [], extra_urls=["http://93.184.216.34/v6.txt"], etag='"stale"')
    bodies = {PUBLIC: "1.2.3.0/24\n", "http://93.184.216.34/v6.txt": "2001:db8::/32\n"}
    seen = []

    def fake(url, **kw):
        seen.append(kw)
        return FeedFetchResult(text=bodies[url])

    _patch_fetch(monkeypatch, fake)
    assert refresh_feed(db, feed)["entry_count"] == 2
    assert all(kw["etag"] is None for kw in seen)
    db.refresh(lst)
    assert sorted(e.value for e in lst.entries) == ["1.2.3.0/24", "2001:db8::/32"]


def test_refresh_entry_cap(db, monkeypatch):
    from app.services import security_list_feeds
    from app.services.security_list_feeds import refresh_feed

    feed, _ = _feed(db, [])
    monkeypatch.setattr(security_list_feeds.settings, "FEED_MAX_ENTRIES", 2)
    _patch_fetch(monkeypatch, lambda *a, **k: FeedFetchResult(text="1.1.1.1\n2.2.2.2\n3.3.3.3\n"))
    res = refresh_feed(db, feed)
    assert res["ok"] is False
    assert "exceeding the limit" in res["error"]


def test_feed_schema_rejects_non_http_url(client, db):
    res = client.post(
        "/api/v1/security-lists/feeds",
        json={"name": "bad", "list_type": "network", "url": "file:///etc/passwd"},
    )
    assert res.status_code == 422


def test_feed_api_rejects_builtin_source_for_user_feed(client, db):
    res = client.post(
        "/api/v1/security-lists/feeds",
        json={"name": "bad", "list_type": "asn", "url": "builtin:cloud_asns"},
    )
    assert res.status_code == 400


# --- private targets / charset / redirect bodies --------------------------------


@pytest.mark.parametrize(
    "url", ["http://10.0.0.5/feed", "http://192.168.1.10/feed", "http://100.64.1.1/feed", "http://[fd00::1]/feed"]
)
def test_fetch_rejects_private_targets_by_default(monkeypatch, url):
    calls = _route(monkeypatch, {})
    with pytest.raises(FeedFetchError, match="FEED_ALLOW_PRIVATE_URLS"):
        fetch_feed_url(url)
    assert calls == []


def test_fetch_rejects_hostname_resolving_to_private(monkeypatch):
    from app.services import page_protect_fetch

    resolve = lambda host: ["93.184.216.34", "10.0.0.5"]  # noqa: E731
    monkeypatch.setattr(page_protect_fetch, "_resolve_hostname", resolve)
    monkeypatch.setattr(feed_fetch, "_resolve_hostname", resolve)
    calls = _route(monkeypatch, {})
    with pytest.raises(FeedFetchError, match="private address 10.0.0.5"):
        fetch_feed_url("http://feeds.internal.example/list.txt")
    assert calls == []


def test_fetch_private_targets_allowed_when_opted_in(monkeypatch):
    monkeypatch.setattr(feed_fetch.settings, "FEED_ALLOW_PRIVATE_URLS", True)
    _route(monkeypatch, {"http://10.0.0.5/feed": FakeResp(200, b"1.2.3.4\n")})
    assert fetch_feed_url("http://10.0.0.5/feed").text == "1.2.3.4\n"


def test_fetch_honors_declared_charset(monkeypatch):
    body = "1.2.3.4,Montréal\n".encode("windows-1252")
    _route(monkeypatch, {PUBLIC: FakeResp(200, body, {"Content-Type": "text/csv; charset=windows-1252"})})
    assert fetch_feed_url(PUBLIC).text == "1.2.3.4,Montréal\n"


@pytest.mark.parametrize("content_type", [None, "text/plain", "text/plain; charset=bogus-charset"])
def test_fetch_defaults_to_utf8(monkeypatch, content_type):
    headers = {"Content-Type": content_type} if content_type else {}
    _route(monkeypatch, {PUBLIC: FakeResp(200, "Zürich\n".encode(), headers)})
    assert fetch_feed_url(PUBLIC).text == "Zürich\n"


def test_fetch_never_reads_redirect_bodies(monkeypatch):
    class HugeRedirect(FakeResp):
        def iter_content(self, chunk_size=1024, decode_unicode=False):
            raise AssertionError("redirect body must not be read")

    target = "http://93.184.216.35/real.txt"
    redirect = HugeRedirect(302, headers={"Location": target})
    calls = _route(monkeypatch, {PUBLIC: redirect, target: FakeResp(200, b"10.0.0.1\n")})
    assert fetch_feed_url(PUBLIC, max_bytes=100).text == "10.0.0.1\n"
    assert redirect.closed
    assert all(kw["stream"] is True and kw["allow_redirects"] is False for _, kw in calls)


# --- conditional validators only follow accepted bodies ---------------------------


def test_rejected_revision_does_not_become_conditional_validator(db, monkeypatch):
    from app.services.security_list_feeds import refresh_feed

    feed, lst = _feed(db, [f"10.0.0.{i}" for i in range(1, 21)], etag='"v1"')
    seen = []

    def shrunk(url, **kw):
        seen.append(kw["etag"])
        return FeedFetchResult(text="10.0.0.1\n", etag='"v2"', last_modified="Tue, 02 Jan 2026 00:00:00 GMT")

    _patch_fetch(monkeypatch, shrunk)
    assert refresh_feed(db, feed)["ok"] is False
    db.refresh(feed)
    assert feed.etag == '"v1"'
    assert feed.last_modified is None
    refresh_feed(db, feed)
    assert seen == ['"v1"', '"v1"']

    _patch_fetch(
        monkeypatch, lambda *a, **k: FeedFetchResult(text="\n".join(f"10.0.0.{i}" for i in range(1, 22)), etag='"v3"')
    )
    assert refresh_feed(db, feed)["ok"] is True
    assert feed.etag == '"v3"'
    db.refresh(lst)
    assert len(lst.entries) == 21


def test_feed_update_of_source_fields_clears_validators(client, db):
    from app.models.models import NetworkList

    feed, _ = _feed(db, [], etag='"v1"', last_modified="Mon, 01 Jan 2026 00:00:00 GMT")
    other = NetworkList(name="other")
    db.add(other)
    db.commit()

    res = client.put(f"/api/v1/security-lists/feeds/{feed.id}", json={"description": "x"})
    assert res.status_code == 200
    db.refresh(feed)
    assert feed.etag == '"v1"'

    res = client.put(f"/api/v1/security-lists/feeds/{feed.id}", json={"target_list_id": other.id})
    assert res.status_code == 200
    db.refresh(feed)
    assert feed.etag is None and feed.last_modified is None

    feed.etag = '"v2"'
    db.commit()
    res = client.put(f"/api/v1/security-lists/feeds/{feed.id}", json={"parser": {"format": "csv", "csv_column": "ip"}})
    assert res.status_code == 200
    db.refresh(feed)
    assert feed.etag is None


def test_feed_list_tolerates_rows_outside_write_bounds(client, db):
    _feed(db, [], name="legacy", update_interval_hours=1440, max_shrink_pct=None, extra_urls=[PUBLIC] * 9)
    res = client.get("/api/v1/security-lists/feeds")
    assert res.status_code == 200, res.text
    legacy = next(f for f in res.json() if f["name"] == "legacy")
    assert legacy["update_interval_hours"] == 1440
    assert len(legacy["extra_urls"]) == 9
    res = client.put(f"/api/v1/security-lists/feeds/{legacy['id']}", json={"update_interval_hours": 1440})
    assert res.status_code == 422
