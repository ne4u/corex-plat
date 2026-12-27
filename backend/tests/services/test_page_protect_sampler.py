"""Tests for the Page Protect sampler (CSP report collection from HAProxy logs)."""

import json
from unittest.mock import MagicMock

import pytest
from app.models.models import CspReport, PageProtectScript
from app.services.page_protect_sampler import _parse_log_line, sample_csp_reports


@pytest.fixture
def mock_docker(monkeypatch):
    """Mock the runtime backend so dataplane_logs returns test data.

    Returns (mock_runtime, mock_client) where mock_runtime.dataplane_logs
    can be configured with the desired log output.
    """
    from app.services.runtime import get_runtime

    # Clear the lru_cache so get_runtime() picks up our mock
    get_runtime.cache_clear()

    mock_runtime = MagicMock()
    mock_runtime.is_available.return_value = True
    mock_runtime.dataplane_logs.return_value = ""

    # Patch get_runtime in both the sampler module and the runtime package
    import app.services.runtime as runtime_mod

    monkeypatch.setattr(runtime_mod, "get_runtime", lambda: mock_runtime)
    monkeypatch.setattr("app.services.page_protect_sampler.get_runtime", lambda: mock_runtime)

    # Return a mock_container-like object for backward compat with test code
    # that sets mock_container.logs.return_value
    mock_container = MagicMock()
    mock_client = MagicMock()
    # Wire mock_container.logs to mock_runtime.dataplane_logs
    mock_runtime.dataplane_logs.side_effect = lambda **kwargs: mock_container.logs.return_value
    return mock_container, mock_client


def test_parse_log_line_with_csp_report():
    log_entry = {
        "ts": "2026-01-01T00:00:00Z",
        "client": "1.2.3.4",
        "frontend": "http_in",
        "backend": "be1",
        "csp_report": json.dumps(
            {
                "csp-report": {
                    "document-uri": "https://example.com/page",
                    "violated-directive": "script-src",
                    "blocked-uri": "https://evil.example.com/script.js",
                }
            }
        ),
    }
    line = f"2026-01-01T00:00:00.000000000Z {json.dumps(log_entry)}"
    result = _parse_log_line(line)
    assert result is not None
    assert result["csp_report"] is not None
    assert result["parsed"]["client"] == "1.2.3.4"


def test_parse_log_line_without_csp_report():
    log_entry = {
        "ts": "2026-01-01T00:00:00Z",
        "client": "1.2.3.4",
        "frontend": "http_in",
        "backend": "be1",
    }
    line = f"2026-01-01T00:00:00.000000000Z {json.dumps(log_entry)}"
    result = _parse_log_line(line)
    assert result is None


def test_parse_log_line_non_json():
    result = _parse_log_line("2026-01-01T00:00:00Z not json at all")
    assert result is None


def test_parse_log_line_empty():
    result = _parse_log_line("")
    assert result is None


def test_sample_csp_reports_stores_reports(db, monkeypatch, mock_docker):
    """End-to-end: mock Docker SDK, verify reports are stored in DB."""
    mock_container, mock_client = mock_docker
    log_entry = {
        "client": "1.2.3.4",
        "frontend": "http_in",
        "backend": "be1",
        "csp_report": json.dumps(
            {
                "csp-report": {
                    "document-uri": "https://example.com/page",
                    "violated-directive": "script-src",
                    "blocked-uri": "https://evil.example.com/script.js",
                }
            }
        ),
    }
    raw_logs = f"2026-01-01T00:00:00.000000000Z {json.dumps(log_entry)}\n"
    mock_container.logs.return_value = raw_logs.encode("utf-8")

    # Use the test DB session
    monkeypatch.setattr("app.services.page_protect_sampler.SessionLocal", lambda: db)
    # Disable offset persistence
    monkeypatch.setattr("app.services.page_protect_sampler._write_offset", lambda ts: None)
    monkeypatch.setattr("app.services.page_protect_sampler._read_offset", lambda: None)

    stored = sample_csp_reports()
    assert stored == 1

    reports = db.query(CspReport).all()
    assert len(reports) == 1
    assert reports[0].client_ip == "1.2.3.4"
    assert reports[0].backend_name == "be1"
    assert reports[0].violated_directive == "script-src"
    assert reports[0].blocked_uri == "https://evil.example.com/script.js"


def test_sample_csp_reports_upserts_scripts(db, monkeypatch, mock_docker):
    """Verify script inventory is updated from CSP reports."""
    mock_container, mock_client = mock_docker
    log_entry = {
        "client": "1.2.3.4",
        "frontend": "http_in",
        "backend": "be1",
        "csp_report": json.dumps(
            {
                "csp-report": {
                    "violated-directive": "script-src",
                    "blocked-uri": "https://cdn.example.com/lib.js",
                }
            }
        ),
    }
    raw_logs = f"2026-01-01T00:00:00.000000000Z {json.dumps(log_entry)}\n"
    mock_container.logs.return_value = raw_logs.encode("utf-8")

    monkeypatch.setattr("app.services.page_protect_sampler.SessionLocal", lambda: db)
    monkeypatch.setattr("app.services.page_protect_sampler._write_offset", lambda ts: None)
    monkeypatch.setattr("app.services.page_protect_sampler._read_offset", lambda: None)

    sample_csp_reports()

    scripts = db.query(PageProtectScript).all()
    assert len(scripts) == 1
    assert scripts[0].url == "https://cdn.example.com/lib.js"
    assert scripts[0].resource_type == "script"
    assert scripts[0].domain == "cdn.example.com"
    assert scripts[0].occurrence_count == 1


def test_parse_log_line_rejects_unescaped_csp_report():
    """A log line whose csp_report value contains literal quotes (the old
    format before the json converter) is not valid JSON and must be rejected.
    """
    raw_body = '{"csp-report":{"blocked-uri":"https://evil.com/x.js"}}'
    broken = f'{{"ts":"2026-01-01T00:00:00Z","client":"1.2.3.4","csp_report":"{raw_body}"}}'
    result = _parse_log_line(broken)
    assert result is None


def test_sample_csp_reports_no_docker_sdk(db, monkeypatch):
    """When the runtime backend is not available, should return 0 gracefully."""
    from app.services.runtime import get_runtime

    get_runtime.cache_clear()
    mock_runtime = MagicMock()
    mock_runtime.is_available.return_value = False
    import app.services.runtime as runtime_mod

    monkeypatch.setattr(runtime_mod, "get_runtime", lambda: mock_runtime)
    monkeypatch.setattr("app.services.page_protect_sampler.get_runtime", lambda: mock_runtime)

    result = sample_csp_reports()
    assert result == 0


def _beacon_line(url: str, ts: str = "2026-01-01T00:00:00.000000000Z") -> str:
    beacon = {
        "page": "https://example.com/",
        "resources": [{"url": url, "resource_type": "script", "domain": "cdn.example.com"}],
    }
    return f"{ts} {json.dumps({'uri': '/_cx-assets', 'csp_report': '', 'asset_beacon': json.dumps(beacon)})}\n"


@pytest.fixture
def sampler(db, monkeypatch, tmp_path):
    from app.services import page_protect_sampler as mod

    monkeypatch.setattr(mod, "SessionLocal", lambda: db)
    monkeypatch.setattr(mod.settings, "PAGE_PROTECT_EVENTS_PATH", str(tmp_path / "events.jsonl"))
    monkeypatch.setattr(mod.settings, "ANGIE_CONFIG_PATH", str(tmp_path / "angie.conf"))
    return mod


def _urls(db) -> set[str]:
    return {url for (url,) in db.query(PageProtectScript.url).all()}


def test_beacon_on_stdout_gets_into_the_inventory(db, sampler, mock_docker):
    mock_docker[0].logs.return_value = _beacon_line("https://cdn.example.com/a.js")
    sampler.sample_csp_reports()
    assert _urls(db) == {"https://cdn.example.com/a.js"}


def test_old_events_file_does_not_hide_stdout(db, sampler, mock_docker, tmp_path):
    """Vector wrote the file until it was turned off. Since then the events
    are on stdout again."""
    (tmp_path / "events.jsonl").write_text(_beacon_line("https://cdn.example.com/file.js").split(" ", 1)[1])
    mock_docker[0].logs.return_value = _beacon_line("https://cdn.example.com/stdout.js")
    sampler.sample_csp_reports()
    assert _urls(db) == {"https://cdn.example.com/file.js", "https://cdn.example.com/stdout.js"}


def test_only_the_file_is_read_while_vector_writes_it(db, sampler, mock_docker, tmp_path, monkeypatch):
    monkeypatch.setattr(sampler, "page_protect_events_via_vector", lambda db: True)
    (tmp_path / "events.jsonl").write_text(_beacon_line("https://cdn.example.com/file.js").split(" ", 1)[1])
    mock_docker[0].logs.return_value = _beacon_line("https://cdn.example.com/stdout.js")
    sampler.sample_csp_reports()
    assert _urls(db) == {"https://cdn.example.com/file.js"}


def test_running_sampler_follows_the_monitoring_setting(db, sampler, monkeypatch):
    """The thread starts with the API. Turning Page Protect on later has to be
    enough for it to collect."""
    from app.services.page_protect import update_page_protect_settings

    class Stop(BaseException):
        pass

    rounds = iter([False, True, True, False])
    samples: list[bool] = []
    current = {"on": None}

    def sleep(seconds):
        if seconds == sampler.settings.PAGE_PROTECT_SAMPLER_INTERVAL_SECONDS:
            current["on"] = next(rounds, None)
            if current["on"] is None:
                raise Stop
            update_page_protect_settings(db, {"monitoring_enabled": current["on"]})

    monkeypatch.setattr(sampler.time, "sleep", sleep)
    monkeypatch.setattr(sampler, "sample_csp_reports", lambda: samples.append(current["on"]))
    with pytest.raises(Stop):
        sampler._sampler_loop()
    assert samples == [True, True]


# ── Events that the policy agents hand over (Swarm) ─────────────────────────


class FakeStream:
    """The stream commands of a decode_responses=True client."""

    def __init__(self):
        self.start_anew()

    def start_anew(self):
        """The key expired, or Valkey lost it."""
        self.entries: list[tuple[str, dict]] = []
        self.last_id = "0-0"

    @staticmethod
    def _id(text: str) -> tuple[int, int]:
        ms, _, seq = text.partition("-")
        return int(ms), int(seq or 0)

    def add(self, entry_id: str, **fields):
        assert self._id(entry_id) > self._id(self.last_id), "Valkey refuses this"
        self.last_id = entry_id
        self.entries.append((entry_id, fields))

    def xlen(self, key):
        return len(self.entries)

    def xinfo_stream(self, key):
        return {"last-generated-id": self.last_id}

    def xrange(self, key, min="-", count=None):
        rows = self.entries
        if min != "-":
            assert min.startswith("(")
            rows = [r for r in rows if self._id(r[0]) > self._id(min[1:])]
        return rows[:count]

    def xdel(self, key, *ids):
        self.entries = [r for r in self.entries if r[0] not in ids]


def _beacon(url: str) -> str:
    return json.dumps({"resources": [{"url": url, "resource_type": "script"}]})


def _csp(uri: str) -> str:
    return json.dumps({"csp-report": {"document-uri": "https://example.com/", "violated-directive": "script-src", "blocked-uri": uri}})


@pytest.fixture
def stream(sampler, monkeypatch):
    fake = FakeStream()
    monkeypatch.setattr(sampler.settings, "SWARM_MODE", True)
    monkeypatch.setattr(sampler.valkey_client, "_get_client", lambda: fake)
    return fake


def _counts(db) -> dict[str, int]:
    return dict(db.query(PageProtectScript.url, PageProtectScript.occurrence_count).all())


def test_agents_hand_over_the_events_where_there_is_no_log(db, sampler, stream):
    stream.add("1000-0", asset_beacon=_beacon("https://cdn.example.com/a.js"))
    stream.add("1000-1", csp_report=_csp("https://evil.example.com/x.js"))
    assert sampler.sample_csp_reports() == 1
    assert _counts(db) == {"https://cdn.example.com/a.js": 1, "https://evil.example.com/x.js": 1}
    assert db.query(CspReport).one().blocked_uri == "https://evil.example.com/x.js"
    assert stream.entries == []


@pytest.mark.parametrize("ahead", [0, 86_400])
def test_events_are_stored_once_though_valkey_keeps_them(db, sampler, stream, monkeypatch, ahead):
    """The API stops, or loses Valkey, right after it stored them. Whatever
    the clock of Valkey says."""

    def gone(*args):
        raise ConnectionError

    monkeypatch.setattr(stream, "xdel", gone)
    now = int((sampler.time.time() + ahead) * 1000)
    stream.add(f"{now}-0", asset_beacon=_beacon("https://cdn.example.com/a.js"))
    sampler.sample_csp_reports()
    stream.add(f"{now}-1", asset_beacon=_beacon("https://cdn.example.com/b.js"))
    sampler.sample_csp_reports()
    sampler.sample_csp_reports()
    assert _counts(db) == {"https://cdn.example.com/a.js": 1, "https://cdn.example.com/b.js": 1}


def test_more_events_than_one_batch(db, sampler, stream):
    for n in range(2 * sampler.EVENTS_BATCH + 1):
        stream.add(f"1000-{n}", asset_beacon=_beacon("https://cdn.example.com/a.js"))
    sampler.sample_csp_reports()
    assert _counts(db) == {"https://cdn.example.com/a.js": 2 * sampler.EVENTS_BATCH + 1}


def test_a_clock_that_was_ahead_does_not_stop_the_events(db, sampler, stream):
    ahead = int((sampler.time.time() + 86_400) * 1000)
    stream.add(f"{ahead}-0", asset_beacon=_beacon("https://cdn.example.com/a.js"))
    sampler.sample_csp_reports()
    # The clock is right again, and Valkey starts a new stream.
    stream.start_anew()
    stream.add(f"{ahead - 86_400_000}-0", asset_beacon=_beacon("https://cdn.example.com/b.js"))
    sampler.sample_csp_reports()
    assert _counts(db) == {"https://cdn.example.com/a.js": 1, "https://cdn.example.com/b.js": 1}


def test_an_event_the_database_refuses_does_not_hold_up_the_others(db, sampler, stream, monkeypatch):
    store = sampler.store_beacon_resources

    def refuse(session, resources, **kwargs):
        store(session, resources, **kwargs)
        if "bad" in resources[0]["url"]:
            raise ValueError("A string literal cannot contain NUL (0x00) characters.")

    monkeypatch.setattr(sampler, "store_beacon_resources", refuse)
    for n, name in enumerate(("a", "bad", "b")):
        stream.add(f"1000-{n}", asset_beacon=_beacon(f"https://cdn.example.com/{name}.js"))
    stream.add("1000-3", asset_beacon="not JSON")
    sampler.sample_csp_reports()
    assert _urls(db) == {"https://cdn.example.com/a.js", "https://cdn.example.com/b.js"}
    assert stream.entries == []


def test_without_valkey_the_sampler_goes_on(db, sampler, stream, monkeypatch):
    monkeypatch.setattr(sampler.valkey_client, "_get_client", lambda: None)
    assert sampler.sample_csp_reports() == 0


@pytest.mark.parametrize("swarm, runtime, via_vector, expected", [
    (True, "none", False, True),
    (False, "none", False, True),
    # Compose, Kubernetes and bare host go on reading the log.
    (False, "other", False, False),
    # A socket does not help if the proxies run elsewhere.
    (True, "other", False, True),
    (True, "none", True, False),
])
def test_the_bundle_asks_the_agents_only_where_needed(db, sampler, monkeypatch, swarm, runtime, via_vector, expected):
    from app.services import policy_agent
    from app.services.page_protect import update_page_protect_settings
    from app.services.runtime import NullRuntime

    monkeypatch.setattr(sampler.settings, "SWARM_MODE", swarm)
    monkeypatch.setattr(sampler, "get_runtime", lambda: NullRuntime() if runtime == "none" else MagicMock())
    monkeypatch.setattr(sampler, "page_protect_events_via_vector", lambda db: via_vector)
    assert policy_agent._page_protect(db)["share_events"] is False
    update_page_protect_settings(db, {"monitoring_enabled": True})
    assert policy_agent._page_protect(db)["share_events"] is expected


# ─── Which policy, and did the browser block it? ────────────────────────────


def _policy(db, name, mode, directives, **kw):
    from tests.factories import make_page_protect_policy

    policy = make_page_protect_policy(db, name=name, mode=mode, directives=directives)
    for key, value in kw.items():
        setattr(policy, key, value)
    db.flush()
    return policy


def _report(original_policy, disposition=None):
    report = {
        "document-uri": "https://example.com/",
        "violated-directive": "script-src",
        "blocked-uri": "https://evil.example.com/x.js",
        "original-policy": original_policy,
    }
    if disposition:
        report["disposition"] = disposition
    return json.dumps({"csp-report": report})


@pytest.mark.parametrize(("mode", "disposition"), [("monitor", "report"), ("enforce", "enforce")])
def test_a_report_without_an_outcome_gets_it_from_its_policy(db, sampler, stream, mode, disposition):
    policy_id = _policy(db, "one", mode, {"script-src": ["https://cdn.example.com"], "img-src": ["*"]}).id
    _policy(db, "two", "monitor", {"script-src": ["https://other.example.com"]})
    # As the policy agent sends it where the beacon is on.
    stream.add(
        "1000-0",
        csp_report=_report("script-src https://cdn.example.com 'self'; img-src *; report-uri /_csp-report"),
    )
    sampler.sample_csp_reports()
    row = db.query(CspReport).one()
    assert (row.policy_id, row.disposition) == (policy_id, disposition)


def test_the_outcome_tells_two_policies_with_the_same_sources_apart(db, sampler, stream):
    directives = {"script-src": ["'self'"]}
    _policy(db, "watch", "monitor", directives)
    enforced = _policy(db, "block", "enforce", directives).id
    stream.add("1000-0", csp_report=_report("script-src 'self'; report-uri /_csp-report", "enforce"))
    stream.add("1000-1", csp_report=_report("script-src 'self'; report-uri /_csp-report"))
    sampler.sample_csp_reports()
    rows = db.query(CspReport).order_by(CspReport.id).all()
    assert [(r.policy_id, r.disposition) for r in rows] == [(enforced, "enforce"), (None, None)]


@pytest.mark.parametrize("header", [None, "", "script-src 'none'", ";;;", 'garbage "'])
def test_an_unknown_policy_is_left_open(db, sampler, stream, header):
    _policy(db, "one", "enforce", {"script-src": ["https://cdn.example.com"]})
    stream.add("1000-0", csp_report=_report(header))
    sampler.sample_csp_reports()
    row = db.query(CspReport).one()
    assert (row.policy_id, row.disposition) == (None, None)


@pytest.mark.parametrize(
    ("directives", "header", "same"),
    [
        # The hosts the beacon may fetch scripts from are added to connect-src.
        ({"connect-src": ["'self'"], "script-src": ["https://a.example"]}, "connect-src 'self' https://a.example; script-src https://a.example 'self'", True),
        ({"default-src": ["'self'"], "script-src": ["https://a.example"]}, "default-src 'self'; script-src https://a.example 'self'; connect-src 'self' https://a.example", True),
        ({"default-src": ["'none'"]}, "default-src 'none' 'self'; report-to csp", True),
        ({"connect-src": ["https://b.example"]}, "connect-src https://a.example", False),
        ({"script-src": ["https://a.example"]}, "script-src https://a.example; connect-src https://a.example", False),
        ({"script-src": ["https://a.example"], "upgrade-insecure-requests": []}, "upgrade-insecure-requests; script-src https://a.example", True),
    ],
)
def test_match_policy(db, directives, header, same):
    from app.services.page_protect import match_policy

    policy = _policy(db, "one", "enforce", directives)
    assert match_policy([policy], header, None) is (policy if same else None)


def test_the_page_of_a_beacon_reaches_the_inventory(db, sampler, stream):
    from app.models.models import PageProtectScriptPage

    body = json.dumps({"page": "https://example.com/checkout?x=1", "resources": [{"url": "https://cdn.example.com/a.js", "resource_type": "script"}]})
    stream.add("1000-0", asset_beacon=body)
    sampler.sample_csp_reports()
    assert [p.page for p in db.query(PageProtectScriptPage)] == ["example.com/checkout"]
