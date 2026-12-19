"""Beacon JS — rendering and the client-side hashing phase (run under Node)."""

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from app.services.page_protect import build_beacon_rule
from app.services.page_protect_beacon_js import BEACON_JS, render_beacon_js

HARNESS = Path(__file__).with_name("beacon_harness.js")
CFG = {
    "active": True,
    "query_path": "/_cx-assets/q",
    "upload_path": "/_cx-assets/c",
    "sample_percent": 100,
    "upload_max_bytes": 1024,
}
LIB = "https://cdn.example/lib.js"
APP = "https://site.example/app.js"
NOCORS = "https://ads.example/tag.js"


def test_inactive_renders_base_beacon():
    assert render_beacon_js(None) == BEACON_JS
    assert render_beacon_js({**CFG, "active": False}) == BEACON_JS


def test_active_render_embeds_config_and_changes_version():
    js = render_beacon_js(CFG)
    assert '"q":"/_cx-assets/q"' in js
    assert '"u":"/_cx-assets/c"' in js
    assert js.endswith("}();\n")
    base = build_beacon_rule({}, "/_cx-assets.js")["inject_string"]
    hashed = build_beacon_rule({}, "/_cx-assets.js", js)["inject_string"]
    assert base != hashed


def test_uploads_disabled_omits_upload_path():
    js = render_beacon_js({**CFG, "upload_max_bytes": 0})
    assert '"u":""' in js


def _run(tmp_path, *, want=True, store=None, cfg=CFG, secure=True, **extra):
    if not shutil.which("node"):
        pytest.skip("node not installed")
    js = tmp_path / "beacon.js"
    js.write_text(render_beacon_js(cfg))
    scenario = tmp_path / "scenario.json"
    scenario.write_text(json.dumps({
        "cfg": {"q": cfg["query_path"], "u": cfg["upload_path"]},
        "want": want,
        "store": store or {},
        "secure": secure,
        "resources": [
            {"name": LIB, "initiatorType": "script"},
            {"name": APP, "initiatorType": "script"},
            {"name": NOCORS, "initiatorType": "script"},
            {"name": "https://cdn.example/logo.png", "initiatorType": "img"},
            {"name": "https://site.example/_cx-assets/q", "initiatorType": "fetch"},
        ],
        "bodies": {LIB: "console.log('lib')", APP: "console.log('app')"},
        **extra,
    }))
    out = subprocess.run(
        ["node", str(HARNESS), str(js), str(scenario)],
        capture_output=True, text=True, timeout=20, check=True,
    )
    return json.loads(out.stdout)


def _kind(result, kind):
    return [c for c in result["calls"] if c["kind"] == kind]


def test_hash_phase_reports_hashes_and_uploads_wanted(tmp_path):
    r = _run(tmp_path)
    fetched = {c["url"]: c["credentials"] for c in _kind(r, "fetch")}
    assert fetched == {LIB: "omit", APP: "same-origin", NOCORS: "omit"}

    (query,) = _kind(r, "query")
    assert query["body"]["cxid"] == "v1.testcxid"
    assert query["body"]["proof"].startswith("p1.")
    items = {i["u"]: i for i in query["body"]["items"]}
    assert set(items) == {LIB, APP}
    assert items[LIB]["h"] == hashlib.sha256(b"console.log('lib')").hexdigest()
    assert items[LIB]["n"] == len("console.log('lib')")

    uploads = _kind(r, "upload")
    assert {u["ticket"].split(".")[0] for u in uploads} == {i["h"] for i in items.values()}
    assert all(u["ct"] == "text/javascript" for u in uploads)

    # Beacon's own endpoints never land in the inventory report.
    (beacon,) = _kind(r, "beacon")
    urls = {res["url"] for res in beacon["body"]["resources"]}
    assert "https://site.example/_cx-assets/q" not in urls

    seen = json.loads(r["store"]["_cxh"])
    assert seen[LIB][0] == items[LIB]["h"]
    assert seen[NOCORS][0] == "", "unreadable URLs are remembered too"
    # Network/CSP failures are retried after an hour, not a day.
    assert seen[LIB][1] - seen[NOCORS][1] == pytest.approx(82_800_000, abs=5_000)


def test_unacknowledged_reports_are_not_remembered(tmp_path):
    r = _run(tmp_path, ack=None)
    seen = json.loads(r["store"]["_cxh"])
    assert set(seen) == {NOCORS}
    again = _run(tmp_path, store=r["store"])
    (query,) = _kind(again, "query")
    assert {i["u"] for i in query["body"]["items"]} == {LIB, APP}


def test_partial_ack_remembers_only_acknowledged_items(tmp_path):
    r = _run(tmp_path, ack="10")
    (query,) = _kind(r, "query")
    first = query["body"]["items"][0]["u"]
    seen = json.loads(r["store"]["_cxh"])
    assert set(seen) - {NOCORS} == {first}


def test_hash_phase_skips_urls_seen_today(tmp_path):
    first = _run(tmp_path)
    again = _run(tmp_path, store=first["store"])
    assert _kind(again, "fetch") == []
    assert _kind(again, "query") == []


def test_no_upload_without_want(tmp_path):
    r = _run(tmp_path, want=False)
    assert len(_kind(r, "query")) == 1
    assert _kind(r, "upload") == []


def test_oversized_body_not_uploaded(tmp_path):
    r = _run(tmp_path, cfg={**CFG, "upload_max_bytes": 5})
    assert len(_kind(r, "query")) == 1
    assert _kind(r, "upload") == []


def test_insecure_context_skips_hashing(tmp_path):
    r = _run(tmp_path, secure=False)
    assert _kind(r, "fetch") == []
    assert _kind(r, "query") == []
