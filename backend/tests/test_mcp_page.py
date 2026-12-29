"""What the MCP Gateway page saves, and what the gateway gets of it."""

import base64
import io
import json
import zipfile

import httpx
import pytest

API = "/api/v1/mcp"


@pytest.fixture(autouse=True)
def _config(monkeypatch, tmp_path):
    """Secrets can be stored, and the bundle is written to a place of its own."""
    from app.services import mcp_config, mcp_secrets
    from cryptography.fernet import Fernet

    monkeypatch.setenv("MCP_SECRETS_KEY", Fernet.generate_key().decode())
    monkeypatch.setattr(mcp_secrets, "_fernet", None, raising=False)
    monkeypatch.setattr(mcp_config.settings, "MCP_CONFIG_PATH", str(tmp_path / "config.json"))


@pytest.fixture
def team(client):
    return client.post(f"{API}/teams", json={"name": "Engineering", "slug": "engineering"}).json()


@pytest.fixture
def operator(client, db, team):
    """Requests come from somebody in the team who is no admin."""
    from app.core.dependencies import get_current_user
    from app.main import app
    from app.models.mcp import UserTeam
    from app.models.models import User

    user = User(username="operator", role="operator", is_admin=False, hashed_password="x")
    db.add(user)
    db.commit()
    db.add(UserTeam(user_id=user.id, team_id=team["id"]))
    db.commit()
    original = app.dependency_overrides[get_current_user]
    app.dependency_overrides[get_current_user] = lambda: user
    yield user
    app.dependency_overrides[get_current_user] = original


def _bundle(db):
    from app.services.mcp_config import build_config_bundle

    return build_config_bundle(db)


def _policy(client, team, name, **values):
    body = {"team_id": team["id"], "name": name, "expression": 'mcp.server = "jira"', **values}
    return client.post(f"{API}/policies", json=body)


# ---- Environment variables ----


def test_environment_variables_stay_unless_they_are_taken_out(client, db, team):
    server = client.post(
        f"{API}/servers",
        json={
            "team_id": team["id"],
            "name": "github",
            "transport_type": "stdio",
            "command": "npx",
            "env_vars": {"TOKEN": "secret", "LEVEL": "info", "OLD": "x"},
        },
    ).json()
    url = f"{API}/servers/{server['id']}"

    # The page only knows the names, so it sends the ones that were not touched without a value.
    changed = client.put(url, json={"env_vars": {"TOKEN": "", "LEVEL": "debug", "NEW": "1", "EMPTY": ""}})
    assert changed.status_code == 200
    assert _bundle(db)["servers"][0]["env_vars"] == {"TOKEN": "secret", "LEVEL": "debug", "NEW": "1"}

    client.put(url, json={"display_name": "GitHub"})
    assert set(_bundle(db)["servers"][0]["env_vars"]) == {"TOKEN", "LEVEL", "NEW"}
    client.put(url, json={"env_vars": {}})
    assert _bundle(db)["servers"][0]["env_vars"] == {}


# ---- Test before saving ----


@pytest.fixture
def upstream(monkeypatch):
    """Answers instead of a server, and keeps what it was asked with."""
    from app.api.v1 import mcp

    asked = []

    def fetch(server, db):
        from app.services.mcp_config import _build_server_dict

        asked.append(_build_server_dict(server, []))
        return ({"tools": [{"name": "search"}]}, "") if "good" in server.url else (None, "refused")

    monkeypatch.setattr(mcp, "fetch_server_catalog", fetch)
    return asked


def test_a_server_can_be_tested_before_it_is_saved(client, db, team, upstream):
    body = {"team_id": team["id"], "name": "x", "auth_type": "bearer", "auth_secret": "typed"}
    good = client.post(f"{API}/servers/test", json={**body, "url": "https://good.example.com/mcp"}).json()
    assert good["ok"] and good["tools"] == [{"name": "search"}]
    assert (upstream[0]["auth_secret"], upstream[0]["auth_header"]) == ("typed", "Authorization")
    bad = client.post(f"{API}/servers/test", json={**body, "url": "https://bad.example.com/mcp"}).json()
    assert (bad["ok"], bad["error"]) == (False, "refused")
    assert client.get(f"{API}/servers").json() == []


def test_a_test_uses_the_saved_secret_if_none_is_typed(client, team, upstream):
    saved = client.post(
        f"{API}/servers",
        json={
            "team_id": team["id"],
            "name": "jira",
            "url": "https://good.example.com/mcp",
            "auth_type": "bearer",
            "auth_secret": "saved",
        },
    ).json()
    body = {"team_id": team["id"], "name": "jira", "url": "https://good.example.com/mcp", "auth_type": "bearer"}
    client.post(f"{API}/servers/test", json={**body, "server_id": saved["id"]})
    assert upstream[-1]["auth_secret"] == "saved"
    # Nobody can read it, so nobody can have it sent somewhere else.
    for change in ({"url": "https://good.evil.example/mcp"}, {"auth_type": "header", "auth_header": "X-Echo"}):
        answer = client.post(f"{API}/servers/test", json={**body, "server_id": saved["id"], **change}).json()
        assert not answer["ok"] and "Enter it again" in answer["error"]
    assert len(upstream) == 1
    client.post(f"{API}/servers/test", json={**body, "server_id": saved["id"], "auth_type": "none"})
    assert upstream[-1]["auth_secret"] in (None, "")


def test_no_command_is_run_for_a_test(client, team, upstream):
    body = {"team_id": team["id"], "name": "x", "transport_type": "stdio", "command": "sh"}
    assert client.post(f"{API}/servers/test", json=body).status_code == 400
    assert upstream == []


def test_the_secret_of_another_team_is_not_used(client, team, upstream, request):
    other = client.post(f"{API}/teams", json={"name": "Other", "slug": "other"}).json()
    server = client.post(
        f"{API}/servers",
        json={
            "team_id": other["id"],
            "name": "o",
            "url": "https://good.example.com/mcp",
            "auth_type": "bearer",
            "auth_secret": "theirs",
        },
    ).json()
    request.getfixturevalue("operator")
    body = {"team_id": team["id"], "name": "x", "url": "https://good.example.com/mcp", "auth_type": "bearer"}
    assert client.post(f"{API}/servers/test", json={**body, "server_id": server["id"]}).status_code == 404
    assert upstream == []


# ---- Names ----


def test_a_taken_name_is_a_conflict_with_a_reason(client, team):
    _policy(client, team, "one")
    second = _policy(client, team, "two").json()
    for answer in (_policy(client, team, "one"), client.put(f"{API}/policies/{second['id']}", json={"name": "one"})):
        assert answer.status_code == 409
        assert "already exists" in answer.json()["detail"]
    assert client.post(f"{API}/teams", json={"name": "E2", "slug": "engineering"}).status_code == 409
    skill = {"team_id": team["id"], "name": "review"}
    assert [client.post(f"{API}/skills", json=skill).status_code for _ in range(2)] == [200, 409]


# ---- Order of policies ----


def test_policies_can_be_reordered(client, db, team):
    a, b, c = (_policy(client, team, name).json()["id"] for name in "abc")
    assert client.put(f"{API}/policies/reorder", json={"ordered_ids": [c, a, b]}).status_code == 200
    assert [p["name"] for p in client.get(f"{API}/policies").json()] == ["c", "a", "b"]
    assert sorted(_bundle(db)["policies"], key=lambda p: p["priority"])[0]["name"] == "c"


def test_reordering_leaves_the_policies_of_others_in_place(client, db, team, request):
    other = client.post(f"{API}/teams", json={"name": "Other", "slug": "other"}).json()
    a = _policy(client, team, "a").json()["id"]
    hidden = _policy(client, other, "hidden").json()["id"]
    b = _policy(client, team, "b").json()["id"]
    request.getfixturevalue("operator")
    assert client.put(f"{API}/policies/reorder", json={"ordered_ids": [b, hidden]}).status_code == 404
    assert client.put(f"{API}/policies/reorder", json={"ordered_ids": [b, a]}).status_code == 200

    from app.models.mcp import McpPolicy

    db.expire_all()
    assert [p.name for p in db.query(McpPolicy).order_by(McpPolicy.priority)] == ["b", "hidden", "a"]


# ---- Skills ----


def test_a_skill_with_an_expression_that_the_gateway_cannot_read_is_refused(client, team):
    skill = {"team_id": team["id"], "name": "review"}
    assert client.post(f"{API}/skills", json={**skill, "enable_when": "((nonsense"}).status_code == 400
    saved = client.post(f"{API}/skills", json={**skill, "enable_when": 'mcp.team = "engineering"'}).json()
    url = f"{API}/skills/{saved['id']}"
    assert client.put(url, json={"enable_when": "((nonsense"}).status_code == 400
    assert client.put(url, json={"description": "x"}).json()["enable_when"] == 'mcp.team = "engineering"'
    assert client.put(url, json={"enable_when": ""}).json()["enable_when"] is None


def test_any_version_of_a_skill_can_be_published(client, team):
    skill = client.post(f"{API}/skills", json={"team_id": team["id"], "name": "review"}).json()
    url = f"{API}/skills/{skill['id']}"
    ids = [client.post(f"{url}/versions", json={"body": text}).json()["id"] for text in ("one", "two", "three")]
    assert client.post(f"{url}/publish", params={"version": 2}).json()["published_version_id"] == ids[1]
    assert client.post(f"{url}/publish").json()["published_version_id"] == ids[2]
    assert client.post(f"{url}/publish", params={"version": 9}).status_code == 404


def test_attached_files_reach_the_gateway_and_the_export(client, db, team):
    skill = client.post(f"{API}/skills", json={"team_id": team["id"], "name": "review"}).json()
    url = f"{API}/skills/{skill['id']}"
    file = {"path": "notes.md", "media_type": "text/markdown", "content_b64": base64.b64encode(b"hello").decode()}
    assert client.post(f"{url}/versions", json={"body": "b", "files": [file]}).status_code == 200
    client.post(f"{url}/publish")
    assert _bundle(db)["skills"][0]["published_files"] == [file]
    with zipfile.ZipFile(io.BytesIO(client.post(f"{url}/export").content)) as archive:
        assert archive.read("notes.md") == b"hello"
    broken = {**file, "content_b64": "hello"}
    assert client.post(f"{url}/versions", json={"body": "b", "files": [broken]}).status_code == 422


def test_a_broken_file_of_an_older_version_does_not_stop_the_export(client, db, team):
    from app.models.mcp import McpSkillVersion

    skill = client.post(f"{API}/skills", json={"team_id": team["id"], "name": "review"}).json()
    url = f"{API}/skills/{skill['id']}"
    files = [{"path": "notes.md", "content_b64": "hello"}]
    db.add(McpSkillVersion(skill_id=skill["id"], version=1, body="b", files=files))
    db.commit()
    assert client.get(f"{url}/versions").status_code == 200
    client.post(f"{url}/publish")
    with zipfile.ZipFile(io.BytesIO(client.post(f"{url}/export").content)) as archive:
        assert archive.read("notes.md") == b"hello"


def test_files_of_an_older_import_still_work(client, db, team):
    from app.models.mcp import McpSkillVersion

    skill = client.post(f"{API}/skills", json={"team_id": team["id"], "name": "review"}).json()
    url = f"{API}/skills/{skill['id']}"
    db.add(McpSkillVersion(skill_id=skill["id"], version=1, body="b", files={"notes.md": "hello"}))
    db.commit()
    (version,) = client.get(f"{url}/versions").json()
    assert (version["files"][0]["path"], base64.b64decode(version["files"][0]["content_b64"])) == ("notes.md", b"hello")
    client.post(f"{url}/publish")
    assert _bundle(db)["skills"][0]["published_files"] == version["files"]
    with zipfile.ZipFile(io.BytesIO(client.post(f"{url}/export").content)) as archive:
        assert archive.read("notes.md") == b"hello"


# ---- Teams ----


def test_deleting_a_team_takes_its_tokens_out_of_use_at_once(client, db, team, tmp_path):
    from app.models.models import CredentialRevocation
    from app.services import mcp_config

    identity = client.post(f"{API}/identities", json={"team_id": team["id"], "name": "bot"}).json()
    client.post(f"{API}/identities/{identity['id']}/tokens")
    written = []
    original = mcp_config.build_config_bundle
    mcp_config.build_config_bundle = lambda db: written.append(original(db)) or original(db)
    try:
        assert client.delete(f"{API}/teams/{team['id']}").status_code == 200
    finally:
        mcp_config.build_config_bundle = original
    assert written[-1]["identities"] == []
    assert db.query(CredentialRevocation).count() > 0


# ---- Limits and alerts ----


def test_team_limits_reach_the_gateway(client, db, team):
    from app.services.settings import set_setting

    tid = str(team["id"])
    # As it was kept before the page had one setting for all teams.
    set_setting(db, f"mcp_team_rpm_{tid}", "7")
    assert _bundle(db)["team_rpm_overrides"] == {tid: 7}
    set_setting(db, "mcp_team_rpm_overrides", json.dumps({tid: 120, "999": 5}))
    assert _bundle(db)["team_rpm_overrides"] == {tid: 120}
    set_setting(db, "mcp_team_rpm_overrides", "{}")
    assert _bundle(db)["team_rpm_overrides"] == {}


HOOK = "https://hooks.example.com/services/T0/secret"


@pytest.fixture
def any_host(monkeypatch):
    from app.services.mcp_upstream import ssrf

    monkeypatch.setattr(ssrf, "is_url_safe", lambda url: (True, ""))


def test_an_emptied_issuer_falls_back_to_auth0(db, monkeypatch):
    from app.services import mcp_config
    from app.services.settings import set_setting

    monkeypatch.setattr(mcp_config.settings, "AUTH0_DOMAIN", "example.auth0.com")
    set_setting(db, "mcp_jwt_issuer", "https://login.example.com/")
    assert _bundle(db)["jwt_issuer"] == "https://login.example.com/"
    set_setting(db, "mcp_jwt_issuer", "")
    bundle = _bundle(db)
    assert bundle["jwt_issuer"] == bundle["governance"]["jwt_issuer"] == "https://example.auth0.com/"


def test_alert_settings_reach_the_gateway_but_no_preview(client, db, any_host):
    from app.services.mcp_config import generate_mcp_bundle_text

    # Without settings, an update of coreX does not ask for an Apply.
    assert "alerts" not in _bundle(db)
    saved = client.put(f"{API}/alerts/config", json={"webhook_url": HOOK, "thresholds": {"dlp_blocked": 0}}).json()
    assert (saved["webhook_host"], saved["thresholds"]) == ("hooks.example.com", {"dlp_blocked": 0})
    assert _bundle(db)["alerts"] == {"webhook_url": HOOK, "thresholds": {"dlp_blocked": 0}}
    assert HOOK not in generate_mcp_bundle_text(db)

    from app.models.models import Setting

    assert all(HOOK not in (s.value or "") for s in db.query(Setting))
    # What is left out stays.
    client.put(f"{API}/alerts/config", json={"thresholds": {}})
    assert _bundle(db)["alerts"]["webhook_url"] == HOOK
    client.put(f"{API}/alerts/config", json={"webhook_url": ""})
    assert "alerts" not in _bundle(db)


def test_wrong_alert_settings_are_refused(client, db):
    for body in (
        {"thresholds": {"made_up": 1}},
        {"thresholds": {"dlp_blocked": -1}},
        {"webhook_url": "ftp://x"},
        {"webhook_url": "http://127.0.0.1/x", "thresholds": {"dlp_blocked": 3}},
    ):
        assert client.put(f"{API}/alerts/config", json=body).status_code == 422
    assert "alerts" not in _bundle(db)


def test_only_admins_see_and_set_where_alerts_go(client, any_host, request):
    client.put(f"{API}/alerts/config", json={"webhook_url": HOOK})
    assert client.get(f"{API}/alerts/config").json()["webhook_url"] == HOOK
    request.getfixturevalue("operator")
    seen = client.get(f"{API}/alerts/config").json()
    assert (seen["webhook_url"], seen["webhook_host"]) == (None, "hooks.example.com")
    assert client.put(f"{API}/alerts/config", json={"webhook_url": "https://evil.example.com"}).status_code == 403
    assert client.post(f"{API}/alerts/test", json={}).status_code == 403
    # They count for all teams, so nobody in one of them can silence them.
    assert client.put(f"{API}/alerts/config", json={"thresholds": {"dlp_blocked": 0}}).status_code == 403


def test_a_test_alert_says_why_it_failed(client, any_host, monkeypatch):
    assert client.post(f"{API}/alerts/test", json={}).json()["detail"] == "No webhook is set"
    sent = []

    def post(url, **kwargs):
        sent.append(url)
        if "down" in url:
            raise httpx.ConnectError(f"cannot connect to {url}")
        return httpx.Response(404 if "gone" in url else 200)

    monkeypatch.setattr(httpx, "post", post)
    assert client.post(f"{API}/alerts/test", json={"webhook_url": HOOK}).status_code == 200
    gone = client.post(f"{API}/alerts/test", json={"webhook_url": "https://gone.example.com"})
    assert "404" in gone.json()["detail"]
    down = client.post(f"{API}/alerts/test", json={"webhook_url": "https://down.example.com/secret"})
    assert "secret" not in down.json()["detail"]
    assert sent[0] == HOOK


def test_the_page_and_the_gateway_have_the_same_alerts():
    import re
    from pathlib import Path

    from app.services.mcp_alerts import DEFAULT_THRESHOLDS

    source = Path(__file__).resolve().parents[2] / "mcp-gateway-rs/crates/gateway/src/alerting.rs"
    found = re.findall(r'thresholds\.insert\(\s*"(\w+)"\.into\(\),.*?unwrap_or\((\d+)\)', source.read_text(), re.S)
    assert {kind: int(value) for kind, value in found} == DEFAULT_THRESHOLDS


# ---- Events ----


def test_events_can_be_searched_and_limited_to_refused_ones(client, db, team):
    from app.models.mcp import McpEvent

    db.add_all(
        [
            McpEvent(request_id="r1", tool="jira__search", action="allow", identity_name="bot"),
            McpEvent(request_id="r2", tool="github__delete_repo", action="deny", identity_name="100%"),
            McpEvent(request_id="r3", tool="github__list", action="notification", error="Too slow"),
        ]
    )
    db.commit()

    def found(**params):
        answer = client.get(f"{API}/events", params=params).json()
        assert answer["total"] == len(answer["events"])
        return {e["request_id"] for e in answer["events"]}

    assert found(search="GITHUB") == {"r2", "r3"}
    assert found(search="slow") == {"r3"}
    assert found(search="%") == {"r2"}
    assert found(search=" r1 ") == {"r1"}
    assert found(blocked=True) == {"r2"}
    assert found(blocked=True, search="jira") == set()


def _event(captured_at, **values):
    from app.models.mcp import McpEvent

    return McpEvent(captured_at=captured_at, action="allow", **values)


def test_metrics_count_every_event_of_a_busy_period(db):
    from datetime import datetime, timedelta

    from app.services.mcp_metrics import get_mcp_metrics

    end = datetime(2026, 1, 15, 12, 0)
    early, late = end - timedelta(minutes=50), end - timedelta(minutes=2)
    db.bulk_save_objects([_event(early, latency_ms=10) for _ in range(10_050)])
    db.bulk_save_objects([_event(late, latency_ms=ms) for ms in range(1, 101)])
    db.commit()

    result = get_mcp_metrics(db, start=end - timedelta(hours=1), end=end, step=60)
    assert result["totals"] == {"allow": 10_150}
    assert [point["count"] for point in result["series"][0]["data"] if point["count"]] == [10_050, 100]
    newest = [point for point in result["latency"] if point["count"]][-1]
    assert (newest["p50"], newest["p99"], newest["avg"]) == (51, 100, 50)


def test_metrics_have_a_limited_number_of_points(client, db, team):
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    db.add(_event(now.replace(tzinfo=None), team_id=team["id"]))
    db.commit()
    month = {"from": (now - timedelta(days=30)).isoformat(), "to": now.isoformat()}
    answer = client.get(f"{API}/metrics", params={**month, "step": 1}).json()
    assert len(answer["time"]) <= 3002
    assert answer["totals"] == {"allow": 1}
    assert client.get(f"{API}/metrics", params={"step": 0}).status_code == 422


def test_metrics_count_only_what_the_user_may_see(client, db, team, request):
    from datetime import UTC, datetime

    now = datetime.now(UTC).replace(tzinfo=None)
    db.add_all([_event(now, team_id=team["id"]), _event(now, team_id=team["id"] + 1), _event(now, team_id=None)])
    db.commit()

    def total():
        return client.get(f"{API}/metrics", params={"breakdown": "action"}).json()["totals"].get("allow")

    assert total() == 3
    request.getfixturevalue("operator")
    assert total() == 1


# ---- What conditions can be about ----


def test_the_condition_form_offers_only_what_belongs_to_the_team(client, db, team, request):
    from app.models.security import NetworkList

    other = client.post(f"{API}/teams", json={"name": "Finance", "slug": "finance"}).json()
    for one in (team, other):
        body = {"team_id": one["id"], "name": f"server-{one['slug']}", "transport_type": "stdio", "command": "npx"}
        assert client.post(f"{API}/servers", json=body).status_code in (200, 201)
    # The name of the second one cannot be written in an expression.
    db.add_all([NetworkList(name="office"), NetworkList(name="branch offices")])
    db.commit()

    def read(**params):
        return client.get(f"{API}/policies/builder-metadata", params=params).json()

    def servers(**params):
        return {server["name"] for server in read(**params)["servers"]}

    assert servers() == {"server-engineering", "server-finance"}
    assert servers(team_id=other["id"]) == {"server-finance"}
    assert read()["network_lists"] == ["office"]

    # Not even by asking for it.
    request.getfixturevalue("operator")
    assert servers() == {"server-engineering"}
    assert servers(team_id=other["id"]) == set()
