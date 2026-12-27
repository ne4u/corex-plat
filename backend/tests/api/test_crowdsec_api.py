"""CrowdSec: settings, connection tests, live state from the policy agent, and the XDP switch."""

import httpx
import pytest
from app.api.v1 import crowdsec as crowdsec_api
from app.services import crowdsec as svc
from app.services.policy_agent import _crowdsec, _xdp
from app.services.settings import get_setting, set_setting

SETTINGS = "/api/v1/crowdsec/settings"
READY = {"lapi_url": "http://crowdsec:8080/", "api_key": "bouncer-key"}


@pytest.fixture(autouse=True)
def feature(db):
    set_setting(db, "crowdsec_feature_enabled", "true")


@pytest.fixture
def answers(monkeypatch):
    """Lets every request get one answer, or fail. Returns the requests that were made."""
    seen = []
    result = {}

    class Client:
        def __init__(self, **options):
            self.options = options

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def get(self, url, headers):
            seen.append((url, headers, self.options))
            if "error" in result:
                raise result["error"]
            return httpx.Response(**result)

    monkeypatch.setattr(svc.httpx, "Client", Client)

    def answer(**kwargs):
        result.clear()
        result.update(kwargs)
        return seen

    return answer


class TestSettings:
    def test_is_off_without_the_feature_flag(self, client, db):
        set_setting(db, "crowdsec_feature_enabled", "false")
        assert client.get(SETTINGS).status_code == 403

    def test_keys_are_not_returned(self, client, db):
        saved = client.put(SETTINGS, json={**READY, "enabled": True})
        assert saved.status_code == 200
        assert "bouncer-key" not in saved.text and saved.json()["api_key_configured"] is True
        assert saved.json()["lapi_url"] == "http://crowdsec:8080"
        assert "bouncer-key" not in get_setting(db, "crowdsec_api_key", "")
        assert _crowdsec(db)["api_key"] == "bouncer-key"

    @pytest.mark.parametrize(
        "body, problem",
        [
            ({"enabled": True}, "bouncer API key"),
            ({"enabled": True, "lapi_url": "http://crowdsec:8080"}, "bouncer API key"),
            ({"enabled": True, "api_key": "k"}, "LAPI URL"),
            ({"lapi_url": "crowdsec:8080"}, "http://"),
            ({"lapi_url": "http://"}, "http://"),
            ({"lapi_url": "http://host:99999"}, "http://"),
            ({"scopes": []}, "at least one"),
            ({"scopes": ["country"]}, "Unsupported"),
        ],
    )
    def test_refuses_what_cannot_work_and_saves_nothing(self, client, body, problem):
        before = client.get(SETTINGS).json()
        refused = client.put(SETTINGS, json=body)
        assert refused.status_code == 400 and problem in refused.json()["detail"]
        assert client.get(SETTINGS).json() == before

    def test_the_key_cannot_be_removed_while_it_is_in_use(self, client):
        client.put(SETTINGS, json={**READY, "enabled": True})
        assert client.put(SETTINGS, json={"api_key": ""}).status_code == 400
        assert client.put(SETTINGS, json={"scopes": ["ip"]}).json()["scopes"] == ["ip"]
        off = client.put(SETTINGS, json={"api_key": "", "enabled": False})
        assert off.status_code == 200 and off.json()["api_key_configured"] is False

    @pytest.mark.parametrize("kept", [{}, {"api_key": "********"}])
    @pytest.mark.parametrize("enabled", [True, False])
    def test_the_saved_key_does_not_move_to_another_server(self, client, db, enabled, kept):
        client.put(SETTINGS, json={**READY, "enabled": enabled})
        refused = client.put(SETTINGS, json={"lapi_url": "http://elsewhere:8080", **kept})
        assert refused.status_code == 400 and "key again" in refused.json()["detail"]
        # The same server, written differently.
        assert client.put(SETTINGS, json={"lapi_url": " http://crowdsec:8080/ ", **kept}).status_code == 200
        # Not by way of no address either.
        assert client.put(SETTINGS, json={"lapi_url": "", "enabled": False}).status_code == 200
        assert client.put(SETTINGS, json={"lapi_url": "http://elsewhere:8080", **kept}).status_code == 400
        assert client.get(SETTINGS).json()["lapi_url"] == ""

        moved = client.put(SETTINGS, json={"lapi_url": "http://elsewhere:8080", "api_key": "other", "enabled": True})
        assert moved.status_code == 200
        assert _crowdsec(db)["api_key"] == "other"

    def test_the_address_can_change_once_the_key_is_gone(self, client):
        client.put(SETTINGS, json=READY)
        moved = client.put(SETTINGS, json={"lapi_url": "http://elsewhere:8080", "api_key": ""})
        assert moved.status_code == 200 and moved.json()["api_key_configured"] is False


class TestConnection:
    @pytest.mark.parametrize(
        "answer, ok, reason",
        [
            ({"status_code": 200, "text": "null"}, True, None),
            ({"status_code": 200, "json": [{"id": 1}]}, True, None),
            # Any other web server on that address.
            ({"status_code": 200, "text": "<html>"}, False, "notLapi"),
            ({"status_code": 200, "json": {"hello": 1}}, False, "notLapi"),
            ({"status_code": 404, "text": ""}, False, "notLapi"),
            # LAPI itself, asked for a path that it does not have.
            ({"status_code": 404, "json": {"message": "Page or Method not found"}}, False, "notLapi"),
            ({"status_code": 403, "json": {"message": "access forbidden"}}, False, "key"),
            ({"error": httpx.ConnectError("refused")}, False, "unreachable"),
            ({"error": httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] x")}, False, "certificate"),
        ],
    )
    def test_lapi(self, client, answers, answer, ok, reason):
        client.put(SETTINGS, json=READY)
        seen = answers(**answer)
        got = client.post("/api/v1/crowdsec/test", json={}).json()
        assert (got["ok"], got.get("reason")) == (ok, reason)
        assert bool(got.get("error")) is not ok
        assert seen[0][0] == "http://crowdsec:8080/v1/decisions?limit=1"
        assert seen[0][1] == {"X-Api-Key": "bouncer-key"}

    def test_the_saved_key_does_not_go_to_another_server(self, client, answers):
        client.put(SETTINGS, json=READY)
        seen = answers(status_code=200, text="null")
        got = client.post("/api/v1/crowdsec/test", json={"lapi_url": "http://elsewhere:8080"}).json()
        assert (got["ok"], got["reason"], seen) == (False, "keyAgain", [])
        assert client.post("/api/v1/crowdsec/test", json={"lapi_url": "nonsense"}).json()["reason"] == "url"

    @pytest.mark.parametrize(
        "answer, ok, reason, score",
        [
            ({"status_code": 200, "json": {"scores": {"overall": {"total": 4}}}}, True, None, 80),
            # The key works, the address is just unknown.
            ({"status_code": 404, "json": {"message": "IP not found"}}, True, None, None),
            ({"status_code": 403, "json": {}}, False, "key", None),
            ({"status_code": 429, "json": {}}, False, "quota", None),
            ({"error": httpx.ReadTimeout("")}, False, "unreachable", None),
        ],
    )
    def test_cti(self, client, answers, answer, ok, reason, score):
        answers(**answer)
        got = client.post("/api/v1/crowdsec/test-cti", json={"cti_api_key": "k"}).json()
        assert (got["ok"], got.get("reason"), got.get("score")) == (ok, reason, score)
        assert bool(got.get("error")) is not ok


class TestLiveState:
    AGENT = {
        "enabled": True,
        "decisions": [{"id": 1}],
        "decision_counts": {"total": 9, "found": 1},
        "last_error": None,
    }

    def test_search_goes_to_the_agent(self, client, monkeypatch):
        asked = []
        monkeypatch.setattr(crowdsec_api, "_agent_get", lambda path: asked.append(path) or dict(self.AGENT))
        got = client.get("/api/v1/crowdsec/decisions", params={"q": " a&type=x/b ", "type": "ban"})
        assert got.json()["decisions"] == [{"id": 1}] and got.json()["decision_counts"]["found"] == 1
        client.get("/api/v1/crowdsec/decisions")
        assert asked == ["/debug/crowdsec?q=a%26type%3Dx%2Fb&type=ban", "/debug/crowdsec"]

    def test_status_leaves_the_decisions_out(self, client, monkeypatch):
        asked = []
        monkeypatch.setattr(crowdsec_api, "_agent_get", lambda path: asked.append(path) or dict(self.AGENT))
        got = client.get("/api/v1/crowdsec/status").json()
        assert asked == ["/debug/crowdsec?decisions=0"]
        assert "decisions" not in got and got["decision_counts"]["total"] == 9

    def test_an_agent_that_is_down(self, client, monkeypatch):
        monkeypatch.setattr(crowdsec_api, "_agent_get", lambda _: None)
        assert client.get("/api/v1/crowdsec/status").status_code == 503
        assert client.get("/api/v1/crowdsec/decisions").status_code == 503


def test_bans_go_to_xdp_only_after_the_operator_said_so(client, db):
    assert _xdp(db)["mirror_crowdsec"] is False
    saved = client.put("/api/v1/xdp/settings", json={"mirror_crowdsec": True})
    assert saved.status_code == 200 and saved.json()["mirror_crowdsec"] is True
    assert _xdp(db)["mirror_crowdsec"] is True
    # Another setting leaves it alone.
    assert client.put("/api/v1/xdp/settings", json={"sample_rate": 5}).json()["mirror_crowdsec"] is True
