"""Cap site keys: challenges use one in a single step, and never keep a secret that Cap has replaced."""

import pytest
from app.api.v1 import captcha
from app.core.config import get_settings
from app.services.settings import get_cap_keys, get_setting, set_setting
from tests.api.test_waf_api import _seed_cid, _use_fake_valkey


class _Answer:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code
        self.text = str(payload)
        self.content = b"{}"

    def json(self):
        return self._payload


class _Cap:
    """Cap's admin API, as far as coreX uses it."""

    def __init__(self):
        self.keys = {}
        self.sealed = True
        self.calls = []
        self.download_error = None
        self.info = captcha.CapAssetsInfo(available=True)

    async def __call__(self, method, path, json_body=None, timeout=15):
        self.calls.append((method, path, json_body))
        if path == "/server/settings/assets":
            return _Answer({"success": True, "status": {}})
        if path == "/server/settings/assets/refresh":
            return _Answer({"success": True, "status": {"error": self.download_error}})
        if (method, path) == ("POST", "/server/keys"):
            self.keys["new1"] = "sk-new1"
            return _Answer({"siteKey": "new1", "secretKey": "sk-new1"})
        _, _, _, key, *rest = path.split("/")
        if key not in self.keys:
            return _Answer({"success": False, "error": "Key not found"}, 404)
        if method == "DELETE":
            del self.keys[key]
            return _Answer({"success": True})
        if rest == ["rotate-secret"]:
            self.keys[key] += "-rotated"
        elif not self.sealed:
            return _Answer({"success": False, "error": "Cap can't show this secret."}, 409)
        return _Answer({"secretKey": self.keys[key]})


@pytest.fixture
def cap(monkeypatch):
    fake = _Cap()
    fake.keys["old1"] = "sk-old1"
    monkeypatch.setattr(captcha, "_cap_api_call", fake)

    async def info(db=None, user=None):
        return fake.info

    monkeypatch.setattr(captcha, "get_cap_assets_info", info)
    return fake


def _saved(db):
    db.expire_all()
    return get_setting(db, "cap_site_key"), get_setting(db, "cap_secret")


def test_a_new_key_can_be_used_at_once(client, db, cap):
    answer = client.post("/api/v1/captcha/keys", json={"name": "coreX", "use": True})
    assert answer.status_code == 200
    assert answer.json()["in_use"] is True
    assert _saved(db) == ("new1", "sk-new1")
    # Cap refuses fields that it does not know.
    assert cap.calls == [("POST", "/server/keys", {"name": "coreX"})]


def test_a_new_key_for_something_else_changes_nothing(client, db, cap):
    assert client.post("/api/v1/captcha/keys", json={"name": "shop"}).json()["in_use"] is False
    assert _saved(db) == (None, None)


def test_using_a_key_fetches_its_secret(client, db, cap):
    answer = client.post("/api/v1/captcha/keys/old1/use", json={})
    assert answer.status_code == 200
    assert answer.json()["cap_site_key"] == "old1"
    assert "sk-old1" not in answer.text
    assert _saved(db) == ("old1", "sk-old1")


def test_a_secret_that_cap_cannot_show_is_only_replaced_when_asked_to(client, db, cap):
    cap.sealed = False
    answer = client.post("/api/v1/captcha/keys/old1/use", json={})
    assert answer.status_code == 409
    assert answer.json()["detail"] == "Cap can't show this secret."
    assert _saved(db) == (None, None)

    assert client.post("/api/v1/captcha/keys/old1/use", json={"new_secret": True}).status_code == 200
    assert _saved(db) == ("old1", "sk-old1-rotated")


def test_using_a_key_that_is_gone_keeps_the_old_one(client, db, cap):
    set_setting(db, "cap_site_key", "old1")
    set_setting(db, "cap_secret", "sk-old1")
    assert client.post("/api/v1/captcha/keys/gone/use", json={}).status_code == 404
    assert _saved(db) == ("old1", "sk-old1")


def test_challenges_go_on_after_the_secret_was_replaced(client, db, cap):
    set_setting(db, "cap_site_key", "old1")
    set_setting(db, "cap_secret", "sk-old1")
    answer = client.post("/api/v1/captcha/keys/old1/rotate-secret").json()
    assert answer == {"secretKey": "sk-old1-rotated", "in_use": True}
    assert _saved(db) == ("old1", "sk-old1-rotated")


def test_the_secret_follows_too_when_the_key_comes_from_the_environment(client, db, cap):
    key = get_settings().CAPTCHA_SITE_KEY
    cap.keys[key] = "sk-env"
    assert client.post(f"/api/v1/captcha/keys/{key}/rotate-secret").json()["in_use"] is True
    assert _saved(db) == (key, "sk-env-rotated")


def test_replacing_the_secret_of_another_key_changes_nothing(client, db, cap):
    cap.keys["other"] = "sk-other"
    set_setting(db, "cap_site_key", "old1")
    set_setting(db, "cap_secret", "sk-old1")
    assert client.post("/api/v1/captcha/keys/other/rotate-secret").json()["in_use"] is False
    assert _saved(db) == ("old1", "sk-old1")


@pytest.mark.parametrize(("key", "left"), [("old1", (None, None)), ("other", ("old1", "sk-old1"))])
def test_deleting_a_key_forgets_it_if_it_was_used(client, db, cap, key, left):
    cap.keys["other"] = "sk-other"
    set_setting(db, "cap_site_key", "old1")
    set_setting(db, "cap_secret", "sk-old1")
    assert client.delete(f"/api/v1/captcha/keys/{key}").status_code == 200
    assert _saved(db) == left


@pytest.mark.parametrize("saved", ["nothing", "the same key", "another key"])
def test_a_deleted_key_does_not_come_back_from_the_environment(client, db, cap, monkeypatch, saved):
    from app.api.v1 import waf

    def used():
        db.expire_all()
        cfg = get_settings()
        now = client.get("/api/v1/captcha/settings").json()
        key, secret = waf._get_provider_site_key(db, "cap", cfg), waf._get_provider_secret(db, "cap", cfg)
        assert (now["cap_site_key"], now["cap_secret_configured"]) == (key, bool(secret))
        return key, secret

    env_key = get_settings().CAPTCHA_SITE_KEY
    cap.keys[env_key] = "sk-env"
    key = "old1" if saved == "another key" else env_key
    if saved != "nothing":
        set_setting(db, "cap_site_key", key)
        set_setting(db, "cap_secret", cap.keys[key])
    assert used()[0] == key

    assert client.delete(f"/api/v1/captcha/keys/{key}").status_code == 200
    assert used() == (None, None)
    assert client.post("/api/v1/captcha/check", json={"provider": "cap", "site_key": "x"}).json()["reason"] == "secret"

    # A new key in the environment counts, and one from the page before that.
    monkeypatch.setattr(get_settings(), "CAPTCHA_SITE_KEY", "env2")
    assert used() == ("env2", get_settings().CAPTCHA_SECRET)
    client.post("/api/v1/captcha/keys", json={"use": True})
    assert used() == ("new1", "sk-new1")


def test_deleting_the_key_of_the_environment_leaves_another_one_in_use(client, db, cap):
    env_key = get_settings().CAPTCHA_SITE_KEY
    cap.keys[env_key] = "sk-env"
    set_setting(db, "cap_site_key", "old1")
    set_setting(db, "cap_secret", "sk-old1")
    assert client.delete(f"/api/v1/captcha/keys/{env_key}").status_code == 200
    assert _saved(db) == ("old1", "sk-old1")
    # It is gone for the time after that too.
    set_setting(db, "cap_site_key", None)
    set_setting(db, "cap_secret", None)
    assert get_cap_keys(db) == (None, None)


def test_a_refused_admin_key_does_not_sign_the_user_out(client, monkeypatch):
    async def refused(method, path, json_body=None, timeout=15):
        return _Answer({"error": "Unauthorized"}, 401)

    monkeypatch.setattr(captcha, "_cap_api_call", refused)
    answer = client.get("/api/v1/captcha/keys")
    assert answer.status_code == 502
    assert "Unauthorized" in answer.json()["detail"]


@pytest.mark.parametrize("path", ["keys", "keys/old1/use"])
@pytest.mark.parametrize("newer", [{}, {"cap_widget_cdn_url": "https://x.test/w.js"}, {"cap_widget_wasm_url": "https://x.test/w.wasm"}])
def test_using_a_key_brings_a_widget_that_can_solve_it(client, db, cap, path, newer):
    before = client.get("/api/v1/captcha/settings").json()
    cap.info = captcha.CapAssetsInfo(outdated=bool(newer), newer_urls=newer)
    assert client.post(f"/api/v1/captcha/{path}", json={"use": True}).status_code == 200
    after = client.get("/api/v1/captcha/settings").json()
    # The address of a file that is not too old stays, because it may be an own one.
    for name in ("cap_widget_cdn_url", "cap_widget_wasm_url"):
        assert after[name] == newer.get(name, before[name])


def test_widget_files_are_there_before_the_answer(client, cap):
    cap.info = captcha.CapAssetsInfo(available=True, enabled=True)
    assert client.post("/api/v1/captcha/cap-assets/enable").json()["enabled"] is True
    assert [path for _, path, _ in cap.calls] == ["/server/settings/assets", "/server/settings/assets/refresh"]

    cap.download_error = "jsDelivr responded with 503"
    answer = client.post("/api/v1/captcha/cap-assets/enable")
    assert answer.status_code == 502
    assert "jsDelivr responded with 503" in answer.json()["detail"]


# ---------------------------------------------------------------------------
# Check of the keys
# ---------------------------------------------------------------------------


@pytest.fixture
def provider(monkeypatch):
    """What the provider answers, and what it was asked."""
    state = {"answer": {}, "asked": []}

    class _Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def post(self, url, json=None, data=None, timeout=None):
            state["asked"].append((url, json or data))
            if isinstance(state["answer"], Exception):
                raise state["answer"]
            return _Answer(state["answer"])

    monkeypatch.setattr(captcha.httpx, "AsyncClient", _Client)
    return state


@pytest.mark.parametrize(
    ("name", "answer", "expected"),
    [
        ("cap", {"success": False, "error": "Token not found"}, (True, None)),
        ("cap", {"success": False, "error": "Invalid site key or secret"}, (False, "wrongKey")),
        ("cap", {"success": False, "error": "This secret is too old"}, (False, "unclear")),
        ("recaptcha", {"success": False, "error-codes": ["invalid-input-response"]}, (True, None)),
        ("recaptcha", {"success": False, "error-codes": ["invalid-input-response", "invalid-input-secret"]}, (False, "wrongSecret")),
        ("turnstile", {"success": False, "error-codes": ["invalid-input-secret"]}, (False, "wrongSecret")),
        # The test secret of Cloudflare accepts everything.
        ("turnstile", {"success": True, "error-codes": []}, (True, None)),
        ("turnstile", {"success": False, "error-codes": ["internal-error"]}, (False, "unclear")),
        ("cap", ConnectionError("refused"), (False, "unreachable")),
    ],
)
def test_check_says_what_is_wrong(client, provider, name, answer, expected):
    provider["answer"] = answer
    got = client.post("/api/v1/captcha/check", json={"provider": name, "site_key": "site", "secret": "s"}).json()
    assert (got["ok"], got["reason"]) == expected


def test_check_uses_what_is_saved_for_empty_fields(client, db, provider):
    set_setting(db, "cap_site_key", "old1")
    set_setting(db, "cap_secret", "sk-old1")
    client.post("/api/v1/captcha/check", json={"provider": "cap"})
    [(url, asked)] = provider["asked"]
    assert url.endswith("/old1/siteverify")
    assert asked == {"secret": "sk-old1", "response": "old1:corex:check"}


def test_check_asks_nobody_without_keys(client, provider):
    assert client.post("/api/v1/captcha/check", json={"provider": "turnstile"}).json()["reason"] == "siteKey"
    got = client.post("/api/v1/captcha/check", json={"provider": "turnstile", "site_key": "site"}).json()
    assert got["reason"] == "secret"
    assert provider["asked"] == []


# ---------------------------------------------------------------------------
# Validity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("seconds", "lifetime", "remembered"), [("0", None, 3600), ("600", "Max-Age=600", 600)])
def test_with_0_a_solved_challenge_counts_until_the_browser_closes_but_an_hour_at_most(
    client, db, monkeypatch, seconds, lifetime, remembered
):
    from app.services.captcha_providers import CapProvider

    async def solved(self, token, secret, remote_ip=None):
        return True

    monkeypatch.setattr(CapProvider, "verify", solved)
    set_setting(db, "captcha_valid_seconds", seconds)
    fake = _use_fake_valkey(monkeypatch)
    kept = {}
    keep = fake.set
    monkeypatch.setattr(fake, "set", lambda key, value, ex=None, nx=False: kept.update({key: ex}) or keep(key, value, ex, nx))
    _seed_cid(fake, "ttl", {"i": 9, "t": "security", "n": "bots", "r": "r1", "u": "/"})
    answer = client.post("/api/v1/waf/verify-captcha", data={"cid": "ttl", "cap_token": "t"}, follow_redirects=False)
    cookie = answer.headers["set-cookie"]
    assert cookie.startswith("_cv=")
    # Max-Age=0 would make the browser drop it at once.
    assert ("Max-Age" in cookie) is (lifetime is not None)
    assert lifetime is None or lifetime in cookie
    assert [ex for key, ex in kept.items() if key.startswith("cap:_cv:")] == [remembered]
