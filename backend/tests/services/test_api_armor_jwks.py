"""Asymmetric JWT (JWKS) support in API Armor auth policies."""

import pytest
from app.models.api_armor import AuthPolicy
from app.services import api_armor_oidc
from app.services.feed_fetch import FeedFetchError, FeedFetchResult
from app.services.policy_agent import _api_armor

JWKS = "https://idp.example.com/.well-known/jwks.json"


@pytest.mark.parametrize("alg", ["rs256", "RS384", "ps512", "es256", "ES384", "EdDSA"])
def test_asymmetric_algorithms_accepted_with_jwks_url(client, alg):
    resp = client.post(
        "/api/v1/api-armor/auth-policies",
        json={"name": f"oidc-{alg}", "auth_type": "jwt", "jwt_algorithm": alg, "jwt_jwks_url": JWKS},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["jwt_algorithm"] == alg.lower()
    assert resp.json()["jwt_jwks_url"] == JWKS


def test_asymmetric_requires_jwks_url(client):
    resp = client.post(
        "/api/v1/api-armor/auth-policies",
        json={"name": "no-url", "auth_type": "jwt", "jwt_algorithm": "rs256"},
    )
    assert resp.status_code == 422
    assert "jwt_jwks_url" in resp.text
    # api_key-only policies don't need a JWKS even if the algorithm is stale.
    ok = client.post(
        "/api/v1/api-armor/auth-policies",
        json={"name": "keys-only", "auth_type": "api_key", "jwt_algorithm": "rs256"},
    )
    assert ok.status_code == 200


@pytest.mark.parametrize("alg", ["none", "es512", "hs1", "rs1024"])
def test_unsupported_algorithms_rejected(client, alg):
    resp = client.post(
        "/api/v1/api-armor/auth-policies",
        json={"name": f"bad-{alg}", "auth_type": "jwt", "jwt_algorithm": alg, "jwt_jwks_url": JWKS},
    )
    assert resp.status_code == 422


@pytest.mark.parametrize(
    "url",
    [
        "http://idp/jwks",
        "ftp://idp/jwks",
        "https://user:pw@idp/jwks",
        "https://idp/jwks#frag",
        "not a url",
        "https:///jwks",
    ],
)
def test_jwks_url_must_be_plain_https_url(client, url):
    resp = client.post(
        "/api/v1/api-armor/auth-policies",
        json={"name": "badurl", "auth_type": "jwt", "jwt_algorithm": "rs256", "jwt_jwks_url": url},
    )
    assert resp.status_code == 422


def test_bundle_exports_jwks_url_and_drops_secret_for_asymmetric(db, monkeypatch):
    monkeypatch.setenv("API_ARMOR_JWT_LEFTOVER", "should-not-ship")
    db.add(
        AuthPolicy(
            name="oidc",
            auth_type="jwt",
            jwt_algorithm="RS256",
            jwt_jwks_url=JWKS,
            jwt_secret_env="API_ARMOR_JWT_LEFTOVER",
            jwt_issuer="https://idp.example.com/",
            enabled=True,
        )
    )
    db.add(
        AuthPolicy(
            name="hmac",
            auth_type="jwt",
            jwt_algorithm="hs256",
            jwt_jwks_url=JWKS,
            jwt_secret_env="API_ARMOR_JWT_LEFTOVER",
            enabled=True,
        )
    )
    db.commit()
    by_name = {p["name"]: p for p in _api_armor(db)["auth_policies"]}
    oidc = by_name["oidc"]
    assert oidc["jwt_algorithm"] == "rs256"
    assert oidc["jwt_jwks_url"] == JWKS
    assert oidc["jwt_secret"] is None and oidc["jwt_secret_env"] is None
    hmac = by_name["hmac"]
    assert hmac["jwt_jwks_url"] is None
    assert hmac["jwt_secret"] == "should-not-ship"


def _fake_fetch(body):
    def fetch(url, **_kw):
        assert url.endswith("/.well-known/openid-configuration")
        return FeedFetchResult(text=body)

    return fetch


def test_oidc_discover_returns_jwks_uri_and_algorithms(client, monkeypatch):
    body = (
        '{"issuer":"https://idp.example.com","jwks_uri":"https://idp.example.com/keys",'
        '"id_token_signing_alg_values_supported":["RS256","ES256","HS256","none","ES512"]}'
    )
    monkeypatch.setattr(api_armor_oidc, "fetch_feed_url", _fake_fetch(body))
    resp = client.post("/api/v1/api-armor/auth-policies/oidc-discover", json={"issuer": "https://idp.example.com/"})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["jwks_uri"] == "https://idp.example.com/keys"
    assert data["algorithms"] == ["rs256", "es256"]
    assert data["suggested_algorithm"] == "rs256"


def test_oidc_discover_prefers_advertised_algorithm_without_rs256(client, monkeypatch):
    body = '{"jwks_uri":"https://i/k","id_token_signing_alg_values_supported":["ES256"]}'
    monkeypatch.setattr(api_armor_oidc, "fetch_feed_url", _fake_fetch(body))
    data = client.post("/api/v1/api-armor/auth-policies/oidc-discover", json={"issuer": "https://i"}).json()
    assert data["suggested_algorithm"] == "es256"


@pytest.mark.parametrize(
    "body",
    ["not json", "[]", '{"issuer":"x"}', '{"jwks_uri":"file:///etc/passwd"}', '{"jwks_uri":"http://i/k"}'],
)
def test_oidc_discover_rejects_bad_documents(client, monkeypatch, body):
    monkeypatch.setattr(api_armor_oidc, "fetch_feed_url", _fake_fetch(body))
    resp = client.post("/api/v1/api-armor/auth-policies/oidc-discover", json={"issuer": "https://i"})
    assert resp.status_code == 422


def test_oidc_discover_surfaces_fetch_errors_and_bad_issuers(client, monkeypatch):
    def boom(url, **_kw):
        raise FeedFetchError("Refusing feed URL: private address")

    monkeypatch.setattr(api_armor_oidc, "fetch_feed_url", boom)
    resp = client.post("/api/v1/api-armor/auth-policies/oidc-discover", json={"issuer": "https://i"})
    assert resp.status_code == 422
    assert "private address" in resp.text
    assert client.post("/api/v1/api-armor/auth-policies/oidc-discover", json={"issuer": "javascript:1"}).status_code == 422


def test_oidc_discover_refuses_cleartext_issuer(client, monkeypatch):
    monkeypatch.setattr(api_armor_oidc, "fetch_feed_url", _fake_fetch('{"jwks_uri":"https://i/k"}'))
    resp = client.post("/api/v1/api-armor/auth-policies/oidc-discover", json={"issuer": "http://i"})
    assert resp.status_code == 422


def test_oidc_discover_refuses_https_to_http_redirect(client, monkeypatch):
    from app.services import feed_fetch

    calls = []

    class _RedirectResp:
        status_code = 302
        headers = {"location": "http://93.184.216.35/.well-known/openid-configuration"}

        def close(self):
            pass

    def fake_get(url, **_kw):
        calls.append(url)
        return _RedirectResp()

    monkeypatch.setattr(feed_fetch.requests, "get", fake_get)
    resp = client.post(
        "/api/v1/api-armor/auth-policies/oidc-discover",
        json={"issuer": "https://93.184.216.34"},
    )
    assert resp.status_code == 422
    assert "HTTPS is required" in resp.text
    assert calls == ["https://93.184.216.34/.well-known/openid-configuration"]
