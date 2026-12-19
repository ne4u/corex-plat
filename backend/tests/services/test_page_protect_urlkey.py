"""URL normalization for grouping dynamic Page Protect assets."""

import pytest
from app.services.page_protect_urlkey import (
    looks_like_bundler_hash,
    looks_like_generated_dir,
    normalize_url,
)


def key(url, rtype="script", first_party=False):
    return normalize_url(url, rtype, first_party).key


@pytest.mark.parametrize(
    "url,expected",
    [
        # Vite / Rollup
        ("https://firestop.dev/assets/CheckResultView-BQ1GWyz6.js", "firestop.dev/assets/CheckResultView-[hash].js"),
        ("https://firestop.dev/assets/index-DhWqPzKx.js", "firestop.dev/assets/index-[hash].js"),
        ("https://firestop.dev/assets/index-DhWqPzKx.css", "firestop.dev/assets/index-[hash].css"),
        # base64url hashes may themselves contain "_" and "-"
        ("https://firestop.dev/assets/chunk-a_b-9xYz.js", "firestop.dev/assets/chunk-[hash].js"),
        # webpack / CRA / Parcel
        ("https://x.com/static/js/main.8f3a2b1c.chunk.js", "x.com/static/js/main.[hash].chunk.js"),
        ("https://x.com/js/app.3f2e1d0c9b8a7654.js", "x.com/js/app.[hash].js"),
        # Next.js
        ("https://x.com/_next/static/chunks/webpack-3f2e1d0c9b8a7654.js", "x.com/_next/static/chunks/webpack-[hash].js"),
        ("https://x.com/_next/static/AbC123xyZ9kLmNoPq/_buildManifest.js", "x.com/_next/static/[build]/_buildManifest.js"),
    ],
)
def test_bundler_filenames_collapse(url, expected):
    assert key(url) == expected


def test_different_hashes_share_a_key_and_different_names_do_not():
    a = key("https://firestop.dev/assets/CheckResultView-BQ1GWyz6.js")
    b = key("https://firestop.dev/assets/CheckResultView-Zq9LmN2x.js")
    c = key("https://firestop.dev/assets/OtherView-BQ1GWyz6.js")
    assert a == b and a != c


@pytest.mark.parametrize(
    "url",
    [
        "https://firestop.dev/assets/settings.js",
        "https://firestop.dev/assets/my-settings.js",  # 8-letter word, one capital at most
        "https://firestop.dev/assets/Settings.js",
        "https://x.com/assets/some-component-name.js",
        "https://x.com/js/jquery-3.7.1.min.js",
        "https://x.com/js/bootstrap.bundle.min.js",
        "https://x.com/js/polyfills.es2015.js",
        "https://x.com/js/app.abcdefgh.js",  # letters only: a word, not a hex hash
    ],
)
def test_ordinary_names_are_not_masked(url):
    assert "[hash]" not in key(url)


def test_cache_busting_query_is_dropped_or_masked_but_identity_is_kept():
    assert key("https://x.com/app.js?v=1734567890") == key("https://x.com/app.js?v=1734567999") == "x.com/app.js?v=*"
    assert key("https://x.com/app.js?_=1&ts=2&utm_source=a&fbclid=z") == "x.com/app.js"
    assert key("https://x.com/app.js?ver=6.4.2") == key("https://x.com/app.js?ver=6.5.0")
    # container/account ids identify which asset this is
    assert key("https://www.googletagmanager.com/gtm.js?id=GTM-AAA111") != key(
        "https://www.googletagmanager.com/gtm.js?id=GTM-BBB222"
    )
    # random-looking values of non-identity keys are masked
    assert key("https://x.com/a.js?sess=" + "a1" * 12) == "x.com/a.js?sess=*"
    # parameter order does not matter
    assert key("https://x.com/a.js?b=1&a=2") == key("https://x.com/a.js?a=2&b=1")


@pytest.mark.parametrize("rtype", ["img", "connect", "font"])
def test_query_is_dropped_for_non_code_types(rtype):
    assert key("https://www.facebook.com/tr?id=1&ev=PageView&rnd=5", rtype) == "www.facebook.com/tr"


def test_host_is_never_rewritten_and_is_lowercased():
    assert key("https://d1abc.cloudfront.net/app.js") != key("https://d2def.cloudfront.net/app.js")
    assert key("HTTPS://Example.COM:443/x.js#frag") == "example.com/x.js"
    assert key("http://example.com:8080/x.js") == "example.com:8080/x.js"
    assert key("http://example.com/x.js") == key("https://example.com/x.js")


def test_hash_directories_only_collapse_on_first_party_hosts():
    url = "https://domain.com/a91f3c2e5b7d/script.js"
    assert key(url, first_party=False) == "domain.com/a91f3c2e5b7d/script.js"
    assert key(url, first_party=True) == "domain.com/[hash]/script.js"
    # the callable is only consulted when a candidate directory exists
    calls = []

    def fp(host):
        calls.append(host)
        return True

    assert normalize_url("https://domain.com/static/app.js", "script", fp).key == "domain.com/static/app.js"
    assert calls == []
    assert normalize_url(url, "script", fp).key == "domain.com/[hash]/script.js"
    assert calls == ["domain.com"]


@pytest.mark.parametrize(
    "url",
    [
        "https://s3.amazonaws.com/a91f3c2e5b7d/script.js",
        "https://cdn.jsdelivr.net/gh/a91f3c2e5b7d/script.js",
        "https://someone.github.io/a91f3c2e5b7d/script.js",
    ],
)
def test_multi_tenant_hosts_never_mask_directories_even_when_first_party(url):
    assert "[hash]" not in key(url, first_party=True)


def test_tenant_ids_on_third_party_hosts_stay_distinct():
    a = key("https://cdn.segment.com/analytics.js/v1/AbCdEfGh1234567890/analytics.min.js")
    b = key("https://cdn.segment.com/analytics.js/v1/ZyXwVuTs0987654321/analytics.min.js")
    assert a != b


def test_non_http_and_malformed_urls_pass_through():
    assert key("data:text/javascript,1") == "data:text/javascript,1"
    assert key("https://[bad/x.js") == "https://[bad/x.js"
    assert key("") == ""


def test_long_keys_are_capped_but_stay_distinct():
    a = key("https://x.com/" + "a" * 3000 + ".js")
    b = key("https://x.com/" + "a" * 3000 + "b.js")
    assert len(a) <= 1024 and a != b


def test_helpers():
    assert looks_like_bundler_hash("BQ1GWyz6") and looks_like_bundler_hash("3f2e1d0c9b8a7654")
    assert not looks_like_bundler_hash("settings") and not looks_like_bundler_hash("Settings")
    assert looks_like_generated_dir("a91f3c2e5b7d") and looks_like_generated_dir("1734567890")
    assert looks_like_generated_dir("123e4567-e89b-12d3-a456-426614174000")
    assert not looks_like_generated_dir("assets") and not looks_like_generated_dir("2024") and not looks_like_generated_dir("v1.2.3")
