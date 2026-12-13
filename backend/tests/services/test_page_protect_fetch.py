"""Tests for Page Protect hasher SSRF / managed-host helpers."""

from app.services.page_protect_fetch import (
    host_is_managed,
    is_hasher_url_safe,
)


def test_blocks_link_local_metadata():
    ok, reason = is_hasher_url_safe("http://169.254.169.254/latest/meta-data/")
    assert not ok
    assert "blocked" in reason.lower()


def test_blocks_loopback():
    ok, _ = is_hasher_url_safe("http://127.0.0.1/admin")
    assert not ok


def test_blocks_userinfo():
    ok, reason = is_hasher_url_safe("https://user:pass@cdn.example.com/a.js")
    assert not ok
    assert "userinfo" in reason.lower()


def test_host_is_managed_exact_and_wildcard():
    managed = {"app.example.com", "*.cdn.example.com"}
    assert host_is_managed("app.example.com", managed)
    assert host_is_managed("assets.cdn.example.com", managed)
    assert not host_is_managed("evil.example.com", managed)
    assert not host_is_managed(None, managed)
