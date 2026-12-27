"""Which pages load a script: bounded, though anybody can post the events."""

from datetime import timedelta

import pytest
from app.models.models import PageProtectScript, PageProtectScriptPage
from app.services import page_protect_pages as pages
from app.services.page_protect import parse_beacon_data, store_beacon_resources, store_csp_report
from app.services.page_protect_grouping import consolidate_scripts
from tests.factories import make_page_protect_script


@pytest.mark.parametrize(
    ("url", "page"),
    [
        ("https://shop.example.com/checkout?token=s3cret#pay", "shop.example.com/checkout"),
        ("https://shop.example.com", "shop.example.com/"),
        ("https://shop.example.com/", "shop.example.com/"),
        ("https://SHOP.example.com:8443/Cart/", "shop.example.com:8443/Cart"),
        ("https://shop.example.com:443/a", "shop.example.com/a"),
        ("https://shop.example.com/orders/12345/items", "shop.example.com/orders/*/items"),
        ("https://shop.example.com/u/3f2b8c1e-9a4d-4c1f-8f43-0123456789ab", "shop.example.com/u/*"),
        ("https://shop.example.com/reset/a8Fk29dLqPz0Xc7Vb3Nm1", "shop.example.com/reset/*"),
        ("https://shop.example.com/invite/jane@example.com", "shop.example.com/invite/*"),
        ("https://shop.example.com/how-to-choose-the-right-bike-in-2026", "shop.example.com/how-to-choose-the-right-bike-in-2026"),
        ("https://shop.example.com/a/b/c/d/e/f/g", "shop.example.com/a/b/c/d/e/*"),
        ("about:blank", None),
        ("data:text/html,x", None),
        ("https://[broken", None),
        ("https://shop.example.com/\x00", None),
        ("https://shop.example.com/" + "/".join(["x" * 70] * 5), None),
        (None, None),
        (["https://shop.example.com"], None),
    ],
)
def test_normalize_page(url, page):
    assert pages.normalize_page(url) == page


@pytest.mark.parametrize(
    ("page", "sensitive"),
    [
        ("shop.example.com/checkout", True),
        ("shop.example.com/en/log-in", True),
        ("shop.example.com/my-account/address", True),
        ("shop.example.com/blog/paying-attention", False),
        ("shop.example.com/cartoons", False),
        ("login.example.com/", False),
    ],
)
def test_is_sensitive(page, sensitive):
    assert pages.is_sensitive(page) is sensitive


def _pages(db, script):
    return [p.page for p in pages.list_pages(db, script.id)]


def test_a_beacon_adds_its_page_to_the_scripts_it_lists(db):
    body = {
        "page": "https://shop.example.com/checkout?session=1",
        "resources": [
            {"url": "https://cdn.example.com/a.js", "resource_type": "script"},
            {"url": "https://cdn.example.com/a.css", "resource_type": "style"},
        ],
    }
    assert store_beacon_resources(db, parse_beacon_data(body), page=body["page"]) == 2
    rows = db.query(PageProtectScriptPage).all()
    assert [r.page for r in rows] == ["shop.example.com/checkout"]
    assert db.get(PageProtectScript, rows[0].script_id).url == "https://cdn.example.com/a.js"
    assert rows[0].sensitive is True


def test_a_csp_report_adds_its_document(db):
    store_csp_report(
        db,
        {"document_uri": "https://shop.example.com/cart", "violated_directive": "script-src", "blocked_uri": "https://evil.example.net/x.js"},
    )
    assert [r.page for r in db.query(PageProtectScriptPage)] == ["shop.example.com/cart"]


def test_seen_again_is_written_at_most_once_an_hour(db):
    script = make_page_protect_script(db)
    pages.record_page(db, [script], "https://a.example.com/x")
    row = db.query(PageProtectScriptPage).one()
    first = row.last_seen
    pages.record_page(db, [script], "https://a.example.com/x")
    assert row.last_seen == first
    row.last_seen = first - timedelta(hours=2)
    pages.record_page(db, [script], "https://a.example.com/x")
    assert row.last_seen > first - timedelta(hours=1)
    assert db.query(PageProtectScriptPage).count() == 1


def test_many_pages_below_one_path_become_one(db):
    script = make_page_protect_script(db)
    for n in range(pages.MAX_SIBLINGS + 5):
        pages.record_page(db, [script], f"https://a.example.com/blog/post-{'abcdefghijklmnop'[n]}")
    pages.record_page(db, [script], "https://a.example.com/blog/checkout")
    assert _pages(db, script) == ["a.example.com/blog/checkout", "a.example.com/blog/*"]


def test_pages_at_the_top_level_stay_apart(db):
    script = make_page_protect_script(db)
    for name in "abcdefghijklmnop":
        pages.record_page(db, [script], f"https://a.example.com/{name}")
    assert len(_pages(db, script)) == 16


def test_forged_pages_cannot_fill_the_list_or_push_out_the_checkout(db, monkeypatch):
    monkeypatch.setattr(pages, "MAX_PAGES", 5)
    monkeypatch.setattr(pages, "MAX_SENSITIVE_PAGES", 3)
    script = make_page_protect_script(db)
    for name in "abcdefgh":
        pages.record_page(db, [script], f"https://a.example.com/{name}")
        pages.record_page(db, [script], f"https://a.example.com/{name}/login")
    pages.record_page(db, [script], "https://a.example.com/z")
    rows = pages.list_pages(db, script.id)
    assert (len(rows), sum(r.sensitive for r in rows)) == (8, 3)


def test_ignored_assets_and_images_have_no_pages(db):
    ignored = make_page_protect_script(db, url="https://a.example.com/1.js", ignored=True)
    image = make_page_protect_script(db, url="https://a.example.com/1.png", resource_type="img")
    pages.record_page(db, [ignored, image], "https://a.example.com/x")
    assert db.query(PageProtectScriptPage).count() == 0


def test_merged_rows_keep_the_pages_of_both(db):
    one = make_page_protect_script(db, url="https://cdn.example.com/app.js?v=1")
    two = make_page_protect_script(db, url="https://cdn.example.com/app.js?v=2")
    for script in (one, two):
        script.url_key = None
        pages.record_page(db, [script], "https://a.example.com/x")
    pages.record_page(db, [two], "https://a.example.com/login")
    db.commit()
    consolidate_scripts(db, dry_run=False)
    script = db.query(PageProtectScript).one()
    assert _pages(db, script) == ["a.example.com/login", "a.example.com/x"]


def test_deleting_a_script_deletes_its_pages(db):
    script = make_page_protect_script(db)
    pages.record_page(db, [script], "https://a.example.com/x")
    db.delete(script)
    db.flush()
    assert db.query(PageProtectScriptPage).count() == 0
