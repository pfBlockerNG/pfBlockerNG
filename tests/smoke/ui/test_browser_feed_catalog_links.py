"""Browser proof of a list's feed that is tied to the feeds catalog by its ID (issue #5692), on the smoke VM.

* Feeds page: a stored feed with a former address of a catalog feed offers the link, which opens the group with the feed
  linked and stores nothing until Save.
* Groups editor: the catalog's source is shown and locked, the user's own replaces it as a whole, and one selection
  goes back; a row added with Add belongs to no catalog feed.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .feeds_catalog import catalog_feed
from .test_browser_category_edit import _CFG_IPV4, _del_rowid_ipv4, _free_rowid_ipv4, _save_via_ui
from .test_browser_feeds import _open, _shot

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
expect = sync_api.expect

if TYPE_CHECKING:
    from playwright.sync_api import Page

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

EDITOR = "/pfblockerng/pfblockerng_category_edit.php"
FEED = "honeypot_ips"
SCRIPT = "ip_pre_pfB_ProjectHoneyPot.star"
MIRROR = "https://mirror.example.com/honeypot.txt"


@pytest.fixture
def addresses() -> tuple[str, str]:
    """A former address of the feed, and its present one."""
    feed = catalog_feed("ipv4", FEED)
    return feed["past_urls"][0], feed["url"]


@pytest.fixture
def stored_group(smoke_vm: helpers.SmokeVM, addresses: tuple[str, str]) -> Iterator[int]:
    """A disabled group: a custom feed, one with a former address of a catalog feed, and one the catalog lacks."""
    rowid = _free_rowid_ipv4(smoke_vm)
    row = "'format' => 'auto', 'state' => 'Disabled'"
    group = "'aliasname' => 'smokelink', 'action' => 'Disabled', 'cron' => 'Never', 'sort' => 'sort'"
    former = f"'url' => {helpers._php_str(addresses[0])}, 'script_pre' => {helpers._php_str(SCRIPT)}"
    unknown = "'url' => 'https://example.com/b.txt', 'catalog_feed' => 'smoke_unknown', 'catalog_source' => 'on'"
    seed = (
        f"config_set_path({helpers._php_str(f'{_CFG_IPV4}/{rowid}')}, [{group}, 'row' => ["
        f"['header' => 'SmokeCustom', 'url' => 'https://example.com/a.txt', {row}], "
        f"['header' => 'SmokeLinked', {former}, {row}], "
        f"['header' => 'SmokeUnknown', {unknown}, {row}]]]);\n"
        "write_config('pfBlockerNG smoke: a group with a former catalog address');\necho 'OK';"
    )
    result = helpers.php_eval(smoke_vm, seed)
    assert result.returncode == 0 and "OK" in result.stdout, result.stderr
    try:
        yield rowid
    finally:
        _del_rowid_ipv4(smoke_vm, rowid)


def _stored(vm: helpers.SmokeVM, rowid: int) -> dict[str, str]:
    """The cells of the linked feed, the second row of the group."""
    cells = ("header", "url", "script_pre", "catalog_feed", "catalog_source", "catalog_script")
    return {cell: helpers.config_get(vm, f"{_CFG_IPV4}/{rowid}/row/1/{cell}") for cell in cells}


def test_a_stored_feed_is_linked_from_the_feeds_page_and_keeps_its_place_in_the_catalog(
    browser_page: Page,
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    stored_group: int,
    addresses: tuple[str, str],
    screenshot_dir: Path,
) -> None:
    page = browser_page
    former, current = addresses
    before = {"header": "SmokeLinked", "url": former, "script_pre": SCRIPT}
    before |= dict.fromkeys(("catalog_feed", "catalog_source", "catalog_script"), "")
    assert _stored(smoke_vm, stored_group) == before
    _open(page, webui, "/pfblockerng/pfblockerng_feeds.php?type=ipv4")
    offer = page.locator(f"a[href*='rowid={stored_group}&act=link&atype={FEED}']")
    expect(offer).to_have_count(1)
    _shot(page, screenshot_dir, "feeds_catalog_link_offer")
    page.goto(webui.url(offer.get_attribute("href") or ""), wait_until="networkidle")

    # The group opens with the feed linked: the catalog's source, shown and locked, and its script by default.
    source, url, script = (page.locator(f"#{column}-1") for column in ("catalog_source", "url", "script_pre"))
    expect(page.locator("#header-1")).to_have_value("SmokeLinked")
    expect(source).to_have_value(FEED)
    expect(url).to_have_value(current)
    expect(url).not_to_be_editable()
    expect(script).to_have_value(f"catalog:{SCRIPT}")
    expect(page.locator("#catalog_source-0")).to_have_count(0)
    expect(page.locator("#url-0")).to_be_editable()
    # A feed that this catalog lacks shows the source it was saved with, as locked as any other of the catalog.
    expect(page.locator("#catalog_source-2")).to_have_value("smoke_unknown")
    expect(page.locator("#url-2")).to_have_value("https://example.com/b.txt")
    expect(page.locator("#url-2")).not_to_be_editable()
    _shot(page, screenshot_dir, "category_edit_catalog_source")
    assert _stored(smoke_vm, stored_group) == before, "the offer alone stored something"

    # The user's own source, stored beside the feed's place in the catalog.
    source.select_option(f"own:{FEED}")
    expect(url).to_be_editable()
    url.fill(MIRROR)
    _shot(page, screenshot_dir, "category_edit_own_source")
    _save_via_ui(page)
    linked = {"header": "SmokeLinked", "url": MIRROR, "script_pre": SCRIPT, "catalog_feed": FEED}
    assert _stored(smoke_vm, stored_group) == linked | {"catalog_source": "", "catalog_script": "on"}
    expect(source).to_have_value(f"own:{FEED}")
    expect(url).to_have_value(MIRROR)

    # The Feeds page still finds the feed, by its ID alone, and has nothing to offer.
    _open(page, webui, "/pfblockerng/pfblockerng_feeds.php?type=ipv4")
    expect(page.locator(f"a[href$='rowid={stored_group}'][title*='smokelink']")).to_have_count(1)
    expect(offer).to_have_count(0)

    # A format that is no download has no source of the catalog.
    _open(page, webui, f"{EDITOR}?type=ipv4&rowid={stored_group}")
    source.select_option(FEED)
    expect(url).not_to_be_editable()
    page.locator("#format-1").select_option("asn")
    expect(source).to_have_value(f"own:{FEED}")
    expect(url).to_be_editable()
    page.locator("#format-1").select_option("auto")

    # And back to the catalog's, with no script for the feed.
    source.select_option(FEED)
    expect(url).to_have_value(current)
    expect(url).not_to_be_editable()
    script.select_option("")
    _save_via_ui(page)
    linked |= {"url": current, "script_pre": "", "catalog_source": "on", "catalog_script": ""}
    assert _stored(smoke_vm, stored_group) == linked
    expect(script).to_have_value("")

    # A row added with Add is a copy of the last one, without its place in the catalog.
    page.locator("#addrow").click()
    expect(page.locator("#url-3")).to_be_editable()
    expect(page.locator("#catalog_source-3")).to_have_count(0)
    expect(page.locator("#script_pre-3 option[value^='catalog:']")).to_have_count(0)
    expect(page.locator("#script_pre-3")).to_have_value("")


def test_the_credentials_of_a_catalog_feed_are_locked_with_its_source(
    browser_page: Page, webui: WebUI, screenshot_dir: Path
) -> None:
    page = browser_page
    _open(page, webui, f"{EDITOR}?type=ipv4&act=add&atype=QFeeds_Malware_IP")
    source = page.locator("[id^=catalog_source-]").last
    row = (source.get_attribute("id") or "").removeprefix("catalog_source-")
    credential = page.locator(f"#credential-{row}")
    expect(source).to_have_value("qfeeds_malware_ip")
    expect(credential).to_have_value("qfeeds")
    expect(credential).to_be_disabled()
    _shot(page, screenshot_dir, "category_edit_catalog_credentials")

    source.select_option("own:qfeeds_malware_ip")
    expect(credential).to_be_enabled()
    credential.select_option("")
    expect(page.locator(f"#auth-{row}")).to_be_hidden()

    source.select_option("qfeeds_malware_ip")
    expect(credential).to_have_value("qfeeds")
    expect(credential).to_be_disabled()
    expect(page.locator(f"#auth-{row}")).to_be_visible()
