"""Browser proof of a list's feed that is tied to the feeds catalog by its ID (issues #5692 and #6119), on the smoke VM.

* A stored feed without an ID, as an earlier version leaves it, is found by its former address: the Feeds page shows it
  as a variant of the catalog's, and the group's Save stores its IDs.
* Groups editor: the catalog's source is shown and locked, the user's own replaces it as a whole, and one selection
  goes back; a row added with Add belongs to no catalog feed and gets an ID of its own.
"""

from __future__ import annotations

import uuid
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
UNKNOWN = "0b9c5e6e-7d3f-4c55-9d0e-6a1f2b3c4d5e"  # the ID of the stored feed that the catalog lacks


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
    unknown = f"'url' => 'https://example.com/b.txt', 'id' => '{UNKNOWN}', "
    unknown += "'catalog_feed' => 'smoke_unknown', 'catalog_source' => 'on'"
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


def _ids(vm: helpers.SmokeVM, rowid: int) -> list[str]:
    """The ID of each feed of the group, up to the first row without one."""
    ids = (helpers.config_get(vm, f"{_CFG_IPV4}/{rowid}/row/{n}/id") for n in range(5))
    return [i for i in ids if i]


def test_a_stored_feed_is_found_by_its_former_address_and_keeps_its_place_in_the_catalog(
    browser_page: Page,
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    stored_group: int,
    addresses: tuple[str, str],
    screenshot_dir: Path,
) -> None:
    page = browser_page
    former, current = addresses
    feed = catalog_feed("ipv4", FEED)["id"]
    before = {"header": "SmokeLinked", "url": former, "script_pre": SCRIPT}
    before |= dict.fromkeys(("catalog_feed", "catalog_source", "catalog_script"), "")
    assert _stored(smoke_vm, stored_group) == before
    _open(page, webui, "/pfblockerng/pfblockerng_feeds.php?type=ipv4")
    exists = page.locator(f"a[href$='rowid={stored_group}'][title*='smokelink']")
    expect(exists).to_have_count(1)
    expect(exists).to_have_attribute("title", "Feed exists in [ smokelink ] with its own source but is Disabled.")
    _shot(page, screenshot_dir, "feeds_catalog_variant")

    # The group opens with the feed in its place in the catalog, still with its own source, and stores that with Save.
    _open(page, webui, f"{EDITOR}?type=ipv4&rowid={stored_group}")
    source, url, script = (page.locator(f"#{column}-1") for column in ("catalog_source", "url", "script_pre"))
    expect(page.locator("#header-1")).to_have_value("SmokeLinked")
    expect(source).to_have_value(f"own:{feed}")
    expect(url).to_have_value(former)
    expect(url).to_be_editable()
    expect(page.locator("#catalog_source-0")).to_have_count(0)
    expect(page.locator("#url-0")).to_be_editable()
    # A feed that this catalog lacks shows the source it was saved with, as locked as any other of the catalog.
    expect(page.locator("#catalog_source-2")).to_have_value("smoke_unknown")
    expect(page.locator("#url-2")).to_have_value("https://example.com/b.txt")
    expect(page.locator("#url-2")).not_to_be_editable()
    assert _stored(smoke_vm, stored_group) == before, "opening the group stored something"

    # The catalog's source, shown and locked.
    source.select_option(feed)
    expect(url).to_have_value(current)
    expect(url).not_to_be_editable()
    _shot(page, screenshot_dir, "category_edit_catalog_source")
    script.select_option(f"catalog:{SCRIPT}")

    # The user's own source, stored beside the feed's place in the catalog.
    source.select_option(f"own:{feed}")
    expect(url).to_be_editable()
    url.fill(MIRROR)
    _shot(page, screenshot_dir, "category_edit_own_source")
    _save_via_ui(page)
    linked = {"header": "SmokeLinked", "url": MIRROR, "script_pre": SCRIPT, "catalog_feed": feed}
    assert _stored(smoke_vm, stored_group) == linked | {"catalog_source": "", "catalog_script": "on"}
    expect(source).to_have_value(f"own:{feed}")
    expect(url).to_have_value(MIRROR)
    ids = _ids(smoke_vm, stored_group)
    assert ids[2] == UNKNOWN and len({uuid.UUID(i) for i in ids}) == 3, ids

    # The Feeds page still finds the feed, by its ID alone.
    _open(page, webui, "/pfblockerng/pfblockerng_feeds.php?type=ipv4")
    expect(exists).to_have_count(1)

    # A format that is no download has no source of the catalog.
    _open(page, webui, f"{EDITOR}?type=ipv4&rowid={stored_group}")
    source.select_option(feed)
    expect(url).not_to_be_editable()
    page.locator("#format-1").select_option("asn")
    expect(source).to_have_value(f"own:{feed}")
    expect(url).to_be_editable()
    page.locator("#format-1").select_option("auto")

    # And back to the catalog's, with no script for the feed.
    source.select_option(feed)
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
    expect(page.locator("#id-3")).to_have_value("")
    page.locator("#url-3").fill("https://example.com/c.txt")
    page.locator("#header-3").fill("SmokeZAdded")
    page.locator("#state-3").select_option("Disabled")
    _save_via_ui(page)
    now = _ids(smoke_vm, stored_group)
    assert now[:3] == ids and uuid.UUID(now[3]).version == 4 and now[3] not in ids, now


def test_the_credentials_of_a_catalog_feed_are_locked_with_its_source(
    browser_page: Page, webui: WebUI, screenshot_dir: Path
) -> None:
    page = browser_page
    feed = catalog_feed("ipv4", "qfeeds_malware_ip")["id"]
    _open(page, webui, f"{EDITOR}?type=ipv4&act=add&atype={feed}")
    source = page.locator("[id^=catalog_source-]").last
    row = (source.get_attribute("id") or "").removeprefix("catalog_source-")
    credential = page.locator(f"#credential-{row}")
    expect(source).to_have_value(feed)
    expect(credential).to_have_value("qfeeds")
    expect(credential).to_be_disabled()
    _shot(page, screenshot_dir, "category_edit_catalog_credentials")

    source.select_option(f"own:{feed}")
    expect(credential).to_be_enabled()
    credential.select_option("")
    expect(page.locator(f"#auth-{row}")).to_be_hidden()

    source.select_option(feed)
    expect(credential).to_have_value("qfeeds")
    expect(credential).to_be_disabled()
    expect(page.locator(f"#auth-{row}")).to_be_visible()
