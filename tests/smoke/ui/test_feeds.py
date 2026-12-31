"""Tier-B functional WebUI flows for the Feeds page (ADR-14 Phase 3).

Marker ``ui_e2e`` -- NOT in the default run; on a PR only with the ``ui-tests`` label
(the whole ``tests/smoke`` tree is ``--ignore``d in the default
``python -m pytest``; this tier runs with
``pytest tests/smoke -m ui_e2e --override-ini="addopts="``).

A save is checked in config.xml and in Core, never in the HTTP response alone. ``pfblockerng_feeds.php`` has a tab for
each type, ``?type=ipv4|ipv6|dnsbl``. The link from a feed there to the group editor is tested in
``test_category_edit_new_group_logging_default.py``.
"""

from __future__ import annotations

import html
import re
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from ..test_smoke_core_api import await_core_up
from .feeds_catalog import BUNDLE
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

FEEDS_PAGE = "/pfblockerng/pfblockerng_feeds.php"
FEEDS_PAGE_IPV4 = f"{FEEDS_PAGE}?type=ipv4"


def _config_del(vm: helpers.SmokeVM, path: str, *, timeout: float = 60.0) -> None:
    """Delete a config.xml node and persist, mirroring the package's own delete.

    Used to restore the box to its true pre-test state when a flow CREATES a
    config node that did not exist before (the form save can only WRITE a value,
    not remove the node, so a plain re-POST cannot un-create it).
    """
    snippet = (
        f"config_del_path({helpers._php_str(path)});\n"
        "write_config('pfBlockerNG smoke: feeds test cleanup');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_config_del({path!r}) failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


CATALOG_UPDATES_CFG = "installedpackages/pfblockerng/config/0/pfb_feeds_catalog_updates"


def test_the_catalog_updates_setting_reaches_core(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Issue #5692: the Feeds page stores what Core does with a new feeds catalog, and Core follows it.

    Given a box without the setting, which reads as Notify,
    When the page saves Off, and then Notify again,
    Then config.xml holds the choice and Core's settings have it, each time.
    """
    _config_del(smoke_vm, CATALOG_UPDATES_CFG)
    await_core_up(smoke_vm)
    page = webui.get(FEEDS_PAGE_IPV4).text
    section = page[page.index("Feeds Catalog") :]
    assert re.search(r'<option value="notify" selected[^>]*>', section), "an unset setting must show as Notify"
    assert re.search(r"v\d{4}-\d{2}-\d{2}\.\d+\.[0-9a-f]{7}", section), "the page must name the catalog in use"
    try:
        for choice in ("off", "notify"):
            resp = webui.post(
                FEEDS_PAGE_IPV4,
                {"pfb_feeds_catalog_updates": choice},
                submit=("save_catalog", "Save Catalog Updates"),
                timeout=120.0,
            )
            assert not looks_like_login_page(resp.text), "the save returned the login form (session lost)"
            assert helpers.config_get(smoke_vm, CATALOG_UPDATES_CFG) == choice
            reply = helpers.core_calls(smoke_vm, [("GetSettings", {"projectionIds": ["maintenance"]})])[0]
            assert reply["status"] == 200, reply
            held = reply["body"]["projections"][0]["value"]["feedCatalogUpdates"]
            assert held == choice, f"Core holds {held!r} after the page saved {choice!r}"
    finally:
        _config_del(smoke_vm, CATALOG_UPDATES_CFG)


def _feeds_table(webui: WebUI, page: str) -> str:
    """The rows of the pre-defined feeds, as rendered."""
    body = webui.get(page).text
    assert not looks_like_login_page(body), f"{page} returned the login form (session lost)"
    start = body.find('<div id="pfb_catalog"')
    assert start != -1, f"{page} has no pre-defined feeds"
    return body[start : body.index("<style>", start)]


@pytest.mark.parametrize("section", ["ipv4", "ipv6", "dnsbl"])
def test_the_feeds_page_shows_the_catalog_of_the_bundle(webui: WebUI, smoke_vm: helpers.SmokeVM, section: str) -> None:
    """Issues #5692, #5717: every category and feed of the shipped bundle is there, with its texts, escaped.

    Given the bundle that the package ships, and Core running,
    When the Feeds page renders a type, and again with Core stopped,
    Then both show every category that has a feed, and the notes, name and links of every feed on offer,
    and no key of a text.
    """
    english = BUNDLE["texts"]["en"]
    page = f"{FEEDS_PAGE}?type={section}"
    await_core_up(smoke_vm)
    assert helpers.core_calls(smoke_vm, [("GetFeedCatalog", {})])[0]["status"] == 200, "Core must serve the catalog"
    asked = helpers.php_eval(
        smoke_vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n$pfb['feeds'] = '/nonexistent';\n"
        f"echo 'GROUPS:' . count(pfb_feeds_catalog()['{section}'] ?? []) . ':END';",
    )
    groups = len(BUNDLE["catalog"][section])
    assert f"GROUPS:{groups}:END" in asked.stdout, f"the pages do not get Core's catalog: {asked.stdout}{asked.stderr}"
    served = _feeds_table(webui, page)

    def escaped(text: str) -> str:
        return html.escape(text).replace("&#x27;", "&#039;")  # as PHP writes an apostrophe

    checked = 0
    used: set[str] = set()
    for name, group in BUNDLE["catalog"][section].items():
        feeds = [feed for feed in group["feeds"] if feed.get("status") != "discontinued"]
        if not feeds:
            continue
        for feed in feeds:
            assert f">{escaped(feed['feed'])}</a>" in served, f"{name}: {feed['feed']}"
            assert (f">{escaped(feed['header'])}</code>" in served) == (feed["header"] != feed["feed"]), feed["header"]
            assert f'href="{escaped(feed["url"])}"' in served, f"{name}: the URL of {feed['header']}"
            for note in feed.get("info", ()):
                assert escaped(english[note["i18n"]]) in served, f"{feed['header']}: a note is missing"
            used.update(feed["categories"])
            checked += 1
    assert checked > 0, "the bundle has no feed of this type"
    for category in BUNDLE["categories"]["dnsbl" if section == "dnsbl" else "ip"]:
        shown = f"<summary><strong>{escaped(english[category['label']['i18n']])}</strong>" in served
        assert shown == (category["id"] in used), f"{category['id']}: shown is {shown}"
    assert "i18n" not in served and "Array" not in served

    try:
        stop = smoke_vm.ssh(helpers.PFB_CORE_RC, "stop", timeout=60)
        assert stop.returncode == 0, f"Core did not stop: {stop.stdout}{stop.stderr}"
        assert _feeds_table(webui, page) == served, "without Core the page must show the package's own copy"
    finally:
        start = smoke_vm.ssh(helpers.PFB_CORE_RC, "start", timeout=60)
        assert start.returncode == 0, f"Core did not start: {start.stdout}{start.stderr}"
        await_core_up(smoke_vm)
