"""PR #4414 (CodeRabbit), in a browser: DNS General's live row check and DNS > Status's refresh.

A Normal row with a description and no IP Address says it needs one; an edit makes the check under way stale at once,
so its answer never lands beside the edited row; DNS > Status's 30 s refresh keeps the focus on Clear cache.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_browser_dns import CUSTOM_ROWS_CFG, DNS_GENERAL_PAGE, DNS_STATUS_PAGE, ROWS_RESTORED, _row_check, _rows_value
from .test_browser_feeds import JS_TIMEOUT_MS, _open
from .test_render_smoke import _read_config_paths, _write_config_paths

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")

if TYPE_CHECKING:
    from collections.abc import Iterator

    from playwright.sync_api import Page, Route

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

ROW_CHECK = "**/pfblockerng_dns_general.php?ajax=dnsrow"
STATUS_REFRESH = "**/pfblockerng_dns_status.php?ajax=ddr"


@pytest.fixture
def normal_row(smoke_vm: helpers.SmokeVM) -> Iterator[None]:
    """DNS General stores one Normal row."""
    prior = _read_config_paths(smoke_vm, ROWS_RESTORED)  # the rows, and the listener settings the first load seeds
    helpers.config_set(
        smoke_vm,
        CUSTOM_ROWS_CFG,
        _rows_value([{"transport": "normal", "host": "", "address": "192.0.2.53", "descr": ""}]),
    )
    try:
        yield
    finally:
        _write_config_paths(smoke_vm, prior)


def test_a_normal_row_with_only_a_description_says_it_needs_an_ip_address(
    browser_page: Page, webui: WebUI, normal_row: None
) -> None:
    """Given a Normal row, when its IP Address is cleared and a description typed, then it says it needs an address."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    page.locator("#pfb_dns_server_address-0").fill("")
    page.locator("#pfb_dns_server_descr-0").fill("office")
    check = _row_check(page, 0)
    check.filter(has_text="IP Address is required for a Normal server.").wait_for(timeout=JS_TIMEOUT_MS)
    assert "has-error" in (check.locator("xpath=..").get_attribute("class") or "")


def test_a_check_answering_while_the_next_edit_waits_never_shows_beside_it(
    browser_page: Page, webui: WebUI, normal_row: None
) -> None:
    """Given a row whose check is under way, when the row is edited and that check answers before the next one starts,
    then its answer never shows: the edit made it stale."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    held: list[Route] = []
    page.route(ROW_CHECK, lambda route: held.append(route))
    with page.expect_request(ROW_CHECK, timeout=JS_TIMEOUT_MS):
        page.locator("#pfb_dns_server_address-0").fill("192.0.2.9")
    with page.expect_request(ROW_CHECK, timeout=JS_TIMEOUT_MS):
        page.locator("#pfb_dns_server_address-0").fill("192.0.2.10")
        try:
            held[0].fulfill(
                content_type="application/json", body=json.dumps({"errors": [], "html": '<p id="stale">stale</p>'})
            )
        except sync_api.Error:
            pass  # the page dropped the stale request: it cannot answer at all
    assert _row_check(page, 0).locator("#stale").count() == 0, "the answer for 192.0.2.9 shows beside 192.0.2.10"


def test_dns_status_keeps_the_focus_on_clear_cache_through_its_refresh(browser_page: Page, webui: WebUI) -> None:
    """Given DNS > Status with the focus on Clear cache, when the 30 s refresh answers, then the focus stays there."""
    page = browser_page

    def renewed(route: Route) -> None:
        reply = route.fetch()
        body = reply.json()
        body["upstreams"] = '<div class="panel panel-default" id="pfb-dns-upstreams"><p id="renewed">renewed</p></div>'
        route.fulfill(response=reply, body=json.dumps(body))

    page.clock.install()
    _open(page, webui, DNS_STATUS_PAGE)
    page.route(STATUS_REFRESH, renewed)
    page.locator('#pfb-dns-clear-cache button[name="pfb_dns_clear_cache"]').focus()
    page.clock.run_for(30000)
    page.locator("#pfb-dns-upstreams #renewed").wait_for(timeout=JS_TIMEOUT_MS)
    focused = page.evaluate("() => document.activeElement && document.activeElement.name")
    assert focused == "pfb_dns_clear_cache", f"the refresh moved the focus to {focused!r}"
