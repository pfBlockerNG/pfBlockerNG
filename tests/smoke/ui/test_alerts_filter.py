"""Reports > Alerts: a filter is applied with Enter, stays as it was typed, and is named when it is not valid.

Issues #6515, #6516 and #6570.
"""

from __future__ import annotations

import html
import re
from typing import TYPE_CHECKING

import pytest

from .test_stats_time_range import ALERTS, _expect
from .test_stats_time_range_refresh import _auto_refresh_on

if TYPE_CHECKING:
    from playwright.sync_api import Page

    from .. import helpers
    from .webui import WebUI

APPLY = ("filterlogentries_submit", "Apply Filter")
REFRESH_URL = re.compile(r'<meta id="AlertRefresh"[^>]*content="60;url=([^"]+)"')


def _value(text: str, field: str) -> str:
    """The text in the input *field* of the page."""
    tag = re.search(rf'<input[^>]*name="{field}"[^>]*>', text)
    assert tag, f"the page has no field {field}"
    value = re.search(r'value="([^"]*)"', tag.group(0))
    return html.unescape(value.group(1)) if value else ""


@pytest.mark.ui_render
@pytest.mark.ui_e2e
def test_a_filter_comes_back_from_the_refresh_as_it_was_typed(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The address with which the page reloads itself shows the same view and the same text, each time."""
    with _auto_refresh_on(smoke_vm):
        page = webui.post(f"{ALERTS}?view=reply", {"filterlogentries_replydomain": '^1+0&"$'}, submit=APPLY)
        for reload in range(3):
            assert page.status_code == 200
            assert _value(page.text, "filterlogentries_replydomain") == '^1+0&"$', f"after {reload} reloads"
            assert 'name="filterlogentries_ipsrcip"' not in page.text, f"another view after {reload} reloads"
            url = REFRESH_URL.search(page.text)
            assert url, "the page does not reload itself"
            page = webui.get(html.unescape(url.group(1)))


@pytest.mark.ui_render
@pytest.mark.ui_e2e
def test_a_filter_that_is_not_valid_is_named(webui: WebUI) -> None:
    """The page names the field and the text, which stays in the field."""
    page = webui.post(f"{ALERTS}?view=alert", {"filterlogentries_ipsrcip": "*"}, submit=APPLY)
    assert page.status_code == 200
    assert "IP - Source Address: [ * ] is not a valid regular expression" in page.text
    assert _value(page.text, "filterlogentries_ipsrcip") == "*"


@pytest.mark.ui_browser
def test_enter_in_a_filter_field_applies_the_filter(browser_page: Page, webui: WebUI) -> None:
    """Enter pressed the Save button of the settings, and the typed filter was lost."""
    page = browser_page
    page.goto(webui.url(f"{ALERTS}?view=alert"), wait_until="load", timeout=90_000)
    page.locator('a[data-toggle="collapse"][href="#alertfilter_panel-body"]').click()
    field = page.locator("#filterlogentries_ipsrcip")
    _expect()(field).to_be_visible()
    field.fill("192.0.2.77")
    with page.expect_navigation(wait_until="load", timeout=90_000):
        field.press("Enter")
    _expect()(page.locator("#filterlogentries_ipsrcip")).to_have_value("192.0.2.77")
    _expect()(page.locator("#save")).to_have_count(0)  # the page has no Save while a filter is applied
