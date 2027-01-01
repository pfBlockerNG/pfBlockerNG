"""Reports > Alerts: the automatic refresh stops once the user works in the settings or the filter (issue #6743).

With Auto-Refresh on, the page loads itself again after 60 seconds. That discarded a setting or a filter value that was
typed and not yet submitted. Opening Alert Settings, or changing a field of the settings or the filter, now does what
the pause icon does, and the icon starts the refresh again.

Tier B (``ui_browser``): the page's own script in a real browser. The refresh of the page is armed again with a
short interval, so the test sees the refresh time pass. Safari's engine did not stop the refresh at all (issue #6831).
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest

from .test_stats_pie_zoom_robustness import ARM, REFRESH, REFRESH_WAIT, _alive
from .test_stats_time_range import ALERTS, _expect
from .test_stats_time_range_refresh import _auto_refresh_on

if TYPE_CHECKING:
    from collections.abc import Iterator

    from playwright.sync_api import Page, Route

    from .. import helpers
    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

ICON = "[id=PauseRefresh]"
GENERAL = "/pfblockerng/pfblockerng_general.php"
RESUME = re.compile(r"\bfa-undo\b")
PAUSE = re.compile(r"\bfa-pause-circle\b")


@pytest.fixture
def alerts_page(browser_page: Page, smoke_vm: helpers.SmokeVM) -> Iterator[Page]:
    """A browser page, while Auto-Refresh is on."""
    with _auto_refresh_on(smoke_vm):
        yield browser_page


def _load(page: Page, webui: WebUI, query: str = "") -> None:
    page.goto(webui.url(f"{ALERTS}{query}"), wait_until="load", timeout=90_000)
    _expect()(page.locator(ICON).first).to_have_class(PAUSE)


def _toggle(page: Page, section: str) -> None:
    page.locator(f'a[data-toggle="collapse"][href="#{section}_panel-body"]').click()
    _expect()(page.locator(f"#{section}_panel-body")).to_be_visible()


def _assert_stopped(page: Page, cause: str) -> None:
    """The refresh time passes without a reload, and the icon offers to start the refresh again."""
    page.wait_for_timeout(REFRESH_WAIT)
    assert _alive(page), f"the page loaded itself again after {cause}"
    _expect()(page.locator(ICON).first).to_have_class(RESUME)


def _assert_reloads(page: Page) -> None:
    page.wait_for_function("() => window.pfbAlive !== true", timeout=30_000)
    _expect()(page.locator(ICON).first).to_have_class(PAUSE)  # the Alerts page again, and its refresh runs


def test_an_untouched_page_still_refreshes(alerts_page: Page, webui: WebUI) -> None:
    """Given nothing was opened or changed, the page loads itself again and stays where the reader scrolled to."""
    page = alerts_page
    page.set_viewport_size({"width": 1280, "height": 400})
    _load(page, webui)
    page.evaluate(ARM, REFRESH)
    page.evaluate("window.scrollTo(0, 150)")
    assert page.evaluate("window.scrollY") == 150, "the page is too short to scroll"
    _assert_reloads(page)
    page.wait_for_function("() => window.scrollY === 150", timeout=10_000)


def test_the_alert_settings_stop_the_refresh(alerts_page: Page, webui: WebUI) -> None:
    """Opening Alert Settings stops the refresh; started again with the icon, a typed value stops it once more."""
    page = alerts_page
    _load(page, webui)
    page.evaluate(ARM, REFRESH)
    _toggle(page, "alertsettings")
    _assert_stopped(page, "Alert Settings was opened")

    page.locator(ICON).first.click()
    _expect()(page.locator(ICON).first).to_have_class(PAUSE)
    field = page.locator("#pfbdenycnt")
    field.fill("123")
    _assert_stopped(page, "a setting was typed")
    _expect()(field).to_have_value("123")

    page.locator(ICON).first.click()
    _expect()(page.locator(ICON).first).to_have_class(PAUSE)
    _assert_reloads(page)


def test_a_typed_filter_stops_the_refresh(alerts_page: Page, webui: WebUI) -> None:
    """A value typed in a filter field, and not yet applied, is still there after the refresh time."""
    page = alerts_page
    _load(page, webui)
    _toggle(page, "alertfilter")
    page.evaluate(ARM, REFRESH)
    field = page.locator("#filterlogentries_ipint")
    field.fill("WAN")
    _assert_stopped(page, "a filter value was typed")
    _expect()(field).to_have_value("WAN")


def test_opening_the_settings_does_not_end_a_statistics_request(alerts_page: Page, webui: WebUI) -> None:
    """Given statistics that are still loading, when Alert Settings is opened, they load and the refresh is stopped."""
    page = alerts_page
    held: list[Route] = []
    page.route("**/*stats_data=1*", lambda route: held.append(route))
    with page.expect_request("**/*stats_data=1*"):
        _load(page, webui, "?view=dnsbl_stat")
    loading = page.locator("#Alert_Stats_Loading")
    _expect()(loading).to_have_attribute("aria-busy", "true")
    assert len(held) == 1, f"expected one held statistics request, got {len(held)}"
    answer = held[0].fetch()  # first, so that a slow answer does not take up the refresh time
    page.evaluate(ARM, REFRESH)
    _toggle(page, "alertsettings")
    held[0].fulfill(response=answer)
    _expect()(loading).to_have_attribute("aria-busy", "false")
    _expect()(page.locator("#Alert_Stats_Retry")).to_be_hidden()
    _assert_stopped(page, "Alert Settings was opened")


def test_a_click_on_a_tab_wins_over_the_refresh(alerts_page: Page, webui: WebUI) -> None:
    """Given a tab was clicked and is slow to answer, when the refresh time passes, then the tab still opens."""
    page = alerts_page
    _load(page, webui)
    target: list[Route] = []
    page.route(f"**{GENERAL}", lambda route: target.append(route))
    page.evaluate(ARM, REFRESH)
    with page.expect_request(f"**{GENERAL}"):
        page.locator(f'a[href="{GENERAL}"]:visible').first.click(no_wait_after=True)
    page.wait_for_timeout(REFRESH_WAIT)
    target[0].continue_()
    page.wait_for_url(f"**{GENERAL}", wait_until="commit", timeout=30_000)
