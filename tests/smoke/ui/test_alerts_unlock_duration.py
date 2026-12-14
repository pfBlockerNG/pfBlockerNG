"""Reports > Alerts: the chosen Unlock duration is the one the Unlock uses (issue #1508).

The page reloads itself every 60 s while Auto-Refresh is on, and a reloaded page selects the 5-minute default again. An
administrator who picks 24 hours and clicks Unlock a minute later would get a 5-minute unlock. Choosing a duration stops
the auto-refresh, as every other Alerts action does, so the choice stays until it is used.

Tier B (``ui_browser``): the page's own script, in a real browser.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers

if TYPE_CHECKING:
    from playwright.sync_api import Page, Route

    from ..helpers import SmokeVM
    from .webui import WebUI

ALERTS_PAGE = "/pfblockerng/pfblockerng_alerts.php"
ALERT_REFRESH = "installedpackages/pfblockerngglobal/alertrefresh"
JS_TIMEOUT_MS = 10_000
REFRESH_S = 2  # the page's 60 s auto-refresh, shortened in the served page so the test sees its deadline pass


def _shorten_refresh(route: Route) -> None:
    """Serve the Alerts page with its auto-refresh due in REFRESH_S seconds instead of 60."""
    response = route.fetch()
    body = response.text().replace('content="60;url=', f'content="{REFRESH_S};url=')
    headers = {k: v for k, v in response.headers.items() if k.lower() not in ("content-encoding", "content-length")}
    route.fulfill(status=response.status, headers=headers, body=body)


@pytest.mark.ui_browser
def test_choosing_an_unlock_duration_stops_the_auto_refresh(
    browser_page: Page, webui: WebUI, smoke_vm: SmokeVM
) -> None:
    """Given Auto-Refresh on, when 24 hours is chosen, then the page does not reload at its refresh time.

    It keeps 24 hours. Removing the refresh tag does not cancel a reload the browser has already scheduled, so the test
    waits that time out.
    """
    sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
    expect = sync_api.expect
    page = browser_page
    prior = helpers.config_get_state(smoke_vm, ALERT_REFRESH)
    try:
        helpers.config_set(smoke_vm, ALERT_REFRESH, "on")
        page.route("**/pfblockerng/pfblockerng_alerts.php*", _shorten_refresh)
        page.goto(webui.url(ALERTS_PAGE), wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
        assert page.locator("#usernamefld").count() == 0, "Alerts GET showed the login form -- cookie not authenticated"
        # before: the page reloads itself at its refresh time, which proves the wait below can see a reload
        with page.expect_navigation(wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3):
            pass
        refresh = page.locator('meta[http-equiv="refresh"]')
        duration = page.locator("#unlock_duration")
        expect(refresh).to_have_count(1)
        expect(duration).to_have_value("300")  # before: the 5-minute default

        duration.select_option("86400")

        with pytest.raises(sync_api.TimeoutError):
            page.wait_for_event("framenavigated", timeout=REFRESH_S * 4 * 1000)
        expect(refresh).to_have_count(0)
        expect(duration).to_have_value("86400")
    finally:
        page.unroute("**/pfblockerng/pfblockerng_alerts.php*")
        helpers.config_restore_state(smoke_vm, ALERT_REFRESH, prior)
