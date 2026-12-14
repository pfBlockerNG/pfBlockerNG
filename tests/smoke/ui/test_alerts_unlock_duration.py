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
    from playwright.sync_api import Page

    from ..helpers import SmokeVM
    from .webui import WebUI

ALERTS_PAGE = "/pfblockerng/pfblockerng_alerts.php"
ALERT_REFRESH = "installedpackages/pfblockerngglobal/alertrefresh"
JS_TIMEOUT_MS = 10_000


@pytest.mark.ui_browser
def test_choosing_an_unlock_duration_stops_the_auto_refresh(
    browser_page: Page, webui: WebUI, smoke_vm: SmokeVM
) -> None:
    """Given Auto-Refresh on, when 24 hours is chosen, then the page no longer reloads and keeps 24 hours."""
    expect = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)").expect
    page = browser_page
    prior = helpers.config_get_state(smoke_vm, ALERT_REFRESH)
    try:
        helpers.config_set(smoke_vm, ALERT_REFRESH, "on")
        page.goto(webui.url(ALERTS_PAGE), wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
        page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)
        assert page.locator("#usernamefld").count() == 0, "Alerts GET showed the login form -- cookie not authenticated"
        refresh = page.locator('meta[http-equiv="refresh"]')
        duration = page.locator("#unlock_duration")
        expect(refresh).to_have_count(1)  # before: the page reloads itself in 60 s
        expect(duration).to_have_value("300")  # before: the 5-minute default

        duration.select_option("86400")

        expect(refresh).to_have_count(0, timeout=JS_TIMEOUT_MS)
        expect(duration).to_have_value("86400")
    finally:
        helpers.config_restore_state(smoke_vm, ALERT_REFRESH, prior)
