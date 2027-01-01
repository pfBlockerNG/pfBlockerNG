"""Reports > Alerts: the automatic refresh stops once the user works in the settings or the filter (issue #6743).

With Auto-Refresh on, the page loads itself again after 60 seconds. That discarded a setting or a filter value that was
typed and not yet submitted. Opening Alert Settings, or changing a field of the settings or the filter, now does what
the pause icon does, and the icon starts the refresh again. An open Whitelist or Suppress dialog stays open too.

Tier B (``ui_browser``): the page's own script in a real browser. The refresh tag of the page is armed again with a
short interval, so the test sees the refresh time pass.
"""

from __future__ import annotations

import re
import subprocess
import time
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_alerts_tld_whitelist_dialog import tld_row  # noqa: F401 (fixture)
from .test_stats_pie_zoom_robustness import ACTIVE_META, ARM, REFRESH, REFRESH_WAIT, _alive
from .test_stats_time_range import ALERTS, _expect
from .test_stats_time_range_refresh import _auto_refresh_on

if TYPE_CHECKING:
    from collections.abc import Iterator

    from playwright.sync_api import Page, Route

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

ICON = "[id=PauseRefresh]"
GENERAL = "/pfblockerng/pfblockerng_general.php"
RESUME = re.compile(r"\bfa-undo\b")
PAUSE = re.compile(r"\bfa-pause-circle\b")


# Two alerts whose addresses are in no list of the user: the first has the Suppress icon, the second the Whitelist icon.
SUPPRESS_HOST = "203.0.113.177"
WHITELIST_HOST = "203.0.113.188"
DENY_FEED = "/var/db/pfblockerng/deny/pfB_6743Feed_v4.txt"
GEO_FEED = "/usr/local/share/GeoIP/cc/6743GeoFeed.txt"  # the page checks a GeoIP alert against this folder
SUPPRESSION = "installedpackages/pfblockerngipsettings/config/0/suppression"


@pytest.fixture
def ip_alerts(smoke_vm: helpers.SmokeVM) -> Iterator[None]:
    """One alert with the Suppress icon and one with the Whitelist icon."""
    vm, log = smoke_vm, helpers.IP_BLOCK_LOG
    ready = vm.ssh(f"mkdir -p {log.rsplit('/', 1)[0]} && touch {log} && stat -f %z {log}", timeout=15)
    size = ready.stdout.strip()
    assert ready.returncode == 0 and size.isdigit(), f"cannot prepare {log}: {ready}"
    suppression = helpers.config_get_state(vm, SUPPRESSION)
    stamp = time.strftime("%b %d %H:%M:%S")
    rows = "".join(
        f"{stamp},100,em0,WAN,block,4,6,TCP,{host},10.0.0.11,12345,443,in,US,{alias},{evaluated},{feed},"
        "Unknown,Unknown,Unknown,,,+\n"
        for host, alias, evaluated, feed in (
            (SUPPRESS_HOST, "pfB_6743_v4", f"{SUPPRESS_HOST}/32", "pfB_6743Feed_v4"),
            (WHITELIST_HOST, "pfB_Europe_v4", "203.0.113.0/23", "6743GeoFeed"),
        )
    )
    try:
        helpers.config_set(vm, SUPPRESSION, "on")
        seeded = vm.ssh(
            f"mkdir -p {DENY_FEED.rsplit('/', 1)[0]} {GEO_FEED.rsplit('/', 1)[0]} && "
            f"echo {SUPPRESS_HOST}/32 > {DENY_FEED} && echo 203.0.113.0/23 > {GEO_FEED}",
            timeout=15,
        )
        assert seeded.returncode == 0, f"cannot seed the feeds: {seeded.stderr!r}"
        added = subprocess.run(
            vm.ssh_argv("tee", "-a", log), input=rows, capture_output=True, text=True, timeout=15, check=False
        )
        assert added.returncode == 0, f"cannot add the alerts to {log}: {added.stderr!r}"
        yield
    finally:
        vm.ssh("/usr/bin/truncate", "-s", size, log, timeout=15)
        vm.ssh("/bin/rm", "-f", DENY_FEED, GEO_FEED, timeout=15)
        helpers.config_restore_state(vm, SUPPRESSION, suppression)


@pytest.fixture
def alerts_page(browser_page: Page, smoke_vm: helpers.SmokeVM) -> Iterator[Page]:
    """A browser page, while Auto-Refresh is on."""
    with _auto_refresh_on(smoke_vm):
        yield browser_page


def _load(page: Page, webui: WebUI, query: str = "") -> None:
    page.goto(webui.url(f"{ALERTS}{query}"), wait_until="load", timeout=90_000)
    _expect()(page.locator(ACTIVE_META)).to_have_count(1)
    _expect()(page.locator(ICON).first).to_have_class(PAUSE)


def _toggle(page: Page, section: str) -> None:
    page.locator(f'a[data-toggle="collapse"][href="#{section}_panel-body"]').click()
    _expect()(page.locator(f"#{section}_panel-body")).to_be_visible()


def _assert_stopped(page: Page, cause: str) -> None:
    """The refresh time passes without a reload, and the icon offers to start the refresh again."""
    page.wait_for_timeout(REFRESH_WAIT)
    assert _alive(page), f"the page loaded itself again after {cause}"
    _expect()(page.locator(ACTIVE_META)).to_have_count(0)
    _expect()(page.locator(ICON).first).to_have_class(RESUME)


def _assert_reloads(page: Page) -> None:
    page.wait_for_function("() => window.pfbAlive !== true", timeout=30_000)


def test_an_untouched_page_still_refreshes(alerts_page: Page, webui: WebUI) -> None:
    """Given nothing was opened or changed, the page loads itself again, which also proves that the tests can see it."""
    _load(alerts_page, webui)
    alerts_page.evaluate(ARM, REFRESH)
    _assert_reloads(alerts_page)


def test_the_alert_settings_stop_the_refresh(alerts_page: Page, webui: WebUI) -> None:
    """Opening Alert Settings stops the refresh; started again with the icon, a typed value stops it once more."""
    page = alerts_page
    _load(page, webui)
    page.evaluate(ARM, REFRESH)
    _toggle(page, "alertsettings")
    _assert_stopped(page, "Alert Settings was opened")

    page.locator(ICON).first.click()
    _expect()(page.locator(ACTIVE_META)).to_have_count(1)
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


def _open_settings_while_statistics_load(page: Page, webui: WebUI) -> Route:
    """Open Alert Settings before the statistics arrive; their request, still held."""
    held: list[Route] = []
    page.route("**/*stats_data=1*", lambda route: held.append(route))
    with page.expect_request("**/*stats_data=1*"):
        _load(page, webui, "?view=dnsbl_stat")
    _toggle(page, "alertsettings")
    _expect()(page.locator(ICON).first).to_have_class(RESUME)
    assert len(held) == 1, f"expected one held statistics request, got {len(held)}"
    return held[0]


def test_statistics_that_arrive_do_not_cancel_a_click_on_a_tab(alerts_page: Page, webui: WebUI) -> None:
    """Given a tab that was clicked while the statistics loaded, when they arrive first, then the tab still opens."""
    page = alerts_page
    statistics = _open_settings_while_statistics_load(page, webui)
    target: list[Route] = []
    page.route(f"**{GENERAL}", lambda route: target.append(route))
    with page.expect_request(f"**{GENERAL}"):
        page.locator(f'a[href="{GENERAL}"]:visible').first.click(no_wait_after=True)
    # watch the request, not the page: Playwright cannot look into a page that is being left
    with page.expect_request_finished(lambda request: "stats_data=1" in request.url):
        statistics.continue_()
    page.wait_for_timeout(1_000)  # longer than the page takes to notice that the statistics are loaded
    target[0].continue_()
    page.wait_for_url(f"**{GENERAL}", wait_until="commit", timeout=30_000)


def test_a_refresh_started_again_while_statistics_load_still_runs(alerts_page: Page, webui: WebUI) -> None:
    """Given the icon started the refresh again before the statistics arrived, the page still loads itself again."""
    page = alerts_page
    statistics = _open_settings_while_statistics_load(page, webui)
    answer = statistics.fetch()  # first, so that a slow answer does not take up the refresh time
    page.evaluate(ARM, REFRESH)
    page.locator(ICON).first.click()
    page.locator(ICON).first.click()
    _expect()(page.locator(ICON).first).to_have_class(PAUSE)
    statistics.fulfill(response=answer)
    _expect()(page.locator("#Alert_Stats_Loading")).to_have_attribute("aria-busy", "false")
    _assert_reloads(page)


def _assert_dialog_stays_open(page: Page, webui: WebUI, icon_id: str) -> None:
    """Given the refresh is due soon, when the icon opens its dialog, then the dialog is still open afterwards."""
    _load(page, webui)
    page.on("dialog", lambda dialog: dialog.accept())
    page.evaluate(ARM, REFRESH)
    page.locator(f'[id^="{icon_id}"]').first.click()
    dialog = page.locator(".ui-dialog:visible")
    _expect()(dialog).to_have_count(1)
    title = dialog.locator(".ui-dialog-title").inner_text()
    page.wait_for_timeout(REFRESH_WAIT)
    assert _alive(page), f"the page loaded itself again under the open dialog {title!r}"
    _expect()(dialog.locator(".ui-dialog-title")).to_have_text(title)


def test_an_open_domain_whitelist_dialog_stays_open(
    alerts_page: Page,
    webui: WebUI,
    tld_row: tuple[str, str],  # noqa: F811 (fixture)
) -> None:
    """The Whitelist dialog of a blocked domain."""
    _assert_dialog_stays_open(alerts_page, webui, f"DNSBLWT|tld|{tld_row[0]}|")


@pytest.mark.usefixtures("ip_alerts")
@pytest.mark.parametrize("icon_id", [f"PFBIPSUP|add|{SUPPRESS_HOST}|", f"PFBIPWHITE|{WHITELIST_HOST}"])
def test_an_open_ip_dialog_stays_open(alerts_page: Page, webui: WebUI, icon_id: str) -> None:
    """The Suppress dialog and the Whitelist dialog of a blocked IP address."""
    _assert_dialog_stays_open(alerts_page, webui, icon_id)
