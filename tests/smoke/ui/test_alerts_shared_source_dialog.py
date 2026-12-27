"""Reports > Alerts: the "+" offers each Custom Source of a group and a new one (issue #6119).

An entry added to a Custom Source changes every group that uses it, so the button that picks such a source names the
other groups. A new Custom Source is a choice for every group, and it leaves the sources that are there as they are.
"""

from __future__ import annotations

import subprocess
import time
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .conftest import mask_page_identity
from .test_alerts import (
    ALERTS_PAGE,
    PENDING_MARKER,
    _del_source_group,
    _free_list_rowid,
    _seed_source_group,
    _source_entries,
)

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Page

    from .webui import WebUI

JS_TIMEOUT_MS = 10_000
HOST = "203.0.113.188"
GEO_FEED = "/usr/local/share/pfb_core/geoip/cc/6119GeoFeed.txt"  # the page checks a GeoIP alert against this folder


@pytest.mark.ui_browser
def test_the_plus_offers_the_sources_and_a_new_one(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """The "+" of an alert, with two Permit groups that share a Custom Source and a third with its own.

    Then the shared source names the other group, and choosing a new source for the first group stores the address
    there: the shared source and the second group do not change.
    """
    sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
    expect = sync_api.expect
    vm, page = smoke_vm, browser_page
    log = helpers.IP_BLOCK_LOG
    groups = helpers.CFG_IP_V4_GROUPS
    helpers.ensure_core_log(vm, log)
    size = vm.ssh("stat", "-f", "%z", log, timeout=15).stdout.strip()
    assert size.isdigit(), f"cannot read the size of {log}: {size!r}"
    first = _seed_source_group(vm, "v4", "ShareA", "Permit_Inbound", ["203.0.113.1"])
    own = second = None
    try:
        second = _free_list_rowid(vm, groups)
        added = helpers.php_eval(
            vm,
            f"$g = config_get_path('{groups}/{first}'); $g['aliasname'] = 'ShareB';\n"
            f"config_set_path('{groups}/{second}', $g);\n"
            "write_config('pfBlockerNG smoke: a second group with the same Custom Source');\necho 'OK';",
        )
        assert added.returncode == 0 and "OK" in added.stdout, f"the second group was not stored: {added}"
        own = _seed_source_group(vm, "v4", "ShareNone", "Permit_Inbound", ["203.0.113.2"])
        seeded = vm.ssh(
            f"mkdir -p /usr/local/share/pfb_core/geoip/cc && printf '203.0.113.0/23\\n' > {GEO_FEED}", timeout=15
        )
        assert seeded.returncode == 0, f"cannot seed {GEO_FEED}: {seeded.stderr!r}"
        helpers.reread_lists(vm)
        row = (
            f"{time.strftime('%b %d %H:%M:%S')},100,em0,WAN,block,4,6,TCP,{HOST},10.0.0.11,12345,443,in,US,"
            "pfB_Europe_v4,203.0.113.0/23,6119GeoFeed,Unknown,Unknown,Unknown,,,+\n"
        )
        appended = subprocess.run(
            vm.ssh_argv("tee", "-a", log), input=row, capture_output=True, text=True, timeout=15, check=False
        )
        assert appended.returncode == 0, f"cannot add the alert to {log}: {appended.stderr!r}"

        page.goto(webui.url(ALERTS_PAGE), wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
        page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)
        page.on("dialog", lambda dialog: dialog.accept())
        icon = page.locator(f'[id^="PFBIPWHITE|{HOST}|"]').first
        expect(icon).to_be_visible(timeout=JS_TIMEOUT_MS)

        icon.click()

        buttons = page.locator(".ui-dialog:visible .ui-dialog-buttonpane button")
        expect(buttons).to_have_text(
            [
                "0) pfB_ShareA_v4:ShareA_typed (also changes ShareB)",
                "1) pfB_ShareA_v4 (new Custom Source)",
                "2) pfB_ShareB_v4:ShareA_typed (also changes ShareA)",
                "3) pfB_ShareB_v4 (new Custom Source)",
                "4) pfB_ShareNone_v4:ShareNone_typed",
                "5) pfB_ShareNone_v4 (new Custom Source)",
                "Cancel",
            ],
            timeout=JS_TIMEOUT_MS,
        )
        mask_page_identity(page)
        page.screenshot(path=str(screenshot_dir / "alerts_shared_source_dialog.png"), full_page=True)
        assert _source_entries(vm, "v4", "ShareA_typed") == {"203.0.113.1"}, "before-state"

        buttons.filter(has_text="1) pfB_ShareA_v4 (new Custom Source)").click()
        with page.expect_navigation(timeout=JS_TIMEOUT_MS * 3):
            page.locator(".ui-dialog:visible .ui-dialog-buttonpane button", has_text="No").click()

        assert _source_entries(vm, "v4", "ShareA_custom") == {HOST}
        assert _source_entries(vm, "v4", "ShareA_typed") == {"203.0.113.1"}
        new = helpers.stored_feed(vm, "v4", "ShareA_custom")["id"]
        items = [
            helpers._php_read_scalar(vm, "", f"json_encode(config_get_path('{groups}/{n}/item'))")
            for n in (first, second)
        ]
        assert [new in item for item in items] == [True, False], f"only the chosen group has the new source: {items}"
    finally:
        vm.ssh("/usr/bin/truncate", "-s", size, log, timeout=15)
        vm.ssh("/bin/rm", "-f", GEO_FEED, PENDING_MARKER, timeout=15)
        for rowid in (own, second, first):
            if rowid is not None:
                _del_source_group(vm, "v4", rowid)
