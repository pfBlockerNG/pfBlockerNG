"""Reports > Alerts: the Whitelist icon of an IDN row and of a TLD_CNAME row (issue #5689).

* Tier A (``ui_render``): a direct IDN block row logs the dual form as its evaluated domain; its "+" posts the queried
  name, and a wildcard entry of that name shows the row as whitelisted. The "+" tooltip of a TLD_CNAME row and of a
  TLD row names the zone and offers its wildcard and its TLD Exclusion, as their dialog does.
* Tier B (``ui_browser``): in a real browser the TLD_CNAME row's icon opens the dialog of a TLD row, "1. Wildcard
  Whitelist" and "2. Exclude". The flow is cancelled before it submits; what each choice posts is pinned
  hermetically by ``tests/js/alerts_whitelist_dialog.test.js``, and that both lift the block by
  ``tests/test_issue5689_tld_cname_whitelist_choices.py``. ``dnsbl_whitelist_type()`` is pinned by
  ``tests/php/AlertsIdnAndTldCnameWhitelistTest.php``.
"""

from __future__ import annotations

import base64
import html
from typing import TYPE_CHECKING, Iterator

import pytest

from .. import helpers
from .conftest import mask_page_identity
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_alerts import ALERTS_PAGE, CFG_WHITELIST
from .test_alerts_render_verify import DNSBL_LOG, _append, _backup_seeded_files, _dnsbl_line, _restore_seeded_files
from .webui import looks_like_login_page, row_containing

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Page

    from .webui import WebUI

CFG_DNSBL_ENABLE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"
DUAL = "xn--bnk-1ce [bաnk] Armenian Latin"
JS_TIMEOUT_MS = 10_000
WIDER_ZONE_NOTE = "The Exclusion does not lift a block by a wider zone."


class _Rows:
    def __init__(self) -> None:
        self.idn = f"xn--bnk-1ce.{helpers.unique_domain('uiidn')}"
        self.idn_listed = f"xn--bnk-1ce.{helpers.unique_domain('uiidnw')}"
        self.queried = helpers.unique_domain("uitcq")
        self.zone = helpers.unique_domain("uitcz")
        self.tld_zone = helpers.unique_domain("uitldz")
        self.tld_queried = f"ads.{self.tld_zone}"
        self.tld_listed = f"listed.{self.tld_zone}"


@pytest.fixture
def rows(smoke_vm: helpers.SmokeVM) -> Iterator[_Rows]:
    """Seed two direct IDN block rows (the second's name wildcard whitelisted), a TLD_CNAME row, and two TLD rows (the
    first's queried name exactly whitelisted)."""
    vm = smoke_vm
    seeded = _Rows()
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    dnsbl_before = helpers.config_get(vm, CFG_DNSBL_ENABLE)
    backups = _backup_seeded_files(vm, (DNSBL_LOG,))
    try:
        helpers.ensure_dnsbl_vip(vm)
        helpers.set_dnsbl_enabled(vm, True)
        helpers.config_set(
            vm, CFG_WHITELIST, base64.b64encode(f".{seeded.idn_listed}\r\n{seeded.tld_listed}".encode()).decode()
        )
        idn = {"group": "UiIdnGroup", "feed": "UiIdnFeed", "block_mode": "Python", "final_domain": DUAL}
        lines = [
            _dnsbl_line(domain=seeded.idn, **idn),
            _dnsbl_line(domain=seeded.idn_listed, **idn),
            _dnsbl_line(
                domain=seeded.queried,
                group="UiTcGroup",
                feed="UiTcFeed",
                block_mode="TLD_CNAME",
                final_domain=seeded.zone,
            ),
            _dnsbl_line(
                domain=seeded.tld_listed,
                group="UiTldGroup",
                feed="UiTldFeed",
                block_mode="TLD",
                final_domain=seeded.tld_zone,
            ),
            _dnsbl_line(
                domain=seeded.tld_queried,
                group="UiTldGroup",
                feed="UiTldFeed",
                block_mode="TLD",
                final_domain=seeded.tld_zone,
            ),
        ]
        _append(vm, DNSBL_LOG, "".join(lines))
        yield seeded
    finally:
        try:
            errors = _restore_seeded_files(vm, backups)
        finally:
            try:
                helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
            finally:
                helpers.config_set(vm, CFG_DNSBL_ENABLE, dnsbl_before)
        assert not errors, f"seeded log restore failed: {errors!r}"


@pytest.mark.ui_render
def test_idn_and_tld_cname_rows_offer_what_lifts_their_block(
    webui: WebUI, smoke_vm: helpers.SmokeVM, rows: _Rows
) -> None:
    """Given two direct IDN block rows, the second's name wildcard whitelisted, a TLD_CNAME row and a TLD row,

    When  the Alerts report renders,
    Then  the first IDN row's "+" posts its queried name, the second shows the trash can of the wildcard entry,
          and the TLD_CNAME and TLD rows' tooltips name the zone and offer its wildcard and its TLD Exclusion.
    """
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()
    page = f"{ALERTS_PAGE}?view=alert"
    resp = webui.get(page)
    assert not looks_like_login_page(resp.text), "alerts GET returned the login form (session lost)"
    result = evaluate_render(page, resp.status_code, resp.text, ("Alert Settings",))
    assert result.ok, f"Tier-A render oracle failed for the Alerts report: {result.detail}"

    idn = html.unescape(row_containing(resp.text, rows.idn))
    assert f'id="DNSBLWT|add|{rows.idn}|UiIdnFeed"' in idn, f"the '+' does not post {rows.idn!r}: {idn!r}"
    assert "DNSBLWT|add|xn--bnk-1ce [" not in idn, f"the '+' posts the dual-form text: {idn!r}"

    listed = row_containing(resp.text, rows.idn_listed)
    assert f'id="DNSBLWT|delete_domainwildcard|{rows.idn_listed}"' in listed, (
        f"the wildcard entry of {rows.idn_listed!r} is not shown: {listed!r}"
    )

    tld_cname = html.unescape(row_containing(resp.text, rows.queried))
    assert f'id="DNSBLWT|add|{rows.zone}|UiTcFeed|TLD_CNAME"' in tld_cname, f"no '+' for the zone: {tld_cname!r}"
    assert f"2) Add [ {rows.zone} ] to the TLD Exclusion customlist" in tld_cname, tld_cname
    assert f"Either one lifts this zone's block of every name below [ {rows.zone} ]. {WIDER_ZONE_NOTE}" in tld_cname, (
        tld_cname
    )
    assert "Whitelist only" not in tld_cname, f"the tooltip offers an exact entry of the zone: {tld_cname!r}"

    tld = html.unescape(row_containing(resp.text, rows.tld_queried))
    assert f'id="DNSBLWT|add|{rows.tld_zone}|UiTldFeed|TLD"' in tld, f"no '+' for the zone: {tld!r}"
    assert f"1) Wildcard whitelist [ .{rows.tld_zone} ]" in tld, tld
    assert f"2) Add [ {rows.tld_zone} ] to the TLD Exclusion customlist" in tld, tld
    assert f"Whitelist [ {rows.tld_queried} ]" not in tld, f"the TLD row's tooltip names the queried name: {tld!r}"

    tld_listed = html.unescape(row_containing(resp.text, rows.tld_listed))
    assert f'id="DNSBLWT|delete_domain|{rows.tld_listed}"' in tld_listed, f"no trash can: {tld_listed!r}"
    assert "still being Wildcard blocked" not in tld_listed, f"an exact entry is called still blocked: {tld_listed!r}"
    guard.assert_no_growth()


@pytest.mark.ui_browser
def test_tld_cname_dialog_offers_the_wildcard_and_the_exclusion(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, rows: _Rows
) -> None:
    """Given a TLD_CNAME row,

    When  its "+" is clicked and the confirm accepted,
    Then  the dialog offers "1. Wildcard Whitelist" and "2. Exclude", and says both cover every name below the zone.
    """
    sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
    expect = sync_api.expect
    page = browser_page
    page.goto(webui.url(f"{ALERTS_PAGE}?view=alert"), wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
    page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)
    assert page.locator("#usernamefld").count() == 0, "Alerts GET showed the login form -- cookie not authenticated"
    page.on("dialog", lambda dialog: dialog.accept())

    icon = page.locator(f'[id="DNSBLWT|add|{rows.zone}|UiTcFeed|TLD_CNAME"]')
    open_dialog = page.locator(".ui-dialog:visible")
    expect(icon).to_be_visible(timeout=JS_TIMEOUT_MS)
    expect(open_dialog).to_have_count(0)  # before-state: no dialog is open yet

    icon.click()

    expect(open_dialog.locator(".ui-dialog-title")).to_have_text("Domain Whitelisting:", timeout=JS_TIMEOUT_MS)
    expect(open_dialog.locator(".ui-dialog-buttonpane button")).to_have_text(
        ["1. Wildcard Whitelist", "2. Exclude", "Cancel"]
    )
    expect(open_dialog.locator(".ui-dialog-content")).to_contain_text(
        f"Either one lifts this zone's block of every name below [ {rows.zone} ]. {WIDER_ZONE_NOTE}"
    )
    open_dialog.locator(".ui-dialog-buttonpane button", has_text="Cancel").click()
    expect(open_dialog).to_have_count(0, timeout=JS_TIMEOUT_MS)
    mask_page_identity(page)
    page.screenshot(path=str(screenshot_dir / "alerts_tld_cname_whitelist_dialog.png"), full_page=True)
