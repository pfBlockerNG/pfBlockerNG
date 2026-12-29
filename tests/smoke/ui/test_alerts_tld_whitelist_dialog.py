"""Reports > Alerts: the "+" of a domain that a list blocked together with a name above it (issues #3647 and #6162).

A Custom Source of TLDs, one of domains with an entry that starts with a dot, and the TLD Blacklist of an earlier
version in an old log block the evaluated name with all below it. The "+" offers the name that was asked for as an
entry of a Custom Source on Permit, never the TLD Exclusion List, which only Wildcard Blocking reads.

* Tier A (``ui_render``): the rendered icon carries the name that was asked for and a plain-text prompt.
* Tier B (``ui_browser``): in a real browser on a fresh page, the icon opens the confirm, a labelled whitelist dialog
  and, when several Custom Sources fit, the question which one gets the domain; the chosen one has it after that.

Each seeds one row into ``dnsbl.log`` and truncates it back afterwards.
"""

from __future__ import annotations

import html
import re
import subprocess
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .conftest import mask_page_identity
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_alerts import GROUPS_OF, PENDING_MARKER, _del_source_group, _post_action, _seed_source_group, _source_entries
from .webui import looks_like_login_page, row_containing

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Page

    from ..helpers import SmokeVM
    from .webui import WebUI

ALERTS_PAGE = "/pfblockerng/pfblockerng_alerts.php"
DNSBL_LOG = "/var/log/pfblockerng/core/dnsbl.log"
CFG_DNSBL_ENABLE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"

# Fixed, clearly synthetic timestamp (never the wall clock) so the row cannot collide with a real entry.
FIXED_TS = "2030-03-01 09:00:05"
JS_TIMEOUT_MS = 10_000

# dnsbl.log CSV shape: l_type,ts,domain,src_ip,agent,block_mode,group,evaluated,feed,dup,qtype
_ROW = "DNSBL-python,{ts},{domain},127.0.0.1,Python,{mode},{group},{root},{feed},+,A\n"
# The list that blocked the row: mode, group and feed as the log has them, and what that source holds; "" for none.
_LISTS = {
    "former": ("DNSBL_TLD", "DNSBL_TLD", "DNSBL_TLD", ""),
    "tlds": ("TLD", "DNSBL_Uitlds", "Uitlds_typed", "{root}"),
    "dot": ("TLD", "DNSBL_Uitlds", "Uitlds_typed", ".{root}"),
}


@pytest.fixture
def tld_row(smoke_vm: SmokeVM, request: pytest.FixtureRequest) -> tuple[str, str]:
    """Seed a row that the list of the parameter blocked; restore all even if setup or another cleanup fails.

    It yields the name that was asked for and the feed of the row.
    """
    vm = smoke_vm
    kind = getattr(request, "param", "tlds")
    mode, group, feed, entry = _LISTS[kind]
    root = helpers.unique_domain("ui3647tld")
    domain = f"www.{root}"

    prior_dnsbl = helpers.config_get(vm, CFG_DNSBL_ENABLE)
    exists = vm.ssh("test", "-f", DNSBL_LOG, timeout=15)
    assert exists.returncode in (0, 1), f"failed to check {DNSBL_LOG}: stderr={exists.stderr!r}"
    original_size = None
    if exists.returncode == 0:
        size_before = vm.ssh("stat", "-f", "%z", DNSBL_LOG, timeout=15)
        assert size_before.returncode == 0, f"failed to stat {DNSBL_LOG}: stderr={size_before.stderr!r}"
        original_size = size_before.stdout.strip()
        assert original_size.isdecimal(), f"invalid {DNSBL_LOG} size: {original_size!r}"

    def restore_dnsbl() -> None:
        helpers.config_set(vm, CFG_DNSBL_ENABLE, prior_dnsbl)
        assert helpers.config_get(vm, CFG_DNSBL_ENABLE) == prior_dnsbl, (
            f"pfb_dnsbl toggle restore did not take (wanted {prior_dnsbl!r}) -- leaked to sibling tests"
        )

    def restore_log() -> None:
        if original_size is None:
            restore = vm.ssh("rm", "-f", DNSBL_LOG, timeout=15)
            assert restore.returncode == 0, f"failed to remove fixture-created {DNSBL_LOG}: {restore.stderr!r}"
            absent = vm.ssh("test", "-e", DNSBL_LOG, timeout=15)
            assert absent.returncode == 1, f"fixture-created {DNSBL_LOG} remains: {absent.stderr!r}"
        else:
            restore = vm.ssh("truncate", "-s", original_size, DNSBL_LOG, timeout=15)
            assert restore.returncode == 0, f"failed to restore {DNSBL_LOG} size: stderr={restore.stderr!r}"
            size_after = vm.ssh("stat", "-f", "%z", DNSBL_LOG, timeout=15)
            assert size_after.returncode == 0 and size_after.stdout.strip() == original_size, (
                f"{DNSBL_LOG} restore did not take (before={original_size!r}, after={size_after.stdout.strip()!r})"
            )

    # Independent finalizers run even after setup fails or another finalizer raises; pytest reports
    # cleanup errors separately, preserving the original setup/test failure.
    request.addfinalizer(restore_dnsbl)
    request.addfinalizer(restore_log)
    helpers.set_dnsbl_enabled(vm, True)
    helpers.ensure_core_log(vm, DNSBL_LOG)
    if entry:
        rowid = _seed_source_group(vm, "dnsbl", "Uitlds", "unbound", [entry.format(root=root)])
        request.addfinalizer(lambda: _del_source_group(vm, "dnsbl", rowid))
        if kind == "tlds":
            path = helpers._php_str(helpers.CFG_DNSBL_FEEDS)
            typed = helpers.php_eval(
                vm,
                f"$feeds = config_get_path({path});\n"
                f"$at = array_search('{feed}', array_column($feeds, 'name'), TRUE);\n"
                f"$feeds[$at]['content'] = 'tlds'; config_set_path({path}, $feeds);\n"
                "write_config('pfBlockerNG smoke: a Custom Source of TLDs');\necho 'OK';",
            )
            assert typed.returncode == 0 and "OK" in typed.stdout, f"{feed} was not stored: {typed!r}"

    append = subprocess.run(
        vm.ssh_argv("tee", "-a", DNSBL_LOG),
        input=_ROW.format(ts=FIXED_TS, domain=domain, root=root, mode=mode, group=group, feed=feed),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert append.returncode == 0, f"failed to append the fixture row to {DNSBL_LOG}: stderr={append.stderr!r}"

    return domain, feed


@pytest.mark.ui_render
@pytest.mark.parametrize("tld_row", list(_LISTS), indirect=True)
def test_the_plus_offers_the_name_that_was_asked_for(webui: WebUI, smoke_vm: SmokeVM, tld_row: tuple[str, str]) -> None:
    """The icon adds the name that was asked for, with a plain-text prompt that does not speak of Wildcard Blocking."""
    domain, feed = tld_row
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()

    resp = webui.get(ALERTS_PAGE)
    assert not looks_like_login_page(resp.text), "alerts GET returned the login form (session lost)"
    result = evaluate_render(ALERTS_PAGE, resp.status_code, resp.text, ("Alert Settings",))
    assert result.ok, f"Tier-A render oracle failed for the Alerts page: {result.detail}"

    row = row_containing(resp.text, domain)
    icon_id = f"DNSBLWT|add|{domain}|{feed}"
    found = re.search(r'id="' + re.escape(icon_id) + r'" title="([^"]*)"', row)
    assert found, f"the icon {icon_id!r} is missing from the row: {row!r}"
    title = html.unescape(found.group(1))
    assert "blocked by a list that blocks the Evaluated Domain with all its subdomains" in title, title
    assert "<" not in title and "Wildcard Blocking" not in title, f"the confirm() prompt: {title!r}"

    guard.assert_no_growth()


@pytest.mark.ui_browser
def test_the_plus_asks_which_custom_source_gets_the_domain(
    browser_page: Page,
    webui: WebUI,
    smoke_vm: SmokeVM,
    screenshot_dir: Path,
    tld_row: tuple[str, str],
) -> None:
    """The dialogs of the "+" on a fresh page, with two Custom Sources on Permit.

    Given the user's own list and another group with a Custom Source on Permit,
    When  the icon of a row that a TLD blocked is clicked, and "2. Whitelist" and the other group's source are chosen,
    Then  each dialog has its labels, no choice names the TLD Exclusion List, and only the chosen source has the domain.
    """
    sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
    expect = sync_api.expect
    vm, page = smoke_vm, browser_page
    domain, feed = tld_row
    before = helpers.whitelist_lines(vm)
    rowid = _seed_source_group(vm, "dnsbl", "Uiallow", "unbound", ["kept.example"])
    try:
        helpers.config_set(vm, f"{GROUPS_OF['dnsbl']}/{rowid}/item/0/action", "Permit")
        helpers.set_whitelist(vm, ["mine.example"])

        page.goto(webui.url(ALERTS_PAGE), wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
        page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)
        assert page.locator("#usernamefld").count() == 0, "Alerts GET showed the login form -- cookie not authenticated"
        confirms: list[str] = []

        def _accept(dialog: object) -> None:
            confirms.append(dialog.message)  # type: ignore[attr-defined]
            dialog.accept()  # type: ignore[attr-defined]

        page.on("dialog", _accept)
        icon = page.locator(f'[id="DNSBLWT|add|{domain}|{feed}"]')
        open_dialog = page.locator(".ui-dialog:visible")
        buttons = open_dialog.locator(".ui-dialog-buttonpane button")
        expect(icon).to_be_visible(timeout=JS_TIMEOUT_MS)
        expect(open_dialog).to_have_count(0)  # before-state: no dialog is open yet

        icon.click()

        expect(open_dialog.locator(".ui-dialog-title")).to_have_text("Domain Whitelisting:", timeout=JS_TIMEOUT_MS)
        assert len(confirms) == 1, f"expected exactly one confirm, saw {confirms!r}"
        expect(buttons).to_have_text(["1. Wildcard Whitelist", "2. Whitelist", "Cancel"])
        mask_page_identity(page)
        page.screenshot(path=str(screenshot_dir / "alerts_domain_whitelist_dialog.png"), full_page=True)

        buttons.filter(has_text="2. Whitelist").click()

        chosen = "DNSBL_Uiallow:Uiallow_typed"
        own = f"DNSBL_{helpers.WHITELIST_NAME}"
        expect(buttons.filter(has_text=chosen)).to_have_count(1, timeout=JS_TIMEOUT_MS)
        expect(buttons.filter(has_text=f"{own}:{helpers.WHITELIST_NAME}")).to_have_count(1)
        expect(buttons.filter(has_text="(new Custom Source)")).to_have_count(2)
        mask_page_identity(page)
        page.screenshot(path=str(screenshot_dir / "alerts_domain_source_dialog.png"), full_page=True)

        buttons.filter(has_text=chosen).click()
        with page.expect_navigation(timeout=JS_TIMEOUT_MS * 6):
            buttons.filter(has_text="No").click()

        assert _source_entries(vm, "dnsbl", "Uiallow_typed") == {"kept.example", domain, domain.removeprefix("www.")}
        assert helpers.whitelist_lines(vm) == ["mine.example"], "the user's own list must not change"
        mask_page_identity(page)
        page.screenshot(path=str(screenshot_dir / "alerts_domain_whitelisted.png"), full_page=True)
    finally:
        _del_source_group(vm, "dnsbl", rowid)
        helpers.set_whitelist(vm, before)
        vm.ssh("/bin/rm", "-f", PENDING_MARKER, timeout=15)


@pytest.mark.ui_e2e
def test_the_newest_action_on_a_domain_wins(webui: WebUI, smoke_vm: SmokeVM) -> None:
    """A block from a DNS Reply row makes ``User_DNSBL_Blacklist``; the "+" then moves the domain to the whitelist."""
    vm = smoke_vm
    domain = helpers.unique_domain("uiblock")
    try:
        _post_action(webui, {"dnsbl_add": "true", "domain": domain, "dnsbl_customlist": "", "dnsbl_wildcard": "false"})
        assert _source_entries(vm, "dnsbl", "User_DNSBL_Blacklist") == {domain}

        add = {"addwhitelistdom": "true", "domain": domain, "table": "DNSBL", "dnsbl_wildcard": "false"}
        _post_action(webui, {**add, "dnsbl_exclude": "false"})
        assert domain in helpers.whitelist_entries(vm)
        assert _source_entries(vm, "dnsbl", "User_DNSBL_Blacklist") == set()

        _post_action(webui, {"dnsbl_add": "true", "domain": domain, "dnsbl_customlist": "", "dnsbl_wildcard": "false"})
        assert domain not in helpers.whitelist_entries(vm)
        assert _source_entries(vm, "dnsbl", "User_DNSBL_Blacklist") == {domain}
    finally:
        vm.ssh("/bin/rm", "-f", PENDING_MARKER, timeout=15)  # the config is restored after a test of this tier
