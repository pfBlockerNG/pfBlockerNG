"""Reports > Alerts: the icons of a row that the TLD Blacklist blocked act on the queried name (issue #5919).

A TLD Blacklist row (Group ``DNSBL_TLD``) logs the blacklisted TLD as its evaluated domain. A Whitelist entry or a
temporary Unlock of the queried name lifts that block.

* Tier A (``ui_render``): the row's "+", padlock and Threat Lookup carry the queried name, not the TLD, and the "+"
  does not offer the zone's choices.
* Tier B (``ui_browser``): in a real browser the "+" opens the dialog of a name ("1. Wildcard Whitelist",
  "2. Whitelist"), and the padlock posts the queried name, which lands in the temporary unlock store (locked again
  after). ``dnsbl_log_details()`` and ``dnsbl_whitelist_type()`` are pinned by
  ``tests/php/AlertsTldBlacklistRowTest.php``.
"""

from __future__ import annotations

import html
from typing import TYPE_CHECKING, Iterator
from urllib.parse import parse_qs, quote

import pytest

from .. import helpers
from .conftest import mask_page_identity
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_alerts import ALERTS_PAGE, DNSBL_UNLOCK_STORE, _post_action
from .test_alerts_render_verify import DNSBL_LOG, _append, _backup_seeded_files, _dnsbl_line, _restore_seeded_files
from .webui import looks_like_login_page, row_containing

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Page

    from .webui import WebUI

CFG_DNSBL_ENABLE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"
JS_TIMEOUT_MS = 10_000


def _operands(row: str, prefix: str) -> list[str]:
    """The decoded operands of the first icon id in ``row`` that starts with ``prefix|``."""
    start = row.find(f'id="{prefix}|')
    assert start != -1, f"no {prefix} icon in the row: {row!r}"
    value = row[start + len('id="') : row.index('"', start + len('id="'))]
    return [_unquote(part) for part in html.unescape(value).split("|")]


def _unquote(part: str) -> str:
    """Undo the page's percent-encoding of ``%`` and ``|`` in one id operand."""
    return part.replace("%7C", "|").replace("%25", "%")


def _unlock_store_lines(vm: helpers.SmokeVM) -> list[str]:
    """The temporary DNSBL unlock store's lines (empty when there is none)."""
    read = vm.ssh("sh", "-c", f"test -f {DNSBL_UNLOCK_STORE} && cat {DNSBL_UNLOCK_STORE} || true", timeout=15)
    assert read.returncode == 0, f"failed to read {DNSBL_UNLOCK_STORE}: stderr={read.stderr!r}"
    return read.stdout.splitlines()


@pytest.fixture
def queried(smoke_vm: helpers.SmokeVM) -> Iterator[str]:
    """Seed one row that the TLD Blacklist blocked; its evaluated domain is the queried name's TLD."""
    vm = smoke_vm
    name = f"www.{helpers.unique_domain('uitldbl')}"
    dnsbl_before = helpers.config_get(vm, CFG_DNSBL_ENABLE)
    backups = _backup_seeded_files(vm, (DNSBL_LOG,))
    try:
        helpers.ensure_dnsbl_vip(vm)
        helpers.set_dnsbl_enabled(vm, True)
        line = _dnsbl_line(
            domain=name, group="DNSBL_TLD", feed="DNSBL_TLD", block_mode="TLD", final_domain=name.rsplit(".", 1)[1]
        )
        _append(vm, DNSBL_LOG, line)
        yield name
    finally:
        try:
            errors = _restore_seeded_files(vm, backups)
        finally:
            helpers.config_set(vm, CFG_DNSBL_ENABLE, dnsbl_before)
        assert not errors, f"seeded log restore failed: {errors!r}"


@pytest.mark.ui_render
def test_tld_blacklist_row_icons_carry_the_queried_name(webui: WebUI, smoke_vm: helpers.SmokeVM, queried: str) -> None:
    """Given a row that the TLD Blacklist blocked,

    When  the Alerts report renders,
    Then  its "+", padlock and Threat Lookup carry the queried name, and the "+" offers no zone choice.
    """
    tld = queried.rsplit(".", 1)[1]
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()
    page = f"{ALERTS_PAGE}?view=alert"
    resp = webui.get(page)
    assert not looks_like_login_page(resp.text), "alerts GET returned the login form (session lost)"
    result = evaluate_render(page, resp.status_code, resp.text, ("Alert Settings",))
    assert result.ok, f"Tier-A render oracle failed for the Alerts report: {result.detail}"

    row = row_containing(resp.text, queried)
    add = _operands(row, "DNSBLWT")
    assert add[1] == "add" and add[2] == queried, f"the '+' does not offer {queried!r}: {add!r}"
    assert (add[4] if len(add) > 4 else "") not in ("TLD", "TLD_CNAME"), f"the '+' opens the zone dialog: {add!r}"
    text = html.unescape(row)
    assert f"[ {tld} ]" not in text.replace(f"Evaluated Domain:  [ {tld} ]", ""), (
        f"an icon offers the TLD {tld!r}: {text!r}"
    )
    assert "TLD Exclusion" not in text, f"the '+' offers the TLD Exclusion: {text!r}"
    for phrase in (
        "blocked by a 'TLD Blacklist' entry",
        f"1) Wildcard whitelist [ .{queried} ]",
        f"2) Whitelist only [ {queried} ]",
    ):
        assert phrase in text, f"the '+' tooltip lacks {phrase!r}: {text!r}"

    unlock = _operands(row, "DNSBL_ULCK")
    assert unlock[1] == queried and "TLD" not in unlock[2], (
        f"the padlock does not unlock {queried!r} as a name: {unlock!r}"
    )
    assert f'pfblockerng_threats.php?domain={quote(queried)}"' in row, f"the Threat Lookup does not open {queried!r}"
    guard.assert_no_growth()


@pytest.mark.ui_browser
def test_tld_blacklist_row_whitelist_dialog_and_unlock(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path, queried: str
) -> None:
    """Given a row that the TLD Blacklist blocked,

    When  its "+" is clicked, and then its padlock,
    Then  the dialog offers the queried name's wildcard or the name only, and the padlock unlocks the queried name.
    """
    sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
    expect = sync_api.expect
    vm = smoke_vm
    page = browser_page
    page.goto(webui.url(f"{ALERTS_PAGE}?view=alert"), wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
    page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)
    assert page.locator("#usernamefld").count() == 0, "Alerts GET showed the login form -- cookie not authenticated"
    page.on("dialog", lambda dialog: dialog.accept())

    row = page.locator("tr", has_text=queried).first
    open_dialog = page.locator(".ui-dialog:visible")
    expect(open_dialog).to_have_count(0)  # before-state: no dialog is open yet
    row.locator('[id^="DNSBLWT|"]').click()
    expect(open_dialog.locator(".ui-dialog-title")).to_have_text("Domain Whitelisting:", timeout=JS_TIMEOUT_MS)
    expect(open_dialog.locator(".ui-dialog-buttonpane button")).to_have_text(
        ["1. Wildcard Whitelist", "2. Whitelist", "Cancel"]
    )
    expect(open_dialog.locator(".ui-dialog-content")).to_contain_text(f"[ .{queried} ] or only Whitelist [ {queried} ]")
    open_dialog.locator(".ui-dialog-buttonpane button", has_text="Cancel").click()
    expect(open_dialog).to_have_count(0, timeout=JS_TIMEOUT_MS)

    before = _unlock_store_lines(vm)
    assert not any(line.split(",")[0] == queried for line in before), f"{queried!r} is unlocked before the click"
    try:
        with page.expect_request(
            lambda r: r.method == "POST" and ALERTS_PAGE in r.url, timeout=JS_TIMEOUT_MS
        ) as posted:
            row.locator('[id^="DNSBL_ULCK|"]').click()
        form = parse_qs(posted.value.post_data or "")
        assert form.get("dnsbl_remove") == ["unlock"], f"the padlock must post an unlock: {form!r}"
        assert form.get("domain") == [queried], f"the padlock must post {queried!r}: {form!r}"
        page.wait_for_load_state("domcontentloaded", timeout=JS_TIMEOUT_MS * 30)
        after = _unlock_store_lines(vm)
        assert any(line.split(",")[0] == queried for line in after), (
            f"the unlock of {queried!r} did not land: {after!r}"
        )
        mask_page_identity(page)
        page.screenshot(path=str(screenshot_dir / "alerts_tld_blacklist_row_unlock.png"), full_page=True)
    finally:
        _post_action(webui, {"dnsbl_remove": "lock", "domain": queried, "dnsbl_type": "TLD"})
        restored = _unlock_store_lines(vm)
        assert restored == before, f"locking {queried!r} again did not restore the store: {before!r} -> {restored!r}"
