"""Tier-B browser tests (issue #4365): the Edit List Scripts page and Starlark in Edit Hooks.

The Edit List Scripts page is new, and its create -> load -> save -> delete flow spans several requests, so testing.md
mandate 4 places it in this tier. Each test creates its own probe script through the page and removes it afterwards,
so the box's list-script and hook folders end each test as they started.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest

from .test_browser_lint import HOOKS_PAGE, JS_TIMEOUT_MS, _open

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
expect = sync_api.expect

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Page

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

LIST_SCRIPTS_PAGE = "/pfblockerng/pfblockerng_edit_list_scripts.php"
PROBE_CORE = "pfb_uitest_list"
PROBE_SCRIPT = f"ip_post_{PROBE_CORE}.star"
PROBE_HOOK = f"hook_post_{PROBE_CORE}.star"


def _settle(page: Page) -> None:
    page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)


def _delete_row_if_present(page: Page, webui: WebUI, path: str, row_selector: str) -> None:
    """Best-effort cleanup, so a failed assertion cannot leave the box dirty."""
    _open(page, webui, path)
    row = page.locator(row_selector)
    if row.count():
        page.once("dialog", lambda dialog: dialog.accept())
        row.locator(".fa-trash-can").click()
        _settle(page)


@pytest.fixture
def probe_list_script(browser_page: Page, webui: WebUI) -> Iterator[str]:
    """Create the probe IP post-script with the page's default language, and remove it afterwards."""
    page = browser_page
    _open(page, webui, LIST_SCRIPTS_PAGE)
    page.select_option("#pfb_els_new_group", "ip_post")
    page.fill("#pfb_els_new_core", PROBE_CORE)
    page.click("[name='pfb_els_create']")
    _settle(page)
    try:
        yield PROBE_SCRIPT
    finally:
        _delete_row_if_present(page, webui, LIST_SCRIPTS_PAGE, f"tr[data-pfb-list-script='{PROBE_SCRIPT}']")


def test_a_starlark_list_script_is_created_edited_and_deleted(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, probe_list_script: str
) -> None:
    """Create (Starlark by default) -> listed under IP Post and loaded with its template -> saved -> deleted.

    The before-state of the delete (the row IS listed) is asserted first, so the final absence proves the delete.
    """
    page = browser_page
    # The create redirected onto the new script, loaded with the transform() template in the editor.
    assert page.locator("#pfb_els_cur_script").input_value() == probe_list_script
    expect(page.locator("#pfb_hook_editor_content")).to_have_value(
        re.compile(r"def transform\(text, family\):"), timeout=JS_TIMEOUT_MS
    )
    row = page.locator(f"table[data-pfb-list-script-table='ip_post'] tr[data-pfb-list-script='{probe_list_script}']")
    expect(row).to_be_visible(timeout=JS_TIMEOUT_MS)
    expect(row.locator("td").nth(1)).to_have_text("Starlark")
    page.screenshot(path=str(screenshot_dir / "edit_list_scripts_loaded.png"), full_page=True)

    marker = "# pfb-uitest-list-marker"
    content = page.locator(".cm-content")
    expect(content).to_be_visible(timeout=JS_TIMEOUT_MS)
    content.click()
    page.keyboard.press("ControlOrMeta+a")
    page.keyboard.press("Delete")
    content.press_sequentially(f"{marker}\ndef transform(text, family):\nreturn []", delay=20)
    page.click("[name='pfb_els_save']")
    _settle(page)
    expect(page.locator(".alert-success")).to_contain_text("saved", timeout=JS_TIMEOUT_MS)
    expect(page.locator("#pfb_hook_editor_content")).to_have_value(re.compile(re.escape(marker)), timeout=JS_TIMEOUT_MS)

    page.once("dialog", lambda dialog: dialog.accept())
    page.locator(f"tr[data-pfb-list-script='{probe_list_script}'] .fa-trash-can").click()
    _settle(page)
    expect(page.locator(".alert-success")).to_contain_text("deleted", timeout=JS_TIMEOUT_MS)
    expect(page.locator(f"tr[data-pfb-list-script='{probe_list_script}']")).to_have_count(0, timeout=JS_TIMEOUT_MS)


def test_the_ip_list_editor_offers_a_starlark_post_script(
    browser_page: Page, webui: WebUI, probe_list_script: str
) -> None:
    """A Starlark IP post-script made on Edit List Scripts is a choice of the IP list editor's post-script picker."""
    page = browser_page
    _open(page, webui, "/pfblockerng/pfblockerng_category_edit.php?type=ipv4")
    expect(page.locator(f"select[name='script_post'] option[value='{probe_list_script}']")).to_have_count(
        1, timeout=JS_TIMEOUT_MS
    )


def test_edit_hooks_creates_a_starlark_hook_by_default(browser_page: Page, webui: WebUI, screenshot_dir: Path) -> None:
    """Edit Hooks offers Starlark first and selected; a hook created without picking a language is a .star hook(ctx)."""
    page = browser_page
    try:
        _open(page, webui, HOOKS_PAGE)
        expect(page.locator("#pfb_eh_new_lang")).to_have_value("star", timeout=JS_TIMEOUT_MS)
        page.select_option("#pfb_eh_new_when", "post")
        page.fill("#pfb_eh_new_core", PROBE_CORE)
        page.click("[name='pfb_eh_create']")
        _settle(page)
        assert page.locator("#pfb_eh_cur_script").input_value() == PROBE_HOOK
        expect(page.locator("#pfb_hook_editor_content")).to_have_value(
            re.compile(r"def hook\(ctx\):"), timeout=JS_TIMEOUT_MS
        )
        expect(page.locator(f"tr[data-pfb-hook='{PROBE_HOOK}'] td").nth(1)).to_have_text("Starlark")
        page.screenshot(path=str(screenshot_dir / "edit_hooks_starlark.png"), full_page=True)
    finally:
        _delete_row_if_present(page, webui, HOOKS_PAGE, f"tr[data-pfb-hook='{PROBE_HOOK}']")
