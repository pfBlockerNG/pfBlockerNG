"""Tier-B browser tests (issue #4365): the Edit List Scripts page and Starlark in Edit Hooks.

The Edit List Scripts page is new, and its create -> load -> save -> delete flow spans several requests, so testing.md
mandate 4 places it in this tier. Each test creates its own probe script through the page and removes it afterwards,
so the box's list-script and hook folders end each test as they started.
"""

from __future__ import annotations

import re
import uuid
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


def _probe_core() -> str:
    """A name no other run uses, so a test never creates over, or deletes, a script it did not make.

    It must not start with pfb_: those names are kept for the scripts pfBlockerNG ships (issue #5137).
    """
    return f"uitest_list_{uuid.uuid4().hex[:8]}"


def _settle(page: Page) -> None:
    page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)


def _delete_row_if_present(page: Page, webui: WebUI, path: str, row_selector: str) -> None:
    """Best-effort cleanup of a script this test created, so a failed assertion cannot leave the box dirty."""
    _open(page, webui, path)
    row = page.locator(row_selector)
    if row.count():
        page.once("dialog", lambda dialog: dialog.accept())
        row.locator(".fa-trash-can").click()
        _settle(page)


@pytest.fixture
def probe_list_script(browser_page: Page, webui: WebUI) -> Iterator[str]:
    """Create a fresh probe IP post-script with the page's default language, and remove it afterwards."""
    page = browser_page
    core = _probe_core()
    script = f"ip_post_{core}.star"
    _open(page, webui, LIST_SCRIPTS_PAGE)
    page.select_option("#pfb_els_new_group", "ip_post")
    page.fill("#pfb_els_new_core", core)
    page.click("[name='pfb_els_create']")
    _settle(page)
    assert page.locator("#pfb_els_cur_script").input_value() == script, "the probe list script was not created"
    try:
        yield script
    finally:
        _delete_row_if_present(page, webui, LIST_SCRIPTS_PAGE, f"tr[data-pfb-list-script='{script}']")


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


def test_a_shipped_list_script_is_shown_to_read_only(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, probe_list_script: str
) -> None:
    """A script pfBlockerNG ships is listed and opens to read, without Save or Delete (issue #6132).

    The administrator's own script has both, so their absence belongs to the shipped one.
    """
    page = browser_page
    editor = page.locator("#pfb_hook_editor_content")
    own = page.locator(f"tr[data-pfb-list-script='{probe_list_script}']")
    expect(own.locator(".fa-trash-can")).to_have_count(1, timeout=JS_TIMEOUT_MS)
    expect(page.locator("[name='pfb_els_save']")).to_have_count(1, timeout=JS_TIMEOUT_MS)

    shipped = page.locator("table[data-pfb-list-script-table='ip_pre'] tr[data-pfb-list-script^='ip_pre_pfB_']").first
    expect(shipped).to_be_visible(timeout=JS_TIMEOUT_MS)
    expect(shipped).to_contain_text("shipped by pfBlockerNG")
    expect(own).not_to_contain_text("shipped by pfBlockerNG")
    expect(shipped.locator(".fa-trash-can")).to_have_count(0, timeout=JS_TIMEOUT_MS)
    name = shipped.get_attribute("data-pfb-list-script")
    shipped.locator("a").click()
    _settle(page)
    expect(page.locator("#pfb_els_cur_script")).to_have_value(name or "", timeout=JS_TIMEOUT_MS)
    expect(editor).to_be_visible(timeout=JS_TIMEOUT_MS)
    expect(editor).to_have_value(re.compile(r"def transform\("), timeout=JS_TIMEOUT_MS)
    expect(editor).not_to_be_editable(timeout=JS_TIMEOUT_MS)
    expect(page.get_by_text("Now viewing", exact=True)).to_be_visible(timeout=JS_TIMEOUT_MS)
    expect(page.locator("[name='pfb_els_save']")).to_have_count(0, timeout=JS_TIMEOUT_MS)
    page.screenshot(path=str(screenshot_dir / "edit_list_scripts_shipped.png"), full_page=True)


def test_the_ip_list_editor_offers_a_starlark_post_script(
    browser_page: Page, webui: WebUI, probe_list_script: str
) -> None:
    """A Starlark IP post-script made on Edit List Scripts is a choice of the IP list editor's post-script picker."""
    page = browser_page
    _open(page, webui, "/pfblockerng/pfblockerng_category_edit.php?type=ipv4")
    expect(page.locator(f"select[name='script_post-0'] option[value='{probe_list_script}']")).to_have_count(
        1, timeout=JS_TIMEOUT_MS
    )


def test_edit_hooks_creates_a_starlark_hook_by_default(browser_page: Page, webui: WebUI, screenshot_dir: Path) -> None:
    """Edit Hooks offers Starlark first and selected; a hook created without picking a language is a .star hook(ctx)."""
    page = browser_page
    hook = f"hook_post_{_probe_core()}.star"
    _open(page, webui, HOOKS_PAGE)
    expect(page.locator("#pfb_eh_new_lang")).to_have_value("star", timeout=JS_TIMEOUT_MS)
    page.select_option("#pfb_eh_new_when", "post")
    page.fill("#pfb_eh_new_core", hook.removeprefix("hook_post_").removesuffix(".star"))
    page.click("[name='pfb_eh_create']")
    _settle(page)
    assert page.locator("#pfb_eh_cur_script").input_value() == hook, "the probe hook was not created"
    try:
        expect(page.locator("#pfb_hook_editor_content")).to_have_value(
            re.compile(r"def hook\(ctx\):"), timeout=JS_TIMEOUT_MS
        )
        expect(page.locator(f"tr[data-pfb-hook='{hook}'] td").nth(1)).to_have_text("Starlark")
        page.screenshot(path=str(screenshot_dir / "edit_hooks_starlark.png"), full_page=True)
    finally:
        _delete_row_if_present(page, webui, HOOKS_PAGE, f"tr[data-pfb-hook='{hook}']")


def test_a_list_script_is_deleted_from_the_keyboard(browser_page: Page, webui: WebUI, probe_list_script: str) -> None:
    """The row's Delete is a button: Tab reaches it, and Enter asks for confirmation and deletes the script."""
    page = browser_page
    row = page.locator(f"tr[data-pfb-list-script='{probe_list_script}']")
    delete = row.get_by_role("button", name="Delete this list script")
    delete.focus()
    expect(delete).to_be_focused(timeout=JS_TIMEOUT_MS)
    page.once("dialog", lambda dialog: dialog.accept())
    page.keyboard.press("Enter")
    _settle(page)
    expect(row).to_have_count(0, timeout=JS_TIMEOUT_MS)


def test_a_hook_is_deleted_from_the_keyboard(browser_page: Page, webui: WebUI) -> None:
    """Edit Hooks' Delete is a button too, reached and pressed from the keyboard."""
    page = browser_page
    core = _probe_core()
    hook = f"hook_pre_{core}.star"
    _open(page, webui, HOOKS_PAGE)
    page.select_option("#pfb_eh_new_when", "pre")
    page.fill("#pfb_eh_new_core", core)
    page.click("[name='pfb_eh_create']")
    _settle(page)
    assert page.locator("#pfb_eh_cur_script").input_value() == hook, "the probe hook was not created"
    try:
        row = page.locator(f"tr[data-pfb-hook='{hook}']")
        delete = row.get_by_role("button", name="Delete this hook script")
        delete.focus()
        expect(delete).to_be_focused(timeout=JS_TIMEOUT_MS)
        page.once("dialog", lambda dialog: dialog.accept())
        page.keyboard.press("Enter")
        _settle(page)
        expect(row).to_have_count(0, timeout=JS_TIMEOUT_MS)
    finally:
        _delete_row_if_present(page, webui, HOOKS_PAGE, f"tr[data-pfb-hook='{hook}']")


def test_an_added_feed_row_starts_without_a_script(browser_page: Page, webui: WebUI, screenshot_dir: Path) -> None:
    """pfSense's Add copies the last feed row; the new one must not take over its script (#5976)."""
    page = browser_page
    _open(page, webui, "/pfblockerng/pfblockerng_category_edit.php?type=ipv4")
    # As the server renders a saved script: a copy of a row keeps the marked option, not a choice made in the browser
    marked = "(select, name) => select.add(new Option(name, name, true, true))"
    page.locator("select[name='script_pre-0']").evaluate(marked, "ip_pre_pfB_AWS_EU.star")
    page.locator("select[name='script_post-0']").evaluate(marked, "ip_post_probe.star")
    page.click("#addrow")
    for slot in ("pre", "post"):
        expect(page.locator(f"select[name='script_{slot}-1']")).to_have_value("", timeout=JS_TIMEOUT_MS)
    expect(page.locator("select[name='script_pre-0']")).to_have_value("ip_pre_pfB_AWS_EU.star")
    page.screenshot(path=str(screenshot_dir / "category_edit_feed_scripts.png"), full_page=True)


def test_built_in_list_scripts_are_offered_to_lists_but_not_edited(browser_page: Page, webui: WebUI) -> None:
    """The AWS region pre-scripts ship as Core's built-ins (issue #4454).

    The IP list editor offers them. Edit List Scripts lists them (issue #6132), and creates no script that a built-in
    would shadow.
    """
    page = browser_page
    _open(page, webui, "/pfblockerng/pfblockerng_category_edit.php?type=ipv4")
    expect(page.locator("select[name='script_pre-0'] option[value='ip_pre_pfB_AWS_EU.star']")).to_have_count(
        1, timeout=JS_TIMEOUT_MS
    )

    _open(page, webui, LIST_SCRIPTS_PAGE)
    expect(page.locator("table[data-pfb-list-script-table='ip_pre']")).to_be_visible(timeout=JS_TIMEOUT_MS)
    expect(page.locator("tr[data-pfb-list-script='ip_pre_pfB_AWS_EU.star']")).to_have_count(1)
    page.select_option("#pfb_els_new_group", "ip_pre")
    page.fill("#pfb_els_new_core", "pfB_AWS_EU")
    page.click("[name='pfb_els_create']")
    _settle(page)
    expect(page.locator(".alert-danger")).to_contain_text(
        "A list script pfBlockerNG ships has that name", timeout=JS_TIMEOUT_MS
    )
    assert page.locator("#pfb_els_cur_script").input_value() == "", "a script named like a built-in was created"
