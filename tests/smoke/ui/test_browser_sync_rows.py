"""Tier-B browser test: the Sync page's target rows under pfSense's own Add and Delete buttons.

pfSense's row helper (``pfSenseHelpers.js``) renumbers the rows when one is deleted, and its
Add button clones the last row, clearing every input value but not the placeholder. Each row
therefore carries the stored row it came from in a hidden field, and every password field
carries one neutral placeholder. The hermetic legs are in ``tests/php/SyncPageTargetPasswordTest.php``;
the oracle here is ``config.xml`` plus the DOM.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .conftest import mask_page_identity
from .test_sync import CFG_SYNC_MODE, SYNC_PAGE, _row_path, _seed_row, _seed_sync
from .test_sync_stored_password import _row

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
expect = sync_api.expect

if TYPE_CHECKING:
    from playwright.sync_api import Dialog, Page

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

PLACEHOLDER = "Blank keeps any stored password"

# JS-driven DOM settles synchronously; this is a flake ceiling, not a wait knob.
JS_TIMEOUT_MS = 10_000


def _open(page: Page, webui: WebUI) -> None:
    page.goto(webui.url(SYNC_PAGE), wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
    page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)
    assert page.locator("#usernamefld").count() == 0, "GET of the Sync page showed the login form"


def _shot(page: Page, screenshot_dir: Path, name: str) -> None:
    mask_page_identity(page)
    page.screenshot(path=str(screenshot_dir / f"{name}.png"), full_page=True)


def test_sync_rows_keep_their_passwords_through_delete_and_add(
    browser_page: Page,
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    screenshot_dir: Path,
) -> None:
    """Given two stored rows for the same target, each with its own password,
    When the first row is deleted with the page's Delete button and the page is saved,
    Then the surviving row keeps its own password, not the deleted row's;
    And when a row is then added with the Add button, the new row's password field carries the
      same neutral placeholder and its stored-row field is empty;
    And when that last row is deleted, the password's help text moves to the row above once.
    """
    page = browser_page
    asked: list[str] = []

    def accept(dialog: Dialog) -> None:
        asked.append(dialog.message)
        dialog.accept()

    page.on("dialog", accept)
    _seed_sync(smoke_vm)
    try:
        _seed_row(smoke_vm, 0, _row("pfbsmoke-first"))
        _seed_row(smoke_vm, 1, _row("pfbsmoke-second"))
        helpers.config_set(smoke_vm, CFG_SYNC_MODE, "manual")

        _open(page, webui)
        expect(page.locator('input[name="varsyncstoredrow-1"]')).to_have_value("1", timeout=JS_TIMEOUT_MS)
        page.locator("#deleterow0").click()
        expect(page.locator('input[name="varsyncpassword-1"]')).to_have_count(0, timeout=JS_TIMEOUT_MS)
        expect(page.locator('input[name="varsyncstoredrow-0"]')).to_have_value("1", timeout=JS_TIMEOUT_MS)
        assert asked == [], "pfSense's script asks before a trash icon works, until Add takes its handlers off"
        _shot(page, screenshot_dir, "sync_rows_after_delete")
        page.locator('button[name="save"]').click()
        page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 6)

        assert helpers.config_get(smoke_vm, _row_path(1, "varsyncipaddress")) == "", "the deleted row is still stored"
        survivor = helpers.config_get(smoke_vm, _row_path(0, "varsyncpassword"))
        shown = "<deleted row's>" if survivor == "pfbsmoke-first" else repr(survivor)
        assert survivor == "pfbsmoke-second", f"the surviving row took another password: {shown}"

        _open(page, webui)
        page.locator("#addrow").click()
        added = page.locator('input[name="varsyncpassword-1"]')
        expect(added).to_have_count(1, timeout=JS_TIMEOUT_MS)
        expect(added).to_have_attribute("placeholder", PLACEHOLDER, timeout=JS_TIMEOUT_MS)
        expect(page.locator('input[name="varsyncpassword-0"]')).to_have_attribute("placeholder", PLACEHOLDER)
        expect(page.locator('input[name="varsyncstoredrow-1"]')).to_have_value("", timeout=JS_TIMEOUT_MS)
        _shot(page, screenshot_dir, "sync_rows_after_add")

        page.locator("#deleterow1").click()
        expect(added).to_have_count(0, timeout=JS_TIMEOUT_MS)
        expect(page.locator(".repeatable .help-block:visible", has_text="Target Password")).to_have_count(1)
    finally:
        _seed_sync(smoke_vm)


def test_sync_added_target_is_stored_enabled(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """Given one stored target,
    When two targets are added with the Add button, only the first one's Enable box is ticked, and the page is saved,
    Then the ticked target is stored enabled and the other one disabled (issue #6344).
    """
    page = browser_page
    _seed_sync(smoke_vm)
    try:
        _seed_row(smoke_vm, 0, _row("pfbsmoke-first"))
        helpers.config_set(smoke_vm, CFG_SYNC_MODE, "manual")

        _open(page, webui)
        for index in (1, 2):
            page.locator("#addrow").click()
            page.locator(f'input[name="varsyncipaddress-{index}"]').fill(f"peer{index}.example")
            page.locator(f'input[name="varsyncport-{index}"]').fill("443")
            page.locator(f'input[name="varsyncusername-{index}"]').fill("syncer")
            page.locator(f'input[name="varsyncpassword-{index}"]').fill("pfbsmoke-added")
        page.locator('input[name="varsyncdestinenable-1"]').check()
        expect(page.locator('input[name="varsyncdestinenable-2"]')).not_to_be_checked()
        _shot(page, screenshot_dir, "sync_rows_added_enabled")
        page.locator('button[name="save"]').click()
        page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 6)

        stored = {
            helpers.config_get(smoke_vm, _row_path(index, "varsyncipaddress")): helpers.config_get(
                smoke_vm, _row_path(index, "varsyncdestinenable")
            )
            for index in (1, 2)
        }
        assert stored == {"peer1.example": "on", "peer2.example": ""}, f"stored Enable of the added targets: {stored!r}"
    finally:
        _seed_sync(smoke_vm)
