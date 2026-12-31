"""Tier-B browser tests (issue #6681): the actions of a row are icons without words, in the same place in every row.

One look at each page that has them; the actions of Group Policies are in :mod:`test_browser_group_policies`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_browser_credentials import stored_set  # noqa: F401
from .test_browser_feeds import _open, _shot
from .test_browser_hook_tables import probe_hook  # noqa: F401
from .test_browser_lint import HOOKS_PAGE
from .test_browser_list_scripts import LIST_SCRIPTS_PAGE, probe_list_script  # noqa: F401
from .test_category_edit import (
    CATEGORY_PAGE,
    CFG_IPV4,
    _del_rowid,
    _drop_feeds,
    _free_rowid,
    _ipv4_payload,
    _post_form,
    new_source,
)
from .test_credentials import PAGE as CREDENTIALS_PAGE

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Dialog, Page, ViewportSize

    from .webui import WebUI

expect = sync_api.expect
pytestmark = pytest.mark.ui_browser

SCREENS: dict[str, ViewportSize] = {"desktop": {"width": 1280, "height": 900}, "phone": {"width": 390, "height": 844}}

# Each action of the rows, with its distance from what it should be level with: the first field, else the text
ACTIONS = """(rows) => rows.flatMap((row, number) => {
    const cells = row.cells;
    const shown = (e) => e.getClientRects().length > 0;
    const field = [...row.querySelectorAll('.form-control')].find(shown);
    let level = field && field.getBoundingClientRect();
    if (!level) {
        const text = document.createRange();
        text.selectNodeContents(cells[0]);
        level = [...text.getClientRects()].find((r) => r.width > 0);
    }
    return [...row.querySelectorAll('a, button')].filter((e) => shown(e)
        && /fa-(plus|pencil|eye|trash-can)/.test(e.className + e.innerHTML)).map((e) => {
        const box = e.getBoundingClientRect();
        const style = getComputedStyle(e);
        return {
            row: number,
            table: [...document.querySelectorAll('table')].indexOf(row.closest('table')),
            kind: /fa-trash-can/.test(e.className + e.innerHTML) ? 'delete' : 'open',
            text: e.textContent.trim(),
            title: e.title,
            label: e.getAttribute('aria-label') || '',
            weight: style.fontWeight,
            x: Math.round(box.left), width: Math.round(box.width), height: Math.round(box.height),
            off: Math.abs((box.top + box.bottom) / 2 - (level.top + level.bottom) / 2),
            left: Math.abs(box.left - level.left),
            below: box.top > level.bottom,
        };
    });
})"""


def _check(page: Page, screenshot_dir: Path, name: str, rows: str, deletes: int, opens: int = 0) -> None:
    """Take both screenshots, then look at every action of ``rows``."""
    seen = {}
    for screen, size in SCREENS.items():
        page.set_viewport_size(size)
        page.locator(rows).last.scroll_into_view_if_needed()
        _shot(page, screenshot_dir, f"row_icons_{name}_{screen}")
        seen[screen] = page.locator(rows).evaluate_all(ACTIONS)
    for screen, actions in seen.items():
        kinds = [action["kind"] for action in actions]
        assert (kinds.count("delete"), kinds.count("open")) == (deletes, opens), (screen, actions)
        for action in actions:
            assert action["text"] == "", (screen, action)
            assert action["title"] and action["title"] == action["label"], (screen, action)
            assert action["weight"] == "900", f"{screen}: a solid icon in another weight is an empty box: {action}"
            if action["below"]:  # a phone, where the fields of a form's row stand below each other
                assert screen == "phone" and action["left"] <= 1, (screen, action)
            else:
                assert action["off"] <= 3, (screen, action)
        assert len({(action["width"], action["height"]) for action in actions}) == 1, (screen, actions)
        places = {(action["table"], action["kind"], action["x"]) for action in actions}
        assert len(places) == len({place[:2] for place in places}), (screen, places)


@pytest.mark.parametrize(
    ("name", "path"),
    [
        ("credential_fields", f"{CREDENTIALS_PAGE}?act=edit"),
        ("dns_servers", "/pfblockerng/pfblockerng_dns_general.php"),
        ("hooks", "/pfblockerng/pfblockerng_hooks.php"),
        ("sync_targets", "/pfblockerng/pfblockerng_sync.php"),
    ],
)
def test_the_rows_of_a_form(browser_page: Page, webui: WebUI, screenshot_dir: Path, name: str, path: str) -> None:
    """Every row has its Delete, an added one too, and Delete removes the row without a question."""
    page = browser_page
    _open(page, webui, path)
    rows = page.locator(".repeatable")
    before = rows.count()
    page.locator("#addrow").click()
    page.locator("#addrow").click()
    _check(page, screenshot_dir, name, ".repeatable", before + 2)

    asked: list[str] = []

    def dismiss(dialog: Dialog) -> None:
        asked.append(dialog.message)
        dialog.dismiss()

    page.on("dialog", dismiss)
    page.locator("#deleterow0").click()
    assert (rows.count(), asked) == (before + 1, [])
    if name in ("credential_fields", "dns_servers"):  # the names follow the number of the row, just after the Delete
        noun = "field" if name == "credential_fields" else "server"
        for n in range(before + 1):
            for attribute in ("title", "aria-label"):
                expect(page.locator(f"#deleterow{n}")).to_have_attribute(attribute, f"Delete {noun} {n + 1}")


def test_the_list_of_credentials(
    browser_page: Page,
    webui: WebUI,
    stored_set: None,  # noqa: F811
    screenshot_dir: Path,
) -> None:
    """A set that is not stored has Add in the place of Edit, and no Delete; Delete asks first."""
    page = browser_page
    _open(page, webui, CREDENTIALS_PAGE)
    rows = page.locator("table tbody tr").count()
    _check(page, screenshot_dir, "credentials", "table tbody tr", 1, rows)

    asked: list[str] = []

    def dismiss(dialog: Dialog) -> None:
        asked.append(dialog.message)
        dialog.dismiss()

    page.on("dialog", dismiss)
    page.get_by_role("button", name="Delete smokeset").click()
    assert asked == ["Are you sure you wish to delete smokeset?"]
    page.get_by_role("link", name="Edit smokeset").click()
    page.wait_for_url("**act=edit&id=smokeset")
    _open(page, webui, CREDENTIALS_PAGE)
    page.get_by_role("link", name="Add bambenek").click()
    page.wait_for_url("**act=edit&id=bambenek")


def test_the_entries_of_a_group(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    page = browser_page
    rowid = _free_rowid(smoke_vm, CFG_IPV4)
    try:
        entries = new_source("192.0.2.1", "smkone") | new_source("192.0.2.2", "smktwo", row=1, state="Disabled")
        _post_form(webui, _ipv4_payload(rowid, "smkicons", sort="no-sort", **entries))
        _open(page, webui, f"{CATEGORY_PAGE}?type=ipv4&rowid={rowid}")
        _check(page, screenshot_dir, "group_entries", "#pfb_entries > tbody > tr", 2)
    finally:
        _del_rowid(smoke_vm, CFG_IPV4, rowid)
        _drop_feeds(smoke_vm, "ipv4", "smkone", "smktwo")


def test_the_hook_scripts(
    browser_page: Page,
    webui: WebUI,
    screenshot_dir: Path,
    probe_hook: str,  # noqa: F811
) -> None:
    page = browser_page
    _open(page, webui, HOOKS_PAGE)
    rows = page.locator("tr[data-pfb-hook]").count()
    _check(page, screenshot_dir, "hook_scripts", "tr[data-pfb-hook]", rows, rows)


def test_the_list_scripts(
    browser_page: Page,
    webui: WebUI,
    screenshot_dir: Path,
    probe_list_script: str,  # noqa: F811
) -> None:
    """A script of the package has View in the place of Edit, and no Delete."""
    page = browser_page
    _open(page, webui, LIST_SCRIPTS_PAGE)
    rows = page.locator("tr[data-pfb-list-script]")
    shipped = rows.filter(has_text="shipped by pfBlockerNG").count()
    assert shipped > 0
    _check(page, screenshot_dir, "list_scripts", "tr[data-pfb-list-script]", rows.count() - shipped, rows.count())
