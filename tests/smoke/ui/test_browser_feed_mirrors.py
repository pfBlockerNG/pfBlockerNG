"""Browser proof of the mirrors in the feed editor: pfSense's own rows, and the rule about logins (issue #6713)."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from .test_browser_feeds import _open, _shot

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
expect = sync_api.expect

if TYPE_CHECKING:
    from playwright.sync_api import Page

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

FEED_EDIT = "/pfblockerng/pfblockerng_feed_edit.php"


def test_feed_editor_add_remove_and_gate_mirrors(
    browser_page: Page,
    webui: WebUI,
    screenshot_dir: Path,
) -> None:
    """pfSense's script adds, deletes and empties the rows; with a login, Save refuses and keeps them."""
    page = browser_page
    _open(page, webui, f"{FEED_EDIT}?type=ipv4&new=download")

    add_btn = page.locator("#addrow")
    help_text = page.locator(".pfb-mirrors-help")
    none_note = page.locator(".pfb-mirrors-none")
    rows = page.locator('.repeatable input[name^="mirror-"]')
    deletes = page.locator('.repeatable [id^="deleterow"]')

    def values() -> list[str]:
        return [row.input_value() for row in rows.all()]

    expect(add_btn).to_be_visible()
    expect(help_text).to_be_visible()
    expect(none_note).to_be_hidden()
    expect(rows).to_have_count(1)
    expect(deletes).to_be_visible()
    _shot(page, screenshot_dir, "feed_edit_mirrors_none")

    rows.nth(0).fill("https://mirror-a.example/list.txt")
    add_btn.click()
    rows.nth(1).fill("https://mirror-remove.example/list.txt")
    add_btn.click()
    rows.nth(2).fill("https://mirror-b.example/list.txt")
    expect(rows).to_have_count(3)
    for i in range(3):
        expect(rows.nth(i)).to_have_attribute("aria-label", f"Mirror {i + 1}")
        expect(deletes.nth(i)).to_have_attribute("aria-label", f"Delete mirror {i + 1}")
    label = page.locator(".repeatable").first.locator("label").first
    expect(label).to_have_text("Mirrors")
    _shot(page, screenshot_dir, "feed_edit_mirrors")

    deletes.nth(1).click()
    expect(rows).to_have_count(2)
    assert values() == ["https://mirror-a.example/list.txt", "https://mirror-b.example/list.txt"]
    expect(rows.nth(1)).to_have_attribute("aria-label", "Mirror 2")

    # A login in Address hides the button and says why; Save refuses, and every row stays.
    page.locator("#url").fill("https://user:pass@primary.example/list.txt")
    expect(add_btn).to_be_hidden()
    expect(help_text).to_be_hidden()
    expect(none_note).to_be_visible()
    _shot(page, screenshot_dir, "feed_edit_mirrors_login")
    page.locator("#name").fill("SmokeMirrors")
    page.locator("#save").click()
    expect(page.locator(".input-errors")).to_contain_text("Mirrors cannot be used with a login")
    assert values() == ["https://mirror-a.example/list.txt", "https://mirror-b.example/list.txt"]
    expect(add_btn).to_be_hidden()

    page.locator("#url").fill("https://primary.example/list.txt")
    expect(add_btn).to_be_visible()
    expect(none_note).to_be_hidden()

    # The first row goes and the next takes its place and label; the last row is emptied.
    deletes.nth(0).click()
    expect(rows).to_have_count(1)
    assert values() == ["https://mirror-b.example/list.txt"]
    expect(label).to_have_text("Mirrors")
    deletes.nth(0).click()
    expect(rows).to_have_count(1)
    assert values() == [""]
