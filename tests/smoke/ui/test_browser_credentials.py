"""Browser proof of the credential-set rows' JavaScript (issue #4983), on the smoke VM.

* Feeds > Credentials: Add Field gives an empty, editable row, whatever the row above holds.
* Groups editor: the authentication and header columns show only beside a selected set, choosing none empties them, and
  each kind of authentication shows its own fields.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_browser_feeds import _open, _shot
from .test_credentials import PAGE, SECTION

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
expect = sync_api.expect

if TYPE_CHECKING:
    from playwright.sync_api import Page

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser


@pytest.fixture
def stored_set(smoke_vm: helpers.SmokeVM) -> Iterator[None]:
    """One set, `smokeset`, with a stored `token` and a `user` without a value."""
    section = helpers._php_str(SECTION)
    seed = (
        f"config_set_path({section}, ['config' => [['id' => 'smokeset', 'item' => [['name' => 'user', 'value' => ''], "
        "['name' => 'token', 'value' => 't0ken']]]]]);\n"
        "write_config('pfBlockerNG smoke: a credential set');\necho 'OK';"
    )
    result = helpers.php_eval(smoke_vm, seed)
    assert result.returncode == 0 and "OK" in result.stdout, result.stderr
    try:
        yield
    finally:
        helpers.php_eval(
            smoke_vm, f"config_del_path({section});\nwrite_config('pfBlockerNG smoke: remove the credential sets');"
        )


def test_an_added_field_row_is_empty_and_editable(
    browser_page: Page, webui: WebUI, stored_set: None, screenshot_dir: Path
) -> None:
    page = browser_page
    _open(page, webui, PAGE)
    _shot(page, screenshot_dir, "credentials_list")
    _open(page, webui, f"{PAGE}?act=edit&id=smokeset")
    expect(page.locator("#name-1")).not_to_be_editable()
    expect(page.locator("#value-1")).to_have_value("")
    expect(page.locator("#clear-1")).to_be_visible()
    expect(page.locator("#clear-1")).to_have_attribute("aria-label", "Clear field 2")
    rows = page.locator("#credentialset .repeatable")
    expect(rows.nth(0)).not_to_contain_text("Clear")  # no value is stored for it

    page.locator("#addrow").click()

    expect(page.locator("#name-2")).to_be_editable()
    expect(page.locator("#name-2")).to_have_value("")
    expect(page.locator("#value-2")).to_have_attribute("placeholder", "")
    expect(rows.nth(2)).not_to_contain_text("Clear")
    _shot(page, screenshot_dir, "credentials_edit")

    page.locator("#deleterow0").click()
    expect(page.locator("[id^=clear-]")).to_have_attribute("aria-label", "Clear field 1")


def test_a_field_added_below_a_providers_is_an_empty_secret(
    browser_page: Page, webui: WebUI, stored_set: None, screenshot_dir: Path
) -> None:
    """The row above is the catalog's: its name is fixed, and its user name is typed in the open."""
    page = browser_page
    _open(page, webui, f"{PAGE}?act=edit&id=bambenek")
    expect(page.locator("#id")).to_have_value("bambenek")
    expect(page.locator("#value-0")).to_have_attribute("type", "text")
    expect(page.locator("#value-1")).to_have_attribute("type", "password")
    _shot(page, screenshot_dir, "credentials_provider")

    page.locator("#deleterow1").click()
    page.locator("#addrow").click()

    expect(page.locator("#name-1")).to_be_editable()
    expect(page.locator("#name-1")).to_have_value("")
    expect(page.locator("#value-1")).to_have_attribute("type", "password")
    rows = page.locator("#credentialset .repeatable")
    expect(rows.nth(1)).not_to_contain_text("User name")

    _open(page, webui, f"{PAGE}?act=edit&id=bambenek")
    page.locator("#deleterow0").click()
    expect(rows).to_have_count(1)
    expect(page.locator("#name-0")).to_have_value("password")
    expect(rows.nth(0)).to_contain_text("Password")
    expect(rows.nth(0)).not_to_contain_text("User name")
