"""Tier-B browser test of the DNSBL Category page (issue #6102): the question before a provider in use is turned off.

Marker ``ui_browser`` -- NOT in the default run; on a PR only with the ``ui-tests`` label. What the save stores is
tested without a browser in :mod:`test_blacklist`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_blacklist import (
    BLACKLIST_PAGE,
    PROVIDER_XML,
    _direct_post,
    _save_payload,
    _stored_settings,
    settings,
)
from .test_browser_category import JS_TIMEOUT_MS, _open
from .test_category_edit import CFG_DNSBL, _del_rowid, _free_rowid

if TYPE_CHECKING:
    from playwright.sync_api import Dialog, Page

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

__all__ = ["settings"]  # a fixture of test_blacklist

GROUP = "SmokeCategoryConfirm"
QUESTION = "These DNSBL groups have categories that stop blocking when their provider is turned off:"


def test_turning_off_a_provider_in_use_names_its_groups(
    browser_page: Page, webui: WebUI, settings: helpers.SmokeVM
) -> None:
    """The page asks before it turns off a provider that a group uses, and only then.

    Given: the provider on, and a group with one of its categories
    When:  the page is saved with the provider still on, then off with the question declined, then accepted
    Then:  only the last two saves ask, with the group's name, and only the accepted one is stored
    """
    vm = settings
    rowid = _free_rowid(vm, CFG_DNSBL)
    path = helpers._php_str(f"{CFG_DNSBL}/{rowid}")
    entry = {"kind": "category", "state": "Enabled", "provider": PROVIDER_XML, "category": "adult", "action": "Deny"}
    try:
        result = helpers.php_eval(
            vm,
            f"config_set_path({path}, ['aliasname' => '{GROUP}', 'action' => 'unbound',"
            f" 'item' => [{helpers._php_kv_array(entry)}]]);\n"
            "write_config('pfBlockerNG smoke: a group with a category');\necho 'OK';",
        )
        assert result.returncode == 0 and "OK" in result.stdout, result.stderr
        _direct_post(webui, _save_payload(blacklist_enable="Enable"))
        assert _stored_settings(vm)[0] == "Enable"

        asked: list[str] = []
        accept = False

        def answer(dialog: Dialog) -> None:
            asked.append(dialog.message)
            if accept:
                dialog.accept()
            else:
                dialog.dismiss()

        browser_page.on("dialog", answer)

        def save() -> None:
            with browser_page.expect_navigation(wait_until="load", timeout=JS_TIMEOUT_MS * 6):
                browser_page.locator("#save").click()

        _open(browser_page, webui, BLACKLIST_PAGE)
        save()
        assert asked == []

        browser_page.locator("#blacklist_enable").select_option("Disable")
        browser_page.locator("#save").click()
        assert len(asked) == 1 and asked[0].startswith(QUESTION) and GROUP in asked[0], asked
        assert _stored_settings(vm)[0] == "Enable"

        accept = True
        save()
        assert len(asked) == 2
        assert _stored_settings(vm)[0] == "Disable"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)
