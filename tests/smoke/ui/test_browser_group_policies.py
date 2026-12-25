"""Browser proof of the Group Policy editor's JavaScript (issue #1621), on the smoke VM.

* Bypass All asks before it clears what the policy decides by; a refusal keeps all of it.
* The sections that Bypass All makes useless are hidden, and come back when it is cleared.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_browser_feeds import _open, _shot
from .test_group_policies import GROUPS, POLICIES, POLICY, _post, stored
from .test_group_policies import policies_vm as policies_vm

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
expect = sync_api.expect

if TYPE_CHECKING:
    from playwright.sync_api import Dialog, Page

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser


def test_bypass_all_asks_before_it_clears_the_rest(
    browser_page: Page, webui: WebUI, policies_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    _post(webui, f"{GROUPS}?act=user", {"name": "Alice", "identifiers": "192.0.2.7"})
    _post(webui, f"{GROUPS}?act=group", {"name": "Kids", "users[]": ["Alice"], "networks": "198.51.100.0/24"})
    group = stored(policies_vm)["userGroups"][0]["id"]
    rules = {"userGroups[]": [group], "dnsblGroups[]": ["Smoke1621"], "deny": ".example.com", "safeSearch": "on"}
    zero_trust = {"ztaMode": "monitor", "ztaExempt": "smoke1621", "ztaShared": "on"}
    _post(webui, POLICY, {"name": "Evening", "schedule": "smoke1621"} | rules | zero_trust)
    policy = stored(policies_vm)["policies"][0]["id"]

    page = browser_page
    _open(page, webui, f"{POLICY}&id={policy}")
    _shot(page, screenshot_dir, "group_policy_edit")
    asked: list[str] = []

    def refuse(dialog: Dialog) -> None:
        asked.append(dialog.message)
        dialog.dismiss()

    page.once("dialog", refuse)
    page.locator("#bypassAll").click()
    assert len(asked) == 1 and "Bypass All" in asked[0], asked
    expect(page.locator("#bypassAll")).not_to_be_checked()
    expect(page.locator("#deny")).to_have_value(".example.com")

    page.once("dialog", lambda dialog: dialog.accept())
    page.locator("#bypassAll").click()
    expect(page.locator("#bypassAll")).to_be_checked()
    expect(page.locator("#deny")).to_be_hidden()
    expect(page.locator("#logging")).to_be_hidden()
    expect(page.locator("#ztaMode")).to_be_hidden()
    _shot(page, screenshot_dir, "group_policy_bypass")

    page.locator("#bypassAll").click()
    expect(page.locator("#deny")).to_be_visible()
    expect(page.locator("#deny")).to_have_value("")
    expect(page.locator("#safeSearch")).to_have_value("fallthrough")
    expect(page.locator("#ztaMode")).to_have_value("fallthrough")
    expect(page.locator("#ztaExempt")).to_have_value("")
    expect(page.locator("#ztaShared")).not_to_be_checked()
    page.locator("#ztaShared").check()  # that alone is something to clear

    def agree(dialog: Dialog) -> None:
        asked.append(dialog.message)
        dialog.accept()

    page.once("dialog", agree)
    page.locator("#bypassAll").click()
    assert len(asked) == 2, asked
    page.locator("#bypassAll").click()
    expect(page.locator("#ztaShared")).not_to_be_checked()
    page.locator("#bypassAll").click()  # nothing is left to clear, so it asks nothing

    page.locator("#save").click()
    expect(page.locator("#policies")).to_contain_text("Bypass All")
    stored_policy = stored(policies_vm)["policies"][0]
    assert stored_policy["bypassAll"] and not stored_policy["deny"] and not stored_policy["dnsblGroups"]
    _shot(page, screenshot_dir, "group_policies_list")
    _open(page, webui, GROUPS)
    _shot(page, screenshot_dir, "user_groups_list")
    _open(page, webui, f"{GROUPS}?act=group&id={group}")
    _shot(page, screenshot_dir, "user_group_edit")
    _open(page, webui, f"{POLICIES}?act=baseline")
    _shot(page, screenshot_dir, "baseline_edit")
