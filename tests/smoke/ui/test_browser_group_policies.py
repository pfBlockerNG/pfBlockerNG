"""Browser proof of the Group Policy editor's JavaScript (issue #1621), on the smoke VM.

* Bypass All asks before it clears what the policy decides by; a refusal keeps all of it.
* The sections that Bypass All makes useless are hidden, and come back when it is cleared.
* A setting that belongs to one feature is there only while the feature uses it, and keeps its value (issue #6703).
* The actions of a row are icons in the same places as in the other rows, and Delete asks first (issue #6680).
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
    from playwright.sync_api import Dialog, Locator, Page

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser


def test_bypass_all_asks_before_it_clears_the_rest(
    browser_page: Page, webui: WebUI, policies_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    _post(webui, f"{GROUPS}?act=user", {"name": "Alice", "identifiers": "192.0.2.7"})
    _post(webui, f"{GROUPS}?act=group", {"name": "Kids", "users[]": ["Alice"], "networks": "198.51.100.0/24"})
    group = stored(policies_vm)["userGroups"][0]["id"]
    rules = {"userGroups[]": [group], "dnsblGroups[]": ["Smoke1621"], "noAaaa": "off"}
    rules |= {"tldAllow": "on", "tldAllowList": "com"}
    zero_trust = {"ztaMode": "monitor", "ztaExempt": "smoke1621"}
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
    expect(page.locator("#tldAllowList")).to_have_value("com")

    page.once("dialog", lambda dialog: dialog.accept())
    page.locator("#bypassAll").click()
    expect(page.locator("#bypassAll")).to_be_checked()
    expect(page.locator("#tldAllowList")).to_be_hidden()
    expect(page.locator("#blockResponse")).to_be_hidden()
    expect(page.locator("#logBlocks")).to_be_hidden()
    expect(page.locator("#ztaMode")).to_be_hidden()
    _shot(page, screenshot_dir, "group_policy_bypass")

    page.locator("#bypassAll").click()
    expect(page.locator("#tldAllow")).to_be_visible()
    expect(page.locator("#tldAllow")).to_have_value("fallthrough")
    expect(page.locator("#tldAllowList")).to_be_hidden()
    expect(page.locator("#tldAllowList")).to_have_value("")
    expect(page.locator("#noAaaa")).to_have_value("fallthrough")
    expect(page.locator("#ztaMode")).to_have_value("fallthrough")
    expect(page.locator("#ztaExempt")).to_have_value("")
    page.locator("#bypassAll").click()  # nothing is left to clear, so it asks nothing

    page.locator("#save").click()
    expect(page.locator("#policies")).to_contain_text("Bypass All")
    stored_policy = stored(policies_vm)["policies"][0]
    assert stored_policy["bypassAll"] and not stored_policy["tldAllowList"] and not stored_policy["dnsblGroups"]
    _shot(page, screenshot_dir, "group_policies_list")
    _open(page, webui, GROUPS)
    _shot(page, screenshot_dir, "user_groups_list")
    _open(page, webui, f"{GROUPS}?act=group&id={group}")
    _shot(page, screenshot_dir, "user_group_edit")
    _open(page, webui, f"{POLICIES}?act=baseline")
    _shot(page, screenshot_dir, "baseline_edit")
    page.locator("select[name='dnsblGroups[]']").select_option([])
    page.locator("#save").click()
    expect(page.locator("#baseline")).to_contain_text("DNSBL Groups: None")
    _open(page, webui, "/pfblockerng/pfblockerng_category.php?type=dnsbl")
    marker = page.locator("#pfb_r0 .text-danger", has_text="Not in use")
    expect(marker).to_be_visible()
    action, text = page.locator("#pfb_r0 [name^=action-]").bounding_box(), marker.bounding_box()
    assert action and text and text["y"] >= action["y"] + action["height"], f"{text} is not below the list {action}"
    _shot(page, screenshot_dir, "dnsbl_group_not_in_use")


def test_a_setting_is_there_only_while_its_feature_uses_it(
    browser_page: Page, webui: WebUI, policies_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    _post(webui, f"{GROUPS}?act=group", {"name": "Kids", "networks": "198.51.100.0/24"})
    group = stored(policies_vm)["userGroups"][0]["id"]
    uses = {
        "tldWildcard": (("on", "off"), ["tldExclusions"]),
        "tldAllow": (("on",), ["tldAllowList"]),
        "top1m": (("on",), ["top1mCount", "top1mInclusions"]),
        "idnMode": (("confusable",), ["idnBlockMalicious", "idnEscalateSuspicious"]),
        "safeSearchDoh": (("on",), ["safeSearchDohList[]"]),
    }
    page = browser_page

    def row(name: str) -> Locator:
        """The field with its label and help."""
        return page.locator(".form-group", has=page.locator(f'[name="{name}"]'))

    _open(page, webui, POLICY)
    _shot(page, screenshot_dir, "group_policy_new")
    for feature, (values, settings) in uses.items():
        for choice in page.locator(f"#{feature} option").evaluate_all("options => options.map(o => o.value)"):
            page.locator(f"#{feature}").select_option(choice)
            for name in settings:
                expect(row(name)).to_be_visible(visible=choice in values)
        page.locator(f"#{feature}").select_option(values[0])
    page.locator("#tldAllowList").fill("com")
    page.locator('[name="safeSearchDohList[]"]').select_option(index=0)
    _shot(page, screenshot_dir, "group_policy_all_settings")

    # a refused save shows every setting, so the ones that it names are there; the browser does not stop it in silence
    page.locator("#top1mInclusions").fill("a/b")
    page.locator("#top1mCount").fill("0")
    page.locator("#top1m").select_option("off")
    page.locator("#name").fill("Evening")
    page.locator("select[name='userGroups[]']").select_option(group)
    page.locator("#save").click()
    expect(page.locator(".input-errors")).to_contain_text("a/b")
    expect(page.locator(".input-errors")).to_contain_text("TOP1M Domain Count")
    expect(row("top1mInclusions")).to_be_visible()
    expect(page.locator("#top1mCount")).to_have_value("0")
    page.locator("#top1mCount").fill("1000")

    page.locator("#top1mInclusions").fill("org")
    page.locator("#tldAllow").select_option("off")
    page.locator("#save").click()
    expect(page.locator("#policies")).to_contain_text("Evening")
    policy = stored(policies_vm)["policies"][0]
    assert (policy["top1m"], policy["tldAllow"]) == ("off", "off"), policy
    _open(page, webui, f"{POLICY}&id={policy['id']}")
    for feature, name, text in (("top1m", "top1mInclusions", "org"), ("tldAllow", "tldAllowList", "com")):
        expect(row(name)).to_be_hidden()
        page.locator(f"#{feature}").select_option("on")
        expect(row(name)).to_be_visible()
        expect(page.locator(f"#{name}")).to_have_value(text)

    # Bypass All hides the features, except where a refused save names one of their settings
    page.locator("#top1mCount").fill("0")
    page.once("dialog", lambda dialog: dialog.accept())
    page.locator("#bypassAll").check()
    expect(page.locator("#top1m")).to_be_hidden()
    page.locator("#save").click()
    expect(page.locator(".input-errors")).to_contain_text("TOP1M Domain Count")
    expect(page.locator("#top1mCount")).to_be_visible()


def test_the_actions_of_the_rows_line_up(
    browser_page: Page, webui: WebUI, policies_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    for name, address in (("Alice", "192.0.2.7"), ("Bob & Carol", "192.0.2.8")):
        _post(webui, f"{GROUPS}?act=user", {"name": name, "identifiers": address})
    for name in ("Kids", "Grown-ups"):
        _post(webui, f"{GROUPS}?act=group", {"name": name, "users[]": ["Alice"]})
    group = stored(policies_vm)["userGroups"][0]["id"]
    for name in ("Homework", "Evening", "Weekend"):
        _post(webui, POLICY, {"name": name, "userGroups[]": [group], "safeSearch": "on"})

    page = browser_page
    tables = ((POLICIES, "policies", 4), (GROUPS, "users", 2), (GROUPS, "usergroups", 2))
    for screen, size in (("desktop", {"width": 1280, "height": 900}), ("phone", {"width": 390, "height": 844})):
        page.set_viewport_size(size)
        for path, table, _ in tables:
            _open(page, webui, path)
            page.locator(f"#{table} tbody tr").last.locator("td").last.scroll_into_view_if_needed()
            _shot(page, screenshot_dir, f"row_actions_{table}_{screen}")
    for size in ({"width": 1280, "height": 900}, {"width": 390, "height": 844}):
        page.set_viewport_size(size)
        for path, table, count in tables:
            _open(page, webui, path)
            for action, rows in (("Edit", count), ("Delete", count - (table == "policies"))):
                icons = page.locator(f'#{table} td:last-child [title^="{action} "]').all()
                boxes = [icon.bounding_box() for icon in icons]
                assert len(boxes) == rows and all(boxes), (table, action, boxes)
                assert len({(box["x"], box["width"]) for box in boxes if box}) == 1, (table, action, boxes)
            # a solid icon in another weight is an empty box
            drawn = page.locator(f"#{table} td:last-child .fa-solid")
            assert set(drawn.evaluate_all("icons => icons.map(i => getComputedStyle(i).fontWeight)")) == {"900"}
            # each icon is level with the first line of its row's text
            for row in page.locator(f"#{table} tbody tr").all():
                off = row.evaluate(
                    """row => {
                        const text = document.createRange();
                        text.selectNodeContents(row.cells[0]);
                        const line = text.getClientRects()[0];
                        const icon = row.querySelector('td:last-child .fa-solid').getBoundingClientRect();
                        return Math.abs((line.top + line.bottom) / 2 - (icon.top + icon.bottom) / 2);
                    }"""
                )
                assert off <= 2, (table, off)
            drawn.first.hover()
            assert drawn.first.evaluate("icon => getComputedStyle(icon).textDecorationLine") == "none"
            cells = page.locator(f"#{table} tbody td:last-child").all_inner_texts()
            assert not "".join(cells).strip(), cells

    _open(page, webui, POLICIES)
    gaps = page.locator("#policies td:last-child span[aria-hidden]")
    cursors = gaps.evaluate_all("gaps => gaps.map(gap => getComputedStyle(gap).cursor)")
    assert len(cursors) == 5 and "pointer" not in cursors, cursors

    asked: list[str] = []

    def answer(dialog: Dialog) -> None:
        asked.append(dialog.message)
        if len(asked) == 1:
            dialog.dismiss()
        else:
            dialog.accept()

    page.on("dialog", answer)
    _open(page, webui, GROUPS)
    page.get_by_role("button", name="Delete Bob & Carol").click()
    assert asked == ["Are you sure you wish to delete bob & carol?"]
    assert len(stored(policies_vm)["users"]) == 2
    page.get_by_role("button", name="Delete Bob & Carol").click()
    expect(page.locator("#users")).not_to_contain_text("Bob & Carol")
    assert [user["name"] for user in stored(policies_vm)["users"]] == ["Alice"] and len(asked) == 2, asked
    _open(page, webui, POLICIES)
    page.get_by_role("button", name="Move Weekend up").click()
    expect(page.locator("#policies tbody tr").nth(1)).to_contain_text("Weekend")
