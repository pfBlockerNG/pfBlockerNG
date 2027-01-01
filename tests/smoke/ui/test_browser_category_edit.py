"""Tier-B browser tests of the group editor and the feed editor (issue #6119): what only their JavaScript does.

Marker ``ui_browser`` -- NOT in the default run; on a PR only with the ``ui-tests`` label. What a save stores is tested
without a browser in :mod:`test_category_edit`, whose helpers seed the box here.
"""

from __future__ import annotations

import base64
import re
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .feeds_catalog import catalog_feed
from .test_browser_category import JS_TIMEOUT_MS, _open, _shot
from .test_browser_credentials import stored_set  # noqa: F401
from .test_category_edit import (
    CATEGORY_PAGE,
    CFG_DNSBL,
    CFG_FEEDS,
    CFG_IPV4,
    FEED_PAGE,
    FEEDS_PAGE,
    _del_rowid,
    _dnsbl_payload,
    _drop_feeds,
    _free_rowid,
    _ipv4_payload,
    _mk_alias,
    _post_form,
    _rm_alias,
    _save_feed,
    _stored,
    new_source,
)

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
expect = sync_api.expect

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Locator, Page, Route, ViewportSize

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

PHONE: ViewportSize = {"width": 390, "height": 844}
# feeds of the catalog whose name differs from the one in the logs
FOUND_FEED = {"ipv4": "abuse_feodo_c2", "dnsbl": "easylist_german"}


def _save(page: Page) -> None:
    """Press the form's Save, and wait for the page that follows."""
    with page.expect_navigation(wait_until="load", timeout=JS_TIMEOUT_MS * 6):
        page.locator("#save").click()
    page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)
    assert page.locator(".input-errors").count() == 0, page.locator(".input-errors").inner_text()


def _names(rows: Locator) -> list[str]:
    return [text.strip() for text in rows.locator(".pfb-entry-name").all_inner_texts()]


def _add_panel(page: Page, kind: str) -> Locator:
    """Open the panel that adds an entry, choose what to add, and return its part of the panel."""
    if page.locator("#pfb_add_panel").is_hidden():
        page.locator("#addsource").click()
    page.locator(f"#pfb_add_panel [data-add={kind}]").click()
    return page.locator(f"#pfb_add_panel [data-kind={kind}]")


def _add_found(page: Page, kind: str, term: str) -> None:
    """Add the first entry that the panel finds for ``term``."""
    field = _add_panel(page, kind).locator("input[type=search]")
    field.click()
    field.press_sequentially(term)
    page.locator(".ui-autocomplete:visible .ui-menu-item", has_text=term).first.click()
    expect(field).to_have_value("")


def _no_sideways_scroll(page: Page) -> None:
    width, seen = page.evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]")
    assert width <= seen, f"the page is {width}px wide on a screen of {seen}px"


@pytest.mark.parametrize(
    ("toggle", "fields"),
    [
        ("autoaddr_in", ("aliasaddr_in", "autonot_in")),
        ("autoaddr_out", ("aliasaddr_out", "autonot_out")),
        ("autoports_in", ("aliasports_in",)),
        ("autoports_out", ("aliasports_out",)),
    ],
)
def test_a_custom_port_or_address_is_open_only_while_it_is_on(
    browser_page: Page, webui: WebUI, toggle: str, fields: tuple[str, ...]
) -> None:
    """The panel is collapsed, so its checkbox has no place to click: the click is sent to the element."""
    page = browser_page
    _open(page, webui, f"{CATEGORY_PAGE}?type=ipv4&rowid=9999")
    box = page.locator(f"#{toggle}")
    for on in (False, True, False):
        if on or box.is_checked():
            box.evaluate("el => el.click()")
        expect(box).to_be_checked(checked=on)
        for field in fields:
            expect(page.locator(f"#{field}")).to_be_enabled(enabled=on, timeout=JS_TIMEOUT_MS)


def test_a_network_alias_is_refused_as_a_port(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A save with an alias of the wrong type is refused with a message, not saved without it (issue #5979)."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4)
    rules = {"autoports_in": "on", "autoproto_in": "tcp"}
    try:
        _mk_alias(vm, "smkwrongnet", "network", "192.0.2.0/24")
        payload = _ipv4_payload(rowid, "smkwrong", aliasports_in="smkwrongnet", **rules)
        _post_form(webui, payload, expect_rejection="enter the name of a port alias.")
        assert _stored(vm, f"{CFG_IPV4}/{rowid}") is None
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)
        _rm_alias(vm, "smkwrongnet")


def test_entries_are_found_added_moved_and_removed(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """A group's entries, as a user changes them, are stored as the table shows them.

    Given: a group in its own order with two Custom Sources, one of them off, and a third source outside it
    When:  the third is found with the search field, twice, and moved first by its anchor; all are turned on; the first
           is dragged to the end
    Then:  the third is there once, each step shows its order, and a save stores it; an entry removed is gone
    """
    page, vm = browser_page, smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4)
    try:
        entries = new_source("192.0.2.1", "smkone") | new_source("192.0.2.2", "smktwo", row=1, state="Disabled")
        _post_form(webui, _ipv4_payload(rowid, "smkbrowser", sort="no-sort", **entries))
        _save_feed(webui, "ipv4", query={"new": "typed"}, name="smkthree", text="192.0.2.3")

        _open(page, webui, f"{CATEGORY_PAGE}?type=ipv4&rowid={rowid}")
        rows = page.locator("#pfb_entries > tbody > tr")
        assert _names(rows) == ["smkone", "smktwo"]
        state = rows.nth(1).locator("[name^=state-]").bounding_box()
        assert state is not None and state["width"] >= 70, f"the state of an entry cannot be read: {state}"
        for _ in range(2):
            _add_found(page, "list", "smkthree")
            expect(rows).to_have_count(3, timeout=JS_TIMEOUT_MS)

        rows.nth(2).locator(".pfb-reorder-chk").check()
        rows.nth(0).locator(".pfb-reorder-anchor").click()
        assert _names(rows) == ["smkthree", "smkone", "smktwo"]
        page.locator("#enableall").click()
        expect(rows.nth(2).locator("[name^=state-]")).to_have_value("Enabled")
        expect(page.locator("#enableall")).to_be_hidden()  # there is nothing left to turn on

        grip, end = rows.nth(0).locator("td").first.bounding_box(), rows.nth(2).bounding_box()
        assert grip is not None and end is not None
        page.mouse.move(grip["x"] + 3, grip["y"] + 3)  # the padding: a link or a field would not start a drag
        page.mouse.down()
        page.mouse.move(grip["x"] + 3, grip["y"] + 23, steps=5)
        page.mouse.move(end["x"] + end["width"] / 2, end["y"] + end["height"] + 5, steps=10)
        page.mouse.up()
        assert _names(rows) == ["smkone", "smktwo", "smkthree"]
        _shot(page, screenshot_dir, "group_editor")

        _save(page)
        assert _names(rows) == ["smkone", "smktwo", "smkthree"]
        ids = [helpers.stored_feed(vm, "v4", name)["id"] for name in ("smkone", "smktwo", "smkthree")]
        stored = _stored(vm, f"{CFG_IPV4}/{rowid}/item")
        assert [(entry["feed"], entry["state"]) for entry in stored] == [(feed, "Enabled") for feed in ids]

        rows.nth(1).locator(".pfb-entry-remove").click()
        _save(page)
        assert [entry["feed"] for entry in _stored(vm, f"{CFG_IPV4}/{rowid}/item")] == [ids[0], ids[2]]

        page.set_viewport_size(PHONE)
        _open(page, webui, f"{CATEGORY_PAGE}?type=ipv4&rowid={rowid}")
        _no_sideways_scroll(page)
        _shot(page, screenshot_dir, "group_editor_phone")
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)
        _drop_feeds(vm, "ipv4", "smkone", "smktwo", "smkthree")


@pytest.mark.parametrize("gtype", ["ipv4", "dnsbl"])
def test_the_form_of_a_group_has_a_label_for_each_field_and_a_table_as_wide_as_its_panel(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, gtype: str
) -> None:
    """Issue #6700: the layout that pfSense's own pages have.

    Given: the editor of a new group
    When:  it is opened on a desktop
    Then:  Name and Description have a row each, no row is there only for an info button, the table is as wide as its
           panel, and nothing repeats the notice about pending changes
    """
    page = browser_page
    _open(page, webui, f"{CATEGORY_PAGE}?type={gtype}&rowid=9999")
    for field, label in (("aliasname", "Name"), ("description", "Description")):
        row = page.locator(".form-group").filter(has=page.locator(f"#{field}"))
        expect(row.locator("label.control-label")).to_have_text(label)
        expect(row.locator("input")).to_have_count(1)

    panel, table = page.locator("#groupentries").bounding_box(), page.locator("#pfb_entries").bounding_box()
    assert panel is not None and table is not None
    assert table["width"] > panel["width"] - 40, f"the table takes {table['width']}px of {panel['width']}px"
    guide = page.locator("#groupentries [id^=showinfo]:visible")
    expect(guide).to_have_count(1)
    beside, icon = page.locator("#addsource").bounding_box(), guide.bounding_box()
    assert beside is not None and icon is not None
    assert abs(beside["y"] - icon["y"]) < 15, "the info button is not in the row of the other buttons"
    guide.click()
    expect(page.get_by_text("A feed can be in several groups and is downloaded once.")).to_be_visible()

    expect(page.locator(".bs-callout")).to_have_count(0)
    _shot(page, screenshot_dir, f"group_editor_new_{gtype}")


def test_the_script_columns_are_there_only_for_a_country_or_an_as_number(browser_page: Page, webui: WebUI) -> None:
    """Issue #6700: a feed has its scripts on its own page, so a group of feeds has nothing to show in these columns."""
    page = browser_page
    _open(page, webui, f"{CATEGORY_PAGE}?type=ipv4&rowid=9999")
    script = page.locator("#pfb_entries th", has_text="Pre-Process Script")
    expect(script).to_be_hidden()
    page.evaluate(
        "() => ['feed|smk', 'country|NL'].forEach(value =>"
        " pfb_group_entry_add(document, {value: value, name: 'smk', kind: 'smk', action: ''}))"
    )
    expect(script).to_be_visible()
    expect(page.locator("#script_pre-1")).to_be_visible()
    page.locator("#pfb_entries .pfb-entry-remove").last.click()
    expect(script).to_be_hidden()


@pytest.mark.parametrize("gtype", ["ipv4", "dnsbl"])
def test_the_entries_of_a_group_fit_a_phone(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path, gtype: str
) -> None:
    """Issue #6700: a table cut off at the edge hides the remove icon, and nothing says that it scrolls.

    Given: a group in the user's own order, so that its rows have the controls to move them too
    When:  its editor is opened on a phone, with entries of each shape
    Then:  every control of every row is inside the table's panel, and the table does not scroll
    """
    page, vm = browser_page, smoke_vm
    config, payload = (CFG_IPV4, _ipv4_payload) if gtype == "ipv4" else (CFG_DNSBL, _dnsbl_payload)
    rowid = _free_rowid(vm, config)
    entries = ["feed|smk_a_feed_with_a_rather_long_name_of_48_letters", "new|domains|MjAyNg=="]
    try:
        _post_form(webui, payload(rowid, "smkphone", sort="no-sort"))
        page.set_viewport_size(PHONE)
        _open(page, webui, f"{CATEGORY_PAGE}?type={gtype}&rowid={rowid}")
        # pfSense puts an empty row in an empty table, and there is nothing to move in it
        expect(page.locator("#pfb_entries .pfb-reorder-ctl")).to_have_count(0)
        page.evaluate(
            """values => values.forEach(value => pfb_group_entry_add(document, {
                value: value, name: value.split('|')[1], action: '',
                kind: 'Predefined feed, added with this group'}))""",
            entries + (["country|NL"] if gtype == "ipv4" else []),
        )
        page.evaluate("() => pfb_reorder_init('#pfb_entries > tbody', '.pfb-entry', null, false, {})")
        _shot(page, screenshot_dir, f"group_editor_phone_{gtype}")
        rows = page.locator("#pfb_entries tr.pfb-entry")
        expect(rows).to_have_count(3 if gtype == "ipv4" else 2)
        cut = page.locator("#pfb_entries").evaluate(
            """table => {
                const panel = table.parentElement.getBoundingClientRect();
                return [...table.querySelectorAll('select, button, input:not([type=hidden]), .pfb-entry-remove')]
                    .filter(control => {
                        const box = control.getBoundingClientRect();
                        return box.width === 0 || box.left < panel.left || box.right > panel.right;
                    }).map(control => control.id || control.className);
            }"""
        )
        assert cut == [], cut
        assert (
            page.locator("#pfb_entries").evaluate("t => t.parentElement.scrollWidth - t.parentElement.clientWidth") == 0
        )
        if gtype == "ipv4":
            assert "Pre-Process Script" in rows.last.locator(".pfb-entry-script").first.evaluate(
                "cell => getComputedStyle(cell, '::before').content"
            )
    finally:
        _del_rowid(vm, config, rowid)


@pytest.mark.parametrize("width", [1280, 1024, 800, 390])
def test_the_label_of_a_feed_with_a_long_name_stays_in_its_column(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, width: int
) -> None:
    """Issue #6700: the label "Add <feed> To" names the feed, and a feed's name has no space to break at."""
    page = browser_page
    feed = catalog_feed("dnsbl", "7a8286d7-6f61-4950-8e63-f0e1856d7624")
    page.set_viewport_size({"width": width, "height": 900})
    _open(page, webui, f"{CATEGORY_PAGE}?type=dnsbl&act=add&atype={feed['id']}")
    label = page.locator(".form-group", has=page.locator("#pfb_add_to")).locator("label.control-label")
    expect(label).to_contain_text(feed["header"])
    _shot(page, screenshot_dir, f"group_editor_long_feed_name_{width}")
    text, column = label.evaluate(
        """label => {
            const range = document.createRange();
            range.selectNodeContents(label);
            const [text, column] = [range.getBoundingClientRect(), label.getBoundingClientRect()];
            return [[text.left, text.right], [column.left, column.right]];
        }"""
    )
    assert column[0] - 1 <= text[0] and text[1] <= column[1] + 1, f"text {text}, column {column}"


def test_only_a_custom_source_offers_no_aaaa(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """An added Custom Source of domains has the action No AAAA to choose, one of regular expressions has not, and what
    was chosen is stored and shown again."""
    page, vm = browser_page, smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    typed = {"new": "typed"}
    try:
        _save_feed(webui, "dnsbl", query=typed, name="smkv4only", text=".smk-v4only.example", contentkind="domains")
        _save_feed(webui, "dnsbl", query=typed, name="smkpattern", text="^smk-ads", contentkind="regex")
        _post_form(webui, _dnsbl_payload(rowid, "smknoaaaa", sort="no-sort"))

        _open(page, webui, f"{CATEGORY_PAGE}?type=dnsbl&rowid={rowid}")
        rows = page.locator("#pfb_entries tr.pfb-entry")
        for count, name in enumerate(("smkv4only", "smkpattern"), start=1):
            _add_found(page, "list", name)
            expect(rows).to_have_count(count, timeout=JS_TIMEOUT_MS)
        actions = page.locator("#pfb_entries [name^=action-]")
        expect(actions.nth(0).locator("option")).to_have_text(["Deny", "Permit", "No AAAA"])
        expect(actions.nth(1).locator("option")).to_have_text(["Deny", "Permit"])
        actions.nth(0).select_option("NoAAAA")
        _save(page)

        expect(actions.nth(0)).to_have_value("NoAAAA")
        assert [e["action"] for e in _stored(vm, f"{CFG_DNSBL}/{rowid}/item")] == ["NoAAAA", "Deny"]
        _shot(page, screenshot_dir, "group_editor_no_aaaa")
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)
        _drop_feeds(vm, "dnsbl", "smkv4only", "smkpattern")


def test_a_found_feed_starts_with_its_action(browser_page: Page, webui: WebUI) -> None:
    """Issue #6558: a DNSBL feed added with the search field starts with the action that the server gives it.

    The shipped catalog has no DNSBL list to allow, so the server's own answer is changed to one.

    Given: the editor of a new DNSBL group, and a feed of the catalog that the server says to deny
    When:  the feed is added as it is, and another once the answer says to allow it
    Then:  the first row says Deny and the second Permit
    """
    page = browser_page
    served: dict[str, str] = {}

    def allow_adguard(route: Route) -> None:
        response = route.fetch()
        found = response.json()
        for item in found:
            name = next((n for n in ("OISD", "AdGuard_DNS_Filter") if n == item["name"] or f">{n}<" in str(item)), "")
            if name:
                served[name] = item["action"]
            if name == "AdGuard_DNS_Filter":
                item["action"] = "Permit"
        route.fulfill(response=response, json=found)

    page.route(re.compile(r"[?&]term="), allow_adguard)
    _open(page, webui, f"{CATEGORY_PAGE}?type=dnsbl&rowid=9999")
    rows = page.locator("#pfb_entries > tbody > tr")
    before = rows.count()
    for n, (term, action) in enumerate([("OISD", "Deny"), ("AdGuard_DNS_Filter", "Permit")]):
        _add_found(page, "feed", term)
        expect(rows).to_have_count(before + n + 1, timeout=JS_TIMEOUT_MS)
        expect(rows.last.locator("[name^=action-]")).to_have_value(action)
    assert served == {"OISD": "Deny", "AdGuard_DNS_Filter": "Deny"}, "what the server itself said"


def test_enter_never_adds_an_entry_of_an_older_search(browser_page: Page, webui: WebUI) -> None:
    """Issue #6714: the menu shows what was found for the text in the field, and nothing while that is being looked up.

    Given: the menu with every feed, one of them highlighted
    When:  the user types on and presses Enter before the server has answered
    Then:  the older menu is gone and Enter adds nothing; the answer then holds only what was typed
    """
    page = browser_page
    _open(page, webui, f"{CATEGORY_PAGE}?type=ipv4&rowid=9999")
    field = _add_panel(page, "feed").locator("input")
    field.click()
    found = page.locator(".ui-autocomplete:visible .ui-menu-item")
    expect(found.nth(5)).to_be_visible(timeout=JS_TIMEOUT_MS)
    field.press("ArrowDown")
    held: list[Route] = []
    released = False
    page.route(re.compile(r"[?&]term="), lambda route: route.continue_() if released else held.append(route))
    short = catalog_feed("ipv4", FOUND_FEED["ipv4"])["header"]
    field.press_sequentially(short)
    expect(found).to_have_count(0)
    field.press("Enter")
    expect(page.locator("#pfb_entries tr.pfb-entry")).to_have_count(0)
    released = True  # the menu may ask only now
    for route in held:
        route.continue_()
    expect(found.first).to_be_visible(timeout=JS_TIMEOUT_MS)
    assert all(short in text for text in found.all_inner_texts()), found.all_inner_texts()


def test_enter_in_the_panel_does_not_save(browser_page: Page, webui: WebUI) -> None:
    page = browser_page
    _open(page, webui, f"{CATEGORY_PAGE}?type=dnsbl&rowid=9999")
    page.locator("#aliasname").fill("smknotsaved")
    page.evaluate("window.smkSamePage = true")
    for kind, field in (("feed", "#pfb_add_feed"), ("new", "#pfb_new_name")):
        _add_panel(page, kind)
        if kind == "new":
            page.locator("#pfb_new_text").fill("smk-not-saved.example")
        page.locator(field).fill("no such entry")
        page.locator(field).press("Enter")
        page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS)
        assert page.evaluate("window.smkSamePage"), f"Enter in {field} sent the form"
    # in the form of a new list, it adds: here a list that cannot be one
    expect(page.locator("#pfb_new_errors")).to_contain_text("Name can only have letters")
    expect(page.locator("#pfb_new_name")).to_be_focused()


def test_a_new_list_does_not_change_while_it_is_checked(browser_page: Page, webui: WebUI) -> None:
    """Issue #6714: until the server has answered, the panel takes neither a second list nor other lines.

    Given: a new list whose check has no answer yet
    When:  the user presses Enter in its name again, and goes on to the description
    Then:  one list joins the table, and the user stays in the description
    """
    page = browser_page
    _open(page, webui, f"{CATEGORY_PAGE}?type=ipv4&rowid=9999")
    form = _add_panel(page, "new")
    name, text = form.locator("#pfb_new_name"), form.locator("#pfb_new_text")
    name.fill("smktwice")
    text.fill("192.0.2.1")
    held: list[Route] = []
    page.route("**/pfblockerng_category_edit.php?type=ipv4", lambda route: held.append(route))
    name.press("Enter")
    expect(text).to_be_disabled()
    expect(name).to_be_disabled()
    page.keyboard.press("Enter")
    page.locator("#description").fill("typed on")
    assert len(held) == 1, [route.request.post_data for route in held]
    held[0].continue_()
    expect(page.locator("#pfb_entries tr.pfb-entry")).to_have_count(1, timeout=JS_TIMEOUT_MS)
    expect(page.locator("#description")).to_be_focused()
    expect(text).to_be_enabled()
    expect(text).to_have_value("")


@pytest.mark.parametrize(
    ("gtype", "kinds"),
    [
        ("ipv4", ["Feed", "Country (GeoIP)", "AS Number", "Existing Custom List", "New Custom List"]),
        ("dnsbl", ["Feed", "DNSBL Category", "Existing Custom List", "New Custom List"]),
    ],
)
def test_the_panel_says_what_can_be_added_and_fits_a_phone(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, gtype: str, kinds: list[str]
) -> None:
    """Issue #6714: one control adds everything that a group of the type can have.

    Given: the editor of a new group
    When:  Add Source is pressed, and each kind is chosen, on a desktop and on a phone
    Then:  each kind shows its own fields alone, each field has a label, no control is cut off, and Close
           closes the panel
    """
    page = browser_page
    for viewport, name in ((None, "desktop"), (PHONE, "phone")):
        if viewport:
            page.set_viewport_size(viewport)
        _open(page, webui, f"{CATEGORY_PAGE}?type={gtype}&rowid=9999")
        panel = page.locator("#pfb_add_panel")
        expect(panel).to_be_hidden()
        # pfSense puts an empty row in an empty table
        expect(page.locator("#pfb_entries > tbody > tr:visible")).to_have_count(0)
        page.locator("#addsource").click()
        expect(page.locator("#addsource")).to_have_attribute("aria-expanded", "true")
        buttons = panel.locator("[data-add]")
        expect(buttons).to_have_text(kinds)
        for button in buttons.all():
            button.click()
            expect(button).to_have_attribute("aria-pressed", "true")
            shown = panel.locator("[data-kind]:visible")
            expect(shown).to_have_count(1)
            fields = shown.locator("input, select, textarea")
            for field in fields.all():
                assert field.evaluate("el => el.labels.length") == 1, field.get_attribute("id")
                inner, box = panel.locator(".pfb-add-kinds").bounding_box(), field.bounding_box()
                assert inner is not None and box is not None
                wanted = (
                    0.98 if viewport or field.get_attribute("id") not in ("pfb_new_name", "pfb_new_content") else 0.1
                )
                assert box["width"] > wanted * inner["width"], f"{field.get_attribute('id')}: {box} in {inner}"
            left = [box["x"] for button in buttons.all() if (box := button.bounding_box())]
            assert left.count(min(left)) >= (3 if viewport and gtype == "ipv4" else 1), (
                f"the buttons are not in line: {left}"
            )
            cut = panel.evaluate(
                """panel => {
                    const box = panel.getBoundingClientRect();
                    return [...panel.querySelectorAll('button, input, select, textarea, a')]
                        .filter(el => el.offsetParent && el.getBoundingClientRect().right > box.right)
                        .map(el => el.id || el.textContent);
                }"""
            )
            assert cut == [], cut
            _no_sideways_scroll(page)
            _shot(page, screenshot_dir, f"add_source_{gtype}_{button.get_attribute('data-add')}_{name}")
            if gtype == "dnsbl" and button.get_attribute("data-add") == "new":  # issue #6758: the same help
                domains = shown.locator("[data-content=domains]")
                expect(domains).to_contain_text("Start a line with a dot")
                expect(domains.locator("li").first).to_be_hidden()
                domains.get_by_title("More information").click()
                expect(domains.locator("li").last).to_be_visible(timeout=JS_TIMEOUT_MS)
                _no_sideways_scroll(page)
                _shot(page, screenshot_dir, f"add_source_{gtype}_help_{name}")
        feed = catalog_feed(gtype, FOUND_FEED[gtype])
        long_name, short = feed["feed"], feed["header"]
        _add_panel(page, "feed").locator("input").press_sequentially(short)
        found = page.locator(".ui-autocomplete:visible .ui-menu-item")
        expect(found.first).to_contain_text(short, timeout=JS_TIMEOUT_MS)
        expect(found.first).to_contain_text("Predefined")
        names = found.first.evaluate("li => [...li.querySelectorAll('b, small')].map(el => el.textContent)")
        assert names[:2] == [long_name, f"[short name: {short}]"], names
        expect(found.first.locator("small code")).to_have_text(short)
        spoken = found.first.get_attribute("aria-label") or ""
        assert spoken.startswith(f"{long_name} [short name: {short}]"), spoken
        assert spoken.endswith(" Predefined"), spoken
        _no_sideways_scroll(page)
        _shot(page, screenshot_dir, f"add_source_{gtype}_found_{name}")
        page.keyboard.press("Escape")
        expect(panel.locator("#pfb_new_editor")).to_have_text(re.compile("Need schedule or scripts"))
        expect(panel.locator("#pfb_new_editor")).to_have_attribute(
            "href", f"/pfblockerng/pfblockerng_feed_edit.php?type={gtype}&new=typed"
        )
        page.locator("#pfb_add_close").click()
        expect(panel).to_be_hidden()
        expect(page.locator("#addsource")).to_be_focused()


@pytest.mark.parametrize("gtype", ["ipv4", "dnsbl"])
def test_a_new_custom_list_is_checked_then_added_and_saved_with_the_group(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path, gtype: str
) -> None:
    """Issue #6714: a Custom List is typed in the group's own page.

    Given: the editor of a group, with a change that is not saved
    When:  the group is saved while a new Custom List is typed but not added; the list, which has a wrong line, is
           added, then the line is corrected and the list added again, and the group is saved
    Then:  the first save is stopped and the panel says why; the panel names the wrong line and nothing joins the table;
           the corrected list does, the keyboard is back at the name, and the list is stored with the group, with its
           content and its text
    """
    page, vm = browser_page, smoke_vm
    config, payload = (CFG_IPV4, _ipv4_payload) if gtype == "ipv4" else (CFG_DNSBL, _dnsbl_payload)
    wrong, right, what = (
        ("192.0.2.1\nx y", "192.0.2.1 # réseau\n198.51.100.0/24", 'Line 2: "x y" is not an address')
        if gtype == "ipv4"
        else ("^ads\n(", "^smk-ads\\. # réseau", "Line 2 is not a regular expression")
    )
    rowid = _free_rowid(vm, config)
    try:
        _post_form(webui, payload(rowid, "smkpanel", sort="no-sort"))
        _open(page, webui, f"{CATEGORY_PAGE}?type={gtype}&rowid={rowid}")
        page.locator("#description").fill("not saved yet")
        rows = page.locator("#pfb_entries tr.pfb-entry")
        form = _add_panel(page, "new")
        form.locator("#pfb_new_name").fill("smktyped")
        if gtype == "dnsbl":
            form.locator("#pfb_new_content").select_option("regex")
        form.locator("#pfb_new_text").fill(wrong)
        page.locator("#pfb_add_close").click()
        page.locator("#save").click()
        expect(form.locator("#pfb_new_errors")).to_have_text(
            "This list is not in the group yet. Click Add to Group, or clear its entries."
        )
        expect(form.locator("#pfb_new_text")).to_have_value(wrong)
        expect(form.locator("#pfb_new_text")).to_be_focused()
        form.locator("#pfb_new_add").click()
        expect(form.locator("#pfb_new_errors")).to_contain_text(what, timeout=JS_TIMEOUT_MS)
        expect(rows).to_have_count(0)
        expect(form.locator("#pfb_new_add")).to_be_focused()
        _shot(page, screenshot_dir, f"add_source_{gtype}_error")

        form.locator("#pfb_new_text").fill(right)
        form.locator("#pfb_new_add").click()
        expect(rows).to_have_count(1, timeout=JS_TIMEOUT_MS)
        expect(form.locator("#pfb_new_errors")).to_be_hidden()
        expect(form.locator("#pfb_new_text")).to_have_value("")
        expect(form.locator("#pfb_new_name")).to_be_focused()
        expect(rows.locator("[name^=name-]")).to_have_value("smktyped")
        expect(rows).to_contain_text("New Custom List, saved with this group")
        ends = page.locator("#pfb_entries").evaluate(
            "table => ['th', '.pfb-entry > td'].map(cell => Math.round(Math.max("
            "...[...table.querySelectorAll(cell)].map(el => el.getBoundingClientRect().right))))"
        )
        assert ends[0] == ends[1], f"the header ends at {ends[0]} and the rows at {ends[1]}"
        _shot(page, screenshot_dir, f"add_source_{gtype}_added")

        _save(page)
        assert _names(rows) == ["smktyped"]
        expect(page.locator("#description")).to_have_value("not saved yet")
        feed = helpers.stored_feed(vm, "v4" if gtype == "ipv4" else "dnsbl", "smktyped")
        assert base64.b64decode(feed["text"]).decode().replace("\r\n", "\n") == right
        assert feed.get("content") == (None if gtype == "ipv4" else "regex")
    finally:
        _del_rowid(vm, config, rowid)
        _drop_feeds(vm, gtype, "smktyped")


def test_the_time_of_a_feed_is_open_as_its_frequency_needs(
    browser_page: Page, webui: WebUI, screenshot_dir: Path
) -> None:
    """Hourly has only a minute of its own, daily an hour too, and only Weekly a weekday."""
    page = browser_page
    _open(page, webui, f"{FEED_PAGE}?type=ipv4")
    own, cron = page.locator("#schedule_override"), page.locator("#cron")

    def expect_open(*parts: str) -> None:
        for part in ("weekday", "hour", "minute"):
            expect(page.locator(f"#schedule_{part}")).to_be_enabled(enabled=part in parts, timeout=JS_TIMEOUT_MS)

    expect(own).not_to_be_checked()
    expect_open()
    own.check()
    expect_open("hour", "minute")
    cron.select_option("Weekly")
    expect_open("weekday", "hour", "minute")
    _shot(page, screenshot_dir, "feed_editor")
    cron.select_option("01hour")
    expect_open("minute")
    own.uncheck()
    expect_open()


@pytest.mark.usefixtures("stored_set")
def test_the_credential_fields_follow_the_chosen_set(browser_page: Page, webui: WebUI, screenshot_dir: Path) -> None:
    """Without a credential set there is no authentication; each kind of authentication has its own fields."""
    page = browser_page
    _open(page, webui, f"{FEED_PAGE}?type=ipv4")
    columns = ("auth", "basic_user", "basic_password", "bearer", "headers")

    def expect_visible(*visible: str) -> None:
        for column in columns:
            expect(page.locator(f"#{column}")).to_be_visible(visible=column in visible, timeout=JS_TIMEOUT_MS)

    expect_visible()
    page.locator("#credential").select_option("smokeset")
    expect_visible("auth", "headers")
    page.locator("#auth").select_option("basic")
    expect_visible("auth", "headers", "basic_user", "basic_password")
    _shot(page, screenshot_dir, "feed_editor_credentials")
    page.locator("#auth").select_option("bearer")
    expect_visible("auth", "headers", "bearer")
    page.locator("#credential").select_option("")
    expect_visible()
    expect(page.locator("#auth")).to_have_value("none")


@pytest.mark.usefixtures("stored_set")
def test_the_tls_settings_need_a_feed_without_a_credential_set(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """Issue #6582: both are off on a new feed, and what is saved is shown there and in the list of feeds.

    A credential set turns them off, closes them and says why.
    """
    page, vm = browser_page, smoke_vm
    _open(page, webui, f"{FEED_PAGE}?type=ipv4")
    skip, old, why = page.locator("#skip_cert"), page.locator("#old_tls"), page.locator(".pfb-tls-none")

    def expect_open(is_open: bool) -> None:
        for box in (skip, old):
            expect(box).to_be_enabled(enabled=is_open, timeout=JS_TIMEOUT_MS)
            expect(box).not_to_be_checked()
        expect(why.first).to_be_visible(visible=not is_open)
        expect(page.locator(".pfb-tls-help").first).to_be_visible(visible=is_open)

    expect_open(True)
    skip.check()
    old.check()
    _shot(page, screenshot_dir, "feed_editor_tls")
    page.locator("#credential").select_option("smokeset")
    expect_open(False)
    _shot(page, screenshot_dir, "feed_editor_tls_credential_set")
    page.locator("#credential").select_option("")
    expect_open(True)

    try:
        feeds = (("smktlsboth", ("skip_cert", "old_tls")), ("smktlsold", ("old_tls",)), ("smktlsnone", ()))
        for name, on in feeds:
            _open(page, webui, f"{FEED_PAGE}?type=ipv4")
            page.locator("#name").fill(name)
            page.locator("#url").fill("https://192.0.2.7/list.txt")
            for cell in on:
                page.locator(f"#{cell}").check()
            _save(page)
            feed = next(f for f in _stored(vm, CFG_FEEDS["ipv4"]) if f["name"] == name)
            assert {cell: feed.get(cell) for cell in ("skip_cert", "old_tls")} == {
                "skip_cert": "on" if "skip_cert" in on else None,
                "old_tls": "on" if "old_tls" in on else None,
            }
        for size in ("desktop", "phone"):
            if size == "phone":
                page.set_viewport_size(PHONE)
            _open(page, webui, f"{FEEDS_PAGE}?type=ipv4")
            for name, on in feeds:
                row = page.locator("#pfb_feeds tr", has_text=name)
                expect(row.get_by_text("No certificate check")).to_have_count(int("skip_cert" in on))
                expect(row.get_by_text("TLS 1.0 and 1.1 allowed")).to_have_count(int("old_tls" in on))
            _no_sideways_scroll(page)
            _shot(page, screenshot_dir, f"feeds_page_tls_{size}")
        page.locator("#pfb_feeds a", has_text="smktlsold").first.click()
        page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)
        expect(old).to_be_checked()
        expect(skip).not_to_be_checked()
        _no_sideways_scroll(page)
        _shot(page, screenshot_dir, "feed_editor_tls_phone")
    finally:
        _drop_feeds(vm, "ipv4", "smktlsboth", "smktlsold", "smktlsnone")


def test_the_help_follows_the_content_of_a_custom_source(
    browser_page: Page, webui: WebUI, screenshot_dir: Path
) -> None:
    """Only the help of the chosen content is there (issue #6162)."""
    page = browser_page
    _open(page, webui, f"{FEED_PAGE}?type=dnsbl&new=typed")
    for chosen in ("domains", "regex", "tlds"):
        page.locator("#contentkind").select_option(chosen)
        for content in ("domains", "regex", "tlds"):
            help_text = page.locator(f"[data-content={content}]")
            expect(help_text).to_be_visible(visible=content == chosen, timeout=JS_TIMEOUT_MS)
        _shot(page, screenshot_dir, f"custom_source_{chosen}")
        shown = page.locator(f"[data-content={chosen}]")
        rules = shown.locator("li")
        expect(shown.get_by_title("More information")).to_have_count(0 if chosen == "tlds" else 1)
        if chosen != "tlds":  # issue #6758: the rules open below what one always sees
            expect(rules.first).to_be_hidden()
            shown.get_by_title("More information").click()
            expect(rules.last).to_be_visible(timeout=JS_TIMEOUT_MS)
            _shot(page, screenshot_dir, f"custom_list_help_{chosen}")


@pytest.mark.parametrize("gtype", ["ipv4", "dnsbl"])
def test_a_custom_source_fits_a_phone(browser_page: Page, webui: WebUI, screenshot_dir: Path, gtype: str) -> None:
    """The text has room to type in, and nothing makes the page wider than the screen."""
    page = browser_page
    page.set_viewport_size(PHONE)
    _open(page, webui, f"{FEED_PAGE}?type={gtype}&new=typed")
    editor = page.locator(".cm-editor, #text").locator("visible=true").first
    box = editor.bounding_box()
    assert box is not None and box["width"] >= 250 and box["height"] >= 150, box
    _no_sideways_scroll(page)
    _shot(page, screenshot_dir, f"custom_source_phone_{gtype}")


def test_only_an_unused_feed_can_be_deleted_and_it_asks_first(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """Delete is offered for the feed that no group has; it goes only when the question is answered with yes."""
    page, vm = browser_page, smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    try:
        _post_form(webui, _dnsbl_payload(rowid, "smkdelgrp") | new_source("smk.example", "smkused"))
        _save_feed(webui, "dnsbl", query={"new": "typed"}, name="smkunused", text="smk2.example")
        _open(page, webui, f"{FEEDS_PAGE}?type=dnsbl")
        used = page.locator("#pfb_feeds tr", has_text="smkused")
        unused = page.locator("#pfb_feeds tr", has_text="smkunused")
        expect(used).to_contain_text("smkdelgrp")
        expect(used.locator("[name=delete]")).to_have_count(0)
        _shot(page, screenshot_dir, "feeds_page")

        page.once("dialog", lambda dialog: dialog.dismiss())
        unused.locator("[name=delete]").click()
        expect(unused).to_have_count(1)
        page.once("dialog", lambda dialog: dialog.accept())
        with page.expect_navigation(wait_until="load", timeout=JS_TIMEOUT_MS * 6):
            unused.locator("[name=delete]").click()
        expect(unused).to_have_count(0)
        assert "smkunused" not in [feed["name"] for feed in _stored(vm, CFG_FEEDS["dnsbl"])]

        page.set_viewport_size(PHONE)
        _open(page, webui, f"{FEEDS_PAGE}?type=dnsbl")
        _no_sideways_scroll(page)
        _shot(page, screenshot_dir, "feeds_page_phone")
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)
        _drop_feeds(vm, "dnsbl", "smkused", "smkunused")
