"""Tier-B browser test (ADR-16 Phase 5): the Feeds IPv4/IPv6/DNSBL sub-tabs.

The visual replacement for the OLD maintainer manual smoke (ADR-16 §7): instead of
a human eyeballing the split Feeds page, a headless Chromium on the live ADR-04
smoke VM opens ``pfblockerng_feeds.php?type=ipv4|ipv6|dnsbl`` (reusing the Phase-1
authenticated session — the injected ``PHPSESSID`` cookie, no second login) and
asserts, per type:

* the SECOND sub-tab row ``[IPv4 | IPv6 | DNSBL]`` is present (all three sub-tab
  anchors, pointing at ``pfblockerng_feeds.php?type=...``), and
* the requested type's sub-tab is the ACTIVE one (its ``<li>`` carries pfSense's
  ``active`` class — emitted by ``display_top_tabs`` for the highlighted tab), and
* the page lists ONLY that type's catalog, and

a per-tab full-page screenshot is written to the ``screenshot_dir`` artifact tree
(the visual record for review — an artifact, not an asserted baseline).

The split is the only ``src/`` change in ADR-16 (Phase 3); this test is the
``ui_browser`` half of its affected-flow coverage (the Tier-A render oracle —
``test_render_smoke.py`` ``feeds_ipv4``/``feeds_ipv6``/``feeds_dnsbl`` — is the
cheap/hermetic half). No ``src/`` change here.

DOM-FRAGILITY NOTE: ``display_top_tabs`` renders pfSense's standard ``nav-pills``
list; the load-bearing, version-tolerant handles are the anchor ``href`` (carries
``?type=``) and the ``active`` class on the highlighted ``<li>`` — NOT a brittle
DOM path. An ``href*="?type="`` match alone is NOT unique, though: by ADR-16 A4 the
main top bar's own "Feeds" tab AND the breadcrumb also carry ``?type=<active>``, so
the active type's query string appears in THREE anchors. The sub-tab row is the only
``<ul class="nav …">`` that contains ALL THREE type anchors at once — so we locate
that row first (``_subtab_nav``) and scope the presence/active assertions to it.

NO fixed sleeps: every assertion uses Playwright auto-waiting / ``count()`` after
``networkidle``. Playwright is imported lazily via ``pytest.importorskip`` so
collecting this module without it installed does not hard-error.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .conftest import mask_page_identity, wait_for_document_ready
from .feeds_catalog import BUNDLE
from .test_category_edit import CFG_IPV4, _del_rowid, _free_rowid, _ipv4_payload, _post_form

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
expect = sync_api.expect

if TYPE_CHECKING:
    from playwright.sync_api import Locator, Page, Route

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

# The Feeds page, split into ?type sub-tabs (ADR-16 Phase 3). The base path the three
# sub-tab anchors all point at (with a distinct ?type query each).
FEEDS_BASE = "/pfblockerng/pfblockerng_feeds.php"

# A short, explicit timeout (ms): the page renders server-side, so this is a flake
# ceiling for the post-load DOM, not a wait knob.
JS_TIMEOUT_MS = 10_000


def _open(page: Page, webui: WebUI, path: str) -> None:
    """Navigate the (cookie-authenticated) page to ``path`` and settle the DOM.

    Asserts the load did NOT bounce to the login form -- proving the injected
    session cookie authenticated the browser (no second login). Waits on
    ``networkidle`` so the page is fully rendered before any assertion.
    """
    page.goto(webui.url(path), wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
    page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)
    # The login form carries #usernamefld; its absence proves we are authed.
    assert page.locator("#usernamefld").count() == 0, f"GET {path} showed the login form -- cookie not authenticated"
    wait_for_document_ready(page)


def _shot(page: Page, screenshot_dir: Path, name: str) -> None:
    """Write a full-page screenshot artifact ``<screenshot_dir>/<name>.png``.

    Value-redacts the Plus VM identity from the DOM first (ADR-24 ``mask_page_identity``);
    a strict no-op on a CE leg (empty redaction set), so CE shots are unchanged.
    """
    mask_page_identity(page)
    page.screenshot(path=str(screenshot_dir / f"{name}.png"), full_page=True)


def _subtab_nav(page: Page) -> Locator:
    """The SECOND ``display_top_tabs`` row -- the ``[IPv4 | IPv6 | DNSBL]`` sub-tab ``<ul>``.

    ``display_top_tabs`` renders every tab row as ``<ul class="nav nav-…">``; the page
    has TWO (the main top bar + this sub-tab row), and -- since ADR-16 A4 -- the main
    bar's own "Feeds" tab AND the breadcrumb also carry ``?type=<active>``. So a bare
    ``href*="?type="`` match is NOT unique (three hits for the active type). The sub-tab
    row is the ONLY nav that contains ALL THREE type anchors at once; filter on that.
    Version-tolerant (works for ``nav-pills`` or ``nav-tabs``, independent of the
    surrounding markup).
    """
    nav = page.locator("ul.nav")
    for t in ("ipv4", "ipv6", "dnsbl"):
        nav = nav.filter(has=page.locator(f'a[href*="{FEEDS_BASE}?type={t}"]'))
    return nav


def _subtab_anchor(nav: Locator, gtype: str) -> Locator:
    """The ``?type=<gtype>`` anchor WITHIN the sub-tab row ``nav`` (scoped, so unique)."""
    return nav.locator(f'a[href*="{FEEDS_BASE}?type={gtype}"]')


@pytest.mark.parametrize("gtype", ["ipv4", "ipv6", "dnsbl"])
def test_feeds_subtab_row_active_and_type_scoped(
    browser_page: Page,
    webui: WebUI,
    screenshot_dir: Path,
    gtype: str,
) -> None:
    """Each ``?type`` Feeds tab shows the [IPv4|IPv6|DNSBL] row, highlights itself,
    and lists ONLY its own type.

    Scenario (one parametrization per type -- all three sub-tabs are exercised, so
    this is full branch coverage of the ``?type`` switch, not just one tab):

    Given the Feeds page opened at ``?type=<gtype>``,
    Then all THREE sub-tab anchors (``?type=ipv4|ipv6|dnsbl``) are present (the second
      ``[IPv4 | IPv6 | DNSBL]`` row rendered),
    And the requested type's sub-tab is the ACTIVE one (its ``<li>`` carries the
      ``active`` class ``display_top_tabs`` puts on the highlighted tab) while the
      other two are NOT active -- so the highlight tracks ``?type`` (a real branch,
      not an always-active tab),
    And the predefined feeds on the page are those of ``<gtype>`` alone.
    A per-tab screenshot is written for the visual record (the manual-smoke replacement).
    """
    page = browser_page
    _open(page, webui, f"{FEEDS_BASE}?type={gtype}")

    # The second sub-tab row exists exactly once -- the only nav carrying all three
    # type anchors (A4 makes the top "Feeds" tab + the breadcrumb also carry ?type, so
    # a bare href match is not unique; scope to the sub-tab <ul>).
    nav = _subtab_nav(page)
    expect(nav).to_have_count(1, timeout=JS_TIMEOUT_MS)
    for t in ("ipv4", "ipv6", "dnsbl"):
        expect(_subtab_anchor(nav, t)).to_have_count(1, timeout=JS_TIMEOUT_MS)

    # The requested type's sub-tab is ACTIVE; the other two are not. pfSense's
    # display_top_tabs puts the `active` class on the highlighted tab's <li> (the
    # anchor's parent). Assert via the ancestor <li>'s class -- the version-tolerant
    # handle (the <li> wraps the <a>) -- scoped to the sub-tab row so the A4 self-links
    # in the top bar/breadcrumb don't confuse the match.
    active_li = _subtab_anchor(nav, gtype).locator("xpath=ancestor::li[1]")
    expect(active_li).to_have_class(re.compile(r"\bactive\b"), timeout=JS_TIMEOUT_MS)
    for other in (t for t in ("ipv4", "ipv6", "dnsbl") if t != gtype):
        other_li = _subtab_anchor(nav, other).locator("xpath=ancestor::li[1]")
        expect(other_li).not_to_have_class(re.compile(r"\bactive\b"), timeout=JS_TIMEOUT_MS)

    # The body lists ONLY this type's catalog: each feed on offer, and none of another type.
    shown = page.locator("#pfb_catalog tbody tr").evaluate_all("rows => rows.map(r => r.dataset.id)")
    assert set(shown) == {
        offer["id"]
        for group in BUNDLE["catalog"][gtype].values()
        for feed in group["feeds"]
        if feed.get("status") != "discontinued"
        for offer in (feed, *feed.get("alternate", ()))
        if offer.get("status") != "discontinued"
    }

    _shot(page, screenshot_dir, f"feeds_subtab_{gtype}")


def test_the_catalog_is_searched_sorted_and_filtered(browser_page: Page, webui: WebUI, screenshot_dir: Path) -> None:
    """Issue #6106: the predefined feeds are in categories, which a search, the filters and the sorting work on."""
    page = browser_page
    _open(page, webui, f"{FEEDS_BASE}?type=dnsbl")
    catalog = page.locator("#pfb_catalog")
    categories = catalog.locator("details:visible")
    rows = catalog.locator("tbody tr:visible")
    find = catalog.locator("[data-find]")
    offered = {
        category
        for g in BUNDLE["catalog"]["dnsbl"].values()
        for f in g["feeds"]
        if f.get("status") != "discontinued"
        for category in f["categories"]
    }
    expect(categories).to_have_count(len(offered), timeout=JS_TIMEOUT_MS)
    expect(rows).to_have_count(0)
    categories.first.locator("summary").click()
    expect(rows.first).to_be_visible()
    by_name = rows.evaluate_all("rows => rows.map(r => r.dataset.name)")
    _shot(page, screenshot_dir, "feeds_catalog_category")

    find.fill("black STEVEN")
    expect(rows.first).to_have_attribute("data-name", re.compile("Steven", re.IGNORECASE))
    expect(catalog.locator("[data-similar]")).to_be_hidden()
    find.fill("firebgo")
    expect(catalog.locator("[data-similar]")).to_be_visible()
    assert all("Firebog" in name for name in rows.evaluate_all("rows => rows.map(r => r.dataset.name)"))
    # An empty category stays hidden during a search.
    assert 0 < categories.count() < len(offered)
    assert all(categories.evaluate_all("boxes => boxes.map(b => b.querySelector('tbody tr:not([hidden])') !== null)"))
    _shot(page, screenshot_dir, "feeds_catalog_similar")
    find.fill("no such feed at all")
    expect(rows).to_have_count(0)
    expect(categories).to_have_count(0)
    expect(catalog.locator("[data-none]")).to_be_visible()

    find.fill("-")  # searches for nothing, so it closes the categories, and sorting does not touch them
    expect(rows).to_have_count(0)
    expect(categories).to_have_count(len(offered))
    categories.first.locator("summary").click()
    catalog.locator("[data-sort]").select_option("first")
    expect(rows.first).to_be_visible()
    dates = [
        int(re.findall(r"\d{4}", date)[0])
        for date in rows.evaluate_all("rows => rows.map(r => r.dataset.first)")
        if date
    ]
    assert len(set(dates)) > 1
    assert dates == sorted(dates)
    catalog.locator("[data-sort]").select_option("name")
    names = rows.evaluate_all("rows => rows.map(r => r.dataset.name)")
    assert names[0].lower() < names[-1].lower()
    assert by_name == names, "the page sorts by name at first"

    catalog.locator('[data-filter="commercial"]').select_option("yes")
    catalog.locator('[data-filter="languages"]').select_option(label="German")
    catalog.locator("[data-sort]").select_option("first")
    expect(rows.first).to_be_visible()
    for fact, value in (("commercial", "yes"), ("languages", "de")):
        assert all(
            value in facts.split()
            for facts in rows.evaluate_all("(rows, fact) => rows.map(r => r.dataset[fact])", fact)
        )
    allowed = rows.get_by_role("img", name="Commercial use: allowed", exact=True)
    expect(allowed).to_have_count(rows.count())
    expect(allowed.first).to_be_visible()
    _shot(page, screenshot_dir, "feeds_catalog_filtered")

    catalog.locator('[data-filter="languages"]').select_option("")
    for use, words in (("no", "not allowed"), ("unknown", "unknown")):
        catalog.locator('[data-filter="commercial"]').select_option(use)
        expect(rows.get_by_role("img", name=f"Commercial use: {words}", exact=True).first).to_be_visible()

    catalog.locator('[data-filter="commercial"]').select_option("")
    catalog.locator('[data-filter="license"]').select_option("unknown")
    unknown = rows.locator("td:nth-child(6)").get_by_role("img", name="Unknown", exact=True)
    expect(unknown).to_have_count(rows.count())
    expect(unknown.first).to_be_visible()
    # A grey of its own is the color of a row under the mouse in pfSense's dark theme.
    assert unknown.first.evaluate("icon => getComputedStyle(icon).color === getComputedStyle(icon.closest('td')).color")
    catalog.locator('[data-filter="license"]').select_option("")
    find.fill("-")
    page.set_viewport_size({"width": 390, "height": 844})
    categories.first.locator("summary").click()
    rows.get_by_role("img", name=re.compile("^Commercial use: ")).first.scroll_into_view_if_needed()
    _shot(page, screenshot_dir, "feeds_catalog_phone")


def test_a_button_after_the_name_of_a_feed_opens_its_short_name_and_notes(
    browser_page: Page, webui: WebUI, screenshot_dir: Path
) -> None:
    """Issue #6734: by mouse and keyboard, one box at a time. The search finds a feed by its short name."""
    page = browser_page
    _open(page, webui, f"{FEEDS_BASE}?type=dnsbl")
    catalog = page.locator("#pfb_catalog")
    category = catalog.locator("details", has=page.locator("summary", has_text="Cryptomining"))
    category.locator("summary").click()
    first, second = category.locator("tbody button").nth(0), category.locator("tbody button").nth(1)
    boxes = category.locator("tbody [popover]")
    opened = catalog.locator("[popover]:popover-open")
    for key in ("Enter", "Space"):
        first.focus()
        page.keyboard.press(key)
        expect(boxes.nth(0)).to_be_visible(timeout=JS_TIMEOUT_MS)
        expect(boxes.nth(0)).to_contain_text("Short Name:")
        page.keyboard.press("Escape")
        expect(opened).to_have_count(0)
    first.click()
    second.click()
    expect(opened).to_have_count(1)
    expect(boxes.nth(1)).to_be_visible()
    page.mouse.click(5, 5)
    expect(opened).to_have_count(0)
    first.click()
    expect(opened).to_have_count(1)
    colors = [
        icon.evaluate("icon => getComputedStyle(icon).color")
        for icon in (first, category.locator("summary [id^=showinfo]"))
    ]
    assert colors[0] == colors[1], colors
    first.evaluate("button => button.scrollIntoView({ block: 'center' })")
    page.screenshot(path=str(screenshot_dir / "feeds_info_cryptomining.png"))
    page.keyboard.press("Escape")
    catalog.locator("[data-find]").fill("SWC")
    found = catalog.locator('tbody tr[data-short="SWC"]:visible').first
    expect(found.locator("button")).to_be_visible(timeout=JS_TIMEOUT_MS)
    expect(found.get_by_text("SWC", exact=True)).to_be_hidden()


@pytest.mark.parametrize("width", [360, 1280])
def test_a_feed_comes_before_its_versions_and_its_button_follows_its_name(
    browser_page: Page, webui: WebUI, width: int
) -> None:
    """Issue #6734: sorted by the name that one reads. The button is on the line of its last word, before the labels."""
    page = browser_page
    page.set_viewport_size({"width": width, "height": 800})
    for tab, plain, version in (
        ("ipv4", "abuse.ch - Feodo Tracker", "abuse.ch - Feodo Tracker (All Time)"),
        ("dnsbl", "Someone Who Cares", "Someone Who Cares (0.0.0.0)"),
    ):
        _open(page, webui, f"{FEEDS_BASE}?type={tab}")
        found = page.locator("#pfb_catalog").evaluate(
            """catalog => {
                const names = [], apart = [];
                for (const category of catalog.querySelectorAll('details')) {
                    category.open = true;
                    names.push([...category.querySelectorAll('tbody tr')].map(row => row.dataset.name));
                    for (const button of category.querySelectorAll('tbody .pfb-info-button')) {
                        const cell = button.closest('td'), name = document.createRange();
                        const filled = text => text.data.trim() ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_SKIP;
                        const texts = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT, filled);
                        name.selectNodeContents(texts.nextNode());
                        const line = [...name.getClientRects()].filter(rect => rect.width > 1).at(-1);
                        const at = button.getBoundingClientRect(), middle = (at.top + at.bottom) / 2;
                        const label = cell.querySelector('.label');
                        const late = label && label.compareDocumentPosition(button) & Node.DOCUMENT_POSITION_FOLLOWING;
                        if (late || middle < line.top || middle > line.bottom) {
                            apart.push(cell.closest('tr').dataset.name);
                        }
                    }
                }
                return { names, apart };
            }"""
        )
        assert found["apart"] == []
        both = [names for names in found["names"] if plain in names and version in names]
        assert both and all(names.index(plain) < names.index(version) for names in both), both


@pytest.mark.parametrize("language", ["en_US", "fr_FR"])
def test_the_box_with_the_notes_of_a_feed_fits_the_window(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path, language: str
) -> None:
    """Issue #6734: below its button, else above, never over the name, also when the window changes meanwhile."""
    page = browser_page
    before = helpers.config_get_state(smoke_vm, "system/language")
    measure = """box => {
        const at = box.getBoundingClientRect();
        const opener = document.querySelector(`[popovertarget="${box.id}"]`);
        const button = opener.getBoundingClientRect();
        const panel = document.getElementById('pfb_catalog').getBoundingClientRect();
        const name = document.createRange();
        name.setStart(opener.closest('td'), 0);
        name.setEndBefore(opener);
        const below = at.top - button.bottom;
        return {
            inside: at.left >= panel.left && at.top >= 0 && at.right <= panel.right && at.bottom <= innerHeight,
            placed: below >= 0 ? below < 12 : at.bottom <= button.top && innerHeight - button.bottom < at.height + 8,
            covers: [...name.getClientRects()].some(line => line.width && line.left < at.right && line.right > at.left
                && line.top < at.bottom - 1 && line.bottom > at.top + 1),
            cut: box.scrollWidth > box.clientWidth, width: Math.round(at.width), row: box.closest('tr').offsetHeight,
        };
    }"""
    try:
        helpers.config_set(smoke_vm, "system/language", language)
        _open(page, webui, f"{FEEDS_BASE}?type=dnsbl")
        ids = page.locator("#pfb_catalog").evaluate(
            """catalog => {
                catalog.querySelectorAll('details').forEach(category => { category.open = true; });
                const boxes = [...catalog.querySelectorAll('[popover]')];
                const sorted = [...boxes].sort((a, b) => a.textContent.length - b.textContent.length);
                return { shortest: sorted[0].id, longest: sorted.at(-1).id, first: boxes[0].id, last: boxes.at(-1).id };
            }"""
        )
        for width, height in ((360, 740), (768, 1024), (1280, 800)):
            for which, box_id in ids.items():
                page.set_viewport_size({"width": width, "height": height})
                box = page.locator(f'[id="{box_id}"]')
                button = page.locator(f'[popovertarget="{box_id}"]')
                button.scroll_into_view_if_needed()
                row = button.evaluate("button => button.closest('tr').offsetHeight")
                button.click()
                expect(box).to_be_visible(timeout=JS_TIMEOUT_MS)
                found = box.evaluate(measure)
                assert found["inside"] and found["placed"], (width, which, found)
                assert not found["covers"] and not found["cut"], (width, which, found)
                assert found["row"] == row, "the open box changes the height of its row"
                if which == "longest":
                    assert found["width"] >= min(400, width - 40), (width, found)
                    page.screenshot(path=str(screenshot_dir / f"feeds_info_longest_{width}_{language}.png"))
                page.set_viewport_size({"width": height, "height": width})  # the phone is turned
                button.scroll_into_view_if_needed()
                # The browser moves the box in the frame after the scroll. It leaves a box above that still fits there.
                page.wait_for_function(
                    f"box => {{ const now = ({measure})(box); return now.inside && !now.covers && !now.cut; }}",
                    arg=box.element_handle(),
                    timeout=JS_TIMEOUT_MS,
                )
                page.keyboard.press("Escape")
                expect(box).to_be_hidden()
    finally:
        helpers.config_restore_state(smoke_vm, "system/language", before)


def test_the_description_of_a_category_opens_from_its_info_button(
    browser_page: Page, webui: WebUI, screenshot_dir: Path
) -> None:
    """Issue #6676: the button beside a category's name shows its description, and the category stays as it is."""
    page = browser_page
    _open(page, webui, f"{FEEDS_BASE}?type=ipv4")
    catalog = page.locator("#pfb_catalog")
    expect(catalog.locator('[data-filter="license"]')).to_be_visible()
    expect(catalog.locator('[data-filter="languages"]')).to_be_hidden()  # no IP feed has a language
    category = catalog.locator("details").first
    button = category.locator("summary [id^=showinfo]")
    description = category.locator("summary [role=note]")
    expect(description).to_be_hidden()
    for closed in (True, False):
        button.click()
        expect(description).to_be_visible()
        description.click()
        expect(description).to_be_visible()
        expect(category.locator("tbody")).to_be_hidden() if closed else expect(
            category.locator("tbody")
        ).to_be_visible()
        _shot(page, screenshot_dir, f"feeds_category_description_{'closed' if closed else 'open'}")
        button.click()
        expect(description).to_be_hidden()
        category.locator("summary strong").click()
    expect(category.locator("tbody")).to_be_hidden()


@pytest.mark.parametrize("width", [1280, 390])
def test_the_tables_of_all_categories_have_the_same_columns(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, width: int
) -> None:
    """Issue #6676: a column starts at the same place in every category, whatever the feeds of the category are."""
    page = browser_page
    page.set_viewport_size({"width": width, "height": 900})
    _open(page, webui, f"{FEEDS_BASE}?type=ipv4")
    columns = page.locator("#pfb_catalog").evaluate(
        """catalog => [...catalog.querySelectorAll('details')].map(category => {
            category.open = true;
            return [...category.querySelectorAll('th')].map(th => th.offsetLeft);
        })"""
    )
    _shot(page, screenshot_dir, f"feeds_category_columns_{width}")
    assert len(columns) > 1 and len(columns[0]) == 9
    assert all(one == columns[0] for one in columns), columns
    cut = page.locator("#pfb_catalog :is(th, td)").evaluate_all(
        "cells => cells.filter(cell => cell.scrollWidth > cell.clientWidth).map(cell => cell.textContent.trim())"
    )
    assert cut == [], "these texts run into the next column"


@pytest.mark.parametrize("gtype", ["ipv4", "dnsbl"])
@pytest.mark.parametrize("width", [1280, 1024, 390])
def test_only_on_a_phone_a_category_scrolls_sideways_to_its_actions(
    browser_page: Page, webui: WebUI, width: int, gtype: str
) -> None:
    """Issue #6676: a normal window shows the actions of every feed, and the page itself never scrolls sideways."""
    page = browser_page
    page.set_viewport_size({"width": width, "height": 900})
    _open(page, webui, f"{FEEDS_BASE}?type={gtype}")
    page.locator("#pfb_catalog details").evaluate_all("categories => categories.forEach(one => { one.open = true; })")
    wider = "part => part.scrollWidth > part.clientWidth"
    assert not page.locator("html").evaluate(wider), "the page scrolls sideways"
    assert page.locator("#pfb_catalog .table-responsive").first.evaluate(wider) == (width == 390)


def test_open_fails_on_a_full_page_whose_jquery_never_loads(browser_page: Page, webui: WebUI) -> None:
    """issue #3867: the shared document-ready wait is strict, so a full page that lost jQuery fails loudly."""
    page = browser_page
    blocked: list[str] = []

    def block(route: Route) -> None:
        blocked.append(route.request.url)
        route.abort()

    page.route(re.compile(r"/jquery-\d[^/]*\.js"), block)
    with pytest.raises(sync_api.Error, match="jQuery is not defined"):
        _open(page, webui, f"{FEEDS_BASE}?type=ipv4")
    assert blocked, "no jQuery script request was blocked, so the page never lost jQuery"


def test_a_feed_is_added_to_the_group_that_the_user_chooses(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """Issue #6106: a feed's + opens the group editor with it, and the choice of a group opens that group instead.

    Given: a stored group whose name is not that of a category
    When:  the user adds a feed of the category Attackers, chooses that group, and then a new one
    Then:  the page shows each group as soon as it is chosen, with the feed among its entries
    """
    page = browser_page
    rowid = _free_rowid(smoke_vm, CFG_IPV4)
    name = f"smoke6106{rowid}"
    try:
        _post_form(webui, _ipv4_payload(rowid, name))
        _open(page, webui, f"{FEEDS_BASE}?type=ipv4")
        attackers = page.locator("#pfb_catalog details").filter(
            has=page.locator("a[href*='category=cat.ip.attackers']")
        )
        attackers.locator("summary").click()
        row = attackers.locator("tbody tr").first
        feed = row.get_attribute("data-id")
        row.locator("a.fa-plus").click()

        into = page.locator("#pfb_add_to button")
        choices = page.locator("#pfb_add_to li a")
        loaded = page.locator("[name=aliasname_loaded]")
        entry = page.locator(f"#pfb_entries [value='feed|{feed}']")
        expect(into).to_be_visible(timeout=JS_TIMEOUT_MS * 3)
        label = page.locator(".form-group", has=into).locator("label.control-label")
        expect(label).to_have_text(re.compile("^\\s*Add .+ To\\s*$"))
        wait_for_document_ready(page)
        into.click()
        _shot(page, screenshot_dir, "feed_choice_of_the_group")
        choices.filter(has_text=name).click()
        expect(loaded).to_have_value(name, timeout=JS_TIMEOUT_MS * 3)
        expect(entry).to_have_count(1)
        wait_for_document_ready(page)
        expect(into).to_contain_text(name)
        into.click()
        choices.first.click()
        expect(loaded).to_have_value("", timeout=JS_TIMEOUT_MS * 3)
        expect(page.locator("[name=aliasname]")).to_have_value(re.compile("^Attackers"))
        expect(page.locator("[name=action]")).to_have_value("Deny_Inbound")
        expect(entry).to_have_count(1)
        _shot(page, screenshot_dir, "feed_added_to_new_group")
    finally:
        _del_rowid(smoke_vm, CFG_IPV4, rowid)


def test_a_stored_feed_that_the_catalog_calls_discontinued_is_marked(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """Issue #4232: Your Feeds shows the mark and the note of the catalog."""
    page = browser_page
    gone = next(
        feed
        for group in BUNDLE["catalog"]["ipv4"].values()
        for feed in group["feeds"]
        if feed.get("status") == "discontinued" and feed.get("info")
    )
    rowid = _free_rowid(smoke_vm, helpers.CFG_IP_V4_FEEDS)
    cells = {"id": gone["id"], "name": gone["header"], "url": gone["url"], "state": "Enabled", "cron": "EveryDay"}
    stored = ", ".join(f"{helpers._php_str(k)} => {helpers._php_str(v)}" for k, v in cells.items())
    result = helpers.php_eval(
        smoke_vm,
        f"config_set_path({helpers._php_str(f'{helpers.CFG_IP_V4_FEEDS}/{rowid}')}, [{stored}]);\n"
        "write_config('pfBlockerNG smoke: a discontinued feed');\necho 'OK';",
    )
    assert "OK" in result.stdout, result.stderr
    try:
        _open(page, webui, f"{FEEDS_BASE}?type=ipv4")
        cell = page.locator("#pfb_feeds tbody tr", has_text=gone["header"]).locator("td").first
        cell.locator("button").click()
        expect(cell.locator(".label-warning")).to_have_text("Discontinued")
        expect(cell.locator("[popover]")).to_contain_text("Description: ")
        expect(cell.locator("[popover]")).to_be_visible()
        page.screenshot(path=str(screenshot_dir / "feeds_your_feeds_info.png"))
    finally:
        _del_rowid(smoke_vm, helpers.CFG_IP_V4_FEEDS, rowid)
