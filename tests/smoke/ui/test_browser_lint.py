"""Tier-B browser tests (issue #1732 step 3): a real lint diagnostic reaches the
CodeMirror gutter on the LIVE webConfigurator, for BOTH CM6 editors this branch wired
(``pfblockerng_lint.php``, steps 1-2).

Two lint sources feed the same ``@codemirror/lint`` gutter, and this file proves each
one independently:

* The editor of a Custom Source of regular expressions (``#text``) carries BOTH an INSTANT, offline
  Lezer bracket lint (unbalanced/unclosed ``(`` or ``[``, ``cm-lint.js`` ``lezerErrorLint()`` -- no network) and the
  advisory SERVER round-trip (``lang=regex`` POST, ~750ms debounce). Test 1 drives the
  offline path with an input the tolerant Lezer grammar itself flags
  (``tools/webassets/test/cm-lint.test.js`` pins the same bare ``"("`` doc). Test 2
  drives a pattern the SAME grammar accepts as well-formed (balanced braces) but
  RE2 refuses (``a{2,1}``, "invalid repeat count", via ``pfb-core --check-regex``) --
  a marker appearing there can only be the server's diagnostic, so it proves the
  round-trip actually reaches ``pfb_lint_diagnostics()``/``pfb_dnsbl_regex_validation_errors()``,
  not just the offline half.
* The Edit Hooks page's script editor (``#pfb_hook_editor_content`` -> ``.cm-content``,
  server lint ONLY -- no bracket lint is wired for shell/python StreamLanguage modes,
  see ``cm-lint.js``'s comment on ``cm-regex.js`` vs ``cm-hooks.js``) lints a shell hook.
  With no script loaded it follows the Starlark default, which has no lint (#4365), so
  test 3 creates a fresh shell hook, removed at its end. It types a bare ``do``
  (FreeBSD ``/bin/sh -n`` syntax error, whose stderr
  ``pfb_lint_parse_sh_stderr()`` turns into a ``"Syntax error: ..."`` message), asserts
  the marker + tooltip, then replaces it with valid content and asserts the marker
  clears -- the same two-way clear-back-to-valid sequence as tests 1/2, folded into
  this test's tail rather than a separate function that would just re-run it.

DEFERRED (not built here): the Edit Hooks page's ``lang='py'`` variant. The gutter path
is client-side and language-agnostic (same ``serverLint()`` wiring regardless of which
lang string is passed, see ``cm-hooks.js``); driving the page's create-flow to mint a
real ``.py`` hook just to prove the SAME code path again buys nothing this tier needs.
The Python lint branch itself (``pfb_lint_py_diagnostics()``/``pfb_lint_parse_py_stderr()``)
is covered by the endpoint's PHPUnit tests.

Only the test of the groups saves anything, a group that it removes again. Typing into a CM
editor only updates its own in-memory doc (+ the hidden mirror textarea's ``.value``, per
``cm-regex.js``/``cm-hooks.js``'s ``updateListener``).

CM class names are pinned against the SHIPPED vendor bundle, not the upstream package
docs: ``grep -o 'cm-lint-marker[a-zA-Z-]*\\|cm-tooltip-lint\\|cm-gutter-lint'
src/usr/local/www/pfblockerng/vendor/codemirror/cm-regex.min.js`` (identical in
``cm-hooks.min.js``) returns ``cm-lint-marker``, ``cm-lint-marker-error``,
``cm-lint-marker-warning``, ``cm-lint-marker-info``, ``cm-tooltip-lint``,
``cm-gutter-lint`` -- matching ``@codemirror/lint``'s vendored source
(``tools/webassets/node_modules/@codemirror/lint/dist/index.js:767,213,837``).

NO fixed sleeps: every assertion is Playwright auto-waiting ``expect(...)``.
``@codemirror/lint``'s ``linter()`` wraps EVERY source (offline and server alike) in its
own ~750ms debounce (``index.js`` ``LintState`` ``delay: 750``) before the server half
even starts its POST, so ``LINT_TIMEOUT_MS`` is a generous flake ceiling for both, not a
wait knob. Per-step full-page screenshots go to ``screenshot_dir`` (artifacts, not
asserted baselines).

Playwright is imported lazily via ``pytest.importorskip`` so collecting this module
without it installed does not hard-error.
"""

from __future__ import annotations

import re
import uuid
from typing import TYPE_CHECKING

import pytest

from .conftest import mask_page_identity, wait_for_document_ready
from .test_category_edit import CFG_IPV4, _del_rowid, _free_rowid, _ipv4_payload, _post_form
from .test_traffic_simulator import CONTRAST, DARK_THEME

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
expect = sync_api.expect

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Locator, Page

    from .. import helpers
    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

SOURCE_PAGE = "/pfblockerng/pfblockerng_feed_edit.php?type=dnsbl&new=typed"
HOOKS_PAGE = "/pfblockerng/pfblockerng_edit_hooks.php"

# DOM-settle ceiling (checkbox click, section show/hide, editor mount): synchronous JS,
# not a debounce -- a flake ceiling, matching the sibling browser files' JS_TIMEOUT_MS.
JS_TIMEOUT_MS = 10_000

# Lint-result ceiling: covers @codemirror/lint's own ~750ms debounce PLUS (for the
# server-backed cases) the POST round-trip to pfblockerng_lint.php. Generous on
# purpose; the assertion itself is still event-shaped (expect auto-wait), never a sleep.
LINT_TIMEOUT_MS = 20_000


def _open(page: Page, webui: WebUI, path: str) -> None:
    """Navigate the (cookie-authenticated) page to ``path`` and settle the DOM.

    Asserts the load did NOT bounce to the login form -- proving the injected session
    cookie authenticated the browser (no second login). Waits on ``networkidle`` so the
    page's ``events`` handlers (which mount the CM6 editors) have run before any
    assertion.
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


def _clear_and_type(content: Locator, text: str) -> None:
    """Replace a CM6 contenteditable ``.cm-content`` editor's whole doc with ``text``.

    ``.fill()`` targets a real form control's ``.value`` and is a no-op on CM's
    contenteditable div -- so this drives real key events instead: click to focus,
    Ctrl/Cmd+A to select the whole doc, Delete to clear, then ``press_sequentially()``
    to dispatch ``text`` as individual keystrokes so CM's own input/update pipeline (and
    therefore every wired lint extension) observes each one, same as a real user typing.
    An empty ``text`` just leaves the editor cleared.
    """
    content.click()
    content.page.keyboard.press("ControlOrMeta+a")
    content.page.keyboard.press("Delete")
    if text:
        content.press_sequentially(text, delay=20)


def _lint_markers(content: Locator) -> Locator:
    """Gutter lint markers (``.cm-gutter-lint .cm-lint-marker``) for a ``.cm-content`` editor.

    Scoped to the enclosing ``.cm-editor`` (the gutter and the content div are siblings
    under the same editor root) -- cheap insurance even on the pages this file drives,
    which each mount exactly one CM instance. Class names verified against the SHIPPED
    vendor bundle (module docstring) and the vendored ``@codemirror/lint`` source
    (``dist/index.js:767`` builds ``"cm-lint-marker cm-lint-marker-" + severity``;
    ``:837`` builds the ``cm-gutter-lint`` gutter class).
    """
    editor = content.locator("xpath=ancestor::div[contains(concat(' ', @class, ' '), ' cm-editor ')][1]")
    return editor.locator(".cm-gutter-lint .cm-lint-marker")


def _regex_editor(page: Page, webui: WebUI) -> Locator:
    """Open the CM editor of a new Custom Source of regular expressions, normalized to a known-EMPTY doc.

    The editor follows the content that is selected (issue #6162), so nothing is saved.
    """
    _open(page, webui, SOURCE_PAGE)
    page.select_option("#contentkind", "regex")

    content = page.locator(".cm-content")
    expect(content).to_be_visible(timeout=JS_TIMEOUT_MS)
    _clear_and_type(content, "")
    return content


def _hook_editor(page: Page) -> Locator:
    """The Edit Hooks page's CM editor, normalized to a known-EMPTY doc.

    The page hosts exactly one CM instance, so the bare ``.cm-content`` is unambiguous.
    Never saves: the lint needs no POST of the editor's content.
    """
    content = page.locator(".cm-content")
    expect(content).to_be_visible(timeout=JS_TIMEOUT_MS)
    _clear_and_type(content, "")
    return content


def test_regex_editor_offline_bracket_lint_marks_instantly(
    browser_page: Page,
    webui: WebUI,
    screenshot_dir: Path,
) -> None:
    """An unbalanced ``(`` in the regex editor gets a gutter marker with NO network.

    ``lezerErrorLint()`` (``cm-lint.js``) walks the ``pfb-regex-list`` grammar's own
    Lezer error nodes -- a bare ``"("`` parses to an error node immediately (the exact
    doc ``tools/webassets/test/cm-lint.test.js`` pins), no round-trip to
    ``pfblockerng_lint.php`` required. The server also rejects a lone ``"("``, so without
    blocking the endpoint the marker's source is ambiguous -- ``page.route(...).abort()``
    on ``pfblockerng_lint.php`` before typing is the proof the marker comes from
    ``lezerErrorLint()`` alone. Two-way: type ``(`` -> marker appears, clear back to empty
    -> marker disappears (proves the assertion is a real branch, not always-green).

    The marker's SEVERITY is asserted too (issue #3059): a parse failure is reported as
    a warning, never an error, because this grammar is a second implementation of
    a regex parser and RE2 (``pfb-core --check-regex``, #4322) gates the save. Before #3059 this row was
    severity-blind and stayed green in both directions.
    """
    page = browser_page
    content = _regex_editor(page, webui)
    markers = _lint_markers(content)

    expect(markers).to_have_count(0, timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_regex_offline_before_empty")

    page.route("**/pfblockerng_lint.php", lambda route: route.abort())

    _clear_and_type(content, "(")
    expect(markers).to_have_count(1, timeout=LINT_TIMEOUT_MS)
    # issue #3059: the SEVERITY, not just the presence. @codemirror/lint builds the
    # class as "cm-lint-marker cm-lint-marker-" + severity (vendored dist/index.js:767),
    # so this is the only place the red-to-yellow change is observable -- the node tests
    # assert on the diagnostic object, not on what the browser renders from the bundle.
    expect(markers).to_have_class(re.compile(r"\bcm-lint-marker-warning\b"), timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_regex_offline_after_marked")

    _clear_and_type(content, "")
    expect(markers).to_have_count(0, timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_regex_offline_after_cleared")


def test_the_check_follows_the_content_that_is_selected(browser_page: Page, webui: WebUI) -> None:
    """The text stays when the content changes (issue #6162), and is checked as what it is then (issue #6760)."""
    page = browser_page
    content = _regex_editor(page, webui)
    _clear_and_type(content, "^ads[0-9]")
    for kind, wrong in (("domains", 1), ("regex", 0), ("tlds", 1)):
        page.select_option("#contentkind", kind)
        expect(page.locator(".cm-editor")).to_have_count(1)
        expect(content).to_have_text("^ads[0-9]")
        expect(_lint_markers(content)).to_have_count(wrong, timeout=LINT_TIMEOUT_MS)


def test_the_check_follows_the_groups_that_are_selected(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """Issue #6760: a network too large for an Exempt group is marked once one is selected, and no more once none is."""
    page, rowid = browser_page, _free_rowid(smoke_vm, CFG_IPV4)
    _post_form(webui, _ipv4_payload(rowid, "smklint", action="Exempt"))
    try:
        _open(page, webui, "/pfblockerng/pfblockerng_feed_edit.php?type=ipv4&new=typed")
        content = page.locator(".cm-content")
        whole = re.compile(r"content=10\.0\.0\.0%2F7(&|$)")  # not the check of a part of it
        with page.expect_response(
            lambda r: r.url.endswith("/pfblockerng_lint.php") and whole.search(r.request.post_data or "") is not None,
            timeout=LINT_TIMEOUT_MS,
        ) as answer:
            _clear_and_type(content, "10.0.0.0/7")
        assert answer.value.json() == {"diagnostics": []}
        for groups, wrong in (["smklint"], 1), ([], 0):
            page.select_option("[name='groups[]']", groups)
            expect(content).to_have_text("10.0.0.0/7")
            expect(_lint_markers(content)).to_have_count(wrong, timeout=LINT_TIMEOUT_MS)
        content.press("ControlOrMeta+z")
        expect(content).not_to_have_text("10.0.0.0/7")  # the same editor, which can still undo
    finally:
        _del_rowid(smoke_vm, CFG_IPV4, rowid)


MIXED = [
    "example.com",
    ".example.net",
    "||example.org^",
    "@@||ok.example.org^$important",
    r"/^ads[0-9]+\./",
    "# a comment",
    "",
    "! another",
    "name.example # why",
]


@pytest.mark.parametrize(
    ("gtype", "kind", "lines", "wrong"),
    [
        (
            "ipv4",
            "",
            ["192.0.2.1", "# note", "", "192.0.2.0/24 # x", "example.com", "2001:db8::1", "AS64500", "a/b"],
            [6, 7, 8],
        ),
        ("ipv6", "", ["2001:db8::/32", "example.com", "192.0.2.1", "x y"], [3, 4]),
        ("dnsbl", "domains", [*MIXED, "bad name", "/^bad(?=x)/"], [10, 11]),
        ("dnsbl", "tlds", ["xyz", ".lan", "co.uk # two", "||lan^"], [4]),
    ],
)
def test_a_custom_list_marks_while_typing_what_its_save_refuses(
    browser_page: Page, webui: WebUI, gtype: str, kind: str, lines: list[str], wrong: list[int]
) -> None:
    """Issue #6760: the check while typing and the save tell the same lines in the same words."""
    page = browser_page
    _open(page, webui, f"/pfblockerng/pfblockerng_feed_edit.php?type={gtype}&new=typed")
    if kind:
        page.select_option("#contentkind", kind)
    content = page.locator(".cm-content")
    _clear_and_type(content, "\n".join(lines))
    markers = _lint_markers(content)
    expect(markers).to_have_count(len(wrong), timeout=LINT_TIMEOUT_MS)
    told = []
    for marker, line in zip(markers.all(), wrong, strict=True):
        at, of = marker.bounding_box(), content.locator(".cm-line").nth(line - 1).bounding_box()
        assert at is not None
        assert of is not None
        assert of["y"] - 1 <= at["y"] + at["height"] / 2 <= of["y"] + of["height"] + 1, f"no marker beside line {line}"
        marker.hover()
        tooltip = page.locator(".cm-tooltip-lint")
        expect(tooltip).to_contain_text(f"Line {line}", timeout=JS_TIMEOUT_MS)
        told.append(tooltip.inner_text().strip())
        page.mouse.move(0, 0)
        expect(tooltip).to_have_count(0, timeout=JS_TIMEOUT_MS)

    page.fill("#name", "Lint_6760")
    page.click("#save")
    errors = page.locator(".input-errors li")
    expect(errors).to_have_count(len(wrong), timeout=JS_TIMEOUT_MS * 3)
    assert [text.strip() for text in errors.all_inner_texts()] == [f"Lint_6760: {text}" for text in told]


def test_a_mixed_list_of_domains_shows_each_line_as_what_it_is(
    browser_page: Page, webui: WebUI, screenshot_dir: Path
) -> None:
    """Issue #6760: no line of it is marked, and each part has a colour of its own, readable in both themes."""
    page = browser_page
    for theme in ("light", "dark"):
        _open(page, webui, SOURCE_PAGE)
        if theme == "dark":
            page.evaluate(DARK_THEME)
        content = page.locator(".cm-content")
        with page.expect_response("**/pfblockerng_lint.php", timeout=LINT_TIMEOUT_MS) as answer:
            _clear_and_type(content, "\n".join(MIXED))
        assert answer.value.json() == {"diagnostics": []}
        expect(_lint_markers(content)).to_have_count(0)
        colors = {}
        for text in ("example.com", "||", "$important", MIXED[4], "# a comment"):
            part = content.locator("span", has_text=re.compile(f"^{re.escape(text)}$")).first
            colors[text] = part.evaluate("e => getComputedStyle(e).color")
            contrast = part.evaluate(CONTRAST)
            assert contrast >= 4.5, (theme, text, colors[text], contrast)
        assert len(set(colors.values())) == len(colors), colors
        content.page.keyboard.press("ControlOrMeta+End")
        content.press_sequentially("\nbad name", delay=20)
        marker = _lint_markers(content)
        expect(marker).to_have_count(1, timeout=LINT_TIMEOUT_MS)
        marker.hover()
        expect(page.locator(".cm-tooltip-lint")).to_contain_text("bad name", timeout=JS_TIMEOUT_MS)
        _shot(page, screenshot_dir, f"lint_mixed_list_{theme}")


def test_regex_editor_offline_lint_accepts_quantifier_before_flag_letter(
    browser_page: Page,
    webui: WebUI,
    screenshot_dir: Path,
) -> None:
    """Valid ``m?ad`` must not get a Lezer error marker (issue #3059).

    Abort the lint endpoint so a marker can only come from ``lezerErrorLint()``.
    Marked-then-clean: type ``(`` until a marker appears (proves the gutter is
    live), then type the pattern and require the marker to disappear.
    """
    page = browser_page
    content = _regex_editor(page, webui)
    markers = _lint_markers(content)

    expect(markers).to_have_count(0, timeout=LINT_TIMEOUT_MS)
    page.route("**/pfblockerng_lint.php", lambda route: route.abort())

    _clear_and_type(content, "(")
    expect(markers).to_have_count(1, timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_regex_offline_flag_letter_control")

    _clear_and_type(content, "^(.+[-_.])??m?ad[sxv]?[0-9]*[-_.]")
    expect(markers).to_have_count(0, timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_regex_offline_flag_letter_clean")


def test_regex_editor_server_lint_reports_re2_only_error(
    browser_page: Page,
    webui: WebUI,
    screenshot_dir: Path,
) -> None:
    """A pattern the tolerant Lezer grammar accepts but the save-time probe refuses only
    gets a marker via the SERVER round-trip -- proving ``lang=regex`` actually reaches
    ``pfblockerng_lint.php``, not just the offline bracket lint.

    ``a{2,1}`` is syntactically well-formed to the Lezer regexp grammar (balanced
    braces, no offline error node -- confirmed above: a bracket problem is the only
    thing ``lezerErrorLint()`` flags) but RE2 refuses it (``invalid repeat count``,
    #4322), so a marker appearing here can ONLY be ``pfb_lint_parse_regex_errors()``'s
    diagnostic (``pfb-core --check-regex`` reports ``line N: <excerpt>: <reason>``).
    Hovering the marker opens ``.cm-tooltip-lint``; assert the stable substring
    ``"repeat"`` rather than the exact wording, which may be reworded. Then a plain
    literal (``example``) is a valid pattern -- marker disappears.
    """
    page = browser_page
    content = _regex_editor(page, webui)
    markers = _lint_markers(content)

    expect(markers).to_have_count(0, timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_regex_server_before_empty")

    _clear_and_type(content, "a{2,1}")
    expect(markers).to_have_count(1, timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_regex_server_after_marked")

    markers.first.hover()
    tooltip = page.locator(".cm-tooltip-lint")
    expect(tooltip).to_be_visible(timeout=LINT_TIMEOUT_MS)
    expect(tooltip).to_contain_text(re.compile(r"repeat", re.I), timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_regex_server_tooltip")

    _clear_and_type(content, "example")
    expect(markers).to_have_count(0, timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_regex_server_after_valid")


def test_hook_editor_server_lint_marks_sh_syntax_error(
    browser_page: Page,
    webui: WebUI,
    screenshot_dir: Path,
) -> None:
    """A bare shell keyword gets a gutter marker via the server round-trip; a valid
    replacement clears it in the same two-way sequence (a standalone function would
    only repeat this test's own tail, so it is not split out).

    ``do`` alone is a FreeBSD ``/bin/sh -n`` syntax error. ``pfb_lint_sh_diagnostics()``/
    ``pfb_lint_parse_sh_stderr()`` turn its stderr into a message literally prefixed
    ``"Syntax error: "`` (pfblockerng_extra.inc), so the marker's tooltip is asserted on
    that substring. A fresh shell hook is created so the editor is in shell mode (with no
    script loaded it follows the Starlark default, which has no lint), never saved, and
    deleted at the end.
    """
    page = browser_page
    core = f"pfb_uitest_lint_{uuid.uuid4().hex[:8]}"
    hook = f"hook_pre_{core}.sh"
    _open(page, webui, HOOKS_PAGE)
    page.select_option("#pfb_eh_new_when", "pre")
    page.select_option("#pfb_eh_new_lang", "sh")
    page.fill("#pfb_eh_new_core", core)
    page.click("[name='pfb_eh_create']")
    wait_for_document_ready(page)
    assert page.locator("#pfb_eh_cur_script").input_value() == hook, "the probe shell hook was not created"
    try:
        _lint_a_shell_syntax_error(page, screenshot_dir)
    finally:
        row = page.locator(f"tr[data-pfb-hook='{hook}']")
        if row.count():
            page.once("dialog", lambda dialog: dialog.accept())
            row.get_by_role("button", name="Delete this hook script").click()
            wait_for_document_ready(page)


def _lint_a_shell_syntax_error(page: Page, screenshot_dir: Path) -> None:
    content = _hook_editor(page)
    markers = _lint_markers(content)

    expect(markers).to_have_count(0, timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_hooks_before_empty")

    _clear_and_type(content, "do")
    expect(markers).to_have_count(1, timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_hooks_after_marked")

    markers.first.hover()
    tooltip = page.locator(".cm-tooltip-lint")
    expect(tooltip).to_be_visible(timeout=LINT_TIMEOUT_MS)
    expect(tooltip).to_contain_text(re.compile(r"Syntax error", re.I), timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_hooks_tooltip")

    _clear_and_type(content, "echo ok")
    expect(markers).to_have_count(0, timeout=LINT_TIMEOUT_MS)
    _shot(page, screenshot_dir, "lint_hooks_after_valid")
