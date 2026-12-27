"""Tier-A ``ui_render`` coverage for the XSS-escaping fixes (issue #1069).

Three unescaped sinks echoed attacker-influenceable log/feed data straight into
HTML/JS: the DNSBL stats table ``<td>``/filter-button attrs + the stats pie
chart's inline ``<script>`` JSON (both in ``pfblockerng_alerts.php``), and the
Feeds page's address column (``pfblockerng_feeds.php``). Each is fixed
by encoding the raw value once at its ingress -- ``pfb_hsc``/``htmlspecialchars``
for HTML context, ``pfb_js_string()`` (JSON_HEX_* + JSON_INVALID_UTF8_SUBSTITUTE)
for the inline-script JS-string context -- never double-escaping the pre-existing
intentional markup already on these pages (the ``&emsp;`` date-bucket label, the
static tags around it). The Feeds URL column also gains an http(s):// scheme
gate so a ``javascript:`` URL renders as inert text, not a clickable link.

This module is LIVE-VM/CI-only (no local smoke VM in this environment): the
red-before/green-after proof for these fixtures runs only in CI's smoke leg.
Locally it is proven collect-clean + lint-clean; the off-box evidence that
each sink actually encodes the hostile input is the manual ``php -r`` proof
pasted in this change's handoff.
"""

from __future__ import annotations

import subprocess
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

# --------------------------------------------------------------------------- #
# DNSBL Block Stats: the "Top Blocked Domain" table <td> + the pie chart's
# inline <script> JSON both echo the raw domain (issue #1069 defects #2 + #3).
# --------------------------------------------------------------------------- #

DNSBL_LOG = "/var/log/pfblockerng/core/dnsbl.log"
ALERTS_DNSBL_STAT_PAGE = "/pfblockerng/pfblockerng_alerts.php?view=dnsbl_stat"

# Hostile-input fixture: <, >, ", ', and a literal </script>. No comma (the
# dnsbl.log stat pipeline is comma-delimited via `cut -d ','`) and no space
# (the count/value split is `explode(' ', trim($line), 2)`, which assumes no
# space before the first token). Fixed synthetic content (never the wall clock,
# never a real domain). ".evil.example" is a unique, metachar-free marker that
# survives both HTML- and JS-encoding verbatim -- asserting it proves THIS
# seeded domain actually rendered (not some incidental `&lt;script&gt;`).
XSS_DOMAIN = "<script>alert(1)</script>\"'.evil.example"
XSS_DOMAIN_MARKER = ".evil.example"
_XSS_LOG_LINE = f"DNSBL-python,2030-02-20 10:00:00,{XSS_DOMAIN},203.0.113.50,Python,DNSBL,XSSGroup,Match,XSSFeed,+,A\n"

# The DNSBL stats view ranks domains by hit count and renders only the Top-N
# (table + pie). One row could be pushed out by existing log noise, making the
# assertions vacuous. Seed many identical rows so the hostile domain is a
# guaranteed top entry in both the table and the pie chart.
_XSS_LOG_ROW_COUNT = 25
_XSS_LOG_LINES = _XSS_LOG_LINE * _XSS_LOG_ROW_COUNT


@pytest.fixture
def _seeded_xss_dnsbl_log(smoke_vm: SmokeVM) -> Iterator[None]:
    """Append many identical hostile dnsbl.log rows; restore the pre-test size after.

    Mirrors ``test_alerts_stat_render.py``'s ``_seeded_dnsbl_log`` fixture:
    self-encapsulated teardown truncates the log back to its exact pre-test
    byte size and FAILS LOUDLY if that didn't take, so the XSS fixture rows
    never leak to a sibling test. Seeds ``_XSS_LOG_ROW_COUNT`` copies so the
    hostile domain outranks pre-existing log noise into the Top-N.
    """
    vm = smoke_vm
    helpers.ensure_core_log(vm, DNSBL_LOG)

    size_before = vm.ssh("stat", "-f", "%z", DNSBL_LOG, timeout=15)
    assert size_before.returncode == 0, f"failed to stat {DNSBL_LOG}: stderr={size_before.stderr!r}"
    original_size = size_before.stdout.strip()

    append = subprocess.run(
        vm.ssh_argv("tee", "-a", DNSBL_LOG),
        input=_XSS_LOG_LINES,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert append.returncode == 0, f"failed to append the XSS fixture rows to {DNSBL_LOG}: stderr={append.stderr!r}"

    yield

    restore = vm.ssh(f"truncate -s {original_size} {DNSBL_LOG}", timeout=15)
    assert restore.returncode == 0, f"failed to restore {DNSBL_LOG} size: stderr={restore.stderr!r}"
    size_after = vm.ssh("stat", "-f", "%z", DNSBL_LOG, timeout=15)
    assert size_after.returncode == 0 and size_after.stdout.strip() == original_size, (
        f"{DNSBL_LOG} restore did not take (before={original_size!r}, after={size_after.stdout.strip()!r}) "
        "-- the XSS fixture row leaked to sibling tests"
    )


def _stats_panels(webui: WebUI) -> tuple[str, str]:
    """``(decoded panel HTML, raw response text)`` of the DNSBL Stats data endpoint.

    Since #3759 the DNSBL Stats page is only a shell; the table cells and the pie data arrive as JSON. The decoded
    HTML is what the browser injects into the cells; the raw text is what carries the JS-string encoding.
    """
    response = webui.get(f"{ALERTS_DNSBL_STAT_PAGE}&stats_data=1")
    assert response.status_code == 200, f"stats data returned HTTP {response.status_code}"
    assert "application/json" in response.headers.get("content-type", ""), "stats data returned HTML"
    return "".join(panel["html"] for panel in response.json()["panels"]), response.text


def test_alerts_dnsbl_stat_escapes_hostile_domain(smoke_vm: SmokeVM, webui: WebUI, _seeded_xss_dnsbl_log: None) -> None:
    """A ``<script>``-carrying blocked domain renders HTML/JS-encoded, never verbatim.

    Scenario:
      Given many identical dnsbl.log rows whose blocked domain is
            ``<script>alert(1)</script>"'.evil.example`` (seeded to outrank
            noise into the Top Blocked Domain table + pie chart).
      When  GET the DNSBL Block Stats view (renders both the stats table
            ``<td>`` and the per-stat pie chart's inline ``<script>`` JSON).
      Then  the Tier-A render oracle passes AND the seeded marker
            (``.evil.example``) is present AND the domain appears HTML-encoded
            in the table (``&lt;script&gt;alert(1)&lt;/script&gt;``, ``&quot;``,
            ``&#039;``) AND JS-string-encoded in the pie chart
            (``\\u003Cscript\\u003E``) AND the verbatim
            ``<script>alert(1)</script>`` string never appears anywhere in the
            body (issue #1069 -- pre-fix, both sinks printed it raw).
    """
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()

    resp = webui.get(ALERTS_DNSBL_STAT_PAGE)
    result = evaluate_render(ALERTS_DNSBL_STAT_PAGE, resp.status_code, resp.text, ("DNSBL Block Stats",))
    assert result.ok, f"Tier-A render oracle failed for the DNSBL stats page: {result.detail}"

    # The page is a shell (#3759): the table cells and the pie JSON come from the data endpoint.
    cells, data = _stats_panels(webui)
    # Non-vacuity: the unique marker proves THE SEEDED domain rendered (in both
    # the HTML table and the pie label, where ".evil.example" survives encoding
    # verbatim). Without it, the encoded-form checks below could pass on
    # unrelated content.
    assert XSS_DOMAIN_MARKER in cells and XSS_DOMAIN_MARKER in data, (
        f"the seeded hostile domain never rendered ({XSS_DOMAIN_MARKER!r} absent) -- "
        "the escaping assertions would be vacuous"
    )
    for where, text in (("page", resp.text), ("table", cells), ("data", data)):
        assert "<script>alert(1)</script>" not in text, (
            f"the raw <script> payload rendered verbatim in the DNSBL stats {where} -- an XSS sink regressed"
        )
    # HTML context (stats table <td>/button attrs): the full domain encodes to
    # &lt;script&gt;alert(1)&lt;/script&gt;&quot;&#039;.evil.example
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in cells, (
        "the stats table <td>/button attrs did not HTML-encode the hostile domain's <script> markup"
    )
    assert "&quot;" in cells or "&#34;" in cells, "the hostile domain's double-quote did not render encoded"
    assert "&#039;" in cells, "the hostile domain's single-quote did not render encoded"
    # JS context (pie chart label in the JSON): JSON_HEX_* hex-escapes the tags in the raw response text.
    assert "\\u003Cscript\\u003E" in data, "the pie chart's JSON did not JS-string-encode the hostile domain"

    guard.assert_no_growth()


# --------------------------------------------------------------------------- #
# DNSBL Block Stats: an invalid-UTF-8 byte in a log-derived domain must render
# substituted (U+FFFD), never blank the whole stats cell (issue #1814 --
# htmlspecialchars(ENT_QUOTES) alone returns '' on ANY invalid byte, wiping the
# WHOLE cell; ENT_SUBSTITUTE substitutes only the bad byte).
# --------------------------------------------------------------------------- #

# Hostile-input fixture: a raw 0xFF byte (never valid in any UTF-8 sequence)
# embedded in an otherwise benign domain. No comma (the dnsbl.log stat pipeline
# is comma-delimited via `cut -d ','`) and no space (the count/value split is
# `explode(' ', trim($line), 2)`, which assumes no space before the first
# token). Written in BINARY (not text) over ssh -- encoding a Python str
# through the normal UTF-8 pipeline would turn chr(0xFF) into the *valid*
# 2-byte sequence b"\xc3\xbf", defeating the fixture's whole point.
INVALID_UTF8_DOMAIN_MARKER = ".invalidutf8.example"
_INVALID_UTF8_DOMAIN_BYTES = b"badutf8\xffdomain" + INVALID_UTF8_DOMAIN_MARKER.encode("ascii")
# The domain as it must render in the STATS TABLE <td> cell post-fix: the raw
# 0xFF byte substituted with U+FFFD (pfb_hsc()'s ENT_SUBSTITUTE), everything
# else intact. Deliberately cell-specific and discriminating: the SAME stat key
# also leaks into the pie chart's inline <script> JSON via pfb_js_string(),
# which ALREADY substitutes the byte pre-fix (JSON_INVALID_UTF8_SUBSTITUTE
# predates this issue) -- but backslash-escaped as the literal 6-character
# text "backslash u f f f d", never as this composed string. A bare
# marker/U+FFFD presence check would therefore pass vacuously pre-fix off the
# pie chart alone; this exact substring is unique to the FIXED HTML table cell.
INVALID_UTF8_DOMAIN_SUBSTITUTED = "badutf8\N{REPLACEMENT CHARACTER}domain" + INVALID_UTF8_DOMAIN_MARKER
_INVALID_UTF8_LOG_LINE = (
    b"DNSBL-python,2030-02-21 10:00:00," + _INVALID_UTF8_DOMAIN_BYTES + b",203.0.113.51,Python,DNSBL,"
    b"InvalidUtf8Group,Match,InvalidUtf8Feed,+,A\n"
)
_INVALID_UTF8_LOG_LINES = _INVALID_UTF8_LOG_LINE * _XSS_LOG_ROW_COUNT


@pytest.fixture
def _seeded_invalid_utf8_dnsbl_log(smoke_vm: SmokeVM) -> Iterator[None]:
    """Append many identical invalid-UTF-8-byte dnsbl.log rows; restore the pre-test size after.

    Same self-encapsulated teardown as ``_seeded_xss_dnsbl_log``, except the
    append runs in binary mode (see the fixture's module-level comment for why).
    """
    vm = smoke_vm
    helpers.ensure_core_log(vm, DNSBL_LOG)

    size_before = vm.ssh("stat", "-f", "%z", DNSBL_LOG, timeout=15)
    assert size_before.returncode == 0, f"failed to stat {DNSBL_LOG}: stderr={size_before.stderr!r}"
    original_size = size_before.stdout.strip()

    append = subprocess.run(
        vm.ssh_argv("tee", "-a", DNSBL_LOG),
        input=_INVALID_UTF8_LOG_LINES,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert append.returncode == 0, (
        f"failed to append the invalid-UTF-8 fixture rows to {DNSBL_LOG}: stderr={append.stderr!r}"
    )

    yield

    restore = vm.ssh(f"truncate -s {original_size} {DNSBL_LOG}", timeout=15)
    assert restore.returncode == 0, f"failed to restore {DNSBL_LOG} size: stderr={restore.stderr!r}"
    size_after = vm.ssh("stat", "-f", "%z", DNSBL_LOG, timeout=15)
    assert size_after.returncode == 0 and size_after.stdout.strip() == original_size, (
        f"{DNSBL_LOG} restore did not take (before={original_size!r}, after={size_after.stdout.strip()!r}) "
        "-- the invalid-UTF-8 fixture row leaked to sibling tests"
    )


def test_alerts_dnsbl_stat_substitutes_invalid_utf8_byte(
    smoke_vm: SmokeVM, webui: WebUI, _seeded_invalid_utf8_dnsbl_log: None
) -> None:
    """An invalid-UTF-8 byte in a blocked domain renders substituted, never blanks the cell.

    Scenario:
      Given many identical dnsbl.log rows whose blocked domain carries a raw
            0xFF byte (never valid in any UTF-8 sequence), seeded to outrank
            noise into the Top Blocked Domain table.
      When  GET the DNSBL Block Stats view.
      Then  the Tier-A render oracle passes AND the stats table <td> cell
            contains the domain with the byte substituted
            (``badutf8<REPLACEMENT CHARACTER>domain.invalidutf8.example``) --
            proving the row rendered non-empty with U+FFFD substituted, rather
            than the whole cell going blank (issue #1814 -- pre-fix,
            ENT_QUOTES alone made htmlspecialchars() return '' on the invalid
            byte, silently blanking the cell). This exact composed form is
            cell-specific: the same stat key also reaches the pie chart's
            inline <script> JSON via pfb_js_string(), which already
            substitutes the byte pre-fix too, but backslash-escaped -- a bare
            marker/U+FFFD presence check would pass vacuously off that
            unrelated sink even before this fix.
    """
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()

    resp = webui.get(ALERTS_DNSBL_STAT_PAGE)
    result = evaluate_render(ALERTS_DNSBL_STAT_PAGE, resp.status_code, resp.text, ("DNSBL Block Stats",))
    assert result.ok, f"Tier-A render oracle failed for the DNSBL stats page: {result.detail}"

    cells, _data = _stats_panels(webui)
    # Discriminating, cell-specific: this exact composed substitution appears ONLY
    # in the fixed HTML <td> cell. The pie chart's JSON label (pfb_js_string(), a
    # pre-existing/unrelated substitution) renders the same byte backslash-escaped,
    # never as this literal string -- so this check is genuinely red pre-fix, not
    # vacuously green off the unrelated JSON sink.
    assert INVALID_UTF8_DOMAIN_SUBSTITUTED in cells, (
        f"the stats table <td> cell did not render the invalid-UTF-8 domain substituted "
        f"({INVALID_UTF8_DOMAIN_SUBSTITUTED!r} absent) -- the cell was blanked instead of "
        "substituted (issue #1814)"
    )

    guard.assert_no_growth()


# --------------------------------------------------------------------------- #
# Feeds page: the table of the stored feeds shows each one's name and address
# (issue #1069 defect #4). Seeded directly via the config API: the feed editor
# takes no such name or address.
# --------------------------------------------------------------------------- #

CFG_IPV4_GROUPS = helpers.CFG_IP_V4_GROUPS
XSS_FEED_ID = "6119a3f0-1069-4c1e-8a55-5f0c3d2b1a00"
FEEDS_PAGE_IPV4 = "/pfblockerng/pfblockerng_feeds.php?type=ipv4"
FEEDS_PAGE_MARKERS = ("Your Feeds", "Predefined Feeds")

# Reachable description value whose escaped form placed the old byte cut in
# the middle of an entity. The edit form accepts and persists this value.
CATEGORY_DESCRIPTION = "d2039des&aébcdefghijklmnop"
CATEGORY_DESCRIPTION_PREFIX = "d2039des&amp;aébcde..."
CATEGORY_DESCRIPTION_ESCAPED = "d2039des&amp;aébcdefghijklmnop"

# Hostile-input fixture: an "http" URL (hits the <a href> render branch) that
# breaks out of the href attribute and opens a <script> tag.
XSS_FEED_URL = 'http://a"><script>xss</script>.evil.example/list.txt'
# Its exact htmlspecialchars(ENT_QUOTES, UTF-8) form -- asserting the WHOLE
# encoded URL (not a fragment) proves the seeded row rendered, encoded.
XSS_FEED_URL_ENCODED = "http://a&quot;&gt;&lt;script&gt;xss&lt;/script&gt;.evil.example/list.txt"
XSS_FEED_URL_MARKER = "evil.example/list.txt"
XSS_FEED_HEADER = "<header>\"'.header.evil.example"
XSS_FEED_HEADER_ENCODED = "&lt;header&gt;&quot;&#039;.header.evil.example"

# A "javascript:" scheme URL that still contains "http": the pre-fix
# strpos('http') gate would have wrapped it in <a href="javascript:...">, and
# htmlspecialchars does NOT neutralise the scheme, so it would execute on click.
# The scheme gate must instead render it as inert (non-linked) text.
XSS_FEED_JS_URL = "javascript:alert(1)//http://js.evil.example/list.txt"
XSS_FEED_JS_MARKER = "js.evil.example/list.txt"


def _free_rowid(vm: helpers.SmokeVM, cfg_root: str) -> int:
    """Return a config rowid under ``cfg_root`` that does not clobber an existing alias."""
    pre = (
        f"$c = config_get_path({helpers._php_str(cfg_root)}, array());\n"
        "$max = -1;\n"
        "foreach (array_keys($c) as $k) { if (is_numeric($k) && (int)$k > $max) { $max = (int)$k; } }\n"
        "$free = $max + 1;"
    )
    return int(helpers._php_read_scalar(vm, pre, "$free", timeout=60.0))


def _seed_custom_feed_row(
    vm: helpers.SmokeVM,
    cfg_root: str,
    rowid: int,
    aliasname: str,
    url: str,
    description: str | None = None,
) -> None:
    """Write a group with one feed of its own via the config API.

    Direct ``config_set_path`` + ``write_config`` (not the save form) -- a pure
    render-path seed, mirroring ``test_category_edit.py``'s config-injection
    idiom (``_mk_alias``).
    """
    feed = {"id": XSS_FEED_ID, "name": XSS_FEED_HEADER, "url": url, "format": "auto", "state": "Enabled"}
    feeds = helpers._php_str(helpers.CFG_IP_V4_FEEDS)
    entry = {"kind": "feed", "state": "Enabled", "feed": XSS_FEED_ID}
    description_write = (
        f"config_set_path({helpers._php_str(f'{cfg_root}/{rowid}/description')}, {helpers._php_str(description)});\n"
        if description is not None
        else ""
    )
    snippet = (
        f"config_set_path({helpers._php_str(f'{cfg_root}/{rowid}/aliasname')}, {helpers._php_str(aliasname)});\n"
        f"config_set_path({helpers._php_str(f'{cfg_root}/{rowid}/action')}, {helpers._php_str('Deny_Both')});\n"
        f"{description_write}"
        f"config_set_path({helpers._php_str(f'{cfg_root}/{rowid}/item/0')}, {helpers._php_kv_array(entry)});\n"
        f"config_set_path({feeds}, [...config_get_path({feeds}, []), {helpers._php_kv_array(feed)}]);\n"
        "write_config('pfBlockerNG smoke: seed XSS feed row');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=60.0)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_seed_custom_feed_row failed: rc={result.returncode} {result.stdout!r} {result.stderr!r}")


def test_category_description_truncates_before_html_escaping(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The reachable long description truncates raw UTF-8 before escaping."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4_GROUPS)
    try:
        _seed_custom_feed_row(
            vm,
            CFG_IPV4_GROUPS,
            rowid,
            "i2039description",
            XSS_FEED_URL,
            CATEGORY_DESCRIPTION,
        )
        base = f"{CFG_IPV4_GROUPS}/{rowid}"
        got_description = helpers.config_get(vm, f"{base}/description")
        assert got_description == CATEGORY_DESCRIPTION, (
            f"config description mismatch: expected {CATEGORY_DESCRIPTION!r}, got {got_description!r}"
        )

        category_url = "/pfblockerng/pfblockerng_category.php?type=ipv4"
        category = webui.get(category_url)
        failures: list[str] = []

        try:
            category_body = category.content.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            failures.append(f"Category response is not valid UTF-8: {exc}")
            category_body = category.content.decode("utf-8", errors="replace")

        category_result = evaluate_render(category_url, category.status_code, category_body, ("Summary", "pfBlockerNG"))
        if not category_result.ok:
            failures.append(f"Category Tier-A render oracle failed: {category_result.detail}")
        if looks_like_login_page(category_body):
            failures.append("Category GET returned the login form")

        for label, expected, body in (
            ("Category description prefix", CATEGORY_DESCRIPTION_PREFIX, category_body),
            ("Category description title", f'title="{CATEGORY_DESCRIPTION_ESCAPED}"', category_body),
        ):
            if expected not in body:
                failures.append(f"{label} missing or split: expected {expected!r}")

        assert not failures, "truncation render failures:\n" + "\n".join(f"- {failure}" for failure in failures)
    finally:
        _del_rowid(vm, CFG_IPV4_GROUPS, rowid)


def test_category_lists_a_group_without_a_description(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Issues #4382 and #4699: the Groups list shows a group without a description key; PHP logs no null argument."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4_GROUPS)
    try:
        _seed_custom_feed_row(vm, CFG_IPV4_GROUPS, rowid, "i4699nodescr", XSS_FEED_URL)
        present, _ = helpers.config_get_state(vm, f"{CFG_IPV4_GROUPS}/{rowid}/description")
        assert not present, "before-state: the group has no description key"

        guard = PhpErrorLogGuard(vm)
        guard.snapshot()
        url = "/pfblockerng/pfblockerng_category.php?type=ipv4"
        response = webui.get(url)
        rendered = evaluate_render(url, response.status_code, response.text, ("Summary", "i4699nodescr"))
        assert rendered.ok, f"Groups list GET: {rendered.detail}"
        guard.assert_no_growth()
    finally:
        _del_rowid(vm, CFG_IPV4_GROUPS, rowid)


def _del_rowid(vm: helpers.SmokeVM, cfg_root: str, rowid: int) -> None:
    """Delete ``{cfg_root}/{rowid}`` and the seeded feed (cleanup of what this test created)."""
    feeds = helpers._php_str(helpers.CFG_IP_V4_FEEDS)
    snippet = (
        f"config_set_path({feeds}, array_values(array_filter(config_get_path({feeds}, []), "
        f"fn($f) => ($f['id'] ?? '') !== '{XSS_FEED_ID}')));\n"
        f"config_del_path({helpers._php_str(f'{cfg_root}/{rowid}')});\n"
        "write_config('pfBlockerNG smoke: drop XSS feed row');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=60.0)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_del_rowid failed: rc={result.returncode} {result.stdout!r}")


def test_feeds_custom_url_escapes_hostile_input(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A Custom Feed URL carrying an href-breakout payload renders HTML-encoded.

    Scenario:
      Given a custom (non-predefined) IPv4 feed alias whose source URL is
            ``http://a"><script>xss</script>.evil.example/list.txt``.
      When  GET the Feeds page (IPv4 tab), which lists it among the stored feeds.
      Then  the Tier-A render oracle passes AND the FULLY-encoded URL
            (``http://a&quot;&gt;&lt;script&gt;xss&lt;/script&gt;.evil.example/list.txt``)
            and header appear in the body AND their raw markup never appears,
            preserving the existing escaping while exercising both reachable
            cells alongside issue #1819's exact invalid-byte PHPUnit proof.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4_GROUPS)
    try:
        _seed_custom_feed_row(vm, CFG_IPV4_GROUPS, rowid, "xsstestalias", XSS_FEED_URL)

        resp = webui.get(FEEDS_PAGE_IPV4)
        result = evaluate_render(FEEDS_PAGE_IPV4, resp.status_code, resp.text, FEEDS_PAGE_MARKERS)
        assert result.ok, f"Tier-A render oracle failed for the Feeds page: {result.detail}"

        body = resp.text
        assert not looks_like_login_page(body), "Feeds GET returned the login form (session lost)"
        # Non-vacuity: the unique marker proves THE SEEDED row rendered.
        assert XSS_FEED_URL_MARKER in body, (
            f"the seeded custom feed never rendered ({XSS_FEED_URL_MARKER!r} absent) -- assertion would be vacuous"
        )
        assert 'a"><script>' not in body, (
            "the raw URL breakout rendered verbatim in the Feeds page -- an XSS sink regressed"
        )
        assert XSS_FEED_URL_ENCODED in body, (
            f"the address column did not HTML-encode the whole hostile URL (expected {XSS_FEED_URL_ENCODED!r})"
        )
        assert XSS_FEED_HEADER not in body, "the raw feed name rendered verbatim"
        assert XSS_FEED_HEADER_ENCODED in body, (
            f"the feed name column did not HTML-encode the whole hostile header (expected {XSS_FEED_HEADER_ENCODED!r})"
        )
    finally:
        _del_rowid(vm, CFG_IPV4_GROUPS, rowid)


def test_feeds_custom_url_javascript_scheme_not_linked(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A ``javascript:`` Custom Feed URL renders as inert text, never a clickable link.

    Scenario:
      Given a custom IPv4 feed alias whose source URL is
            ``javascript:alert(1)//http://js.evil.example/list.txt`` (contains
            "http", so the pre-fix ``strpos('http')`` gate would have linked it).
      When  GET the Feeds page (IPv4 tab).
      Then  the URL text still renders (HTML-encoded) BUT never inside an
            ``<a href="javascript:...">`` -- the scheme gate downgrades any
            non-http(s):// URL to plain text, so it cannot execute on click
            (issue #1069 -- htmlspecialchars does not neutralise the scheme).
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4_GROUPS)
    try:
        _seed_custom_feed_row(vm, CFG_IPV4_GROUPS, rowid, "xssjsalias", XSS_FEED_JS_URL)

        resp = webui.get(FEEDS_PAGE_IPV4)
        result = evaluate_render(FEEDS_PAGE_IPV4, resp.status_code, resp.text, FEEDS_PAGE_MARKERS)
        assert result.ok, f"Tier-A render oracle failed for the Feeds page: {result.detail}"

        body = resp.text
        assert not looks_like_login_page(body), "Feeds GET returned the login form (session lost)"
        # Non-vacuity: the seeded row rendered (as encoded text).
        assert XSS_FEED_JS_MARKER in body, (
            f"the seeded javascript: feed never rendered ({XSS_FEED_JS_MARKER!r} absent) -- assertion would be vacuous"
        )
        assert 'href="javascript:' not in body, (
            "a javascript: feed URL was rendered as a clickable <a href> -- the scheme gate regressed"
        )
    finally:
        _del_rowid(vm, CFG_IPV4_GROUPS, rowid)
