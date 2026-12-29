"""Reports > Alerts: the whitelist and Lock/Unlock actions act only on the one domain the row names.

* Tier B (``ui_e2e``): a whitelist or unlock POST whose domain starts with ``.`` (a wildcard, which can be a bare
  public suffix) or ``-`` is refused, and ``User_DNSBL_Whitelist`` and Core's temporary unlocks stay as they were.
  The operand gate itself is pinned hermetically by ``tests/php/AlertsPostDomainOperandTest.php``.
* Tier B (``ui_e2e``): the padlock of a row that a wildcard or a CNAME target blocked acts on the name the client asked
  for (issue #6271).
* Tier A (``ui_render``): a logged name holding ``|`` renders its action icon ids with the name percent-encoded as one
  field (``%7C``), so the page script reads it back whole.
* Tier B (``ui_browser``): in a real browser, the padlock of that row posts the whole name, and the whitelist dialog of
  a row whose name holds markup shows that name as text. The handlers, their decoding and the dialog text are pinned
  hermetically by ``tests/js/alerts_action_icons.test.js``.

The render and browser tests seed one ``dnsbl.log`` row and truncate the log back afterwards.
"""

from __future__ import annotations

import re
import subprocess
from typing import TYPE_CHECKING
from urllib.parse import parse_qs

import pytest

from .. import helpers
from ..conftest import STUB_DNS_A
from .conftest import mask_page_identity
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_alerts import _post_action, _unlocked_panel_html
from .webui import looks_like_login_page, row_containing

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from playwright.sync_api import Page

    from ..conftest import _StubDnsServer
    from .webui import WebUI

ALERTS_PAGE = "/pfblockerng/pfblockerng_alerts.php"
CFG_DNSBL_ENABLE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"
DNSBL_LOG = helpers.pfb_log_path("dnsbl.log")  # Core's log: the Alerts page reads it through Core

# Fixed, clearly synthetic timestamp (never the wall clock) so the row cannot collide with a real entry.
FIXED_TS = "2030-03-01 09:00:07"
JS_TIMEOUT_MS = 10_000

# dnsbl.log CSV shape: l_type,ts,domain,src_ip,agent,block_mode,group,evaluated,feed,dup,qtype
_ROW = "DNSBL-python,{ts},{domain},127.0.0.1,Python,DNSBL,OperandGroup,{domain},OperandFeed,+,A\n"


@pytest.mark.ui_e2e
@pytest.mark.parametrize("prefix", [".", "-"])
def test_whitelist_post_refuses_a_leading_dot_or_hyphen(webui: WebUI, smoke_vm: helpers.SmokeVM, prefix: str) -> None:
    """Given a posted whitelist domain that starts with ``.`` or ``-``, ``User_DNSBL_Whitelist`` stays as it is."""
    vm = smoke_vm
    domain = f"{prefix}{helpers.unique_domain('uiop')}"
    original = helpers.whitelist_lines(vm)
    before = helpers.whitelist_entries(vm)
    try:
        post = {"addwhitelistdom": "Add", "domain": domain, "table": "DNSBL", "dnsbl_wildcard": "false"}
        resp = _post_action(webui, {**post, "dnsbl_exclude": "false"})
        assert not looks_like_login_page(resp.text), "whitelist POST returned the login form (session lost)"
        added = sorted(helpers.whitelist_entries(vm) - before)
        assert added == [], f"refused domain {domain!r} changed User_DNSBL_Whitelist: added {added!r}"
    finally:
        helpers.set_whitelist(vm, original)


@pytest.mark.ui_e2e
def test_whitelist_post_takes_a_row_of_a_regex_custom_source(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a row whose feed is a Custom Source and its pattern (``Mine#ads``), its whitelist action adds the name."""
    vm = smoke_vm
    domain = helpers.unique_domain("uiop-regex")
    original = helpers.whitelist_lines(vm)
    try:
        post = {"addwhitelistdom": "Add", "domain": domain, "table": "Mine#ads", "dnsbl_wildcard": "false"}
        resp = _post_action(webui, {**post, "dnsbl_exclude": "false"})
        assert not looks_like_login_page(resp.text), "whitelist POST returned the login form (session lost)"
        assert domain in helpers.whitelist_entries(vm), f"{domain!r} was not added to User_DNSBL_Whitelist"
    finally:
        helpers.set_whitelist(vm, original)


@pytest.mark.ui_e2e
def test_whitelist_post_writes_only_what_a_list_of_adblock_rules_takes(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given ``User_DNSBL_Whitelist`` with an Adblock header, "+" adds a rule once, and no name Core refuses."""
    vm = smoke_vm
    domain = helpers.unique_domain("uiop-rule")
    original = helpers.whitelist_lines(vm)
    post = {"addwhitelistdom": "Add", "table": "DNSBL", "dnsbl_exclude": "false"}
    want = ["[Adblock Plus]", f"||{domain}^"]
    try:
        helpers.set_whitelist(vm, want[:1])
        for says in ("Whitelisted: [", "Already whitelisted: ["):
            resp = _post_action(webui, {**post, "domain": domain, "dnsbl_wildcard": "true"})
            assert f"{says} .{domain} ]" in resp.text
            assert helpers.whitelist_lines(vm) == want
        resp = _post_action(webui, {**post, "domain": f"my_{domain}", "dnsbl_wildcard": "false"})
        assert f"Domain [ my_{domain} ] was not added: the Custom Source [ {helpers.WHITELIST_NAME} ]" in resp.text
        assert helpers.whitelist_lines(vm) == want
        block = {"dnsbl_add": "true", "domain": f"a.{domain}", "dnsbl_customlist": "", "dnsbl_wildcard": "false"}
        still = f"[ a.{domain} ] is still allowed: a Custom Source on Permit has [ .{domain} ]."
        assert still in _post_action(webui, block).text
        assert helpers.whitelist_lines(vm) == want
    finally:
        helpers.set_whitelist(vm, original)


@pytest.mark.ui_e2e
def test_unlock_post_refuses_a_leading_dot_or_hyphen(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given posted unlock domains that start with ``.`` or ``-``, Core's temporary unlocks are left unchanged.

    Positive control: with the same DNSBL feed built, an unlock POST of the plain listed name does reach Core's set,
    so the unchanged set after the refused POSTs is the gate's doing, not an unlock that could never have landed.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiop")
    feed_path = helpers.write_local_feed(vm, "ui_operand.txt", f"{domain}\n")
    spec = helpers.DnsblCase(aliasname="uioperand", feed_url=feed_path, header="uioperand")

    helpers.set_dnsbl_enabled(vm, True)
    helpers.inject(vm, spec)
    helpers.reload(vm, "update")
    try:
        before = helpers.dnsbl_unlocks(vm)
        for refused in (f".{domain}", f"-{domain}"):
            resp = _post_action(webui, {"dnsbl_remove": "unlock", "domain": refused, "dnsbl_type": "DNSBL"})
            assert not looks_like_login_page(resp.text), "unlock POST returned the login form (session lost)"
            after = helpers.dnsbl_unlocks(vm)
            assert after == before, f"refused domain {refused!r} changed Core's unlocks: {before!r} -> {after!r}"

        resp = _post_action(webui, {"dnsbl_remove": "unlock", "domain": domain, "dnsbl_type": "DNSBL"})
        assert not looks_like_login_page(resp.text), "unlock POST returned the login form (session lost)"
        unlocks = helpers.dnsbl_unlocks(vm)
        assert unlocks.get(domain) == "DNSBL", f"the control unlock of {domain!r} did not reach Core: {unlocks!r}"
    finally:
        helpers.reset(vm)


def _padlock(webui: WebUI, name: str, feed: str) -> tuple[str, ...]:
    """The padlock of the log rows of ``name`` as (action, domain, type); () while no row of it is shown.

    Every such row must show the same one, also where the client sent another spelling. ``feed`` tells a log row from
    the row of the Unlocked panel.
    """
    page = webui.get(ALERTS_PAGE)
    assert not looks_like_login_page(page.text), "alerts GET returned the login form (session lost)"
    rows = [row for row in page.text.split("<tr") if name in row.lower() and feed in row]
    icons: list[list[tuple[str, ...]]] = [re.findall(r'id="(DNSBL_\w+)\|([^"|]*)\|([^"|]*)"', row) for row in rows]
    assert all(len(i) == 1 and i == icons[0] for i in icons), f"the rows of {name} do not show one padlock: {icons!r}"
    return icons[0][0] if icons else ()


@pytest.mark.ui_e2e
def test_padlock_unlocks_the_name_asked_that_another_name_blocks(
    webui: WebUI, smoke_vm: helpers.SmokeVM, stub_dns: _StubDnsServer
) -> None:
    """Scenario: Unlock on the rows of a wildcard block and of CNAME Validation (issue #6271).

    Given a feed that blocks a domain with its subdomains, and a client that asked for a subdomain and an alias of one,
    When  the padlock of each row is posted as the page offers it,
    Then  the name asked resolves, its row offers Lock, another subdomain stays blocked, and Lock blocks the name again.
    An unlock of the wildcard's own domain, as the page made before, is in the Unlocked panel and can be ended there.
    """
    vm = smoke_vm
    zone = helpers.unique_domain("uiopzone")
    alias = helpers.unique_domain("uiopalias")
    asked, other, feed = f"ads.{zone}", f"other.{zone}", "uioppadlockfeed"
    feed_path = helpers.write_local_feed(vm, "ui_operand_zone.txt", helpers.abp_feed(f"||{zone}^"))
    spec = helpers.DnsblCase(aliasname="uiopzone", feed_url=feed_path, header=feed, cname_validation=True)

    def post(action: str, domain: str, dnsbl_type: str) -> None:
        resp = _post_action(webui, {"dnsbl_remove": action, "domain": domain, "dnsbl_type": dnsbl_type})
        assert not looks_like_login_page(resp.text), f"{action} POST returned the login form (session lost)"

    try:
        stub_dns.register_cname(alias, f"cdn.{zone}")
        helpers.set_dnsbl_enabled(vm, True)
        helpers.inject(vm, spec)
        helpers.use_system_dns_upstream(vm)
        helpers.reload(vm, "update")
        helpers.set_dnsbl_unlocks(vm, {zone: "TLD"})
        panel = _unlocked_panel_html(webui.get(ALERTS_PAGE).text)
        assert f'id="DNSBL_LCK|{zone}|TLD"' in panel, f"the panel does not offer to end the unlock of {zone}: {panel!r}"
        post("lock", zone, "TLD")
        assert helpers.dnsbl_unlocks(vm) == {}, "the unlock of the wildcard's domain was not ended"

        for name in (asked, alias):
            helpers.dns_probe(vm, name.upper(), "A")  # the log keeps this spelling
            blocked = helpers.dns_probe(vm, name, "A")
            assert helpers.is_null_ip(blocked), f"{name} expected a null block before the unlock, got {blocked}"
        helpers.wait_until(
            lambda: all(_padlock(webui, name, feed) for name in (asked, alias)), timeout=30.0, what="both rows"
        )
        for name, block_type in ((asked, "TLD"), (alias, "TLD_CNAME")):
            icon, domain, dnsbl_type = _padlock(webui, name, feed)
            assert (icon, dnsbl_type) == ("DNSBL_ULCK", block_type), f"the padlock of {name}: {icon} {dnsbl_type}"

            post("unlock", domain, dnsbl_type)
            assert helpers.dnsbl_unlocks(vm) == {name: block_type}, "Core must hold the unlock of the name asked alone"
            helpers.dns_probe_until(vm, name, lambda answer: helpers.resolves_to(answer, STUB_DNS_A))
            still = helpers.dns_probe(vm, other, "A")
            assert helpers.is_null_ip(still), f"the unlock of {name} reached {other}: {still}"
            assert _padlock(webui, name, feed) == ("DNSBL_LCK", name, block_type)
            panel = _unlocked_panel_html(webui.get(ALERTS_PAGE).text)
            assert f'id="DNSBLWT|add|{name}|{block_type}"' in panel, f"the panel's + is not the whitelist's: {panel!r}"

            post("lock", name, block_type)
            assert helpers.dnsbl_unlocks(vm) == {}, f"Lock did not end the unlock of {name}"
            helpers.dns_probe_until(vm, name, helpers.is_null_ip)
            assert _padlock(webui, name, feed) == ("DNSBL_ULCK", name, block_type)
    finally:
        stub_dns.clear_cname()
        helpers.set_dnsbl_unlocks(vm, {})
        helpers.reset(vm)


@pytest.fixture
def seed_row(smoke_vm: helpers.SmokeVM, request: pytest.FixtureRequest) -> Callable[[str], None]:
    """Append one DNSBL row per call; restore the log and the DNSBL toggle even if setup or a cleanup fails."""
    vm = smoke_vm
    prior_dnsbl = helpers.config_get(vm, CFG_DNSBL_ENABLE)
    exists = vm.ssh("test", "-f", DNSBL_LOG, timeout=15)
    assert exists.returncode in (0, 1), f"failed to check {DNSBL_LOG}: stderr={exists.stderr!r}"
    original_size = None
    if exists.returncode == 0:
        size_before = vm.ssh("stat", "-f", "%z", DNSBL_LOG, timeout=15)
        assert size_before.returncode == 0, f"failed to stat {DNSBL_LOG}: stderr={size_before.stderr!r}"
        original_size = size_before.stdout.strip()
        assert original_size.isdecimal(), f"invalid {DNSBL_LOG} size: {original_size!r}"

    def restore_dnsbl() -> None:
        helpers.config_set(vm, CFG_DNSBL_ENABLE, prior_dnsbl)
        assert helpers.config_get(vm, CFG_DNSBL_ENABLE) == prior_dnsbl, (
            f"pfb_dnsbl toggle restore did not take (wanted {prior_dnsbl!r}) -- leaked to sibling tests"
        )

    def restore_log() -> None:
        if original_size is None:
            restore = vm.ssh("rm", "-f", DNSBL_LOG, timeout=15)
            assert restore.returncode == 0, f"failed to remove fixture-created {DNSBL_LOG}: {restore.stderr!r}"
        else:
            restore = vm.ssh("truncate", "-s", original_size, DNSBL_LOG, timeout=15)
            assert restore.returncode == 0, f"failed to restore {DNSBL_LOG} size: stderr={restore.stderr!r}"
            size_after = vm.ssh("stat", "-f", "%z", DNSBL_LOG, timeout=15)
            assert size_after.returncode == 0 and size_after.stdout.strip() == original_size, (
                f"{DNSBL_LOG} restore did not take (before={original_size!r}, after={size_after.stdout.strip()!r})"
            )

    request.addfinalizer(restore_dnsbl)
    request.addfinalizer(restore_log)
    helpers.set_dnsbl_enabled(vm, True)
    helpers.ensure_core_log(vm, DNSBL_LOG)

    def seed(domain: str) -> None:
        append = subprocess.run(
            vm.ssh_argv("tee", "-a", DNSBL_LOG),
            input=_ROW.format(ts=FIXED_TS, domain=domain),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert append.returncode == 0, f"failed to append the fixture row to {DNSBL_LOG}: stderr={append.stderr!r}"

    return seed


@pytest.mark.ui_render
def test_name_with_a_bar_renders_as_one_icon_operand(
    webui: WebUI, smoke_vm: helpers.SmokeVM, seed_row: Callable[[str], None]
) -> None:
    """Given a logged name holding ``|``, its padlock and whitelist ids carry the name as one encoded field."""
    rest = helpers.unique_domain("uiop")
    domain = f"a|{rest}"
    seed_row(domain)
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()

    resp = webui.get(ALERTS_PAGE)
    assert not looks_like_login_page(resp.text), "alerts GET returned the login form (session lost)"
    result = evaluate_render(ALERTS_PAGE, resp.status_code, resp.text, ("Alert Settings",))
    assert result.ok, f"Tier-A render oracle failed for the Alerts page: {result.detail}"

    row = row_containing(resp.text, rest)
    for icon_id in (f'id="DNSBL_ULCK|a%7C{rest}|DNSBL"', f'id="DNSBLWT|add|a%7C{rest}|OperandFeed"'):
        assert icon_id in row, f"expected {icon_id} in the row: {row!r}"
    assert f"|{rest}|" not in row, f"the name must never be split into two id fields: {row!r}"

    guard.assert_no_growth()


@pytest.mark.ui_browser
def test_padlock_posts_the_whole_name(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, seed_row: Callable[[str], None]
) -> None:
    """Given a row whose name holds ``|``, its padlock posts that whole name (which the server then refuses).

    When  the padlock is clicked and the confirm accepted,
    Then  the form POST carries ``domain`` = the whole logged name, never the part before the ``|``.
    """
    pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
    page = browser_page
    rest = helpers.unique_domain("uiop")
    domain = f"a|{rest}"
    seed_row(domain)

    page.goto(webui.url(ALERTS_PAGE), wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
    page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)
    assert page.locator("#usernamefld").count() == 0, "Alerts GET showed the login form -- cookie not authenticated"
    page.on("dialog", lambda dialog: dialog.accept())

    icon = page.locator(f'[id="DNSBL_ULCK|a%7C{rest}|DNSBL"]')
    with page.expect_request(lambda r: r.method == "POST" and ALERTS_PAGE in r.url, timeout=JS_TIMEOUT_MS) as posted:
        icon.click()
    form = parse_qs(posted.value.post_data or "")
    assert form.get("dnsbl_remove") == ["unlock"], f"the padlock must post an unlock: {form!r}"
    assert form.get("domain") == [domain], f"the padlock must post the whole name {domain!r}: {form!r}"
    page.wait_for_load_state("domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
    mask_page_identity(page)
    page.screenshot(path=str(screenshot_dir / "alerts_row_operands_padlock.png"), full_page=True)


@pytest.mark.ui_browser
def test_whitelist_dialog_shows_a_logged_name_as_text(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, seed_row: Callable[[str], None]
) -> None:
    """Given a row whose logged name holds markup, the whitelist dialog shows that name as literal text.

    When  the row's whitelist icon is clicked and the confirm accepted,
    Then  the dialog prompt reads the name character for character and holds no element built from it.
    """
    sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
    expect = sync_api.expect
    page = browser_page
    rest = helpers.unique_domain("uiop")
    domain = f"a<b>{rest}"
    seed_row(domain)

    page.goto(webui.url(ALERTS_PAGE), wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
    page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)
    assert page.locator("#usernamefld").count() == 0, "Alerts GET showed the login form -- cookie not authenticated"
    page.on("dialog", lambda dialog: dialog.accept())

    open_dialog = page.locator(".ui-dialog:visible")
    expect(open_dialog).to_have_count(0)  # before-state: no dialog is open yet
    page.locator(f'[id="DNSBLWT|add|{domain}|OperandFeed"]').click()

    prompt = open_dialog.locator(".ui-dialog-content h6")
    expect(prompt).to_have_text(
        f"Do you wish to Wildcard Whitelist [ .{domain} ] or only Whitelist [ {domain} ]?", timeout=JS_TIMEOUT_MS
    )
    assert prompt.locator("b").count() == 0, "the logged name was parsed into markup inside the dialog"
    mask_page_identity(page)
    page.screenshot(path=str(screenshot_dir / "alerts_row_operands_dialog.png"), full_page=True)
    open_dialog.locator(".ui-dialog-buttonpane button", has_text="Cancel").click()
    expect(open_dialog).to_have_count(0, timeout=JS_TIMEOUT_MS)
