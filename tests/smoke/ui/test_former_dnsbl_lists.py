"""The former DNSBL Whitelist, TLD Blacklist and Regex List as Custom Sources, on the pages (issue #6162).

The three stored settings are converted as an upgrade and a restored backup convert them. The DNSBL groups page then
shows a group for each, each source opens in its editor with the type of its content, and an Update blocks and allows
what the lists did. The rules of the conversion are pinned by ``tests/php/DnsblListsConvertTest.php``.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from ..conftest import STUB_DNS_A
from .test_browser_lint import JS_TIMEOUT_MS, _open, _shot

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
expect = sync_api.expect

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Page

    from ..conftest import _StubDnsServer
    from .webui import WebUI

pytestmark = pytest.mark.ui_browser


def test_the_former_lists_are_shown_as_custom_sources(
    browser_page: Page,
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    stub_dns: _StubDnsServer,
    screenshot_dir: Path,
) -> None:
    vm, page = smoke_vm, browser_page
    allowed, listed = helpers.unique_domain("uiformerok"), helpers.unique_domain("uiformer")
    label = listed.split(".", 1)[0]
    feed_url = helpers.write_local_feed(vm, "ui_former_lists.txt", f"{allowed}\n")
    lists = {
        "User_DNSBL_Whitelist": ("domains", "Permit", [f"{allowed} # my shop"]),
        "User_TLD_Blacklist": ("tlds", "Deny", ["co.uk", "lan # local names"]),
        "User_Regex_Blacklist": ("regex", "Deny", [f"^{label}\\. # ads"]),
    }
    try:
        helpers.inject(
            vm,
            helpers.DnsblCase(
                aliasname="uiformer",
                feed_url=feed_url,
                header="uiformer",
                whitelist=lists["User_DNSBL_Whitelist"][2],
                tld_enabled=True,
                tld_blacklist=lists["User_TLD_Blacklist"][2],
                user_regex=lists["User_Regex_Blacklist"][2],
            ),
        )
        for key in ("whitelist", "tld_wildcard_blacklist", "pfb_regex", "pfb_regex_list"):
            assert not helpers.config_get_state(vm, f"{helpers.CFG_DNSBL_SETTINGS}/{key}")[0], f"{key} is still stored"

        _open(page, webui, "/pfblockerng/pfblockerng_category.php?type=dnsbl")
        for name in lists:
            # The page shortens a long name after 15 characters.
            expect(page.locator("table tbody tr", has_text=name[:15]).first).to_be_visible(timeout=JS_TIMEOUT_MS)
        _shot(page, screenshot_dir, "former_lists_groups")

        groups = page.locator("table tbody tr", has_text="User_")
        assert groups.count() == 3, f"one group for each list: {groups.all_text_contents()!r}"

        for name, (content, _use, lines) in lists.items():
            feed = helpers.stored_feed(vm, "dnsbl", name)
            assert base64.b64decode(feed["text"]).decode().splitlines() == lines, f"{name} keeps its lines"
            _open(page, webui, f"/pfblockerng/pfblockerng_feed_edit.php?type=dnsbl&id={feed['id']}")
            expect(page.locator("#contentkind")).to_have_value(content, timeout=JS_TIMEOUT_MS)
            expect(page.locator(".cm-content")).to_contain_text(lines[0], timeout=JS_TIMEOUT_MS)
            _shot(page, screenshot_dir, f"former_lists_{content}")

        helpers.use_system_dns_upstream(vm)
        helpers.reload(vm, "updatednsbl")
        answers = {n: helpers.dns_probe(vm, n, "A") for n in (listed, f"{label}.co.uk", f"{label}.lan", allowed)}
        blocked = [n for n, answer in answers.items() if helpers.is_null_ip(answer)]
        assert blocked == [listed, f"{label}.co.uk", f"{label}.lan"], answers
        assert helpers.resolves_to(answers[allowed], STUB_DNS_A), answers
        assert stub_dns.received(allowed), "the allowed name did not reach the upstream"
        assert not [n for n in blocked if stub_dns.received(n)], "a blocked name reached the upstream"
    finally:
        helpers.reset(vm)
