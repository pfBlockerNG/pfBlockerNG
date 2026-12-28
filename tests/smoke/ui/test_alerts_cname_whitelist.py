"""Tier-B flow: whitelisting a domain from the Alerts tab also whitelists its CNAME target, as an exact entry.

The Alerts whitelist dialog adds the domain "and associated CNAMES": the CNAME chain the
external resolver set under Alert Settings returns for it. Here that resolver is the box's own
Unbound, forwarding to the runner-side stub DNS, which answers the domain with a CNAME to a
target. The real ``drill`` and ``awk`` on the box read that reply, so this pins that the
whitelist still gains the chain's target. The oracle is the decoded DNSBL Whitelist node in
``config.xml``. A CNAME target is always whitelisted as the single name it is, also when the
domain is wildcard-whitelisted, and it stays in a DNSBL Group Custom_List the administrator keeps:
only the named domain is removed from there. A target that is a public suffix is whitelisted in
neither form, and the page names it. The off-chain records the lookup now ignores are
pinned hermetically in ``tests/php/AlertsCnameAnswerChainTest.php`` (a real resolver does not
pass them on).
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_alerts import CFG_WHITELIST, _del_list_row, _free_list_rowid, _post_action, _suppression_entries
from .webui import WebUI, looks_like_login_page

if TYPE_CHECKING:
    from ..conftest import _StubDnsServer

pytestmark = pytest.mark.ui_e2e

CFG_EXTDNS = "installedpackages/pfblockerngglobal/pfbextdns"


def _whitelist_with_cname(
    webui: WebUI, vm: helpers.SmokeVM, stub_dns: _StubDnsServer, domain: str, target: str, *, wildcard: bool
) -> str:
    """Whitelist ``domain`` from the Alerts tab while the resolver answers it with a CNAME to ``target``.

    The caller restores the DNSBL Whitelist and the external DNS setting.
    """
    stub_dns.register_cname(domain, target)
    helpers.use_system_dns_upstream(vm)
    helpers.config_set(vm, CFG_EXTDNS, "127.0.0.1")
    lookup = vm.ssh("/usr/bin/drill", domain, "@127.0.0.1")
    assert target in lookup.stdout, f"precondition: the box's resolver does not return the CNAME: {lookup.stdout!r}"

    resp = _post_action(
        webui,
        {
            "addwhitelistdom": "Add",
            "domain": domain,
            "table": "DNSBL",
            "dnsbl_wildcard": "true" if wildcard else "false",
            "dnsbl_exclude": "false",
        },
    )
    assert not looks_like_login_page(resp.text), "addwhitelistdom POST returned the login form (session lost)"
    return resp.text


def _whitelist_lines(vm: helpers.SmokeVM) -> list[str]:
    text = base64.b64decode(helpers.config_get(vm, CFG_WHITELIST)).decode("utf-8", "replace")
    return [line.strip() for line in text.splitlines()]


def test_alerts_whitelist_adds_the_cname_target(
    webui: WebUI, smoke_vm: helpers.SmokeVM, stub_dns: _StubDnsServer
) -> None:
    """Given a domain the resolver answers with a CNAME to a target,
    When the domain is whitelisted from the Alerts tab,
    Then the DNSBL Whitelist holds the domain and the target, marked as the domain's CNAME.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiwlcname")
    target = helpers.unique_domain("uiwlcnametarget")
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    extdns_before = helpers.config_get_state(vm, CFG_EXTDNS)
    try:
        assert domain not in _suppression_entries(vm, CFG_WHITELIST), "precondition: the domain is already whitelisted"
        _whitelist_with_cname(webui, vm, stub_dns, domain, target, wildcard=False)

        entries = _suppression_entries(vm, CFG_WHITELIST)
        assert {domain, target} <= entries, (
            f"expected {domain!r} and its CNAME {target!r}; whitelist has {sorted(entries)!r}"
        )
        text = base64.b64decode(helpers.config_get(vm, CFG_WHITELIST)).decode("utf-8", "replace")
        assert f"{target} # CNAME for ({domain})" in text, "the CNAME target is not marked as the domain's CNAME"
    finally:
        try:
            helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
        finally:
            # An absent setting reads as pfb_global()'s default, 8.8.8.8.
            helpers.config_set(vm, CFG_EXTDNS, extdns_before[1] if extdns_before[0] else "8.8.8.8")


def test_alerts_wildcard_whitelist_adds_the_cname_target_as_an_exact_entry(
    webui: WebUI, smoke_vm: helpers.SmokeVM, stub_dns: _StubDnsServer
) -> None:
    """Given a domain the resolver answers with a CNAME to a target,
    When the domain is whitelisted from the Alerts tab with the wildcard option,
    Then the domain is a wildcard entry and the target an exact one, so the target's subdomains stay blocked.
    """
    vm = smoke_vm
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    extdns_before = helpers.config_get_state(vm, CFG_EXTDNS)
    domain = helpers.unique_domain("uiwlcnamewild")
    target = helpers.unique_domain("uiwlcnamewildtarget")
    try:
        _whitelist_with_cname(webui, vm, stub_dns, domain, target, wildcard=True)

        lines = _whitelist_lines(vm)
        assert f".{domain}" in lines, f"the domain is not wildcard-whitelisted; whitelist has {lines!r}"
        assert f"{target} # CNAME for ({domain})" in lines, f"the target is not an exact entry; whitelist has {lines!r}"
        assert f".{target} # CNAME for ({domain})" not in lines, "the target inherited the wildcard"
    finally:
        try:
            helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
        finally:
            helpers.config_set(vm, CFG_EXTDNS, extdns_before[1] if extdns_before[0] else "8.8.8.8")


def test_alerts_whitelist_keeps_the_cname_target_in_a_custom_list(
    webui: WebUI, smoke_vm: helpers.SmokeVM, stub_dns: _StubDnsServer
) -> None:
    """Given a DNSBL Group Custom_List that blocks a domain and the domain's CNAME target,
    When the domain is whitelisted from the Alerts tab,
    Then the domain leaves the Custom_List, the target's row stays, and the list is flagged for a new parse by the next
    Update.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiwlcnamecl")
    target = helpers.unique_domain("uiwlcnamecltarget")
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    extdns_before = helpers.config_get_state(vm, CFG_EXTDNS)
    rowid = _free_list_rowid(vm, helpers.CFG_DNSBL_LISTS)
    base = f"{helpers.CFG_DNSBL_LISTS}/{rowid}"
    group = {
        "aliasname": "Wlcnamecl",
        "action": "unbound",
        "logging": "enabled",
        "custom": helpers._b64_textarea([domain, target]),
    }
    flag = "/var/db/pfblockerng/dnsbl/Wlcnamecl_custom.update"
    try:
        assert vm.ssh(f"mkdir -p /var/db/pfblockerng/dnsbl && rm -f {flag}").returncode == 0, f"could not clear {flag}"
        seeded = helpers.php_eval(
            vm,
            f"config_set_path({helpers._php_str(base)}, {helpers._php_kv_array(group)});\n"
            "write_config('pfBlockerNG smoke: seed a DNSBL Group Custom_List for the CNAME whitelist leg');\n"
            "echo 'OK';",
        )
        assert seeded.returncode == 0 and "OK" in seeded.stdout, f"seeding the DNSBL Group failed: {seeded.stdout!r}"
        _whitelist_with_cname(webui, vm, stub_dns, domain, target, wildcard=False)

        assert f"{target} # CNAME for ({domain})" in _whitelist_lines(vm), "the target was not whitelisted"
        custom = base64.b64decode(helpers.config_get(vm, f"{base}/custom")).decode("utf-8", "replace").split()
        assert domain not in custom, f"the whitelisted domain is still in the Custom_List: {custom!r}"
        assert target in custom, f"the CNAME target left the Custom_List: {custom!r}"
        assert vm.ssh(f"test -e {flag}").returncode == 0, f"{flag} is missing: the next Update would keep the old entry"
    finally:
        vm.ssh(f"rm -f {flag}")
        try:
            _del_list_row(vm, helpers.CFG_DNSBL_LISTS, rowid)
        finally:
            try:
                helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
            finally:
                helpers.config_set(vm, CFG_EXTDNS, extdns_before[1] if extdns_before[0] else "8.8.8.8")


def test_alerts_whitelist_adds_a_new_cname_target_of_a_whitelisted_domain(
    webui: WebUI, smoke_vm: helpers.SmokeVM, stub_dns: _StubDnsServer
) -> None:
    """Given a domain already whitelisted with an old CNAME target, and the resolver now answering it with a new one,
    When the domain is whitelisted again from the Alerts tab,
    Then the new target is added once, nothing already listed is written again, and the page says which is which.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiwlcnamenew")
    old_target = helpers.unique_domain("uiwlcnameold")
    target = helpers.unique_domain("uiwlcnamenewtarget")
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    extdns_before = helpers.config_get_state(vm, CFG_EXTDNS)
    stored = [domain, f"www.{domain}", f"{old_target} # CNAME for ({domain})"]
    try:
        helpers.config_set(vm, CFG_WHITELIST, base64.b64encode("\n".join(stored).encode()).decode())
        page = _whitelist_with_cname(webui, vm, stub_dns, domain, target, wildcard=False)

        lines = _whitelist_lines(vm)
        assert f"{target} # CNAME for ({domain})" in lines, f"the new target was not added: {lines!r}"
        assert [line for line in lines if line] == [*stored, f"{target} # CNAME for ({domain})"], (
            f"an entry already listed was written again; whitelist has {lines!r}"
        )
        assert f"Added to the DNSBL Whitelist: [ {target} ]" in page, "the page does not name the added target"
        assert f"Already whitelisted: [ {domain} ]" in page, "the page does not say the domain was already listed"
    finally:
        try:
            helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
        finally:
            helpers.config_set(vm, CFG_EXTDNS, extdns_before[1] if extdns_before[0] else "8.8.8.8")


def test_alerts_whitelist_refuses_a_public_suffix_cname_target_and_lowercases_the_domain(
    webui: WebUI, smoke_vm: helpers.SmokeVM, stub_dns: _StubDnsServer
) -> None:
    """Given a domain the resolver answers with a CNAME to a public suffix (github.io),
    When the domain is whitelisted from the Alerts tab, posted in upper case,
    Then the whitelist holds the domain and its www. form in lower case and no entry for the suffix,
      and the page names the suffix as not whitelisted.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiwlcnamepsl")
    suffix = "github.io"
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    extdns_before = helpers.config_get_state(vm, CFG_EXTDNS)
    try:
        assert domain not in _suppression_entries(vm, CFG_WHITELIST), "precondition: the domain is already whitelisted"
        stub_dns.register_cname(domain, suffix)
        helpers.use_system_dns_upstream(vm)
        helpers.config_set(vm, CFG_EXTDNS, "127.0.0.1")
        lookup = vm.ssh("/usr/bin/drill", domain, "@127.0.0.1")
        assert suffix in lookup.stdout, f"precondition: the box's resolver does not return the CNAME: {lookup.stdout!r}"

        resp = _post_action(
            webui,
            {
                "addwhitelistdom": "Add",
                "domain": domain.upper(),
                "table": "DNSBL",
                "dnsbl_wildcard": "false",
                "dnsbl_exclude": "false",
            },
        )
        assert not looks_like_login_page(resp.text), "addwhitelistdom POST returned the login form (session lost)"

        lines = [line for line in _whitelist_lines(vm) if line]
        assert domain in lines and f"www.{domain}" in lines, f"the domain is not whitelisted in lower case: {lines!r}"
        assert not [line for line in lines if line.split(" ", 1)[0].lstrip(".") == suffix], (
            f"the public suffix was whitelisted: {lines!r}"
        )
        assert f"Not whitelisted, a whole public suffix: [ {suffix} ]" in resp.text, (
            "the page does not name the refused public suffix"
        )
    finally:
        try:
            helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
        finally:
            helpers.config_set(vm, CFG_EXTDNS, extdns_before[1] if extdns_before[0] else "8.8.8.8")


def test_alerts_whitelist_adds_a_non_ascii_cname_target_in_punycode(
    webui: WebUI, smoke_vm: helpers.SmokeVM, stub_dns: _StubDnsServer
) -> None:
    """Given a domain the resolver answers with a CNAME to a target whose label holds UTF-8 bytes (drill prints them
      as \\DDD escapes),
    When the domain is whitelisted from the Alerts tab,
    Then the whitelist holds the target in its punycode form, marked as the domain's CNAME, and the page names it so.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiwlcnameidn")
    name = helpers.unique_domain("cher")
    target = "b\\195\\188" + name  # b + U+00FC as its two UTF-8 bytes, in presentation format
    punycode = ("bü" + name).encode("idna").decode("ascii")
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    extdns_before = helpers.config_get_state(vm, CFG_EXTDNS)
    try:
        page = _whitelist_with_cname(webui, vm, stub_dns, domain, target, wildcard=False)

        lines = _whitelist_lines(vm)
        assert f"{punycode} # CNAME for ({domain})" in lines, f"the target is not stored in punycode: {lines!r}"
        assert not [line for line in lines if "\\" in line], f"escaped text reached the whitelist: {lines!r}"
        assert f"Added to the DNSBL Whitelist: [ {domain} | {punycode} ]" in page, "the page does not name the target"
    finally:
        try:
            helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
        finally:
            helpers.config_set(vm, CFG_EXTDNS, extdns_before[1] if extdns_before[0] else "8.8.8.8")


def test_alerts_whitelist_names_a_cname_target_that_is_not_utf8_as_not_added(
    webui: WebUI, smoke_vm: helpers.SmokeVM, stub_dns: _StubDnsServer
) -> None:
    """Given a domain the resolver answers with a CNAME to a target whose label holds a byte that is not UTF-8,
    When the domain is whitelisted from the Alerts tab,
    Then the whitelist holds the domain only, and the page names the target, escaped, as not a usable name.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiwlcnamebyte")
    target = "b\\255" + helpers.unique_domain("d")
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    extdns_before = helpers.config_get_state(vm, CFG_EXTDNS)
    try:
        page = _whitelist_with_cname(webui, vm, stub_dns, domain, target, wildcard=False)

        lines = [line for line in _whitelist_lines(vm) if line]
        assert domain in lines, f"the domain was not whitelisted: {lines!r}"
        assert not [line for line in lines if "CNAME for" in line and domain in line], (
            f"the target that is not a name was whitelisted: {lines!r}"
        )
        assert f"Not whitelisted, not a usable name: [ {target} ]" in page, "the page does not name the target"
    finally:
        try:
            helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
        finally:
            helpers.config_set(vm, CFG_EXTDNS, extdns_before[1] if extdns_before[0] else "8.8.8.8")
