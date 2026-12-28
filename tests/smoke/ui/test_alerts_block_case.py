"""Reports > Alerts: a name logged with capital letters is the same name as its lower-case list entry.

pfB-DNS logs a query name in the letter case the client used, and the DNSBL lists are stored in lower case.

* Tier A (``ui_render``): the DNS Reply row of a whitelisted name logged with capital letters shows the trash can that
  deletes the stored entry, not the "+" that adds the name to a DNSBL Group.
* Tier B (``ui_e2e``): blocking a name posted with capital letters removes its DNSBL Whitelist entry and adds the name
  to the Custom List. The oracle is ``config.xml``.

The handler and the row are pinned hermetically by ``tests/php/AlertsBlockDomainCaseTest.php``.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_alerts import (
    ALERTS_PAGE,
    CFG_WHITELIST,
    _del_list_row,
    _free_list_rowid,
    _post_action,
    _suppression_entries,
)
from .test_alerts_render_verify import (
    DNS_REPLY_LOG,
    _append,
    _backup_seeded_files,
    _dns_reply_line,
    _restore_seeded_files,
)
from .webui import looks_like_login_page, row_containing

if TYPE_CHECKING:
    from .webui import WebUI

CFG_DNSBL_ENABLE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"


def _b64(lines: list[str]) -> str:
    return base64.b64encode("\n".join(lines).encode()).decode()


@pytest.mark.ui_render
def test_reply_row_of_a_whitelisted_name_shows_the_trash_can(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a whitelisted name and one that is not, both logged with capital letters,

    When  the DNS Reply report renders,
    Then  the whitelisted name's row has the trash can for the stored entry, and the other row keeps the "+".
    """
    vm = smoke_vm
    listed = helpers.unique_domain("uicase")
    other = helpers.unique_domain("uicaseother")
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    dnsbl_before = helpers.config_get(vm, CFG_DNSBL_ENABLE)
    backups = _backup_seeded_files(vm, (DNS_REPLY_LOG,))
    try:
        helpers.ensure_dnsbl_vip(vm)
        helpers.set_dnsbl_enabled(vm, True)
        helpers.config_set(vm, CFG_WHITELIST, _b64([listed]))
        rows = (
            _dns_reply_line("reply", "A", "A", "300", n.upper(), "127.0.0.1", "203.0.113.9", "US")
            for n in (listed, other)
        )
        _append(vm, DNS_REPLY_LOG, "".join(rows))
        guard = PhpErrorLogGuard(vm)
        guard.snapshot()

        page = f"{ALERTS_PAGE}?view=reply"
        resp = webui.get(page)
        assert not looks_like_login_page(resp.text), "alerts GET returned the login form (session lost)"
        result = evaluate_render(page, resp.status_code, resp.text, ("Alert Settings",))
        assert result.ok, f"Tier-A render oracle failed for the DNS Reply report: {result.detail}"

        row = row_containing(resp.text, listed.upper())
        assert f'id="DNSBLWT|delete_domain|{listed}"' in row, f"no trash can for the stored entry {listed!r}: {row!r}"
        assert "DNSBLWT|dnsbl_add|" not in row, f"a whitelisted name is offered for adding to DNSBL: {row!r}"
        plain = row_containing(resp.text, other.upper())
        assert "DNSBLWT|dnsbl_add|" in plain, f"a name that is not whitelisted lost its '+': {plain!r}"
        guard.assert_no_growth()
    finally:
        try:
            errors = _restore_seeded_files(vm, backups)
        finally:
            try:
                helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
            finally:
                helpers.config_set(vm, CFG_DNSBL_ENABLE, dnsbl_before)
        assert not errors, f"seeded log restore failed: {errors!r}"


@pytest.mark.ui_e2e
@pytest.mark.parametrize("wildcard", [False, True])
def test_block_removes_the_whitelist_entry_of_a_mixed_case_name(
    webui: WebUI, smoke_vm: helpers.SmokeVM, wildcard: bool
) -> None:
    """Given a whitelisted name and a DNSBL Group,

    When  the name is blocked from its report row, posted with capital letters as the row spells it,
    Then  its whitelist entry is gone, an unrelated entry stays, the Custom List holds the name in lower case, and the
          list is flagged for a new parse by the next Update.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uicaseblock")
    keep = helpers.unique_domain("uicasekeep")
    entry = f".{domain}" if wildcard else domain
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    rowid = _free_list_rowid(vm, helpers.CFG_DNSBL_LISTS)
    base = f"{helpers.CFG_DNSBL_LISTS}/{rowid}"
    group = {"aliasname": "Uicase", "action": "unbound", "logging": "enabled", "custom": ""}
    flag = "/var/db/pfblockerng/dnsbl/Uicase_custom.update"
    try:
        assert vm.ssh(f"mkdir -p /var/db/pfblockerng/dnsbl && rm -f {flag}").returncode == 0, f"could not clear {flag}"
        seeded = helpers.php_eval(
            vm,
            f"config_set_path({helpers._php_str(base)}, {helpers._php_kv_array(group)});\n"
            "write_config('pfBlockerNG smoke: seed a DNSBL Group for the Block action');\n"
            "echo 'OK';",
        )
        assert seeded.returncode == 0 and "OK" in seeded.stdout, f"seeding the DNSBL Group failed: {seeded.stdout!r}"
        helpers.config_set(vm, CFG_WHITELIST, _b64([entry, keep]))
        assert _suppression_entries(vm, CFG_WHITELIST) == {entry, keep}, "precondition: the whitelist was not seeded"

        resp = _post_action(
            webui,
            {
                "dnsbl_add": "true",
                "domain": domain.upper(),
                "dnsbl_customlist": "DNSBL_Uicase",
                "dnsbl_wildcard": "true" if wildcard else "false",
                "alert_view": "reply",
            },
        )
        assert not looks_like_login_page(resp.text), "dnsbl_add POST returned the login form (session lost)"

        entries = _suppression_entries(vm, CFG_WHITELIST)
        assert entries == {keep}, f"expected only {keep!r} after blocking {domain.upper()!r}; whitelist has {entries!r}"
        custom = _suppression_entries(vm, f"{base}/custom")
        assert custom == {domain}, f"expected {domain!r} in the Custom List; it has {custom!r}"
        assert vm.ssh(f"test -e {flag}").returncode == 0, f"{flag} is missing: the next Update would skip the new entry"
    finally:
        vm.ssh(f"rm -f {flag}")
        try:
            _del_list_row(vm, helpers.CFG_DNSBL_LISTS, rowid)
        finally:
            helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
