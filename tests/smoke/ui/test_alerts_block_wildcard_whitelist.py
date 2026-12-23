"""Reports > Alerts: Block names a wildcard whitelist entry that still covers the name; CNAME entries go in any case.

Issue #5400. Tier B (``ui_e2e``): "2. Block" of a name beside its exact entry, a parent wildcard entry and a CNAME entry
whose comment names the domain with capital letters. ``config.xml`` keeps only the parent wildcard and an unrelated
entry, and the page names the parent wildcard. The handler is pinned hermetically by
``tests/php/AlertsBlockDomainCaseTest.php``.
"""

from __future__ import annotations

import base64
import html
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_alerts import CFG_WHITELIST, _del_list_row, _free_list_rowid, _post_action, _suppression_entries
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI


@pytest.mark.ui_e2e
def test_block_names_the_wildcard_entry_that_still_whitelists_the_name(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a whitelisted name, a wildcard entry of its parent, and a CNAME entry naming it with capital letters,

    When  "2. Block" adds the name to a DNSBL Group's Custom List,
    Then  the exact and CNAME entries are gone, the parent wildcard stays, and the page names it.
    """
    vm = smoke_vm
    parent = helpers.unique_domain("uibww")
    name = f"ads.{parent}"
    cname = helpers.unique_domain("uibwwcname")
    keep = helpers.unique_domain("uibwwkeep")
    entries = [name, f".{parent}", f"{cname} # CNAME for ({name.upper()})", keep]
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    rowid = _free_list_rowid(vm, helpers.CFG_DNSBL_LISTS)
    base = f"{helpers.CFG_DNSBL_LISTS}/{rowid}"
    group = {"aliasname": "Uibww", "action": "unbound", "logging": "enabled", "custom": ""}
    try:
        seeded = helpers.php_eval(
            vm,
            f"config_set_path({helpers._php_str(base)}, {helpers._php_kv_array(group)});\n"
            "write_config('pfBlockerNG smoke: seed a DNSBL Group for the Block action');\n"
            "echo 'OK';",
        )
        assert seeded.returncode == 0 and "OK" in seeded.stdout, f"seeding the DNSBL Group failed: {seeded.stdout!r}"
        helpers.config_set(vm, CFG_WHITELIST, base64.b64encode("\r\n".join(entries).encode()).decode())
        assert _suppression_entries(vm, CFG_WHITELIST) == {name, f".{parent}", cname, keep}, "precondition: whitelist"

        resp = _post_action(
            webui,
            {
                "dnsbl_add": "true",
                "domain": name,
                "dnsbl_customlist": "DNSBL_Uibww",
                "dnsbl_wildcard": "false",
                "alert_view": "reply",
            },
        )
        assert not looks_like_login_page(resp.text), "dnsbl_add POST returned the login form (session lost)"

        left = _suppression_entries(vm, CFG_WHITELIST)
        assert left == {f".{parent}", keep}, (
            f"expected only the parent wildcard and {keep!r}; the whitelist has {left!r}"
        )
        assert _suppression_entries(vm, f"{base}/custom") == {name}, "the name was not added to the Custom List"
        page = html.unescape(resp.text)
        assert f"[ {name} ] is still whitelisted by [ .{parent} ]" in page, "the page does not name the wildcard entry"
    finally:
        try:
            _del_list_row(vm, helpers.CFG_DNSBL_LISTS, rowid)
        finally:
            helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
