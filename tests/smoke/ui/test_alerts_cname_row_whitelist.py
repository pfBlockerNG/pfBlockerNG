"""Reports > Alerts: the icons of a ``_CNAME`` row name the CNAME target they act on (issue #5302).

Tier A (``ui_render``): two DNSBL rows of a CNAME target block are logged. The target of the first has an exact
DNSBL Whitelist entry: its row shows the trash can that deletes it, not the "+". The second row's "+" tooltip names
its target, not the queried name. ``dnsbl_whitelist_type()`` is pinned hermetically by
``tests/php/AlertsCnameRowWhitelistTest.php``.
"""

from __future__ import annotations

import base64
import html
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_alerts import ALERTS_PAGE, CFG_WHITELIST
from .test_alerts_render_verify import DNSBL_LOG, _append, _backup_seeded_files, _dnsbl_line, _restore_seeded_files
from .webui import looks_like_login_page, row_containing

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

CFG_DNSBL_ENABLE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"


def test_cname_rows_name_their_target(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given two CNAME target blocks, the first target whitelisted,

    When  the Alerts report renders,
    Then  the first row shows the trash can of the target's entry, and the second row's "+" names its target.
    """
    vm = smoke_vm
    listed_alias, listed_target = helpers.unique_domain("uicnq"), helpers.unique_domain("uicnt")
    other_alias, other_target = helpers.unique_domain("uicnoq"), helpers.unique_domain("uicnot")
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    dnsbl_before = helpers.config_get(vm, CFG_DNSBL_ENABLE)
    backups = _backup_seeded_files(vm, (DNSBL_LOG,))
    try:
        helpers.ensure_dnsbl_vip(vm)
        helpers.set_dnsbl_enabled(vm, True)
        helpers.config_set(vm, CFG_WHITELIST, base64.b64encode(listed_target.encode()).decode())
        rows = (
            _dnsbl_line(domain=q, group="UicnGroup", feed="UicnFeed", block_mode="Python_CNAME", final_domain=t)
            for q, t in ((listed_alias, listed_target), (other_alias, other_target))
        )
        _append(vm, DNSBL_LOG, "".join(rows))
        guard = PhpErrorLogGuard(vm)
        guard.snapshot()

        page = f"{ALERTS_PAGE}?view=alert"
        resp = webui.get(page)
        assert not looks_like_login_page(resp.text), "alerts GET returned the login form (session lost)"
        result = evaluate_render(page, resp.status_code, resp.text, ("Alert Settings",))
        assert result.ok, f"Tier-A render oracle failed for the Alerts report: {result.detail}"

        listed = row_containing(resp.text, listed_alias)
        assert f'id="DNSBLWT|delete_domain|{listed_target}"' in listed, (
            f"no trash can for {listed_target!r}: {listed!r}"
        )
        assert "DNSBLWT|add|" not in listed, f"a whitelisted target is offered for whitelisting again: {listed!r}"

        other = html.unescape(row_containing(resp.text, other_alias))
        assert f'id="DNSBLWT|add|{other_target}|UicnFeed"' in other, f"no '+' for {other_target!r}: {other!r}"
        assert f"Whitelist [ {other_target} ]" in other, f"the '+' tooltip does not name {other_target!r}: {other!r}"
        assert f"Whitelist [ {other_alias} ]" not in other, f"the '+' tooltip names the queried name: {other!r}"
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
