"""Reports: the "DNSBL - Domain" filter lists and hides rows by the whole logged name, not by its shortened cell.

Tier A and Tier B (``ui_render``, ``ui_e2e``): the filter POST of the Alerts report over seeded ``dnsbl.log`` rows. Both
views' widths and the CNAME target are pinned hermetically by ``tests/php/AlertsDnsblFilterLongNameTest.php``.
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_alerts import ALERTS_PAGE
from .test_alerts_render_verify import DNSBL_LOG, _append, _backup_seeded_files, _dnsbl_line, _restore_seeded_files
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = [pytest.mark.ui_render, pytest.mark.ui_e2e]

CFG_DNSBL_ENABLE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"


def test_domain_filter_matches_the_whole_logged_name(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given one name under a domain that fits the cell, one that is shortened in it, and one under another domain,

    When  the Alerts report is filtered on the domain, and then on ``!`` and the domain,
    Then  the first filter lists both names under it and the second lists only the other one.
    """
    vm = smoke_vm
    zone = f"{uuid.uuid4().hex[:12]}.example.net"
    tag = uuid.uuid4().hex[:12]
    short, long, other = f"s{tag}.{zone}", f"l{tag}{'x' * 45}.{zone}", f"o{tag}.example.org"
    assert len(short) < 60 <= len(long), "the fixture names must lie on both sides of the cell's width"
    dnsbl_before = helpers.config_get(vm, CFG_DNSBL_ENABLE)
    backups = _backup_seeded_files(vm, (DNSBL_LOG,))
    try:
        helpers.ensure_dnsbl_vip(vm)
        helpers.set_dnsbl_enabled(vm, True)
        _append(
            vm,
            DNSBL_LOG,
            "".join(_dnsbl_line(domain=n, group="UiflGroup", feed="UiflFeed") for n in (short, long, other)),
        )
        guard = PhpErrorLogGuard(vm)
        guard.snapshot()

        page = f"{ALERTS_PAGE}?view=alert"
        plain = webui.get(page)
        assert not looks_like_login_page(plain.text), "alerts GET returned the login form (session lost)"
        for name in (short, long, other):
            assert name[:13] in plain.text, f"precondition: the unfiltered report does not list {name!r}"
        guard.assert_no_growth()

        for pattern, listed in ((zone, {short, long}), (f"!{zone}", {other})):
            resp = webui.post(
                page, {"filterlogentries_dnsbldomain": pattern}, submit=("filterlogentries_submit", "Apply Filter")
            )
            result = evaluate_render(page, resp.status_code, resp.text, ("Alert Settings",))
            assert result.ok, f"Tier-A render oracle failed for the filtered report: {result.detail}"
            shown = {name for name in (short, long, other) if f"<td>{name[:13]}" in resp.text}
            assert shown == listed, f"filter {pattern!r} lists {sorted(shown)!r}, expected {sorted(listed)!r}"
    finally:
        try:
            errors = _restore_seeded_files(vm, backups)
        finally:
            helpers.config_set(vm, CFG_DNSBL_ENABLE, dnsbl_before)
        assert not errors, f"seeded log restore failed: {errors!r}"
