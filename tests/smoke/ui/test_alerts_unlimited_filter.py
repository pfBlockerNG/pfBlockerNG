"""Alerts with a filter and no limit, and the DNSBL page with a stored Regex List row that holds a NUL."""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_alerts_filter_give_up_notice import NOTICE, PAGE, _dnsbl_row
from .test_alerts_render_verify import DNSBL_LOG, _append, _backup_seeded_files, _restore_seeded_files

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = [pytest.mark.ui_render, pytest.mark.ui_e2e]
SETTINGS = "installedpackages/pfblockerngdnsblsettings/config/0"
LIMIT = "installedpackages/pfblockerngglobal/dnsblfilterlimitentries"


def test_a_filter_without_a_limit_shows_every_match_once(smoke_vm: helpers.SmokeVM, webui: WebUI) -> None:
    """Given a filter limit of 0 (issue #4940), every matching row is in the table, once, and no other row is.

    And when the pattern is too costly, all rows show, once, below the notice.
    """
    vm = smoke_vm
    saved = {path: helpers.config_get_state(vm, path) for path in (f"{SETTINGS}/pfb_dnsbl", LIMIT)}
    backups = _backup_seeded_files(vm, (DNSBL_LOG,))
    try:
        helpers.ensure_dnsbl_vip(vm)
        helpers.set_dnsbl_enabled(vm, True)
        helpers.config_set(vm, LIMIT, "0")
        tag = helpers.unique_domain().split(".")[0]
        matching = [f"{tag}n{i:03d}.example" for i in range(130)]  # more than the default limit of 100
        costly = "p" * 50 + "qr"
        _append(vm, DNSBL_LOG, "".join(_dnsbl_row(name) for name in [*matching, costly]))
        path = f"{PAGE}?view=alert"
        submit = ("filterlogentries_submit", "Apply Filter")

        page = webui.post(path, {"filterlogentries_dnsbldomain": tag}, submit=submit)
        assert page.status_code == 200
        missing = [name for name in matching if name not in page.text]
        assert not missing, f"{len(missing)} matching rows are not in the table, first: {missing[:3]}"
        assert costly not in page.text and NOTICE not in page.text
        one = webui.post(path, {"filterlogentries_dnsbldomain": matching[7]}, submit=submit).text
        assert page.text.count(matching[7]) <= one.count(matching[7]), "a row is drawn once"

        gave_up = webui.post(path, {"filterlogentries_dnsbldomain": "p*p*p*p*p*p*q$"}, submit=submit)
        assert gave_up.text.count(NOTICE) == 1, f"the notice is shown once, got {gave_up.text.count(NOTICE)}"
        assert costly in gave_up.text and matching[0] in gave_up.text, "an ignored pattern hides no row"
    finally:
        webui.post(f"{PAGE}?view=alert", {}, submit=("filterlogentries_clear", "Clear Filter"))
        for path, state in saved.items():
            helpers.config_restore_state(vm, path, state)
        errors = _restore_seeded_files(vm, backups)
        assert not errors, errors


def test_the_dnsbl_page_shows_the_regex_list_without_a_nul(smoke_vm: helpers.SmokeVM, webui: WebUI) -> None:
    """A stored row with a NUL in its pattern is left out; one with a NUL in its description stays (issue #5040)."""
    vm = smoke_vm
    cfg = f"{SETTINGS}/pfb_regex_list"
    saved = helpers.config_get_state(vm, cfg)
    stored = b"^keep5040\\.example$\n^gone\x005040$\n^ads5040\\.example$ # my\x00note\n"
    try:
        helpers.config_set(vm, cfg, base64.b64encode(stored).decode())
        page = webui.get("/pfblockerng/pfblockerng_dnsbl.php")
        assert page.status_code == 200
        assert "^keep5040\\.example$" in page.text
        assert "^ads5040\\.example$ # mynote" in page.text
        assert "^gone" not in page.text
    finally:
        helpers.config_restore_state(vm, cfg, saved)
