"""The Alerts filter says so when it ignores a pattern it could not evaluate."""

from __future__ import annotations

import csv
import io
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_alerts_render_verify import DNSBL_LOG, _append, _backup_seeded_files, _restore_seeded_files

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = [pytest.mark.ui_render, pytest.mark.ui_e2e]
PAGE = "/pfblockerng/pfblockerng_alerts.php"
NOTICE = "too costly to evaluate, so the filter is ignored for this table"


def _dnsbl_row(domain: str) -> str:
    out = io.StringIO()
    row = ["DNSBL-python", "Jan 01 00:00:00", domain, "10.0.0.5", "Python", "DNSBL", "Group", domain, "Feed", "0", "A"]
    csv.writer(out, lineterminator="\n").writerow(row)
    return out.getvalue()


def test_a_filter_the_matcher_gives_up_on_shows_every_row_with_a_notice(
    smoke_vm: helpers.SmokeVM, webui: WebUI
) -> None:
    """Given DNSBL rows, when a filter pattern hits the match limit, every row shows and a notice says why.

    And when a pattern matches normally, it filters as usual and no notice appears.
    """
    vm = smoke_vm
    dnsbl_cfg = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"
    original = helpers.config_get_state(vm, dnsbl_cfg)
    backups = _backup_seeded_files(vm, (DNSBL_LOG,))
    try:
        helpers.ensure_dnsbl_vip(vm)
        helpers.set_dnsbl_enabled(vm, True)
        # The filter runs on the whole logged name; this one is long enough for the costly pattern to give up on.
        costly = "p" * 50 + "qr"
        plain = helpers.unique_domain()
        _append(vm, DNSBL_LOG, _dnsbl_row(costly) + _dnsbl_row(plain))
        path = f"{PAGE}?view=alert"
        submit = ("filterlogentries_submit", "Apply Filter")

        normal = webui.post(path, {"filterlogentries_dnsbldomain": plain}, submit=submit)
        assert normal.status_code == 200
        assert plain in normal.text, "a pattern that matches normally keeps its row"
        assert costly not in normal.text, "a pattern that matches normally still filters other rows out"
        assert NOTICE not in normal.text, "no notice when the pattern was evaluated"

        gave_up = webui.post(path, {"filterlogentries_dnsbldomain": "p*p*p*p*p*p*q$"}, submit=submit)
        assert gave_up.status_code == 200
        assert NOTICE in gave_up.text, "the user must be told the filter did not apply"
        assert costly in gave_up.text and plain in gave_up.text, "an ignored pattern hides no row"
        notice_at, rows_at = gave_up.text.find(NOTICE), gave_up.text.find(plain)
        assert notice_at < rows_at, f"the reason comes before the rows: notice at {notice_at}, first row at {rows_at}"
        assert gave_up.text.count(NOTICE) == 1, f"the notice is shown once, got {gave_up.text.count(NOTICE)}"
    finally:
        webui.post(f"{PAGE}?view=alert", {}, submit=("filterlogentries_clear", "Clear Filter"))
        helpers.config_restore_state(vm, dnsbl_cfg, original)
        errors = _restore_seeded_files(vm, backups)
        assert not errors, errors
