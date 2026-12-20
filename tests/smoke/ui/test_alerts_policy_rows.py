"""Alerts names the Group Policy that decided a DNSBL or DNS Reply row (#1617)."""

from __future__ import annotations

import csv
import io
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_alerts_render_verify import DNS_REPLY_LOG, DNSBL_LOG, _append, _backup_seeded_files, _restore_seeded_files
from .webui import row_containing

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = [pytest.mark.ui_render]
PAGE = "/pfblockerng/pfblockerng_alerts.php"
POLICY = "p.ui-<policy>"  # no stored policy has this ID: the row shows it as text, escaped


def _line(row: list[str]) -> str:
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerow(row)
    return out.getvalue()


def test_a_row_names_the_policy_that_decided_it(smoke_vm: helpers.SmokeVM, webui: WebUI) -> None:
    """A row a policy decided names it, with what it did in a reply row; a row Baseline decided names none."""
    vm = smoke_vm
    # turning DNSBL on turns pfB-DNS on too: both go back as they were
    switches = ["installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl", helpers.dns_config_path("pfb_dns")]
    original = {path: helpers.config_get_state(vm, path) for path in switches}
    backups = _backup_seeded_files(vm, (DNSBL_LOG, DNS_REPLY_LOG))
    try:
        helpers.set_dnsbl_enabled(vm, True)
        blocked, baseline, permitted = (helpers.unique_domain() for _ in range(3))
        listener = ["UDP", "192.0.2.53", "LAN"]
        block = ["DNSBL-python", "Jan 01 00:00:00", "", "10.0.0.5", "Python", "DNSBL", "Group", "", "Feed", "0", "A"]
        _append(
            vm,
            DNSBL_LOG,
            _line([*block[:2], blocked, *block[3:7], blocked, *block[8:], *listener, POLICY])
            + _line([*block[:2], baseline, *block[3:7], baseline, *block[8:], *listener]),
        )
        reply = ["DNS-reply", "Jan 01 00:00:00", "reply", "A", "A", "123", permitted, "10.0.0.5", "1.2.3.4", "US"]
        _append(vm, DNS_REPLY_LOG, _line([*reply, *listener, POLICY, "permit", ".example"]))

        alerts = webui.get(f"{PAGE}?view=alert")
        assert alerts.status_code == 200
        row = row_containing(alerts.text, blocked)
        assert "Policy: p.ui-&lt;policy&gt;</small>" in row, row
        assert "Policy:" not in row_containing(alerts.text, baseline)

        replies = webui.get(f"{PAGE}?view=reply")
        assert replies.status_code == 200
        row = row_containing(replies.text, permitted)
        assert '<small title="Permitted: .example">Policy: p.ui-&lt;policy&gt; (Permitted)</small>' in row, row
    finally:
        try:
            for path, state in original.items():
                helpers.config_restore_state(vm, path, state)
        finally:
            errors = _restore_seeded_files(vm, backups)
            assert not errors, errors
