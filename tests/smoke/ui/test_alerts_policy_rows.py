"""Reports says what decided a row: the Group Policy (#1617), and the allow that outranked a block (#6189)."""

from __future__ import annotations

import base64
import csv
import io
import re
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_alerts_render_verify import (
    DNS_REPLY_LOG,
    DNSBL_LOG,
    UNIFIED_LOG,
    _append,
    _backup_seeded_files,
    _restore_seeded_files,
)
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
        blocked, baseline, permitted, rescued = (helpers.unique_domain() for _ in range(4))
        listener = ["UDP", "192.0.2.53", "LAN"]
        block = ["DNSBL-python", "Jan 01 00:00:00", "", "10.0.0.5", "Python", "DNSBL", "Group", "", "Feed", "0", "A"]
        _append(
            vm,
            DNSBL_LOG,
            _line([*block[:2], blocked, *block[3:7], blocked, *block[8:], *listener, POLICY])
            + _line([*block[:2], baseline, *block[3:7], baseline, *block[8:], *listener]),
        )
        reply = ["DNS-reply", "Jan 01 00:00:00", "reply", "A", "A", "123", permitted, "10.0.0.5", "1.2.3.4", "US"]
        over = ["", "permit", f".{rescued}", "Feed<1>", "Group", rescued]
        _append(
            vm,
            DNS_REPLY_LOG,
            _line([*reply, *listener, POLICY, "permit", ".example"])
            + _line([*reply[:6], rescued, *reply[7:], *listener, *over]),
        )

        alerts = webui.get(f"{PAGE}?view=alert")
        assert alerts.status_code == 200
        row = row_containing(alerts.text, blocked)
        assert "Policy: p.ui-&lt;policy&gt;</small>" in row, row
        assert "Policy:" not in row_containing(alerts.text, baseline)
        # the color of the light theme and that of the dark one have the same help (#6639)
        assert alerts.text.count("DNS Reply Event Color (Resolver only)") == 2

        replies = webui.get(f"{PAGE}?view=reply")
        assert replies.status_code == 200
        row = row_containing(replies.text, permitted)
        assert '<small title="Permitted: .example">Policy: p.ui-&lt;policy&gt; (Permitted)</small>' in row, row
        assert "Otherwise blocked by" not in row, row
        row = row_containing(replies.text, rescued)
        said = f"Permitted by .{rescued}. Otherwise blocked by Feed&lt;1&gt;"
        assert f'<small title="Group: {rescued}">{said}</small>' in row, row
    finally:
        try:
            for path, state in original.items():
                helpers.config_restore_state(vm, path, state)
        finally:
            errors = _restore_seeded_files(vm, backups)
            assert not errors, errors


def test_a_reply_row_has_no_trash_of_a_tld_exclusion(smoke_vm: helpers.SmokeVM, webui: WebUI) -> None:
    """A reply row offers no TLD Exclusion to remove, with its name and its client's address in that list (#6619)."""
    vm = smoke_vm
    listed = "installedpackages/pfblockerngdnsblsettings/config/0/tld_wildcard_exclusion"
    original = helpers.config_get_state(vm, listed)
    backups = _backup_seeded_files(vm, (DNS_REPLY_LOG,))
    try:
        name = helpers.unique_domain()
        helpers.config_set(vm, listed, base64.b64encode(f"{name}\r\n10.0.0.5\r\n".encode()).decode())
        reply = ["DNS-reply", "Jan 01 00:00:00", "reply", "A", "A", "123", name, "10.0.0.5", "1.2.3.4", "US"]
        _append(vm, DNS_REPLY_LOG, _line([*reply, "UDP", "192.0.2.53", "LAN"]))

        replies = webui.get(f"{PAGE}?view=reply")
        assert replies.status_code == 200
        row = row_containing(replies.text, name)
        assert "DNSBLWT|dnsbl_add|" in row, row
        assert "delete_exclusion" not in row, row
    finally:
        try:
            helpers.config_restore_state(vm, listed, original)
        finally:
            errors = _restore_seeded_files(vm, backups)
            assert not errors, errors


def test_reply_trash_removes_a_single_label_and_an_address(smoke_vm: helpers.SmokeVM, webui: WebUI) -> None:
    vm = smoke_vm
    original = {
        path: helpers.config_get_state(vm, path) for path in (helpers.CFG_DNSBL_FEEDS, helpers.CFG_DNSBL_GROUPS)
    }
    backups = _backup_seeded_files(vm, (DNS_REPLY_LOG,))
    names = (helpers.unique_domain().partition(".")[0], "192.0.2.8")
    keep = helpers.unique_domain()
    page = f"{PAGE}?view=reply"
    try:
        helpers.set_whitelist(vm, [*names, keep])
        entries = helpers.whitelist_entries(vm)
        assert entries == {*names, keep}, entries
        for name in names:
            reply = ["DNS-reply", "Jan 01 00:00:00", "reply", "A", "A", "123", name, "10.0.0.5", "1.2.3.4", "US"]
            _append(vm, DNS_REPLY_LOG, _line([*reply, "UDP", "192.0.2.53", "LAN"]))
            row = row_containing(webui.get(page).text, name)
            assert f'DNSBLWT|delete_domain|{name}"' in row, row
            response = webui.post(page, {"domain": name, "table": ""}, submit=("entry_delete", "delete_domain"))
            assert response.status_code == 200, response.status_code
            entries.remove(name)
            actual = helpers.whitelist_entries(vm)
            assert actual == entries, (name, entries, actual)
    finally:
        try:
            for path, state in original.items():
                helpers.config_restore_state(vm, path, state)
        finally:
            errors = _restore_seeded_files(vm, backups)
            assert not errors, errors


def test_unified_marks_the_replies_to_the_firewall_itself(smoke_vm: helpers.SmokeVM, webui: WebUI) -> None:
    """Unified marks a reply to either loopback address as the firewall's own, and no client's (#6608)."""
    vm = smoke_vm
    backups = _backup_seeded_files(vm, (UNIFIED_LOG,))
    try:
        asked = [
            (helpers.unique_domain(), client, kind, title)
            for client, kind, title in (
                ("127.0.0.1", "resolver", "DNS Reply (Resolver) Event"),
                ("::1", "resolver", "DNS Reply (Resolver) Event"),
                ("10.0.0.5", "reply", "DNS Reply Event"),
            )
        ]
        listener = ["UDP", "192.0.2.53", "LAN"]
        rows = [
            ["DNS-reply", "Jan 01 00:00:00", kind, "A", "A", "123", name, client, "1.2.3.4", "US", *listener]
            for name, client, kind, _ in asked
        ]
        _append(vm, UNIFIED_LOG, "".join(_line(row) for row in rows))

        unified = webui.get(f"{PAGE}?view=unified")
        assert unified.status_code == 200
        for name, client, _, title in asked:
            row = row_containing(unified.text, name)
            assert f'<tr title="{title}"' in row, (client, row)
        # both loopback addresses have the firewall's name (#6639)
        names = [
            re.search(rf"<td[^>]*>{re.escape(client)}<br /><small>(.+?)</small>", row_containing(unified.text, name))
            for name, client, _, _ in asked[:2]
        ]
        assert names[0] and names[1] and names[0][1] == names[1][1], names
    finally:
        errors = _restore_seeded_files(vm, backups)
        assert not errors, errors
