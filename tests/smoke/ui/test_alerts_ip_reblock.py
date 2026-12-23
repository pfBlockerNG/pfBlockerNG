"""Alerts IP actions and the next Update on a live pfSense.

Scenario 1 (Suppress):
  Given one IPv4 Deny group whose feed lists two hosts, published by an Update,
  when one host is suppressed on Reports > Alerts,
  then the change is marked pending, no re-block marker is left,
  and the host stays out of the pf table through the next Update, with the feed unchanged.

Scenario 2 (Unlock, then Re-Lock):
  Given the same group, when one host is unlocked and then locked again on Alerts,
  then the re-block marker is left for the next Update, and that Update consumes it
  and leaves the table as its alias file lists it.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from .. import helpers
from .test_alerts import _post_action
from .webui import WebUI, looks_like_login_page

pytestmark = pytest.mark.ui_e2e

SUPP_IP = "198.51.100.141"
KEEP_IP = "198.51.100.142"
CFG_V4SUPPRESSION = "installedpackages/pfblockerngipsettings/config/0/v4suppression"
REBLOCK = "/var/db/pfblockerng/ip_unlock.reblock"
PENDING = "/usr/local/etc/pfb_pending_changes"


@pytest.fixture
def ip_group(smoke_vm: helpers.SmokeVM) -> Iterator[helpers.IpCase]:
    vm = smoke_vm
    case = helpers.IpCase(
        aliasname="uireblock",
        header="uireblock",
        feed_url=helpers.write_local_feed(vm, "ui_reblock.txt", f"{SUPP_IP}\n{KEEP_IP}\n"),
    )
    original = helpers.config_get(vm, CFG_V4SUPPRESSION)
    helpers.inject(vm, case)
    helpers.reload(vm, "updateip")
    helpers.apply_filter_sync(vm)
    members = helpers.pfctl_table_members(vm, case.alias)
    assert helpers.member_present(members, SUPP_IP) and helpers.member_present(members, KEEP_IP), (
        f"precondition: the feed is published: {members}"
    )
    try:
        yield case
    finally:
        restore = f"config_set_path('{CFG_V4SUPPRESSION}', '{original}');\nwrite_config('pfBlockerNG smoke: restore');"
        result = helpers.php_eval(vm, f"{restore}\necho 'OK';")
        assert result.returncode == 0 and "OK" in result.stdout, result.stderr or result.stdout
        vm.ssh(f"rm -f {REBLOCK} /var/db/pfblockerng/ip_unlock")


def _exists(vm: helpers.SmokeVM, path: str) -> bool:
    return vm.ssh(f"test -e {path}").returncode == 0


def test_a_suppressed_host_stays_out_of_the_table_through_the_next_update(
    webui: WebUI, smoke_vm: helpers.SmokeVM, ip_group: helpers.IpCase
) -> None:
    vm = smoke_vm
    vm.ssh(f"rm -f {REBLOCK}; printf settled > {PENDING}; printf settled > {PENDING}.applied")

    resp = _post_action(webui, {"addsuppress": "true", "ip": SUPP_IP, "table": ip_group.alias})
    assert not looks_like_login_page(resp.text), "the Suppress POST returned the login form"

    members = helpers.pfctl_table_members(vm, ip_group.alias)
    assert not helpers.member_present(members, SUPP_IP), f"given: Suppress takes the host out of the table: {members}"
    pending = vm.ssh(f"cat {PENDING}").stdout.strip()
    assert pending != "settled", "the saved Suppression entry is not marked pending"
    assert not _exists(vm, REBLOCK), "Suppress left the re-block marker, so the next Update blocks the host again"

    # No filter reload here: it loads the table from its alias file, which still lists the host until its feed changes.
    helpers.reload(vm, "update")
    members = helpers.pfctl_table_members(vm, ip_group.alias)
    assert not helpers.member_present(members, SUPP_IP), f"the next Update blocked the suppressed host again: {members}"
    assert helpers.member_present(members, KEEP_IP), f"the other host of the feed is no longer blocked: {members}"


def test_a_re_lock_leaves_the_re_block_marker_for_the_next_update(
    webui: WebUI, smoke_vm: helpers.SmokeVM, ip_group: helpers.IpCase
) -> None:
    vm = smoke_vm
    vm.ssh(f"rm -f {REBLOCK}")

    for action in ("unlock", "lock"):
        resp = _post_action(webui, {"ip_remove": action, "ip": SUPP_IP, "table": ip_group.alias})
        assert not looks_like_login_page(resp.text), f"the {action} POST returned the login form"
    members = helpers.pfctl_table_members(vm, ip_group.alias)
    assert helpers.member_present(members, SUPP_IP), f"given: the host is locked again: {members}"
    assert _exists(vm, REBLOCK), "the Re-Lock left no re-block marker, so the next Update keeps whatever Unlock left"

    helpers.reload(vm, "update")
    helpers.apply_filter_sync(vm)
    assert not _exists(vm, REBLOCK), "the next Update did not consume the re-block marker"
    members = helpers.pfctl_table_members(vm, ip_group.alias)
    assert helpers.member_present(members, SUPP_IP) and helpers.member_present(members, KEEP_IP), (
        f"the table no longer matches its alias file: {members}"
    )
