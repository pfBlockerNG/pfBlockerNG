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


# Scenario 3: with Suppression on, a suppressed host A stays out of the Deny table through an Update that replaces
# every table from its alias file, whatever another host B's Unlock, Re-Lock or Whitelist left (an Unlock row or the
# re-block marker).
# The feeds hold public addresses: Suppression drops the documentation ranges.
CFG_SUPPRESSION = "installedpackages/pfblockerngipsettings/config/0/suppression"
A_IP, B_IP, C_IP = "172.104.91.10", "172.104.91.11", "172.104.91.12"


@pytest.fixture
def supp_groups(smoke_vm: helpers.SmokeVM) -> Iterator[tuple[helpers.IpCase, helpers.IpCase]]:
    vm = smoke_vm
    deny = helpers.IpCase(
        aliasname="uirbsupp",
        header="uirbsupp",
        feed_url=helpers.write_local_feed(vm, "ui_rb_supp.txt", f"{A_IP}\n{B_IP}\n{C_IP}\n"),
    )
    permit = helpers.IpCase(
        aliasname="uirbperm",
        header="uirbperm",
        action="Permit_Outbound",
        feed_url=helpers.write_local_feed(vm, "ui_rb_perm.txt", "172.104.92.1\n"),
    )
    original = helpers.config_get(vm, CFG_V4SUPPRESSION)
    original_on = helpers.config_get(vm, CFG_SUPPRESSION)
    enable = f"config_set_path('{CFG_SUPPRESSION}', 'on');\nwrite_config('pfBlockerNG smoke: Suppression on');\n"
    result = helpers.php_eval(vm, f"{enable}echo 'OK';")
    assert result.returncode == 0 and "OK" in result.stdout, result.stderr or result.stdout
    helpers.inject_ip_lists(vm, [deny, permit])
    helpers.reload(vm, "updateip")
    helpers.apply_filter_sync(vm)
    for ip in (A_IP, B_IP, C_IP):
        assert helpers.pfctl_table_test(vm, deny.alias, ip), f"precondition: the Deny feed is published: {ip}"
    try:
        yield deny, permit
    finally:
        restore = (
            f"config_set_path('{CFG_V4SUPPRESSION}', '{original}');\n"
            f"config_set_path('{CFG_SUPPRESSION}', '{original_on}');\n"
            "write_config('pfBlockerNG smoke: restore');"
        )
        result = helpers.php_eval(vm, f"{restore}\necho 'OK';")
        assert result.returncode == 0 and "OK" in result.stdout, result.stderr or result.stdout
        vm.ssh(f"rm -f {REBLOCK} /var/db/pfblockerng/ip_unlock")


@pytest.mark.parametrize(
    "steps",
    [
        pytest.param(["unlock B", "suppress A"], id="unlock-B-then-suppress-A"),
        pytest.param(["unlock B", "suppress A", "whitelist B"], id="whitelist-B-after-suppress-A"),
        pytest.param(["unlock B", "suppress A", "lock B"], id="re-lock-B-after-suppress-A"),
    ],
)
def test_a_suppressed_host_stays_out_when_the_next_update_replaces_every_table(
    webui: WebUI, smoke_vm: helpers.SmokeVM, supp_groups: tuple[helpers.IpCase, helpers.IpCase], steps: list[str]
) -> None:
    vm = smoke_vm
    deny, permit = supp_groups
    hosts = {"A": A_IP, "B": B_IP}
    for step in steps:
        action, who = step.split()
        if action == "suppress":
            data = {"addsuppress": "true", "ip": hosts[who], "table": deny.alias}
        elif action == "whitelist":
            data = {"ip_white": "true", "ip": hosts[who], "table": permit.alias}
        else:
            data = {"ip_remove": action, "ip": hosts[who], "table": deny.alias}
        resp = _post_action(webui, data)
        assert not looks_like_login_page(resp.text), f"the {step} POST returned the login form"
    assert not helpers.pfctl_table_test(vm, deny.alias, A_IP), "given: Suppress takes A out of the Deny table"
    assert _exists(vm, REBLOCK) or _exists(vm, "/var/db/pfblockerng/ip_unlock"), (
        "given: B's Unlock row or the re-block marker makes the next Update replace every table"
    )

    helpers.reload(vm, "update")
    for after in ("the next Update", "a filter reload after it"):
        matched, raw = helpers.pfctl_table_test_raw(vm, deny.alias, A_IP)
        assert not matched, f"after {after}, the Deny table blocks the suppressed host again: {raw}"
        matched, raw = helpers.pfctl_table_test_raw(vm, deny.alias, C_IP)
        assert matched, f"after {after}, the Deny table no longer blocks {C_IP}: {raw}"
        helpers.apply_filter_sync(vm)


# Scenario 4: an Update that cannot write an alias file leaves its table as it is, also when a re-block is pending.
# The schg flag keeps the old alias file in place: the rename of the new one fails, also for root.
NEW_IP = "198.51.100.143"


def test_a_re_block_loads_no_table_from_an_alias_file_the_update_could_not_write(
    webui: WebUI, smoke_vm: helpers.SmokeVM, ip_group: helpers.IpCase
) -> None:
    vm = smoke_vm
    alias_file = f"/var/db/aliastables/{ip_group.alias}.txt"
    resp = _post_action(webui, {"ip_remove": "unlock", "ip": SUPP_IP, "table": ip_group.alias})
    assert not looks_like_login_page(resp.text), "the unlock POST returned the login form"
    assert not helpers.pfctl_table_test(vm, ip_group.alias, SUPP_IP), "given: Unlock takes the host out"
    assert _exists(vm, REBLOCK), "given: the Unlock leaves the re-block marker"
    helpers.write_local_feed(vm, "ui_reblock.txt", f"{SUPP_IP}\n{KEEP_IP}\n{NEW_IP}\n")
    helpers.force_ip_refetch(vm, f"{ip_group.header}_v4")
    vm.ssh(f"chflags schg {alias_file}")
    try:
        helpers.reload(vm, "update")
        assert NEW_IP not in vm.ssh(f"cat {alias_file}").stdout, "given: the Update could not write the alias file"
        tried = vm.ssh(f"grep -c 'Failed to write {alias_file}' /var/log/pfblockerng/pfblockerng.log").stdout.strip()
        assert tried not in ("", "0"), "given: the Update tried to write the new list into the alias file"
        matched, raw = helpers.pfctl_table_test_raw(vm, ip_group.alias, SUPP_IP)
        assert not matched, f"the re-block loaded the table from the alias file the Update could not write: {raw}"
    finally:
        vm.ssh(f"chflags noschg {alias_file}")

    helpers.reload(vm, "update")
    members = helpers.pfctl_table_members(vm, ip_group.alias)
    for ip in (SUPP_IP, KEEP_IP, NEW_IP):
        assert helpers.member_present(members, ip), f"the next Update did not load the new list: {members}"
