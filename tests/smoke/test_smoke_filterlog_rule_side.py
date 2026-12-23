"""Live-VM smoke (issue #5708): the rule decides which address of a logged packet is the listed one.

civm gets addresses that are on a pfBlockerNG list and opens TCP connections from them to addresses in none of pfSense's
networks, as a server behind an inside router is. pf blocks the SYN as it enters LAN, and the filterlog daemon logs it:

* under a Deny_Inbound rule the row is ``in``, with the source as the matched entry;
* a user's own rule whose source and destination are swapped changes the side of the next row.

DESELECTED from the default ``python -m pytest`` (smoke-only). Needs ``smoke_vm`` + ``client_vm`` and ``SMOKE_PKG``.
"""

from __future__ import annotations

import csv
import os

import pytest

from . import helpers as h
from .conftest import PFSENSE_LAN_IP, SmokeVM
from .test_syslog_export import _filterlog_pid

pytestmark = pytest.mark.smoke

LISTED = "203.0.113.50"  # on the Deny_Inbound list
SERVER = "198.51.100.20"  # in no network of pfSense, on no list
# Both on the list of the user's own rule.
OWN_SOURCE = "203.0.113.60"
OWN_TARGET = "198.51.100.60"
OWN_TRACKER = "1799990001"
# Salvage cap only: the poll returns as soon as the row lands.
ROW_WAIT_SECS = 15.0


@pytest.fixture(scope="module")
def lists(smoke_vm: SmokeVM) -> tuple[h.IpCase, h.IpCase]:
    """Deploy; a logged, floating Deny_Inbound list for LAN, and an alias-only list for the user's own rule."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    deny = h.IpCase(
        aliasname="pfb_ruleside",
        feed_url=h.write_local_feed(smoke_vm, "pfb_ruleside.txt", f"{LISTED}\n"),
        action="Deny_Inbound",
        header="pfb_ruleside",
    )
    own = h.IpCase(
        aliasname="pfb_ownrule",
        feed_url=h.write_local_feed(smoke_vm, "pfb_ownrule.txt", f"{OWN_SOURCE}\n{OWN_TARGET}\n"),
        action="Alias_Deny",
        header="pfb_ownrule",
    )
    h.inject_ip_lists(smoke_vm, [deny, own])
    for key, value in (("inbound_interface", "lan"), ("enable_float", "on"), ("enable_log", "on")):
        h.config_set(smoke_vm, f"{h.CFG_IP_SETTINGS}/{key}", value)
    h.reload(smoke_vm, "update")
    h.apply_filter_sync(smoke_vm)
    members = h.pfctl_table_members(smoke_vm, deny.alias)
    assert LISTED in members, f"precondition: expected {LISTED} in {deny.alias}, got {members}"
    return deny, own


def _rows(vm: SmokeVM, src: str, dst: str) -> list[list[str]]:
    rows = csv.reader(h.read_log_file(vm, h.IP_BLOCK_LOG).splitlines())
    return [row for row in rows if row[8:10] == [src, dst]]


def _connect(vm: SmokeVM, client_vm: SmokeVM, src: str, dst: str) -> dict[str, str]:
    """civm opens a TCP connection from src to dst; returns the new ip_block.log row's side, alias, entry and feed."""
    before = len(_rows(vm, src, dst))
    nic = client_vm.ssh("ip -4 -o addr show | awk '/ 192\\.168\\.1\\./{print $2; exit}'").stdout.strip()
    assert nic, "civm has no NIC on pfSense's LAN"
    try:
        for command in (
            f"ip addr add {src}/32 dev {nic}",
            f"ip route replace {dst}/32 via {PFSENSE_LAN_IP} dev {nic} src {src}",
        ):
            res = client_vm.ssh(command)
            assert res.returncode == 0, f"civm: {command}: rc={res.returncode} {res.stderr!r}"
        url = f"http://{dst}/"
        client_vm.ssh("curl", "-o", "/dev/null", "--connect-timeout", "2", "--max-time", "4", url, timeout=30)
        try:
            h.wait_until(lambda: len(_rows(vm, src, dst)) > before, timeout=ROW_WAIT_SECS, interval=1.0)
        except RuntimeError:
            lines = [ln for ln in h.read_log_file(vm, "/var/log/filter.log").splitlines() if dst in ln]
            raise AssertionError(f"no new ip_block.log row for {src} -> {dst}; filter.log: {lines[-5:]}") from None
    finally:
        client_vm.ssh(f"ip route del {dst}/32")
        client_vm.ssh(f"ip addr del {src}/32 dev {nic}")
    row = _rows(vm, src, dst)[before]
    return {"dir": row[12], "alias": row[14], "entry": row[15], "feed": row[16]}


def _own_rule(vm: SmokeVM, source: str, destination: str) -> None:
    """Save the user's own block rule on LAN, always with the same tracker, and reload the filter as Apply does."""

    def address(name: str) -> str:
        return "array('any' => '')" if name == "any" else f"array('address' => '{name}')"

    result = h.php_eval(
        vm,
        "$rules = array_values(array_filter(config_get_path('filter/rule', []), "
        f"fn($r) => ($r['tracker'] ?? '') !== '{OWN_TRACKER}'));\n"
        f"$own = array('type' => 'block', 'ipprotocol' => 'inet', 'interface' => 'lan', 'tracker' => '{OWN_TRACKER}', "
        f"'log' => '', 'descr' => 'smoke own rule', 'source' => {address(source)}, "
        f"'destination' => {address(destination)});\n"
        "config_set_path('filter/rule', array_merge(array($own), $rules));\n"
        "write_config('pfBlockerNG smoke: own rule');\necho 'OK';",
    )
    assert result.returncode == 0 and "OK" in result.stdout, f"own rule: {result.stdout!r} {result.stderr!r}"
    h.apply_filter_sync(vm)
    # The daemon reads the rules in the second after the last write of the reload.
    past = 'test "$(date +%s)" -gt "$(stat -f %m /var/run/filter_reload_status)"'
    h.wait_until(lambda: vm.ssh(past).returncode == 0, timeout=ROW_WAIT_SECS, interval=0.5)


def test_a_blocked_inbound_packet_to_a_routed_network_is_logged_as_inbound(
    smoke_vm: SmokeVM, client_vm: SmokeVM, lists: tuple[h.IpCase, h.IpCase]
) -> None:
    """Given a Deny_Inbound rule on LAN and a listed host there,

    When  the host opens a connection to a server on a network pfSense is not on,
    Then  ip_block.log says ``in``, and names the host as the matched entry and the list as its feed.
    """
    deny, _ = lists
    got = _connect(smoke_vm, client_vm, LISTED, SERVER)
    assert got == {"dir": "in", "alias": deny.alias, "entry": LISTED, "feed": f"{deny.header}_v4"}


def test_swapping_source_and_destination_of_a_rule_changes_the_side_of_the_next_row(
    smoke_vm: SmokeVM, client_vm: SmokeVM, lists: tuple[h.IpCase, h.IpCase]
) -> None:
    """Given a user's own rule with a pfBlockerNG alias as the source, and both ends of a connection on that alias,

    When  the user swaps source and destination, which keeps the rule's tracker, and applies the change,
    Then  the next row changes from ``in`` with the source to ``out`` with the destination, without a daemon restart.
    """
    _, own = lists
    pid = _filterlog_pid(smoke_vm)
    feed = f"{own.header}_v4"
    _own_rule(smoke_vm, own.alias, "any")
    first = _connect(smoke_vm, client_vm, OWN_SOURCE, OWN_TARGET)
    assert first == {"dir": "in", "alias": own.alias, "entry": OWN_SOURCE, "feed": feed}
    _own_rule(smoke_vm, "any", own.alias)
    second = _connect(smoke_vm, client_vm, OWN_SOURCE, OWN_TARGET)
    assert second == {"dir": "out", "alias": own.alias, "entry": OWN_TARGET, "feed": feed}
    assert _filterlog_pid(smoke_vm) == pid, "the filterlog daemon must be the same process throughout"
