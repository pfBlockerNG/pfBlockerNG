"""A feed that cannot be used, on a live pfSense: keep the last good list.

A list over Firewall Maximum Table Entries: see test_ip_list_over_the_table_limit_keeps_the_last_good_list.
Rules that pf does not load: see test_addresses_stay_blocked_while_pf_does_not_load_the_new_rules.
A shared address moving between Deny lists: see test_a_shared_address_stays_blocked_until_the_new_deny_list_loads.

Scenario, a feed that fails past the Download Failure Threshold:
  Given an IPv4 Deny feed published by a full pass, a Download Failure Threshold of 1,
  and two download failures for the feed already counted today,
  when its source goes away and an update pass fails to download it,
  then the feed's staged list still holds the last good entry (earlier versions deleted it
  here), and so does the alias table.

The threshold counts today's "Download FAIL" lines in the error log. A missing local file fails
before that line is written, so the earlier failures are seeded as those lines.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer

pytestmark = pytest.mark.smoke

KEEP_IP = "198.51.100.91"
FEED = "smkkeep.txt"
HEADER = "smkkeep_v4"
UPDATE_FLAG = f"/var/db/pfblockerng/deny/{HEADER}.update"
FAIL_MARKER = f"/var/db/pfblockerng/deny/{HEADER}.fail"
STAGED = f"/var/db/pfblockerng/deny/{HEADER}.txt"
ERRLOG = "/var/log/pfblockerng/error.log"
ERRLOG_SAVED = f"{ERRLOG}.smkkeep"


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:  # noqa: ARG001
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    try:
        yield smoke_vm
    finally:
        h.collect_host_diagnostics(smoke_vm)


def _update(vm: SmokeVM) -> None:
    """Run an update pass that downloads the feed, then the blocking filter reload so the pf read is authoritative.

    A forced pass reloads from the saved download, and an unforced one reuses the staged list unless the
    row's update flag is set, so the flag sends the row to its download.
    """
    flag = vm.ssh(f"mkdir -p {os.path.dirname(UPDATE_FLAG)} && touch {UPDATE_FLAG}")
    assert flag.returncode == 0, flag.stderr
    h.reload(vm, "update")
    h.apply_filter_sync(vm)


def test_failed_feed_keeps_last_good_list_past_threshold(deployed_vm: SmokeVM) -> None:
    vm = deployed_vm
    case = h.IpCase(aliasname="smkkeep", header="smkkeep", feed_url=h.write_local_feed(vm, FEED, f"{KEEP_IP}\n"))
    skipfeed = f"{h.CFG_GLOBAL}/skipfeed"
    reuse = f"{h.CFG_GLOBAL}/pfb_reuse"
    saved_skipfeed = h.config_get(vm, skipfeed)
    saved_reuse = h.config_get(vm, reuse)
    h.config_set(vm, skipfeed, "1")
    h.config_set(vm, reuse, "")
    h.inject_ip_lists(vm, [case])
    try:
        _update(vm)
        assert h.member_present(h.pfctl_table_members(vm, case.alias), KEEP_IP), "precondition: table published"

        seed = f"$(date '+%Y-%m-%d %H:%M:%S')  [ {case.alias} - {HEADER} ] Download FAIL"
        gone = vm.ssh(
            f"rm -f {h.PFB_DBDIR}/{FEED} && touch {ERRLOG} && cp -p {ERRLOG} {ERRLOG_SAVED} && true > {ERRLOG}"
            f' && echo "{seed}" >> {ERRLOG} && echo "{seed}" >> {ERRLOG}'
        )
        assert gone.returncode == 0, gone.stderr
        _update(vm)  # failure 3: past the threshold
        # The log keeps only the last path segment of a feed URL (pfb_redact_url()).
        failed = vm.ssh(f"grep -c 'Invalid URL.*/…/{FEED}' {ERRLOG}").stdout.strip()
        assert failed not in ("", "0"), "the pass must attempt and fail the download"
        assert vm.ssh(f"test ! -e {FAIL_MARKER}").returncode == 0, "past the threshold no retry marker is left"
        # The staged list is what tells the fix from earlier versions: their remove script deleted it.
        assert vm.ssh(f"grep -qx {KEEP_IP} {STAGED}").returncode == 0, "the last good list must stay staged"
        # The pf table kept the entry in earlier versions too, so this check alone proves nothing.
        members = h.pfctl_table_members(vm, case.alias)
        assert h.member_present(members, KEEP_IP), f"the last good list must stay past the threshold: {members}"
    finally:
        h.config_set(vm, skipfeed, saved_skipfeed)
        h.config_set(vm, reuse, saved_reuse)
        h.inject_ip_lists(vm, [])
        vm.ssh(f"rm -f {h.PFB_DBDIR}/{FEED} {FAIL_MARKER}")
        # Put the earlier error log back, followed by this module's own lines without the seeded failures.
        vm.ssh(
            f"[ ! -e {ERRLOG_SAVED} ] || {{ grep -v '{HEADER} ] Download FAIL' {ERRLOG} >> {ERRLOG_SAVED}; "
            f"mv -f {ERRLOG_SAVED} {ERRLOG}; }}"
        )


def test_ip_list_over_the_table_limit_keeps_the_last_good_list(deployed_vm: SmokeVM) -> None:
    """issue #6016: a list with more networks than Firewall Maximum Table Entries is refused until it fits.

    Given a feed whose list is in its pf table, and Firewall Maximum Table Entries set to 100 (no filter reload follows,
    so pf itself still takes more),
    When the feed grows to 150 addresses and an Update downloads it,
    Then the table keeps the earlier list and the sync status names the alias,
    And once the limit is back, the next Update loads the same download and the entry closes.
    """
    vm = deployed_vm
    limit = "system/maximumtableentries"
    reuse = f"{h.CFG_GLOBAL}/pfb_reuse"
    case = h.IpCase(aliasname="smkkeep", header="smkkeep", feed_url=h.write_local_feed(vm, FEED, f"{KEEP_IP}\n"))
    saved_reuse = h.config_get(vm, reuse)
    h.config_set(vm, reuse, "")
    h.inject_ip_lists(vm, [case])
    saved_limit = ""
    try:
        _update(vm)
        saved_limit = h.config_get(vm, limit)
        assert h.pfctl_table_members(vm, case.alias) == [KEEP_IP], "precondition: table published"

        h.write_local_feed(vm, FEED, "".join(f"203.0.113.{i}\n" for i in range(1, 151)))
        h.config_set(vm, limit, "100")
        assert vm.ssh(f"touch {UPDATE_FLAG}").returncode == 0
        h.reload(vm, "update")
        members = h.pfctl_table_members(vm, case.alias)
        assert members == [KEEP_IP], f"the last good list must stay in the table: {len(members)} members {members[:5]}"
        status = vm.ssh(f"cat {h.PFB_DBDIR}/pfb_sync_status.json").stdout
        assert f"{case.alias} - {HEADER} ] more than 100 networks" in status, status

        h.config_set(vm, limit, saved_limit)
        h.reload(vm, "update")
        members = h.pfctl_table_members(vm, case.alias)
        assert len(members) == 150, f"the same download must load once it fits: {len(members)} members {members[:5]}"
        status = vm.ssh(f"cat {h.PFB_DBDIR}/pfb_sync_status.json").stdout
        assert "networks" not in status, status
    finally:
        if saved_limit:
            h.config_set(vm, limit, saved_limit)
        h.config_set(vm, reuse, saved_reuse)
        h.inject_ip_lists(vm, [])
        vm.ssh(f"rm -f {h.PFB_DBDIR}/{FEED} {UPDATE_FLAG}")


def test_ip_list_over_the_table_limit_with_aggregation_and_suppression(deployed_vm: SmokeVM) -> None:
    """issue #6016: a list that only fits aggregated loads, and a kept list follows the Suppression list.

    Given CIDR Aggregation on and Firewall Maximum Table Entries set to 100,
    When a feed lists the even addresses of a /24 and then the odd ones,
    Then the table holds the /24;
    And given a loaded list with one suppressed address, and a next download that is refused,
    When the address is taken off the Suppression list,
    Then it is back in the table, though the download is still refused.
    """
    vm = deployed_vm
    limit = "system/maximumtableentries"
    aggregation = f"{h.CFG_IP_SETTINGS}/enable_agg"
    reuse = f"{h.CFG_GLOBAL}/pfb_reuse"
    case = h.IpCase(aliasname="smkkeep", header="smkkeep", feed_url=h.write_local_feed(vm, FEED, f"{KEEP_IP}\n"))
    saved_reuse = h.config_get(vm, reuse)
    saved_aggregation = h.config_get(vm, aggregation)
    h.config_set(vm, reuse, "")
    h.config_set(vm, aggregation, "on")
    h.inject_ip_lists(vm, [case])
    saved_limit = ""

    def download(rows: list[str]) -> list[str]:
        h.write_local_feed(vm, FEED, "".join(f"{row}\n" for row in rows))
        assert vm.ssh(f"touch {UPDATE_FLAG}").returncode == 0
        h.reload(vm, "update")
        return h.pfctl_table_members(vm, case.alias)

    try:
        _update(vm)
        saved_limit = h.config_get(vm, limit)
        assert h.pfctl_table_members(vm, case.alias) == [KEEP_IP], "precondition: table published"
        h.config_set(vm, limit, "100")

        members = download([f"203.0.113.{i + odd}" for odd in (0, 1) for i in range(0, 256, 2)])
        assert members == ["203.0.113.0/24"], f"the list fits aggregated: {len(members)} members {members[:5]}"

        h.set_ip_suppression(vm, enabled=True, v4=["45.33.32.2/32"])
        members = download(["45.33.32.1", "45.33.32.2"])
        assert members == ["45.33.32.1"], f"precondition: one address is suppressed: {members}"
        members = download([f"45.33.{i}.1" for i in range(1, 151)])
        assert members == ["45.33.32.1"], f"precondition: the next download is refused: {len(members)} members"

        h.set_ip_suppression(vm, enabled=True, v4=[])
        h.reload(vm, "update")
        members = h.pfctl_table_members(vm, case.alias)
        assert [a for a in ("45.33.32.1", "45.33.32.2") if not h.member_present(members, a)] == [], (
            f"the address is back in the kept list: {members}"
        )
        assert not h.member_present(members, "45.33.1.1"), f"the download is still refused: {members}"
    finally:
        if saved_limit:
            h.config_set(vm, limit, saved_limit)
        h.config_set(vm, reuse, saved_reuse)
        h.config_set(vm, aggregation, saved_aggregation)
        h.set_ip_suppression(vm, enabled=False)
        h.inject_ip_lists(vm, [])
        vm.ssh(f"rm -f {h.PFB_DBDIR}/{FEED} {UPDATE_FLAG}")


def test_addresses_stay_blocked_while_pf_does_not_load_the_new_rules(deployed_vm: SmokeVM) -> None:
    """issue #5727: a table that the rules pf uses block with stays, until pf has loaded the new rules.

    Given a Deny list and a Permit list in their pf tables,
    and a firewall rule that pf cannot read, so every filter reload is refused and pf keeps the rules it has,
    When the Deny list is renamed and the Permit list removed, and the next Update adds one more list,
    Then the address is in the table of the old name after each Update, and the table of the Permit list is gone,
    And once pf loads the rules again, the address is in the table of the new name and the old table is gone.
    """
    vm = deployed_vm
    address = "198.51.100.21"

    def case(name: str, only: str, action: str = "Deny_Both") -> h.IpCase:
        feed = h.write_local_feed(vm, f"smk{name}.txt", f"{only}\n")
        return h.IpCase(aliasname=f"smk{name}", header=f"smk{name}", feed_url=feed, action=action)

    old, new, extra = case("old", address), case("new", address), case("extra", "198.51.100.24")
    allowed = case("allowed", "198.51.100.25", "Permit_Outbound")

    def update(*lists: h.IpCase) -> list[str]:
        """An Update and the filter reload to its end; the tables of loaded rules that hold the address."""
        h.inject_ip_lists(vm, list(lists))
        h.reload(vm, "update")
        h.apply_filter_sync(vm)
        tables = h.pfctl_tables(vm)
        loaded = [c.alias for c in (old, new) if c.alias in tables and h.pfctl_rule_has_alias(vm, c.alias)]
        return [name for name in loaded if h.member_present(h.pfctl_table_members(vm, name), address)]

    def unreadable_rule(add: bool) -> None:
        rule = (
            "array('type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'descr' => 'smk unreadable', "
            "'max' => 'abc', 'tracker' => '1700005727', 'source' => array('any' => ''), "
            "'destination' => array('address' => '198.51.100.250'))"
        )
        body = "$rules = array_values(array_filter(config_get_path('filter/rule', []), "
        body += "fn($r) => ($r['descr'] ?? '') !== 'smk unreadable')); " + (f"$rules[] = {rule}; " if add else "")
        done = h.php_eval(vm, f"{body} config_set_path('filter/rule', $rules); write_config('smoke'); echo 'OK';")
        assert done.returncode == 0 and "OK" in done.stdout, done.stderr

    try:
        assert update(old, allowed) == [old.alias], "precondition: the list is loaded"
        assert allowed.alias in h.pfctl_tables(vm), "precondition: the Permit list is loaded"

        unreadable_rule(add=True)
        assert update(new) == [old.alias], "the list has a new name, and pf still blocks with the old table"
        assert update(new, extra) == [old.alias], "the next Update adds a list, and pf still blocks with the old table"
        assert not h.pfctl_rule_has_alias(vm, new.alias), "precondition: pf did not load the new rules"
        gone = allowed.alias not in h.pfctl_tables(vm) or h.pfctl_table_members(vm, allowed.alias) == []
        assert gone, "a removed Permit list lets nothing through any more"

        unreadable_rule(add=False)
        assert update(new, extra) == [new.alias], "pf loaded the rules: the table of the new name blocks"
        assert old.alias not in h.pfctl_tables(vm), "the old table goes with its rules"
    finally:
        unreadable_rule(add=False)
        h.inject_ip_lists(vm, [])
        h.reload(vm, "update")
        h.apply_filter_sync(vm)
        vm.ssh("rm -f " + " ".join(f"{h.PFB_DBDIR}/smk{name}.txt" for name in ("old", "new", "extra", "allowed")))


def test_a_shared_address_stays_blocked_until_the_new_deny_list_loads(deployed_vm: SmokeVM) -> None:
    """issue #6280: a shared address stays in the older Deny table until pf has loaded the new list.

    Given De-Duplication is on and one Deny list holds an address,
    When a second Deny list with that address is placed before it, and a rule makes pf refuse every load,
    Then the address is in a table a loaded block rule names.
    And once loads work again, two Updates later the address is only in the new list's table.
    """
    vm = deployed_vm
    address = "198.51.100.31"

    def case(name: str, body: str) -> h.IpCase:
        feed = h.write_local_feed(vm, f"smk{name}.txt", f"{body}\n")
        return h.IpCase(aliasname=f"smk{name}", header=f"smk{name}", feed_url=feed, action="Deny_Both")

    old, new = case("older", address), case("newer", address)

    def holding() -> list[str]:
        """Tables of loaded rules that hold the address."""
        h.apply_filter_sync(vm)
        tables = h.pfctl_tables(vm)
        loaded = [c.alias for c in (old, new) if c.alias in tables and h.pfctl_rule_has_alias(vm, c.alias)]
        return [name for name in loaded if h.member_present(h.pfctl_table_members(vm, name), address)]

    def unreadable_rule(add: bool) -> None:
        rule = (
            "array('type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'descr' => 'smk unreadable dup', "
            "'max' => 'abc', 'tracker' => '1700006280', 'source' => array('any' => ''), "
            "'destination' => array('address' => '198.51.100.250'))"
        )
        body = "$rules = array_values(array_filter(config_get_path('filter/rule', []), "
        body += "fn($r) => ($r['descr'] ?? '') !== 'smk unreadable dup')); " + (f"$rules[] = {rule}; " if add else "")
        done = h.php_eval(vm, f"{body} config_set_path('filter/rule', $rules); write_config('smoke'); echo 'OK';")
        assert done.returncode == 0 and "OK" in done.stdout, done.stderr

    try:
        h.set_ip_dedup(vm, True)
        h.inject_ip_lists(vm, [old])
        h.reload(vm, "update")
        assert holding() == [old.alias], "precondition: the older list is loaded"

        unreadable_rule(add=True)
        h.inject_ip_lists(vm, [new, old])
        h.reload(vm, "update")
        assert not h.pfctl_rule_has_alias(vm, new.alias), "pf did not load the new list"
        assert holding() == [old.alias], "the address stays in the table the loaded rule names"

        unreadable_rule(add=False)
        h.inject_ip_lists(vm, [new, old])
        h.reload(vm, "update")
        h.apply_filter_sync(vm)
        h.reload(vm, "update")
        assert holding() == [new.alias], "two Updates after loads work, the address is only in the new list"
    finally:
        unreadable_rule(add=False)
        h.set_ip_dedup(vm, False)
        h.inject_ip_lists(vm, [])
        h.reload(vm, "update")
        h.apply_filter_sync(vm)
        vm.ssh("rm -f " + " ".join(f"{h.PFB_DBDIR}/smk{name}.txt" for name in ("older", "newer")))
