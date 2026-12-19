"""An IP alias follows its member list on a live pfSense.

Scenario:
  Given one IPv4 Deny group with two feeds, published by an update pass,
  when one feed is deleted from the group and the next update pass runs,
  then the group's alias file and its pf table no longer hold that feed's entry,
  and they still hold the other feed's entry.

The other feed's content does not change, so only the member list tells the pass to rebuild the alias.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer

pytestmark = pytest.mark.smoke

KEEP_IP = "198.51.100.111"
GONE_IP = "198.51.100.122"
GROUP = f"{h.CFG_IP_V4_LISTS}/0"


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
    """Run an update pass, then the blocking filter reload so the pf read is authoritative."""
    h.reload(vm, "update")
    h.apply_filter_sync(vm)


def _rows(vm: SmokeVM, snippet: str) -> None:
    result = h.php_eval(
        vm,
        f"$l = config_get_path('{GROUP}', array());\n{snippet}\n"
        f"config_set_path('{GROUP}', $l);\nwrite_config('pfBlockerNG smoke: member list');\necho 'OK';",
    )
    assert result.returncode == 0 and "OK" in result.stdout, result.stderr or result.stdout


def test_deleted_feed_leaves_its_alias(deployed_vm: SmokeVM) -> None:
    vm = deployed_vm
    keep = h.IpCase(
        aliasname="smkmemb", header="smkmembkeep", feed_url=h.write_local_feed(vm, "smkmembkeep.txt", f"{KEEP_IP}\n")
    )
    gone_url = h.write_local_feed(vm, "smkmembgone.txt", f"{GONE_IP}\n")
    mirror = f"/var/db/aliastables/{keep.alias}.txt"
    h.inject_ip_lists(vm, [keep])
    try:
        _rows(
            vm,
            f"$r = $l['row'][0];\n$r['header'] = 'smkmembgone';\n$r['url'] = '{gone_url}';\n$l['row'][] = $r;",
        )
        _update(vm)
        members = h.pfctl_table_members(vm, keep.alias)
        assert h.member_present(members, KEEP_IP) and h.member_present(members, GONE_IP), (
            f"precondition: both feeds published: {members}"
        )

        _rows(vm, "$l['row'] = array($l['row'][0]);")
        _update(vm)

        read = vm.ssh(f"cat {mirror}")
        assert read.returncode == 0, f"the alias file must be readable: {read.stderr}"
        entries = read.stdout.split()
        assert KEEP_IP in entries, f"the alias file keeps the other feed: {entries}"
        assert GONE_IP not in entries, f"the alias file must drop the deleted feed: {entries}"
        members = h.pfctl_table_members(vm, keep.alias)
        assert not h.member_present(members, GONE_IP), f"the table must drop the deleted feed: {members}"
        assert h.member_present(members, KEEP_IP), f"the other feed stays: {members}"
    finally:
        h.inject_ip_lists(vm, [])
        vm.ssh(f"rm -f {h.PFB_DBDIR}/smkmembkeep.txt {h.PFB_DBDIR}/smkmembgone.txt")
