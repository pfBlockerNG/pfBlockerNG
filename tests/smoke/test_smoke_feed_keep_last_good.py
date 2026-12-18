"""A feed that fails past the Download Failure Threshold, on a live pfSense: keep the last good list.

Scenario:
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
