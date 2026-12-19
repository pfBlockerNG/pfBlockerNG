"""A scheduled (limited) feed pass on a live pfSense: rebuild unstaged rows, keep unapplied saves pending.

Scenario:
  Given two IPv4 feed groups, both published by a full pass,
  and the staged ``.txt`` and the previous download (``.orig``) of the group that is NOT due are
  gone (as after a RAM-disk boot), and an admin save is pending,
  when a scheduled pass runs with only the other group due and its source changed,
  then the not-due table still holds its entry (rebuilt, not dropped), the due table holds the
  new entry, and the admin save is still pending for the next full pass.

The reboot itself is not driven here: the test removes the staged and downloaded files the way the boot
leaves them.
"""

# ruff: noqa: E501 -- embedded PHP remains readable as executable appliance fixtures.

from __future__ import annotations

import json
import os
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer

pytestmark = pytest.mark.smoke

DUE_IP = "198.51.100.71"
DUE_NEW_IP = "198.51.100.72"
LATER_IP = "198.51.100.81"
LATER_TXT = "/var/db/pfblockerng/deny/smklater_v4.txt"
LATER_ORIG = "/var/db/pfblockerng/original/smklater_v4.orig"
MARKER = "/usr/local/etc/pfb_pending_changes"


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:  # noqa: ARG001
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    try:
        yield smoke_vm
    finally:
        h.collect_host_diagnostics(smoke_vm)


def _scope_eval(vm: SmokeVM, snippet: str) -> dict[str, bool]:
    result = h.php_eval(vm, snippet, timeout=120.0)
    assert result.returncode == 0, result.stderr or result.stdout
    assert "<<<SCOPE>>>" in result.stdout, (
        f"no result: stdout={result.stdout[-3000:]!r} stderr={result.stderr[-3000:]!r}"
    )
    return json.loads(result.stdout.split("<<<SCOPE>>>", 1)[1].split("<<<END>>>", 1)[0])


def _pending(vm: SmokeVM) -> bool:
    """pfb_pending_changes(): the marker holds a version other than the applied one."""
    marker = vm.ssh(f"cat {MARKER}").stdout
    applied = vm.ssh(f"cat {MARKER}.applied 2>/dev/null").stdout
    return marker != "" and marker != applied


def test_limited_pass_rebuilds_unstaged_row_and_keeps_save_pending(deployed_vm: SmokeVM) -> None:
    vm = deployed_vm
    due = h.IpCase(aliasname="smkdue", header="smkdue", feed_url=h.write_local_feed(vm, "smkdue.txt", f"{DUE_IP}\n"))
    later = h.IpCase(
        aliasname="smklater", header="smklater", feed_url=h.write_local_feed(vm, "smklater.txt", f"{LATER_IP}\n")
    )
    h.inject_ip_lists(vm, [due, later])
    try:
        h.reload(vm, "updateip")
        assert h.member_present(h.pfctl_table_members(vm, due.alias), DUE_IP), "precondition: due table published"
        assert h.member_present(h.pfctl_table_members(vm, later.alias), LATER_IP), (
            "precondition: not-due table published"
        )

        h.write_local_feed(vm, "smkdue.txt", f"{DUE_IP}\n{DUE_NEW_IP}\n")
        # Only the extra.inc API here: requiring pfblockerng.inc under pfSsh.php breaks the loaded config (#2492).
        setup = r"""
require_once('/usr/local/pkg/pfblockerng/pfblockerng_extra.inc');
if (function_exists('pfb_global')) { pfb_global(); }
$g = config_get_path('installedpackages/pfblockerng/config/0', array());
$g['pfb_scheduled_feed_updates'] = 'on';
$g['pfb_quiet_hours'] = '';
$g['pfb_reuse'] = '';
config_set_path('installedpackages/pfblockerng/config/0', $g);
write_config('pfBlockerNG smoke: scheduled pass scope');
$ok = pfb_schedule_state_set_pending(array('ipv4:smkdue_v4' => time() - 900), $pfb['schedule_state_dir'] ?? '/usr/local/etc');
echo '<<<SCOPE>>>' . json_encode(array('reserved' => $ok)) . '<<<END>>>';
"""
        assert _scope_eval(vm, setup) == {"reserved": True}
        # The boot leaves no staged or downloaded file; an admin save writes a new pending version.
        assert vm.ssh(f"test -s {LATER_ORIG}").returncode == 0, "precondition: the not-due feed was downloaded"
        prep = vm.ssh(
            f"rm -f {LATER_TXT} {LATER_ORIG} && printf %s smoke-admin-save > {MARKER}"
            f" && test ! -e {LATER_TXT} && test ! -e {LATER_ORIG}"
        )
        assert prep.returncode == 0, prep.stderr
        assert _pending(vm), "precondition: the save is pending"

        h.reload(vm, "cron")

        due_members = h.pfctl_table_members(vm, due.alias)
        later_members = h.pfctl_table_members(vm, later.alias)
        assert h.member_present(due_members, DUE_NEW_IP), f"the due feed is rebuilt: {due.alias}={due_members}"
        assert h.member_present(later_members, LATER_IP), (
            f"the not-due feed must not drop: {later.alias}={later_members}"
        )
        assert vm.ssh(f"test -s {LATER_TXT}").returncode == 0, "the not-due feed is restaged"
        assert _pending(vm), "a save the limited pass did not apply stays pending"
    finally:
        vm.ssh(f"rm -f {MARKER} {MARKER}.applied {MARKER}.scheduled {MARKER}.scheduled.applied")
        h.inject_ip_lists(vm, [])
