"""Issue #4619: an upgrade removes what earlier layouts left in /var/db/pfblockerng and /var/unbound, keeping the live.

The box goes the owner's way (#4586): the branch build, a downgrade to an older build (``prev_pkg``, which kept its data
at the top of /var/db/pfblockerng), then the upgrade back to the branch build. Before the upgrade the case plants the
leftovers the issue lists from the owner's firewall, a stale folder whose name Core's ``core/`` already holds (with a
link inside it to a file outside), a link at a leftover name, a leftover name owned by another account, and an admin's
local feed at the top. Blocking itself is every other module's business: each one runs on a box whose install ran the
same cleanup. The same upgrade removes root's old work files at fixed names in /tmp, never through a link, and the
package's retire blocks an old IP unlock again from a store of root's: one the older build holds pending when the
upgrade runs, at the database-folder name a 4.0 release uses.

All slow VM I/O runs once, in the module fixture (the smoke workflow caps a test body at 30 s, not fixtures); the bodies
only assert on what it observed.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from . import ha_versions as hv
from . import helpers as h
from .conftest import SmokeVM
from .test_smoke_core_api import await_core_up

TOP = "/var/db/pfblockerng"
CHROOT = "/var/unbound"
OUTSIDE = "/root/pfb4619_outside"
TWIN = "pfb4619_twin"  # a folder at the top whose name core/ holds
FOREIGN = "pfb_ss_refresh.lock"  # a leftover name, but nobody's file
LINKED = "ALL_6.txt"  # a leftover name that is a link to a file outside
FEED = "pfb4619_feed.txt"  # an admin's local feed, kept at the top as the local-feed help says
TARGET = "/var/db/pfb-sweep-target"  # a root file holding an unlock row, that the /tmp links name
TMP_OLD = ("ip_unlock", "dnsbl_unlock", "dnsbl_unlock.data", "pfb_debug", "pfb_continent", "pfb_states", "geoip_cc")
TMP_LOOKALIKE = "/tmp/ip_unlock_keep"  # a name that is not one of ours
RETIRE_DIR = "/var/db/pfb-smoke-retire"
RETIRE_TABLE = "pfB_SmokeRetire_v4"
STAGED_TABLE = "pfB_SmokeStaged_v4"  # a table of the older build with one address unlocked when the upgrade runs
STAGED_STORE = f"{TOP}/ip_unlock"  # the IP unlock store of root's, where a 4.0 release keeps it
REBLOCK_TABLE = "pfB_SmokeReblock_v4"  # a table of the older build with one address out of it and no store naming it
REBLOCK_MARKER = f"{TOP}/ip_unlock.reblock"  # the re-block marker a 4.0 release leaves for a store it could not trust

# The issue's list from the owner's firewall (Plus 26.10-BETA after the 26.07 -> 26.10 upgrade).
TOP_LEFTOVERS = (
    "ALL_4.txt",
    "top-1m.csv.zip.raw",
    "pfb_py_dnsbl.sqlite",
    "pfb_py_resolver.sqlite",
    "asn_cache.sqlite",
    "geoip.txt",
    "DNSBLIP_v4.txt.fp",
    "DNSBLIP_v6.txt.fp",
    "pfB_Deny_Aggregated_v4.lst",
    "pfB_Deny_Aggregated_v6.lst",
    "pfb_recompute_v4.members",
    "pfb_recompute_v6.counts",
    "ip_lists.xxhash128",
    "pfb_apply_cursors.json",
    "pfb_apply_reconcile.lock",
    "pfb_due_ledger.json.lock",
    "pfb_feed_pass.lock",
    "pfb_geo_catalog.jsonl",
    "pfb_outpost_issues.json",
    "pfb_sync_copied.json.lock",
    "pfb_sync_receive.json.lock",
    "pfb_sync_status.json.lock",
    "pfbdnsblsuppression.txt",
)
# The driver files 4.0 kept at the top (PFB_OUTPOST_ADOPTED): each goes only once /var/db/pfb_outpost holds a copy.
# Which ones the driver's folder holds depends on the box, so the case reads it before the upgrade.
OUTPOST = "/var/db/pfb_outpost"
ADOPTED = (
    "pfb_due_ledger.json",
    "pfb_sync_copied.json",
    "pfb_sync_status.json",
    "software_update.json",
    ".pfb_cron_disable",
)
# The firewall filter service of the builds before #4725: Core logs the firewall events now
SERVICE_FILES = (
    "/usr/local/etc/rc.d/pfb_filter.sh",
    "/usr/local/bin/php_pfb",
    "/usr/local/sbin/clog_pfb",
    "/usr/bin/tail_pfb",
    f"{OUTPOST}/ip_cache.sqlite",
)

# What an older version can leave in /tmp: plain files, links to a root file (one at the
# old IP unlock store, whose row the retire would act on), and an old country folder holding a link.
_PLANT_TMP_SH = f"""
set -eu
echo "198.51.100.20,pfB_Deny_v4" > {TARGET}
/bin/rm -rf /tmp/geoip_cc /tmp/ip_unlock /var/db/pfblockerng/ip_unlock.pending
/bin/ln -s {TARGET} /tmp/ip_unlock
echo "unlocked.example,DNSBL" > /tmp/dnsbl_unlock
echo "unlocked.example,DNSBL" > /tmp/dnsbl_unlock.data
echo old > /tmp/pfb_debug
/bin/ln -sf {TARGET} /tmp/pfb_continent
/bin/ln -sf {TARGET} /tmp/pfb_states
/bin/mkdir /tmp/geoip_cc
echo old > /tmp/geoip_cc/US.txt
/bin/ln -s {TARGET} /tmp/geoip_cc/stray
echo keep > {TMP_LOOKALIKE}
"""

_PROBE_TMP_SH = f"""
for n in {" ".join(TMP_OLD)}; do
	if [ -e "/tmp/$n" ] || [ -L "/tmp/$n" ]; then echo "LEFT=$n"; fi
done
if [ -e /var/db/pfblockerng/ip_unlock.pending ]; then echo "PENDING=$(cat /var/db/pfblockerng/ip_unlock.pending)"; fi
echo "TARGET=$(cat {TARGET} 2>/dev/null)"
echo "KEEP=$(cat {TMP_LOOKALIKE} 2>/dev/null)"
"""

# The retire the install runs, called in the branch's own package code on a table of its own: the old release had
# punched 198.51.100.20 out of the live /24, and a store of root's names it. The table is blocked again as its alias
# file holds it.
_RETIRE_PHP = f"""
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');
require_once('/usr/local/pkg/pfblockerng/pfblockerng_extra.inc');
pfb_global();
@mkdir('{RETIRE_DIR}', 0700);
file_put_contents('{RETIRE_DIR}/{RETIRE_TABLE}.txt', "198.51.100.0/24\\n");
$plan = pfb_live_punch_plan('198.51.100.20', ['198.51.100.0/24']);
$rest = implode(' ', array_map('escapeshellarg', $plan['add']));
exec("/sbin/pfctl -t {RETIRE_TABLE} -T replace {{$rest}} 2>&1");
@unlink('/tmp/ip_unlock');
file_put_contents('/tmp/ip_unlock', "198.51.100.20,{RETIRE_TABLE}\\n");
chmod('/tmp/ip_unlock', 0600);
pfb_ip_unlock_retire($pfb['pfctl'], '{RETIRE_DIR}', '/tmp/ip_unlock', "{{$pfb['pkgdbdir']}}/ip_unlock.pending");
$out = [];
exec('/sbin/pfctl -t {RETIRE_TABLE} -T show 2>/dev/null', $out);
echo 'LIVE=' . implode(' ', array_map('trim', $out)) . "\\n";
echo 'STORE=' . (file_exists('/tmp/ip_unlock') ? 'left' : 'gone') . "\\n";
"""

# Before the upgrade: the older build's table holds 198.51.100.40/31 with .40 unlocked (only .41 is live), and root's
# store names the unlock; a second table has .50 out of 198.51.100.50/31 with only the re-block marker left for it.
_PLANT_STAGED_SH = f"""
set -eu
echo "198.51.100.40/31" > /var/db/aliastables/{STAGED_TABLE}.txt
/sbin/pfctl -t {STAGED_TABLE} -T replace 198.51.100.41 2>&1
echo "198.51.100.40,{STAGED_TABLE}" > {STAGED_STORE}
/bin/chmod 600 {STAGED_STORE}
echo "198.51.100.50/31" > /var/db/aliastables/{REBLOCK_TABLE}.txt
/sbin/pfctl -t {REBLOCK_TABLE} -T replace 198.51.100.51 2>&1
echo > {REBLOCK_MARKER}
/bin/chmod 600 {REBLOCK_MARKER}
"""

_PROBE_STAGED_SH = f"""
echo "LIVE=$(/sbin/pfctl -t {STAGED_TABLE} -T show 2>/dev/null | /usr/bin/tr -d ' ' | /usr/bin/paste -s -d ' ' -)"
if [ -e {STAGED_STORE} ]; then echo STORE=left; else echo STORE=gone; fi
echo "REBLOCK_LIVE=$(/sbin/pfctl -t {REBLOCK_TABLE} -T show 2>/dev/null | /usr/bin/tr -d ' ' \\
    | /usr/bin/paste -s -d ' ' -)"
if [ -e {REBLOCK_MARKER} ]; then echo MARKER=left; else echo MARKER=gone; fi
"""

_CLEAN_TMP_SH = f"""
/bin/rm -rf {TARGET} {TMP_LOOKALIKE} {RETIRE_DIR} /var/db/pfblockerng/ip_unlock.pending
/bin/rm -rf {" ".join("/tmp/" + n for n in TMP_OLD)}
/sbin/pfctl -t {RETIRE_TABLE} -T kill >/dev/null 2>&1 || true
/bin/rm -f /var/db/aliastables/{STAGED_TABLE}.txt {STAGED_STORE}
/sbin/pfctl -t {STAGED_TABLE} -T kill >/dev/null 2>&1 || true
/bin/rm -f /var/db/aliastables/{REBLOCK_TABLE}.txt {REBLOCK_MARKER}
/sbin/pfctl -t {REBLOCK_TABLE} -T kill >/dev/null 2>&1 || true
"""

CHROOT_LEFTOVERS = (
    "pfb_py_reload",
    "pfb_py_reload.applied",
    "pfb_unbound.ini",
    "pfb_py_whitelist.txt",
    "pfb_py_sources.lock",
    "pfb_py_cache.sqlite.invalid",
)

pytestmark = pytest.mark.smoke


@dataclass
class UpgradeObservation:
    before: dict[str, str]  # the top of /var/db/pfblockerng before the upgrade: name -> "<type>|<owner>"
    copied: set[str]  # which of ADOPTED the driver's folder held as a file before the upgrade
    held_after: set[str]  # and after it: the upgrade's own Update writes some of them
    adopted_mark: bool  # whether the driver's folder held the adoption mark, so the upgrade copies nothing more
    after: dict[str, str]  # and after it
    chroot_after: str  # which of the module's leftovers, and unbound.conf, are in /var/unbound after it
    outside_after: str  # what the links named, after it
    service_before: str  # the filter service before the upgrade: its registration, its process and SERVICE_FILES
    service_after: str  # and after it
    tmp_after: str  # _PROBE_TMP_SH after it: what is left in /tmp, the target's body, any kept unlock
    retire: str  # what _RETIRE_PHP printed, run on the branch build after it
    staged: str  # _PROBE_STAGED_SH after it: the tables the older build held unlocks in, whether store and marker stay


def _top(vm: SmokeVM) -> dict[str, str]:
    probe = vm.ssh(
        f'cd {TOP} && for e in * .[!.]*; do {{ [ -e "$e" ] || [ -L "$e" ]; }} || continue; '
        "/usr/bin/stat -f '%N|%HT|%Su' \"$e\" || exit 1; done"
    )
    assert probe.returncode == 0, f"listing {TOP} failed: {probe.stdout}{probe.stderr}"
    out: dict[str, str] = {}
    for line in probe.stdout.splitlines():
        name, kind, owner = line.split("|")
        out[name] = f"{kind}|{owner}"
    return out


def _held_by_driver(vm: SmokeVM) -> set[str]:
    names = " ".join(ADOPTED)
    held = vm.ssh(f'cd {OUTPOST} && for n in {names}; do [ -f "$n" ] && [ ! -L "$n" ] && echo "$n"; done; true')
    return set(held.stdout.split())


def _filter_service(vm: SmokeVM) -> str:
    registered = h._php_read_scalar(
        vm,
        "$names = array_column(config_get_path('installedpackages/service', []), 'name');",
        "in_array('pfb_filter', $names, TRUE) ? 'registered' : ''",
    )
    running = vm.ssh("/bin/pgrep -f '[p]fblockerng.inc filterlog' >/dev/null && echo running").stdout.strip()
    files = vm.ssh(f"/bin/ls {' '.join(SERVICE_FILES)} 2>/dev/null; true").stdout.split()
    return " ".join([registered, running, *files]).strip()


def _plant(vm: SmokeVM) -> None:
    top = " ".join((*TOP_LEFTOVERS, *ADOPTED))
    chroot = " ".join(CHROOT_LEFTOVERS)
    script = (
        "set -e; "
        f"/bin/mkdir -p {OUTSIDE} && echo keep > {OUTSIDE}/keep.txt; "
        f"for n in {top}; do echo 'left by an earlier layout' > {TOP}/$n; done; "
        f"for n in {chroot}; do echo 'left by the Unbound Python module' > {CHROOT}/$n; done; "
        f"/bin/mkdir -p {TOP}/core/{TWIN} {TOP}/{TWIN}; echo stale > {TOP}/{TWIN}/old.txt; "
        f"/bin/ln -sf {OUTSIDE}/keep.txt {TOP}/{TWIN}/link_out; "
        f"/bin/rm -f {TOP}/{LINKED}; /bin/ln -s {OUTSIDE}/keep.txt {TOP}/{LINKED}; "
        f"echo 'not root' > {TOP}/{FOREIGN}; /usr/sbin/chown nobody {TOP}/{FOREIGN}; "
        f"echo 'blocked.example' > {TOP}/{FEED}"
    )
    planted = vm.ssh(script)
    assert planted.returncode == 0, f"planting the leftovers failed: {planted.stdout}{planted.stderr}"
    # One ssh for the /tmp leftovers and the pending unlocks: each round trip counts against the smoke shard budget
    tmp_left = vm.ssh(_PLANT_TMP_SH + _PLANT_STAGED_SH)
    assert tmp_left.returncode == 0, (
        f"leaving the /tmp leftovers or staging the pending unlocks failed: {tmp_left.stdout}{tmp_left.stderr}"
    )


@pytest.fixture(scope="module")
def observation(smoke_vm: SmokeVM, prev_pkg: Path) -> Iterator[UpgradeObservation]:
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    h.deploy(vm)
    await_core_up(vm)
    h.set_pfb_keep(vm, True)
    try:
        # An Update that changes a firewall rule removes every pfB_ table no list uses, the two staged below among them.
        # The rules earlier modules left are settled here, so the upgrade's own Update changes none (issue #5176).
        h.set_package_enabled(vm, True)
        h.reload(vm, "update", wait_unbound=False)
        # Given the downgrade to an older build, and what earlier layouts left
        hv.install_build(vm, prev_pkg, "previous", node="A", phase="the downgrade (#4586)")
        h.set_package_enabled(vm, True)  # the older build starts its filter service only then
        started = vm.ssh(SERVICE_FILES[0], "start")
        assert started.returncode == 0, f"starting the filter service failed: {started.stdout}{started.stderr}"
        _plant(vm)
        before = _top(vm)
        vm.ssh(f"/usr/bin/touch {OUTPOST}/ip_cache.sqlite")  # the service makes it at the first event
        service_before = _filter_service(vm)
        copied = _held_by_driver(vm)
        adopted_mark = vm.ssh(f"/bin/test -f {OUTPOST}/.pfb_adopted").returncode == 0
        # When the upgrade runs
        hv.install_build(vm, Path(os.environ["SMOKE_PKG"]), "branch", node="A", phase="the upgrade")
        await_core_up(vm)
        after = _top(vm)
        held_after = _held_by_driver(vm)
        service_after = _filter_service(vm)
        chroot_after = vm.ssh(
            f"cd {CHROOT} && /bin/ls -d {' '.join(CHROOT_LEFTOVERS)} unbound.conf 2>/dev/null; true"
        ).stdout.strip()
        outside_after = vm.ssh(f"/bin/cat {OUTSIDE}/keep.txt").stdout.strip()
        probed = vm.ssh(_PROBE_TMP_SH + "echo ---\n" + _PROBE_STAGED_SH).stdout
        tmp_after, _, staged = probed.partition("---\n")
        retire = h.php_eval(vm, _RETIRE_PHP)
        yield UpgradeObservation(
            before=before,
            copied=copied,
            held_after=held_after,
            adopted_mark=adopted_mark,
            after=after,
            chroot_after=chroot_after,
            outside_after=outside_after,
            service_before=service_before,
            service_after=service_after,
            tmp_after=tmp_after,
            retire=retire.stdout + retire.stderr,
            staged=staged,
        )
    finally:
        h.collect_host_diagnostics(vm)
        adopted = " ".join(f"{TOP}/{n}" for n in ADOPTED)
        planted = f"{TOP}/{TWIN} {TOP}/core/{TWIN} {TOP}/{LINKED} {TOP}/{FOREIGN} {TOP}/{FEED} {adopted}"
        vm.ssh(f"/bin/rm -rf {OUTSIDE} {planted}\n{_CLEAN_TMP_SH}", timeout=60)
        if hv.build_of(vm) != "branch":  # a failure between the two installs leaves the older build
            hv.install_build(vm, Path(os.environ["SMOKE_PKG"]), "branch", node="A", phase="restore the branch build")
        h.set_package_enabled(vm, False)


def test_the_upgrade_removes_every_leftover_the_issue_lists(observation: UpgradeObservation) -> None:
    planted = [n for n in TOP_LEFTOVERS if n in observation.before]
    assert planted == list(TOP_LEFTOVERS), f"not every leftover was planted before the upgrade: {observation.before}"
    left = sorted(n for n in TOP_LEFTOVERS if n in observation.after)
    assert left == [], f"the upgrade left these at the top of {TOP}: {left}\nafter: {observation.after}"


def test_the_upgrade_removes_the_firewall_filter_service(observation: UpgradeObservation) -> None:
    before = observation.service_before.split()
    assert {"registered", "running", SERVICE_FILES[0], SERVICE_FILES[-1]} <= set(before), (
        f"the older build did not run its filter service: {observation.service_before!r}"
    )
    assert observation.service_after == "", f"the upgrade left: {observation.service_after!r}"


def test_the_upgrade_removes_a_moved_driver_file_only_once_the_driver_holds_a_copy(
    observation: UpgradeObservation,
) -> None:
    assert all(n in observation.before for n in ADOPTED), f"not every driver file was planted: {observation.before}"
    assert observation.adopted_mark, f"{OUTPOST}/.pfb_adopted was missing, so the upgrade could copy the planted files"
    # what the driver holds only after the upgrade may have come before or after the cleanup, so it proves neither
    never_held = set(ADOPTED) - observation.copied - observation.held_after
    assert observation.copied and never_held, (
        f"need files both held and never held in {OUTPOST}: {observation.copied}, {observation.held_after}"
    )
    left = {n for n in ADOPTED if n in observation.after}
    assert never_held <= left, f"removed without a copy in {OUTPOST}: {sorted(never_held - left)}"
    assert not left & observation.copied, f"left although {OUTPOST} holds it: {sorted(left & observation.copied)}"


def test_the_upgrade_removes_the_unbound_python_leftovers_and_keeps_unbound_conf(
    observation: UpgradeObservation,
) -> None:
    assert observation.chroot_after == "unbound.conf", (
        f"expected only unbound.conf of those in {CHROOT}, got {observation.chroot_after!r}"
    )


def test_a_stale_folder_core_holds_goes_and_what_its_link_names_stays(observation: UpgradeObservation) -> None:
    assert observation.before.get(TWIN) == "Directory|root", f"the stale folder was not planted: {observation.before}"
    assert TWIN not in observation.after, f"the stale folder {TWIN} is still at the top: {observation.after}"
    assert "core" in observation.after and observation.after["core"].startswith("Directory|"), observation.after
    assert observation.outside_after == "keep", f"a file a link named was removed: {observation.outside_after!r}"


def test_a_link_and_another_accounts_file_at_leftover_names_stay(observation: UpgradeObservation) -> None:
    assert observation.after.get(LINKED) == "Symbolic Link|root", f"expected the link kept: {observation.after}"
    assert observation.after.get(FOREIGN) == "Regular File|nobody", f"expected nobody's file kept: {observation.after}"


def test_the_upgrade_sweeps_the_old_tmp_work_files_without_following_a_link(observation: UpgradeObservation) -> None:
    out = observation.tmp_after
    left = [line for line in out.splitlines() if line.startswith("LEFT=")]
    assert not left, f"old work files are left in /tmp: {left}\n{out}"
    assert "TARGET=198.51.100.20,pfB_Deny_v4" in out, (
        f"the upgrade touched the file a link at an old name named:\n{out}"
    )
    assert "PENDING=" not in out, f"the upgrade kept an unlock read through a link:\n{out}"
    assert "KEEP=keep" in out, f"the upgrade removed a name that is not one of ours:\n{out}"


def test_an_old_unlock_in_roots_own_store_is_blocked_again(observation: UpgradeObservation) -> None:
    assert "LIVE=198.51.100.0/24\n" in observation.retire, f"the unlock was not blocked again: {observation.retire!r}"
    assert "STORE=gone" in observation.retire, f"the old store was left: {observation.retire!r}"


def test_a_reblock_marker_at_the_upgrade_puts_its_table_back_and_goes(observation: UpgradeObservation) -> None:
    assert "REBLOCK_LIVE=198.51.100.50/31\n" in observation.staged, (
        f"the table the marker stood for was not put back: {observation.staged!r}"
    )
    assert "MARKER=gone" in observation.staged, f"the upgrade left the re-block marker: {observation.staged!r}"


def test_an_unlock_pending_at_the_upgrade_is_blocked_again_and_its_store_goes(observation: UpgradeObservation) -> None:
    assert "LIVE=198.51.100.40/31\n" in observation.staged, (
        f"the pending unlock was not blocked again: {observation.staged!r}"
    )
    assert "STORE=gone" in observation.staged, (
        f"the upgrade left the store of the pending unlock: {observation.staged!r}"
    )


def test_the_live_files_at_the_top_stay(observation: UpgradeObservation) -> None:
    snapshots_before = sorted(n for n in observation.before if n.startswith("settings-") and n.endswith(".xml"))
    snapshots_after = sorted(n for n in observation.after if n.startswith("settings-") and n.endswith(".xml"))
    assert snapshots_before, f"no settings snapshot at the top before the upgrade to check: {observation.before}"
    assert snapshots_after == snapshots_before, f"settings snapshots before {snapshots_before}, after {snapshots_after}"
    assert observation.before.get(FEED) == "Regular File|root", f"the local feed was not planted: {observation.before}"
    assert FEED in observation.after, f"the admin's local feed {FEED} went: {observation.after}"
