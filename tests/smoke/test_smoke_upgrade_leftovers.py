"""Issue #4619: an upgrade removes what earlier layouts left in /var/db/pfblockerng and /var/unbound, keeping the live.

The box goes the owner's way (#4586): the branch build, a downgrade to an older build (``prev_pkg``, which kept its data
at the top of /var/db/pfblockerng), then the upgrade back to the branch build. Before the upgrade the case plants the
leftovers the issue lists from the owner's firewall, a stale folder whose name Core's ``core/`` already holds (with a
link inside it to a file outside), a link at a leftover name, a leftover name owned by another account, and an admin's
local feed at the top. Blocking itself is every other module's business: each one runs on a box whose install ran the
same cleanup.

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
    adopted_mark: bool  # whether the driver's folder held the adoption mark, so the upgrade copies nothing more
    after: dict[str, str]  # and after it
    chroot_after: str  # which of the module's leftovers, and unbound.conf, are in /var/unbound after it
    outside_after: str  # what the links named, after it
    service_before: str  # the filter service before the upgrade: its registration, its process and SERVICE_FILES
    service_after: str  # and after it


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


@pytest.fixture(scope="module")
def observation(smoke_vm: SmokeVM, prev_pkg: Path) -> Iterator[UpgradeObservation]:
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    h.deploy(vm)
    await_core_up(vm)
    h.set_pfb_keep(vm, True)
    try:
        # Given the downgrade to an older build, and what earlier layouts left
        hv.install_build(vm, prev_pkg, "previous", node="A", phase="the downgrade (#4586)")
        h.set_package_enabled(vm, True)  # the older build starts its filter service only then
        started = vm.ssh(SERVICE_FILES[0], "start")
        assert started.returncode == 0, f"starting the filter service failed: {started.stdout}{started.stderr}"
        _plant(vm)
        before = _top(vm)
        vm.ssh(f"/usr/bin/touch {OUTPOST}/ip_cache.sqlite")  # the service makes it at the first event
        service_before = _filter_service(vm)
        names = " ".join(ADOPTED)
        held = vm.ssh(f'cd {OUTPOST} && for n in {names}; do [ -f "$n" ] && [ ! -L "$n" ] && echo "$n"; done; true')
        copied = set(held.stdout.split())
        adopted_mark = vm.ssh(f"/bin/test -f {OUTPOST}/.pfb_adopted").returncode == 0
        # When the upgrade runs
        hv.install_build(vm, Path(os.environ["SMOKE_PKG"]), "branch", node="A", phase="the upgrade")
        await_core_up(vm)
        after = _top(vm)
        service_after = _filter_service(vm)
        chroot_after = vm.ssh(
            f"cd {CHROOT} && /bin/ls -d {' '.join(CHROOT_LEFTOVERS)} unbound.conf 2>/dev/null; true"
        ).stdout.strip()
        outside_after = vm.ssh(f"/bin/cat {OUTSIDE}/keep.txt").stdout.strip()
        yield UpgradeObservation(
            before=before,
            copied=copied,
            adopted_mark=adopted_mark,
            after=after,
            chroot_after=chroot_after,
            outside_after=outside_after,
            service_before=service_before,
            service_after=service_after,
        )
    finally:
        h.collect_host_diagnostics(vm)
        adopted = " ".join(f"{TOP}/{n}" for n in ADOPTED)
        planted = f"{TOP}/{TWIN} {TOP}/core/{TWIN} {TOP}/{LINKED} {TOP}/{FOREIGN} {TOP}/{FEED} {adopted}"
        vm.ssh(f"/bin/rm -rf {OUTSIDE} {planted}", timeout=60)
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
    uncopied = set(ADOPTED) - observation.copied
    assert observation.copied and uncopied, f"need files both held and not held in {OUTPOST}: {observation.copied}"
    left = sorted(n for n in ADOPTED if n in observation.after)
    assert left == sorted(uncopied), (
        f"the driver held copies of {sorted(observation.copied)}; at the top after the upgrade: {left}"
    )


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


def test_the_live_files_at_the_top_stay(observation: UpgradeObservation) -> None:
    snapshots_before = sorted(n for n in observation.before if n.startswith("settings-") and n.endswith(".xml"))
    snapshots_after = sorted(n for n in observation.after if n.startswith("settings-") and n.endswith(".xml"))
    assert snapshots_before, f"no settings snapshot at the top before the upgrade to check: {observation.before}"
    assert snapshots_after == snapshots_before, f"settings snapshots before {snapshots_before}, after {snapshots_after}"
    assert observation.before.get(FEED) == "Regular File|root", f"the local feed was not planted: {observation.before}"
    assert FEED in observation.after, f"the admin's local feed {FEED} went: {observation.after}"
