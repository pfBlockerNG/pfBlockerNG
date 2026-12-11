"""Issue #4619: an upgrade removes what earlier layouts left in /var/db/pfblockerng and /var/unbound, keeping the live.

The box goes the owner's way (#4586): the branch build, a downgrade to an older build (``prev_pkg``, which kept its data
at the top of /var/db/pfblockerng), then the upgrade back to the branch build. Before the upgrade the case plants the
leftovers the issue lists from the owner's firewall, a stale folder whose name Core's ``core/`` already holds (with a
link inside it to a file outside), a link at a leftover name, and a leftover name owned by another account. The DNSBL
feed's source sits at the top too, as an admin's local feed does.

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
from .conftest import SmokeVM, _StubDnsServer
from .test_smoke_core_api import await_core_up

TOP = "/var/db/pfblockerng"
CHROOT = "/var/unbound"
OUTSIDE = "/root/pfb4619_outside"
TWIN = "pfb4619_twin"  # a folder at the top whose name core/ holds
FOREIGN = "pfb_ss_refresh.lock"  # a leftover name, but nobody's file
LINKED = "ALL_6.txt"  # a leftover name that is a link to a file outside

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
# .pfb_cron_disable is the one the driver's folder never holds on the smoke box (cron stays on), so it must stay.
OUTPOST = "/var/db/pfb_outpost"
ADOPTED = ("pfb_due_ledger.json", "pfb_sync_copied.json", "pfb_sync_status.json", "software_update.json")
UNCOPIED = ".pfb_cron_disable"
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
    feed: str  # the DNSBL feed's source, at the top
    before: dict[str, str]  # the top of /var/db/pfblockerng before the upgrade: name -> "<type>|<owner>"
    copied: set[str]  # which of ADOPTED and UNCOPIED the driver's folder held as a file before the upgrade
    after: dict[str, str]  # and after it
    chroot_after: str  # which of the module's leftovers, and unbound.conf, are in /var/unbound after it
    outside_after: str  # what the links named, after it
    sinkholes_before: bool
    sinkholes_after: bool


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


def _sinkholes(vm: SmokeVM, domain: str) -> bool:
    try:
        return h.wait_until(
            lambda: h.resolves_to(h.dns_probe(vm, domain, "A"), h.NULL_IP4),
            timeout=120.0,
            interval=5.0,
            what="pfB-DNS blocks",
        )
    except RuntimeError:
        return False  # the test reports it


def _plant(vm: SmokeVM) -> None:
    top = " ".join((*TOP_LEFTOVERS, *ADOPTED, UNCOPIED))
    chroot = " ".join(CHROOT_LEFTOVERS)
    script = (
        "set -e; "
        f"/bin/mkdir -p {OUTSIDE} && echo keep > {OUTSIDE}/keep.txt; "
        f"for n in {top}; do echo 'left by an earlier layout' > {TOP}/$n; done; "
        f"for n in {chroot}; do echo 'left by the Unbound Python module' > {CHROOT}/$n; done; "
        f"/bin/mkdir -p {TOP}/core/{TWIN} {TOP}/{TWIN}; echo stale > {TOP}/{TWIN}/old.txt; "
        f"/bin/ln -sf {OUTSIDE}/keep.txt {TOP}/{TWIN}/link_out; "
        f"/bin/rm -f {TOP}/{LINKED}; /bin/ln -s {OUTSIDE}/keep.txt {TOP}/{LINKED}; "
        f"echo 'not root' > {TOP}/{FOREIGN}; /usr/sbin/chown nobody {TOP}/{FOREIGN}"
    )
    planted = vm.ssh(script)
    assert planted.returncode == 0, f"planting the leftovers failed: {planted.stdout}{planted.stderr}"


@pytest.fixture(scope="module")
def observation(smoke_vm: SmokeVM, stub_dns: _StubDnsServer, prev_pkg: Path) -> Iterator[UpgradeObservation]:  # noqa: ARG001
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    h.deploy(vm)
    h.use_system_dns_upstream(vm)
    await_core_up(vm)
    h.set_pfb_keep(vm, True)
    try:
        domain = h.unique_domain("pfb4619")
        feed = h.write_local_feed(vm, "issue4619.txt", f"{domain}\n")
        h.inject(vm, h.DnsblCase(aliasname="smoke4619", feed_url=feed, header="smoke4619", mode=h.DnsblMode.NULL_LOG))
        h.reload(vm, "update")
        sinkholes_before = _sinkholes(vm, domain)

        # Given the downgrade to an older build, and what earlier layouts left
        hv.install_build(vm, prev_pkg, "previous", node="A", phase="the downgrade (#4586)")
        _plant(vm)
        before = _top(vm)
        names = " ".join((*ADOPTED, UNCOPIED))
        held = vm.ssh(f'cd {OUTPOST} && for n in {names}; do [ -f "$n" ] && [ ! -L "$n" ] && echo "$n"; done; true')
        copied = set(held.stdout.split())
        # When the upgrade runs
        hv.install_build(vm, Path(os.environ["SMOKE_PKG"]), "branch", node="A", phase="the upgrade")
        await_core_up(vm)
        after = _top(vm)
        chroot_after = vm.ssh(
            f"cd {CHROOT} && /bin/ls -d {' '.join(CHROOT_LEFTOVERS)} unbound.conf 2>/dev/null; true"
        ).stdout.strip()
        outside_after = vm.ssh(f"/bin/cat {OUTSIDE}/keep.txt").stdout.strip()
        yield UpgradeObservation(
            feed=os.path.basename(feed),
            before=before,
            copied=copied,
            after=after,
            chroot_after=chroot_after,
            outside_after=outside_after,
            sinkholes_before=sinkholes_before,
            sinkholes_after=_sinkholes(vm, domain),
        )
    finally:
        h.collect_host_diagnostics(vm)
        planted = f"{TOP}/{TWIN} {TOP}/core/{TWIN} {TOP}/{LINKED} {TOP}/{FOREIGN} {TOP}/{UNCOPIED}"
        vm.ssh(f"/bin/rm -rf {OUTSIDE} {planted}", timeout=60)
        if hv.build_of(vm) != "branch":  # a failure between the two installs leaves the older build
            hv.install_build(vm, Path(os.environ["SMOKE_PKG"]), "branch", node="A", phase="restore the branch build")


def test_the_upgrade_removes_every_leftover_the_issue_lists(observation: UpgradeObservation) -> None:
    planted = [n for n in TOP_LEFTOVERS if n in observation.before]
    assert planted == list(TOP_LEFTOVERS), f"not every leftover was planted before the upgrade: {observation.before}"
    left = sorted(n for n in TOP_LEFTOVERS if n in observation.after)
    assert left == [], f"the upgrade left these at the top of {TOP}: {left}\nafter: {observation.after}"


def test_the_upgrade_removes_a_moved_driver_file_only_once_the_driver_holds_a_copy(
    observation: UpgradeObservation,
) -> None:
    names = (*ADOPTED, UNCOPIED)
    assert all(n in observation.before for n in names), f"not every driver file was planted: {observation.before}"
    assert UNCOPIED not in observation.copied, f"the driver's folder holds {UNCOPIED}: {observation.copied}"
    assert observation.copied, f"the driver's folder held none of {ADOPTED} to check the removal against"
    left = sorted(n for n in names if n in observation.after)
    assert left == sorted(set(names) - observation.copied), (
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
    assert observation.feed in observation.after, f"the admin's local feed {observation.feed} went: {observation.after}"


def test_pfblockerng_blocks_before_and_after_the_upgrade(observation: UpgradeObservation) -> None:
    assert observation.sinkholes_before, "the DNSBL feed did not block before the downgrade"
    assert observation.sinkholes_after, "the DNSBL feed did not block after the upgrade"
