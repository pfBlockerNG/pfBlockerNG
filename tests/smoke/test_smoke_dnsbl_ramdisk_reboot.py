"""Issue #468 — DNSBL survives a RAM-disk /var reboot (python integration re-staged).

On a RAM-disk /var (``use_mfs_tmpvar``) a reboot wipes ``/var/unbound``, so DNSBL
came up dead after every reboot. Core keeps the DNSBL snapshot outside ``/var``
(#4303), and the boot ``earlyshellcmd`` (``pfblockerng.sh dnsbl_cache restore``)
puts the Resolver hook back (#4672) — pure file ops, no reload.

REPRODUCE-FIRST: assert the domain sinkholes BEFORE the reboot, then require it to
still sinkhole AFTER a RAM-disk reboot, with NO manual update. Verified RED on pre-fix code.

The reboot is a power cut (#5100): a clean shutdown saves ``/var/db/pfblockerng``, and the boot puts it back.

Issue #1255 rides the SAME reboot cycle: TLD-Wildcard blocking reads the package's
public-suffix list (``dnsbl_psl``), so a wildcard-blocked sub-domain must ALSO still
sinkhole post-reboot.

Issue #4449 rides it too: Core keeps the DNS statistics databases in its database
folder, which the wipe takes with it, so the rc start makes the folder again and the
blocked queries of the recovery probe are counted in new databases there.

Issue #5002 rides it last: the wipe takes every feed's downloaded and parsed files, so an Update after the reboot that
cannot fetch a feed (one whose HTTP server is down, one whose local file went with /var) must keep its last good list.

All slow VM I/O (inject -> reload -> reboot -> recovery poll) lives in the MODULE
FIXTURE, never the test body: the smoke workflow caps the test BODY at 30s
(``--timeout=30 timeout_func_only=true``) but fixtures are exempt (same reason the
~2 min deploy + the #334 reboot fixture are). The body is pure assertions.

reboot marker (destructive — reboots the shared session VM). Run::

    python -m pytest tests/smoke/test_smoke_dnsbl_ramdisk_reboot.py \
        -m reboot --override-ini="addopts=" -rA -s
"""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from dataclasses import dataclass

import pytest

from . import helpers as h
from .conftest import FIXTURES_DIR, SmokeVM, _MockFeedServer, _StubDnsServer

pytestmark = pytest.mark.reboot

VAR_WIPE_SENTINEL = "/var/PFB_SMOKE_468_WIPE"
# #4449: what Core serves after the reboot, "<DNSBL counters summed>|<Resolver total>".
STATS_READ = (
    "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');"
    "$d = pfb_core_call('GetDNSBLStats'); $r = pfb_core_call('GetResolverStats');",
    "array_sum(array_column($d['body']['groups'] ?? [], 'counter'))"
    " . '|' . ($r['body']['resolver'][0]['totalqueries'] ?? 0)",
)


def _resolver_count(stats: str) -> int:
    """The Resolver total of a STATS_READ answer, 0 for an answer that is not one."""
    total = stats.rpartition("|")[2]
    return int(total) if total.isdigit() else 0


RECOVERY_DEADLINE = 240  # seconds to wait for DNSBL to self-heal post-reboot
LOST_FEED_IP = "198.51.100.77"  # issue #5002: what the IPv4 feed lists


@dataclass
class LostFeeds:
    """Issue #5002: what an Update served whose feeds' files the reboot took and whose sources are all gone."""

    http_domain: str
    http_blocked_before: bool
    http_blocked_after: bool
    local_blocked_after: bool
    table_before: list[str]
    table_after: list[str]
    http_issue: str
    ip_issue: str


@dataclass
class DnsblRebootObservation:
    """DNSBL state captured around one RAM-disk reboot (built in the fixture)."""

    domain: str
    sinkholes_before: bool
    var_wiped: bool
    stats_after: str
    db_ls: str
    files_before: list[str]
    files_after: list[str]
    recovered: bool
    recovered_after_s: int
    # issue #1255: TLD-Wildcard blocking observed over the SAME reboot cycle.
    wild_sub_domain: str
    wild_sinkholes_before: bool
    wild_recovered: bool
    lost: LostFeeds


def _feed_files(vm: SmokeVM, stems: list[str]) -> list[str]:
    """The files of this module's feeds in the database folder: their sources, downloads and parsed lists.

    ``stems`` are what Core names the files of the feeds themselves (:func:`helpers.feed_stem`).
    """
    names = " -o ".join(f"-name '{name}'" for name in ("smoke*", "issue468.txt", *(f"{stem}.*" for stem in stems)))
    # Core writes and removes files of its own there meanwhile.
    found = vm.ssh(f"/usr/bin/find /var/db/pfblockerng -ignore_readdir_race -type f '(' {names} ')'")
    if found.returncode != 0:
        raise RuntimeError(f"the feed files could not be listed: rc={found.returncode} {found.stderr!r}")
    return sorted(found.stdout.split())


def _sinkholes(vm: SmokeVM, domain: str) -> bool:
    try:
        return h.resolves_to(h.dns_probe(vm, domain, "A"), h.NULL_IP4)
    except Exception:  # noqa: BLE001 -- mid-restart no-answer counts as "not yet"
        return False


@pytest.fixture(scope="module")
def dnsbl_vm(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:  # noqa: ARG001
    """Deploy the branch .pkg with DNSBL infra (system upstream), once."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    h.use_system_dns_upstream(smoke_vm)
    try:
        yield smoke_vm
    finally:
        # Diagnostics FIRST: the revert reboot below wipes the MFS /var this module ran
        # on, so a snapshot taken after it would show a fresh disk-backed /var instead
        # of the module's (possibly failing) end-of-run state.
        h.unblock_egress()
        h.collect_host_diagnostics(smoke_vm)
        # The reboot is REQUIRED (issue #765): set_ramdisk only flips the config flag,
        # so without it the running /var stays MFS and every module that runs after this
        # one on the shared session VM inherits writes that vanish on the next reboot.
        try:
            h.set_ramdisk(smoke_vm, False)
            h.reload(smoke_vm, "update")
        except Exception as exc:  # noqa: BLE001 -- teardown cleanup, never mask the result
            print(f"[smoke] #468 ramdisk-off teardown failed (non-fatal): {exc}")
        # Own try: a flaky reload above must not skip the reboot — with the flag already
        # flipped off, the reboot alone completes the MFS-to-disk transition.
        try:
            h.reboot_vm(smoke_vm)
            h.wait_core_api(smoke_vm)  # the baseline reset that follows calls Core, which answers later than Unbound
        except Exception as exc:  # noqa: BLE001 -- teardown cleanup, never mask the result
            print(f"[smoke] #468 ramdisk-off teardown reboot, or the wait for Core after it, failed (non-fatal): {exc}")


@pytest.fixture(scope="module")
def reboot_observation(dnsbl_vm: SmokeVM) -> DnsblRebootObservation:
    """ALL slow VM I/O for the #468 scenario — runs in the fixture (no 30s body cap).

    Given a DNSBL feed blocking a unique domain (TLD-Wildcard ON, so a second listed
      2-label domain wildcard-blocks a never-listed sub-domain too) with RAM-disk
      /var enabled, and both sinkhole (DNSBL works before the reboot),
    When the guest loses power and boots (MFS wipes /var/unbound; the boot re-stage runs),
    Then capture: /var really wiped (MFS), whether the domain AND the wildcard sub-domain
      self-recover to the sinkhole within RECOVERY_DEADLINE (no manual update), and whether
      Core counted the recovery probes in its database folder (#4449);
    When an Update then runs with the HTTP feeds' server stopped and the local feed's file wiped,
    Then capture: what DNSBL and the IPv4 table serve, and the failures Core reported (#5002).
    """
    vm = dnsbl_vm
    domain = h.unique_domain("pfb468")
    # issue #1255: a 2-label registrable domain -- TLD-Wildcard ON wildcard-blocks it
    # AND every sub-domain; `wild_sub_domain` is never itself listed, so it sinkholing
    # proves the ZONE match survived the reboot, not a coincidental exact hit.
    wild_domain = h.unique_domain("pfb468tld")
    wild_sub_domain = "x." + wild_domain

    # Given: RAM disks ON before the reload; a DNSBL feed blocking `domain` and
    # `wild_domain`, TLD-Wildcard ON, applied.
    h.set_ramdisk(vm, True)
    feed_url = h.write_local_feed(vm, "issue468.txt", f"{domain}\n{wild_domain}\n")
    # issue #5002: one more DNSBL feed and an IPv4 feed, both over HTTP.
    http_domain = h.unique_domain("pfb5002")
    server = _MockFeedServer(FIXTURES_DIR)
    http_url = server.register("issue5002.txt", f"{http_domain}\n")
    ip_url = server.register("issue5002ip.txt", f"{LOST_FEED_IP}\n")
    spec = h.DnsblCase(
        aliasname="smoke468",
        feed_url=feed_url,
        header="smoke468",
        mode=h.DnsblMode.NULL_LOG,
        tld_enabled=True,
        extra_rows=[("smoke5002", http_url)],
    )
    ip_spec = h.IpCase(aliasname="smoke5002ip", feed_url=ip_url, header="smoke5002ip")
    server.start()
    try:
        h.set_feed_internal_allowlist(vm, "192.168.89.0/24")  # the mock server's side of the WAN
        h.inject(vm, spec)
        h.inject_ip_lists(vm, [ip_spec])
        h.reload(vm, "update")
        h.wait_unbound_ready(vm)
        http_blocked_before = _sinkholes(vm, http_domain)
        table_before = h.pfctl_table_members(vm, ip_spec.alias)
    finally:
        server.stop()  # down from here on: the reboot and the Update after it

    sinkholes_before = _sinkholes(vm, domain)
    wild_sinkholes_before = _sinkholes(vm, wild_sub_domain)

    # MFS proof sentinel, then reboot.
    stems = [h.feed_stem(vm, "dnsbl", name) for name in ("smoke468", "smoke5002")]
    stems.append(h.feed_stem(vm, "v4", ip_spec.header))
    files_before = _feed_files(vm, stems)
    vm.ssh("/usr/bin/touch", VAR_WIPE_SENTINEL)
    h.reboot_vm(vm, power_cut=True)
    h.wait_unbound_ready(vm)

    var_wiped = vm.ssh("test", "-e", VAR_WIPE_SENTINEL).returncode != 0

    # Poll for self-recovery (both sinkholes) with NO manual update.
    recovered = False
    wild_recovered = False
    recovery_started = time.monotonic()

    def recovery_observed() -> bool:
        nonlocal recovered, wild_recovered
        recovered = recovered or _sinkholes(vm, domain)
        wild_recovered = wild_recovered or _sinkholes(vm, wild_sub_domain)
        return recovered and wild_recovered

    try:
        h.wait_until(recovery_observed, timeout=RECOVERY_DEADLINE, interval=10.0)
    except RuntimeError as exc:
        raise RuntimeError(
            "salvage cap expired / stuck or environment: RAM-disk reboot recovery expected "
            f"recovered=True and wild_recovered=True; observed recovered={recovered} "
            f"wild_recovered={wild_recovered}"
        ) from exc
    waited = int(time.monotonic() - recovery_started)
    # The probes above are counted in the Resolver database, which the decider writes a little later. The DNSBL
    # groups count again only once a DNSBL pass saves them (their epochs) into the empty database: they may read 0.
    stats_after = ""

    def stats_counted() -> bool:
        nonlocal stats_after
        try:
            stats_after = h._php_read_scalar(vm, *STATS_READ)
        except RuntimeError as exc:
            stats_after = f"unread ({exc})"
            return False
        return _resolver_count(stats_after) > 0

    try:
        h.wait_until(stats_counted, timeout=60.0, interval=5.0)
    except RuntimeError:
        pass  # the test of the statistics reports what Core served
    db_ls = vm.ssh("/bin/ls", "-la", "/var/db/pfblockerng/core").stdout

    files_after = _feed_files(vm, stems)

    # issue #5002: every feed's source is gone, so this Update can fetch none. The wait ends once pfB-DNS serves what
    # the Update left.
    h.reload(vm, "update", data_path=True)
    lost = LostFeeds(
        http_domain=http_domain,
        http_blocked_before=http_blocked_before,
        http_blocked_after=_sinkholes(vm, http_domain),
        local_blocked_after=_sinkholes(vm, domain),
        table_before=table_before,
        table_after=h.pfctl_table_members(vm, ip_spec.alias),
        http_issue=h.core_issue(vm, f"feed/dnsbl:{h.feed_stem(vm, 'dnsbl', 'smoke5002')}", facility="dnsbl"),
        ip_issue=h.core_issue(vm, "ip-set/smoke5002ip/ipv4"),
    )

    return DnsblRebootObservation(
        domain=domain,
        sinkholes_before=sinkholes_before,
        var_wiped=var_wiped,
        stats_after=stats_after,
        db_ls=db_ls,
        files_before=files_before,
        files_after=files_after,
        recovered=recovered,
        recovered_after_s=waited,
        wild_sub_domain=wild_sub_domain,
        wild_sinkholes_before=wild_sinkholes_before,
        wild_recovered=wild_recovered,
        lost=lost,
    )


def test_dnsbl_survives_ramdisk_var_reboot(reboot_observation: DnsblRebootObservation) -> None:
    """A DNSBL-blocked domain must still sinkhole after a RAM-disk /var reboot (#468)."""
    obs = reboot_observation

    # Precondition: DNSBL worked BEFORE the reboot (else the after-state proves nothing).
    assert obs.sinkholes_before, f"precondition: {obs.domain} must sinkhole to {h.NULL_IP4} before the reboot"
    # The leg is genuinely a RAM-disk /var (MFS wiped the sentinel).
    assert obs.var_wiped, (
        f"{VAR_WIPE_SENTINEL} survived the reboot — use_mfs_tmpvar did not engage; not a RAM-disk /var"
    )
    # #468 end-state: still sinkholing — matcher rebuilt with no manual update.
    assert obs.recovered, (
        f"#468: {obs.domain} did not sinkhole again within {RECOVERY_DEADLINE}s of a RAM-disk reboot; "
        "DNSBL stays down until a manual update"
    )


def test_dns_statistics_come_back_in_cores_folder_after_a_ramdisk_var_reboot(
    reboot_observation: DnsblRebootObservation,
) -> None:
    """#4449: the wipe takes Core's database folder; Core counts into new databases there."""
    obs = reboot_observation
    assert obs.var_wiped, f"{VAR_WIPE_SENTINEL} survived the reboot; not a RAM-disk /var"
    assert _resolver_count(obs.stats_after) > 0, (
        f"#4449: Core serves DNSBL|Resolver counts {obs.stats_after} after the reboot, want a Resolver count above 0.\n"
        f"/var/db/pfblockerng/core:\n{obs.db_ls}"
    )


def test_dnsbl_tld_wildcard_survives_ramdisk_var_reboot(reboot_observation: DnsblRebootObservation) -> None:
    """issue #1255: TLD-Wildcard blocking (oracle + ini) survives a RAM-disk /var reboot.

    Given TLD-Wildcard ON wildcard-blocks a never-listed sub-domain of a listed
    2-label domain BEFORE the reboot,
    When the RAM-disk /var reboot wipes /var/unbound,
    Then the sub-domain STILL sinkholes with NO manual update.
    """
    obs = reboot_observation

    # Precondition: the wildcard ZONE covered the sub-domain BEFORE the reboot.
    assert obs.wild_sinkholes_before, (
        f"precondition: {obs.wild_sub_domain} must sinkhole (TLD-Wildcard ON) before the reboot"
    )
    # End-state: still sinkholing — the wildcard ZONE survived the reboot, no manual update.
    assert obs.wild_recovered, (
        f"issue #1255: {obs.wild_sub_domain} did not sinkhole again within {RECOVERY_DEADLINE}s of a "
        "RAM-disk reboot; TLD-Wildcard blocking stays down until a manual update"
    )


def test_an_update_after_a_ramdisk_reboot_keeps_the_feeds_it_cannot_fetch(
    reboot_observation: DnsblRebootObservation,
) -> None:
    """issue #5002: a feed whose files the reboot took and that cannot be fetched again keeps its last good list.

    Given DNSBL feeds (one over HTTP, one local) and an IPv4 feed, all served before the reboot,
    When an Update runs after it with every source gone,
    Then the names stay blocked, the table keeps its address, and the HTTP feeds are reported as failed.
    """
    obs, lost = reboot_observation, reboot_observation.lost
    assert obs.var_wiped, f"{VAR_WIPE_SENTINEL} survived the reboot; not a RAM-disk /var"
    assert lost.http_blocked_before, f"precondition: {lost.http_domain} must sinkhole before the reboot"
    assert lost.table_before == [LOST_FEED_IP], f"precondition: the IPv4 table holds {lost.table_before}"

    assert any(name.endswith(".orig") for name in obs.files_before), (
        f"precondition: the feeds must have their downloads before the reboot: {obs.files_before}"
    )
    assert not obs.files_after, f"precondition: the reboot must take the feeds' files, still there: {obs.files_after}"
    assert lost.http_issue and lost.ip_issue, (
        f"the failed downloads must be reported: DNSBL issue {lost.http_issue!r}, IPv4 issue {lost.ip_issue!r}"
    )
    served = {
        "the HTTP DNSBL feed's name is blocked": lost.http_blocked_after,
        "the local DNSBL feed's name is blocked": lost.local_blocked_after,
        "the IPv4 table": lost.table_after,
    }
    assert served == {
        "the HTTP DNSBL feed's name is blocked": True,
        "the local DNSBL feed's name is blocked": True,
        "the IPv4 table": [LOST_FEED_IP],
    }, f"#5002: the Update dropped feeds it could not fetch: {served}"
