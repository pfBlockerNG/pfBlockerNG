"""Issue #4229: Core and its Update worker run as their own account, ``_pfblockerng`` (uid and gid 1500), never as root.

The rc start makes the account when it is missing and refuses an id or a name another account holds. Before each Core
start the Outpost hands Core's folders to the account: ``/usr/local/etc/pfb_core`` (state),
``/var/db/pfblockerng/core``, ``/var/log/pfblockerng/core`` and ``/usr/local/share/pfb_core``.
``/var/db/pfblockerng`` itself stays root's, with the settings snapshots the released packages restore. The first start
after the upgrade from 4.0 (Core's state folder still root's) moves 4.0's data into Core's folders as root first, then
hands every tree over.

All slow VM I/O runs once, in the module fixture (the smoke workflow caps a test body at 30 s, not fixtures); the bodies
only assert on what it observed. Order: the deployed package, an Update, a ``pfblockerng.sh`` run, then the box put back
as 4.0 left it (Core's data at the top, every tree root's, the feed's source gone) and started, then an account another
user's uid squats, then the account removed and the service started again.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer
from .test_smoke_core_api import await_core_up

ACCOUNT = "_pfblockerng"
RC = "/usr/local/etc/rc.d/pfb_core.sh"
TOP = "/var/db/pfblockerng"
CORE_FOLDERS = ("/usr/local/etc/pfb_core", f"{TOP}/core", "/var/log/pfblockerng/core", "/usr/local/share/pfb_core")
TREES = " ".join(CORE_FOLDERS)
OTHER_TREES = " ".join(f for f in CORE_FOLDERS if f != f"{TOP}/core")  # 4.0 had no subfolder: its data sat at the top
MARKER = "/tmp/pfb_smoke_4229.marker"
SNAPSHOT = f"{TOP}/settings-4.0.xml"

pytestmark = pytest.mark.smoke


@dataclass
class CoreUserObservation:
    domain: str
    fresh_creds: str  # procstat -s of the running Core: its uids, gids and groups
    fresh_folders: str  # "<owner> <mode> <path>" of Core's folders and root's two above them
    update_result: str
    update_written: int  # files the Update made in Core's folders
    update_strays: str  # of those, the ones not the account's: a worker that wrote as root
    sh_status: int
    sh_strays: str  # what the pfblockerng.sh run made in Core's folders
    upgraded_creds: str
    upgraded_strays: str  # anything in Core's trees not the account's after the 4.0 hand-over
    upgraded_lists: str  # the DNSBL folder 4.0 kept at the top, now in Core's
    snapshot: str  # "<owner> <mode>" of the 4.0 settings snapshot, which stays at the top
    sinkholes_after_upgrade: bool
    resource_after_upgrade: str  # GetResources on the DNSBL manifest: "<status> <kind>"
    upgrade_update_result: str  # the first Update after the upgrade, the feed's source gone
    squatted_status: int
    squatted_core: str  # a pfb-core still running after the refused start
    squatted_log: str
    recreated_account: str
    recreated_creds: str


def _creds(vm: SmokeVM) -> str:
    return vm.ssh("/usr/bin/procstat -h -s $(/bin/cat /var/run/pfb_core.pid)").stdout.strip()


def _strays(vm: SmokeVM, newer: bool) -> str:
    since = f"-newer {MARKER}" if newer else ""
    return vm.ssh(f"/usr/bin/find {TREES} {since} ! -user {ACCOUNT} 2>&1").stdout.strip()


def _sinkholes(vm: SmokeVM, domain: str) -> bool:
    try:
        return h.resolves_to(h.dns_probe(vm, domain, "A"), h.NULL_IP4)
    except Exception:  # noqa: BLE001 -- a pfB-DNS still starting answers nothing yet
        return False


def _update(vm: SmokeVM) -> str:
    before = h.core_update_view(vm)["update"]
    reply = h.core_call(vm, "StartUpdate", {"trigger": "apply"})
    if reply["status"] != 200:
        return f"not started: {reply}"
    update = h.await_core_update_end(vm, before=before)["update"] or {}
    return str(update.get("result"))


def _restart(vm: SmokeVM) -> None:
    vm.ssh(f"{RC} start", timeout=60)
    await_core_up(vm)


@pytest.fixture(scope="module")
def core_user_vm(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:  # noqa: ARG001
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    h.use_system_dns_upstream(smoke_vm)
    await_core_up(smoke_vm)
    try:
        yield smoke_vm
    finally:
        h.collect_host_diagnostics(smoke_vm)
        smoke_vm.ssh(f"/usr/sbin/pw userdel squatter4229 2>/dev/null; {RC} start; /bin/rm -f {MARKER}", timeout=60)


@pytest.fixture(scope="module")
def observation(core_user_vm: SmokeVM) -> CoreUserObservation:
    vm = core_user_vm
    domain = h.unique_domain("pfb4229")
    source = h.write_local_feed(vm, "issue4229.txt", f"{domain}\n")
    h.inject(vm, h.DnsblCase(aliasname="smoke4229", feed_url=source, header="smoke4229", mode=h.DnsblMode.NULL_LOG))
    h.reload(vm, "update")

    fresh_creds = _creds(vm)
    fresh_folders = vm.ssh(f"/usr/bin/stat -f '%Su %Lp %N' {TREES} {TOP} /var/log/pfblockerng").stdout.strip()

    # Given the deployed package, when an Update runs, what it makes in Core's folders is the account's
    vm.ssh(f"/usr/bin/touch {MARKER}; /bin/sleep 1")
    update_result = _update(vm)
    written = vm.ssh(f"/usr/bin/find {TREES} -newer {MARKER} -type f | /usr/bin/wc -l").stdout.strip()
    update_strays = _strays(vm, newer=True)

    # And an ordinary pfblockerng.sh run, as root, makes nothing there
    vm.ssh(f"/usr/bin/touch {MARKER}; /bin/sleep 1")
    sh_status = vm.ssh("/bin/sh /usr/local/pkg/pfblockerng/pfblockerng.sh aliastables", timeout=120).returncode
    sh_strays = _strays(vm, newer=True)

    # Given the box as 4.0 left it: Core stopped, its data at the top of root's folder (over any folder of that name an
    # earlier case left there), every tree root's, the feed's source gone (downloads unavailable)
    reshape = (
        f'{RC} stop && cd {TOP}/core && for e in * .[!.]*; do {{ [ -e "$e" ] || [ -L "$e" ]; }} || continue; '
        f'/bin/rm -rf {TOP}/"$e" && /usr/sbin/chown -R -h root:wheel "$e" && /bin/mv "$e" {TOP}/ || exit 1; done; '
        f"cd / && /bin/rmdir {TOP}/core && /usr/sbin/chown -R -h root:wheel {OTHER_TREES} && "
        f"echo '<pfblockerng/>' > {SNAPSHOT} && /bin/chmod 600 {SNAPSHOT} && /bin/rm -f {source}"
    )
    shaped = vm.ssh(reshape, timeout=60)
    assert shaped.returncode == 0, f"the box could not be put back as 4.0 left it: {shaped.stdout}{shaped.stderr}"
    # When the service starts
    _restart(vm)
    upgraded_creds = _creds(vm)
    try:
        sinkholes = h.wait_until(lambda: _sinkholes(vm, domain), timeout=120.0, interval=5.0, what="pfB-DNS blocks")
    except RuntimeError:
        sinkholes = False  # the test reports it
    # the cursor is {} (none), which core_call's json_decode(..., TRUE) would send as []
    resource = h._php_read_scalar(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');"
        "$r = pfb_core_call('GetResources', ['resources' => ['dnsbl/manifest' => new stdClass()]]);",
        "$r['status'] . ' ' . ($r['body']['resources']['dnsbl/manifest']['kind'] ?? '-')",
    )
    upgrade_update_result = _update(vm)
    upgraded_strays = _strays(vm, newer=False)
    upgraded_lists = vm.ssh(f"/bin/ls {TOP}/core/dnsbl {TOP}/dnsbl 2>&1").stdout.strip()
    snapshot = vm.ssh(f"/usr/bin/stat -f '%Su %Lp' {SNAPSHOT}").stdout.strip()

    # Given uid 1500 held by another user (in nogroup: only its uid is taken), when the service starts, Core is not
    # started as anyone
    squat = vm.ssh(
        f"{RC} stop; /usr/sbin/pw userdel {ACCOUNT} 2>/dev/null; "
        "/usr/sbin/pw useradd squatter4229 -u 1500 -g 65533 -d /nonexistent -s /usr/sbin/nologin -h -",
        timeout=60,
    )
    assert squat.returncode == 0, f"the squatter could not be made: {squat.stdout}{squat.stderr}"
    squatted_status = vm.ssh(f"{RC} start", timeout=60).returncode
    squatted_core = vm.ssh("/bin/pgrep -lf 'pfb-core --link-fd'").stdout.strip()
    squatted_log = vm.ssh("/usr/bin/grep -h 'pfb_core' /var/log/system.log | /usr/bin/tail -n 5").stdout

    # Given the account gone (as a base upgrade may leave it), when the service starts, the account is made again
    vm.ssh("/usr/sbin/pw userdel squatter4229", timeout=30)
    _restart(vm)
    recreated_account = vm.ssh(f"/usr/sbin/pw usershow -n {ACCOUNT}").stdout.strip()
    recreated_creds = _creds(vm)

    return CoreUserObservation(
        domain=domain,
        fresh_creds=fresh_creds,
        fresh_folders=fresh_folders,
        update_result=update_result,
        update_written=int(written) if written.isdigit() else -1,
        update_strays=update_strays,
        sh_status=sh_status,
        sh_strays=sh_strays,
        upgraded_creds=upgraded_creds,
        upgraded_strays=upgraded_strays,
        upgraded_lists=upgraded_lists,
        snapshot=snapshot,
        sinkholes_after_upgrade=sinkholes,
        resource_after_upgrade=resource,
        upgrade_update_result=upgrade_update_result,
        squatted_status=squatted_status,
        squatted_core=squatted_core,
        squatted_log=squatted_log,
        recreated_account=recreated_account,
        recreated_creds=recreated_creds,
    )


def _runs_as_the_account(creds: str) -> bool:
    """procstat -s: PID COMM EUID RUID SVUID EGID RGID SVGID UMASK FLAGS GROUPS, the ids numeric."""
    fields = creds.split()
    return len(fields) >= 11 and fields[2:8] == ["1500"] * 6 and fields[-1] == "1500"


def test_core_runs_as_its_account_with_its_group_alone(observation: CoreUserObservation) -> None:
    assert _runs_as_the_account(observation.fresh_creds), f"Core's credentials: {observation.fresh_creds!r}"


def test_cores_folders_are_its_accounts_and_the_folders_above_them_roots(observation: CoreUserObservation) -> None:
    rows = (row.split(" ", 2) for row in observation.fresh_folders.splitlines())
    got = {path: f"{who} {mode}" for who, mode, path in rows}
    want = {
        "/usr/local/etc/pfb_core": f"{ACCOUNT} 700",
        f"{TOP}/core": f"{ACCOUNT} 755",
        "/var/log/pfblockerng/core": f"{ACCOUNT} 755",
        "/usr/local/share/pfb_core": f"{ACCOUNT} 755",
        TOP: "root 755",
        "/var/log/pfblockerng": "root 755",
    }
    assert got == want, f"owners and modes: {observation.fresh_folders!r}"


def test_the_update_worker_writes_as_the_account(observation: CoreUserObservation) -> None:
    assert observation.update_result == "success", f"the Update: {observation.update_result}"
    assert observation.update_written > 0, "the Update wrote nothing in Core's folders: nothing shows whom it ran as"
    strays = observation.update_strays
    assert strays == "", f"files the Update made that are not {ACCOUNT}'s:\n{strays}"


def test_an_ordinary_pfblockerng_sh_run_writes_nothing_in_cores_folders(observation: CoreUserObservation) -> None:
    assert observation.sh_status == 0
    assert observation.sh_strays == "", f"pfblockerng.sh made, as root:\n{observation.sh_strays}"


def test_the_upgrade_from_40_hands_cores_data_over_and_keeps_serving_it(observation: CoreUserObservation) -> None:
    obs = observation
    assert _runs_as_the_account(obs.upgraded_creds), f"Core's credentials after the upgrade: {obs.upgraded_creds!r}"
    assert obs.upgraded_strays == "", f"not {ACCOUNT}'s after the hand-over:\n{obs.upgraded_strays}"
    assert "smoke4229" in obs.upgraded_lists and "No such file" in obs.upgraded_lists, (
        f"4.0's DNSBL folder did not move into Core's: {obs.upgraded_lists!r}"
    )
    assert obs.snapshot == "root 600", f"the 4.0 settings snapshot: {obs.snapshot!r}"
    assert obs.sinkholes_after_upgrade, f"{obs.domain} is not blocked after the upgrade, with its download gone"
    assert obs.resource_after_upgrade == "200 full", f"GetResources dnsbl/manifest: {obs.resource_after_upgrade}"
    assert obs.upgrade_update_result == "success", f"the first Update after the upgrade: {obs.upgrade_update_result}"


def test_an_id_another_account_holds_starts_no_core(observation: CoreUserObservation) -> None:
    obs = observation
    assert obs.squatted_status != 0
    assert obs.squatted_core == "", f"a Core runs: {obs.squatted_core!r}"
    assert f"Core's account {ACCOUNT} (uid and gid 1500)" in obs.squatted_log and "squatter4229" in obs.squatted_log, (
        obs.squatted_log
    )


def test_a_missing_account_is_made_again_at_start(observation: CoreUserObservation) -> None:
    fields = observation.recreated_account.split(":")
    assert fields[:4] == [ACCOUNT, "*", "1500", "1500"] and fields[-2:] == ["/nonexistent", "/usr/sbin/nologin"], (
        observation.recreated_account
    )
    assert _runs_as_the_account(observation.recreated_creds), observation.recreated_creds
