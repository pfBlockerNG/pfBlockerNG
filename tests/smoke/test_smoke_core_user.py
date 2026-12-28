"""Issue #4229: Core and its Update worker run as their own account, ``_pfblockerng``, never as root.

The rc start makes the account when it is missing, with uid and gid 753 when both are free and else with ids pw
picks, and refuses an account of that name that is not pfBlockerNG's shape. Before each Core
start the Outpost hands Core's folders to the account: ``/usr/local/etc/pfb_core`` (state),
``/var/db/pfblockerng/core``, ``/var/log/pfblockerng/core`` and ``/usr/local/share/pfb_core``.
``/var/db/pfblockerng`` itself stays root's, with the settings snapshots the released packages restore. The first start
after the upgrade from 4.0 (Core's state folder still root's) moves 4.0's data into Core's folders as root first, then
hands every tree over; so does a start whose account was lost and made again with other ids (Core's folders a uid no
account has).

All slow VM I/O runs once, in the module fixture (the smoke workflow caps a test body at 30 s, not fixtures); the bodies
only assert on what it observed. Order: the deployed package, an Update, then the box put back
as 4.0 left it (Core's data at the top, every tree root's, the feed's source gone) and started, then the account lost
with gid 753 taken, then an account of that name not pfBlockerNG's, then the account removed with 753 free again.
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
ID = "753"
SQUAT = "squat4229"  # a group that takes gid 753
DROP = f"{{ /usr/sbin/pw userdel {ACCOUNT}; /usr/sbin/pw groupdel {ACCOUNT}; }} 2>/dev/null"  # Core's account, if any
MARKER = "/tmp/pfb_smoke_4229.marker"
SNAPSHOT = f"{TOP}/settings-4.0.xml"
# issue #4725: a row of 4.0's block log, which 4.0 kept in root's log folder
EARLIER_LOG = f"{h.PFB_LOGDIR}/ip_block.log"
EARLIER_EVENT = (
    "2026-01-15 09:00:00,100,em0,WAN,block,4,6,TCP-S,192.0.2.77,198.51.100.7,4242,443,in,US,"
    "pfB_smoke4725_v4,192.0.2.0/24,smoke4725_v4,Unknown,Unknown,Unknown,,,+"
)

pytestmark = pytest.mark.smoke


@dataclass
class CoreUserObservation:
    domain: str
    fresh_creds: str  # procstat -s of the running Core: its uids, gids and groups
    fresh_folders: str  # "<owner> <mode> <path>" of Core's folders and root's two above them
    update_result: str
    update_written: int  # files the Update made in Core's folders
    update_strays: str  # of those, the ones not the account's: a worker that wrote as root
    upgraded_creds: str
    upgraded_strays: str  # anything in Core's trees not the account's after the 4.0 hand-over
    upgraded_lists: str  # the DNSBL folder 4.0 kept at the top, now in Core's
    upgraded_download: str
    id_before: str
    upgraded_events: str  # Core's block log, where the row 4.0 logged now is
    earlier_log: str  # 4.0's own block log, if it is still there
    snapshot: str  # "<owner> <mode>" of the 4.0 settings snapshot, which stays at the top
    sinkholes_after_upgrade: bool
    resource_after_upgrade: str  # GetResources on the DNSBL manifest: "<status> <kind>"
    upgrade_update_result: str  # the first Update after the upgrade, the feed's source gone
    fallback_account: str  # pw usershow of the account made again while gid 753 was taken
    fallback_creds: str
    fallback_strays: str  # in Core's trees, still the lost account's (a uid with no account)
    refused_status: int
    refused_core: str  # a pfb-core still running after the refused start
    refused_log: str
    recreated_account: str
    recreated_creds: str
    recreated_strays: str


def _creds(vm: SmokeVM) -> str:
    return vm.ssh("/usr/bin/procstat -h -s $(/bin/cat /var/run/pfb_core.pid)").stdout.strip()


def _strays(vm: SmokeVM, newer: bool) -> str:
    since = f"-newer {MARKER}" if newer else ""
    probe = vm.ssh(f"/usr/bin/find {TREES} {since} ! -user {ACCOUNT}")
    if probe.returncode != 0:  # an empty answer from a probe that failed would read as "nothing stray"
        raise RuntimeError(f"the ownership probe failed: rc={probe.returncode} {probe.stdout}{probe.stderr}")
    return probe.stdout.strip()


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
        smoke_vm.ssh(
            f"/usr/sbin/pw groupdel {SQUAT} 2>/dev/null; "
            f"/usr/sbin/pw usershow -n {ACCOUNT} | /usr/bin/grep -q ':pfBlockerNG Core:' || {DROP}; "
            f"{RC} start; /bin/rm -f {MARKER}",
            timeout=60,
        )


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

    # Given the box as 4.0 left it: Core stopped, its data at the top of root's folder (over any folder of that name an
    # earlier case left there), every tree root's, the feed's files named after it and its group stored with the feed as
    # a row (issue #6119), the feed's source gone (downloads unavailable)
    new_id = h.feed_stem(vm, "dnsbl", "smoke4229")
    reshape = (
        f'{RC} stop && cd {TOP}/core && for e in * .[!.]*; do {{ [ -e "$e" ] || [ -L "$e" ]; }} || continue; '
        f'/bin/rm -rf {TOP}/"$e" && /usr/sbin/chown -R -h root:wheel "$e" && /bin/mv "$e" {TOP}/ || exit 1; done; '
        f"cd {TOP}/dnsbl && for f in {new_id}.*; do "
        f'/bin/mv "$f" "smoke4229${{f#{new_id}}}" || exit 1; done; '
        f"cd / && /bin/rmdir {TOP}/core && /usr/sbin/chown -R -h root:wheel {OTHER_TREES} && "
        f"echo '<pfblockerng/>' > {SNAPSHOT} && /bin/chmod 600 {SNAPSHOT} && /bin/rm -f {source} && "
        f"/bin/rm -f {h.IP_BLOCK_LOG} && echo '{EARLIER_EVENT}' > {EARLIER_LOG}"
    )
    shaped = vm.ssh(reshape, timeout=60)
    assert shaped.returncode == 0, f"the box could not be put back as 4.0 left it: {shaped.stdout}{shaped.stderr}"
    row = {"header": "smoke4229", "url": source, "state": "Enabled", "format": "auto"}
    group = {"aliasname": "smoke4229", "action": "unbound", "cron": "EveryDay", "order": "primary"}
    group["logging"] = "disabled_log"
    former = f"array({h._php_kv_array(group)} + array('row' => array({h._php_kv_array(row)})))"
    stored = h.php_eval(
        vm,
        f"config_del_path({h._php_str(h.CFG_DNSBL_GROUPS)});\n"
        f"config_del_path({h._php_str(h.CFG_DNSBL_FEEDS)});\n"
        f"config_set_path({h._php_str(h.CFG_DNSBL_LISTS)}, {former});\n"
        "write_config('pfBlockerNG smoke: the group as 4.0 stored it');\n"
        "echo 'OK';",
    )
    assert stored.returncode == 0 and "OK" in stored.stdout, f"4.0's group was not stored: {stored}"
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
    upgraded_events = h.read_log_file(vm, h.IP_BLOCK_LOG)
    earlier_log = vm.ssh(f"/bin/ls {EARLIER_LOG} 2>/dev/null").stdout.strip()
    upgraded_download = f"{h.feed_stem(vm, 'dnsbl', 'smoke4229')}.orig"
    snapshot = vm.ssh(f"/usr/bin/stat -f '%Su %Lp' {SNAPSHOT}").stdout.strip()
    vm.ssh(f"/bin/rm -f {SNAPSHOT}")  # the placeholder is no snapshot for later cases to restore

    # Given the account lost and gid 753 another group's, when the service starts, the account is made with ids pw
    # picks, and Core's folders, the lost account's, are handed to it
    vm.ssh(
        f"{RC} stop; {DROP}; /usr/sbin/pw groupadd {SQUAT} -g {ID}",
        timeout=60,
    )
    _restart(vm)
    fallback_account = vm.ssh(f"/usr/sbin/pw usershow -n {ACCOUNT}").stdout.strip()
    fallback_creds = _creds(vm)
    fallback_strays = _strays(vm, newer=False)

    # Given an account of that name that is not pfBlockerNG's (a login shell, no comment), when the service starts,
    # Core is not started as anyone
    vm.ssh(
        f"{RC} stop; {DROP}; /usr/sbin/pw groupadd {ACCOUNT} && "
        f"/usr/sbin/pw useradd {ACCOUNT} -g {ACCOUNT} -d /nonexistent -s /bin/sh -h -",
        timeout=60,
    )
    refused_status = vm.ssh(f"{RC} start", timeout=60).returncode
    refused_core = vm.ssh("/bin/pgrep -lf 'pfb-core --link-fd'").stdout.strip()
    refused_log = vm.ssh("/usr/bin/grep -h 'pfb_core' /var/log/system.log | /usr/bin/tail -n 5").stdout

    # Given no account and 753 free again, when the service starts, the account is made with 753 and gets Core's folders
    vm.ssh(f"{DROP}; /usr/sbin/pw groupdel {SQUAT}", timeout=30)
    _restart(vm)
    recreated_account = vm.ssh(f"/usr/sbin/pw usershow -n {ACCOUNT}").stdout.strip()
    recreated_creds = _creds(vm)
    recreated_strays = _strays(vm, newer=False)

    return CoreUserObservation(
        domain=domain,
        fresh_creds=fresh_creds,
        fresh_folders=fresh_folders,
        update_result=update_result,
        update_written=int(written) if written.isdigit() else -1,
        update_strays=update_strays,
        upgraded_creds=upgraded_creds,
        upgraded_strays=upgraded_strays,
        upgraded_lists=upgraded_lists,
        upgraded_download=upgraded_download,
        id_before=new_id,
        upgraded_events=upgraded_events,
        earlier_log=earlier_log,
        snapshot=snapshot,
        sinkholes_after_upgrade=sinkholes,
        resource_after_upgrade=resource,
        upgrade_update_result=upgrade_update_result,
        fallback_account=fallback_account,
        fallback_creds=fallback_creds,
        fallback_strays=fallback_strays,
        refused_status=refused_status,
        refused_core=refused_core,
        refused_log=refused_log,
        recreated_account=recreated_account,
        recreated_creds=recreated_creds,
        recreated_strays=recreated_strays,
    )


def _runs_as_the_account(creds: str, uid: str = ID, gid: str = ID) -> bool:
    """procstat -s: PID COMM EUID RUID SVUID EGID RGID SVGID UMASK FLAGS GROUPS, the ids numeric."""
    fields = creds.split()
    return len(fields) >= 11 and fields[2:5] == [uid] * 3 and fields[5:8] == [gid] * 3 and fields[-1] == gid


def _ours(account: str) -> list[str]:
    """The uid and gid of a pw usershow record of pfBlockerNG's shape, else []."""
    fields = account.split(":")
    if (
        len(fields) != 10
        or fields[0] != ACCOUNT
        or fields[-3:] != ["pfBlockerNG Core", "/nonexistent", "/usr/sbin/nologin"]
    ):
        return []
    return fields[2:4]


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


def test_the_upgrade_from_40_hands_cores_data_over_and_keeps_serving_it(observation: CoreUserObservation) -> None:
    obs = observation
    assert _runs_as_the_account(obs.upgraded_creds), f"Core's credentials after the upgrade: {obs.upgraded_creds!r}"
    assert obs.upgraded_strays == "", f"not {ACCOUNT}'s after the hand-over:\n{obs.upgraded_strays}"
    assert obs.id_before in obs.upgraded_download, (
        f"a name that was converted before keeps its ID, {obs.id_before}: {obs.upgraded_download!r}"
    )
    assert obs.upgraded_download in obs.upgraded_lists and "No such file" in obs.upgraded_lists, (
        f"4.0's DNSBL folder did not move into Core's: {obs.upgraded_lists!r}"
    )
    assert obs.snapshot == "root 600", f"the 4.0 settings snapshot: {obs.snapshot!r}"
    assert obs.sinkholes_after_upgrade, f"{obs.domain} is not blocked after the upgrade, with its download gone"
    assert obs.resource_after_upgrade == "200 full", f"GetResources dnsbl/manifest: {obs.resource_after_upgrade}"
    assert obs.upgrade_update_result == "success", f"the first Update after the upgrade: {obs.upgrade_update_result}"


def test_a_lost_account_is_made_with_ids_pw_picks_while_753_is_taken_and_gets_cores_folders(
    observation: CoreUserObservation,
) -> None:
    obs = observation
    ids = _ours(obs.fallback_account)
    assert ids and ids != [ID, ID] and ID not in ids[1:], (
        f"the account made with gid {ID} taken: {obs.fallback_account!r}"
    )
    assert _runs_as_the_account(obs.fallback_creds, *ids), f"Core's credentials: {obs.fallback_creds!r} ({ids})"
    assert obs.fallback_strays == "", (
        f"not {ACCOUNT}'s after the lost account's folders were handed over:\n{obs.fallback_strays}"
    )


def test_an_account_of_that_name_not_pfblockerngs_starts_no_core(observation: CoreUserObservation) -> None:
    obs = observation
    assert obs.refused_status != 0
    assert obs.refused_core == "", f"a Core runs: {obs.refused_core!r}"
    assert f"Core's account {ACCOUNT} is not pfBlockerNG's" in obs.refused_log and "/bin/sh" in obs.refused_log, (
        obs.refused_log
    )


def test_a_missing_account_is_made_again_at_start_with_753(observation: CoreUserObservation) -> None:
    obs = observation
    assert _ours(obs.recreated_account) == [ID, ID], obs.recreated_account
    assert _runs_as_the_account(obs.recreated_creds), obs.recreated_creds
    assert obs.recreated_strays == "", f"not {ACCOUNT}'s after the account was made again:\n{obs.recreated_strays}"


def test_the_events_4_0_logged_are_in_cores_block_log_after_the_upgrade(observation: CoreUserObservation) -> None:
    assert EARLIER_EVENT in observation.upgraded_events.splitlines(), f"got {observation.upgraded_events[-600:]!r}"
    assert observation.earlier_log == "", "4.0's block log is still in root's log folder: the row would exist twice"
