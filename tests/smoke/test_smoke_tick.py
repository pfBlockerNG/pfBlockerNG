"""The retired PHP tick and the quarter-hour maintenance that replaced it (issue #4599), on a LIVE pfSense VM.

Dispatch:
    gh workflow run smoke.yml -f pytest_marker="tick"

Tests:
    test_tick_cron_entry_retired           — saves leave no pfBlockerNG crontab entry; Core owns every schedule (#3996)
    test_tick_verbs_are_retired            — tick, cron-tick and ss_refresh say they are retired and run nothing (#4599)
    test_maintenance_asks_core_for_no_update — a pending change and a failed feed are Core's: the maintenance verb asks
                                              Core for no Update and leaves both (#4599)
    test_maintenance_wiped_ledger_regrows_no_duty_rows — a wiped ledger regrows no retired row (#3996)
    test_tick_reboot_persists_ledger       — clean reboot with MFS /var keeps the ledger
                                              (ledger restored via the #468 earlyshellcmd)

Core's scheduler starts the apply of a pending change and the retry of a failed feed at a real quarter hour, which
only the opt-in tests/smoke/test_core_scheduled_maintenance.py observes (the suite keeps scheduled work off).
"""

import json
import os
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer
from .test_smoke_core_api import await_core_up

# Module mark: 'tick' on every test. 'smoke' is applied PER-TEST (not module-wide)
# so the reboot test — which reboots the shared session VM — carries 'reboot' but
# NOT 'smoke', keeping it out of the -m smoke run (see the 'reboot' marker rationale
# in pyproject.toml; mirrors test_smoke_boot_reload.py).
pytestmark = [pytest.mark.tick]


# ---------------------------------------------------------------------------
# Module-scoped deployed_vm: install the branch .pkg once for all tick tests
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:  # noqa: ARG001
    """Deploy the branch .pkg once for the tick module."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    h.use_system_dns_upstream(smoke_vm)
    # One real feed group: a failed feed of it is what the maintenance test arranges.
    feed_url = h.write_local_feed(smoke_vm, "smoke_tick_ip.txt", "192.0.2.10/32\n192.0.2.11/32\n")
    h.inject(smoke_vm, h.IpCase(aliasname="smoketick", feed_url=feed_url, header="smoketick", family="v4"))
    await_core_up(smoke_vm)
    try:
        yield smoke_vm
    finally:
        h.unblock_egress()
        h.collect_host_diagnostics(smoke_vm)


@pytest.fixture(autouse=True)
def _reset_ledger(deployed_vm: SmokeVM) -> None:
    """Per-test isolation for the due-ledger.

    The module baseline reset (``_pfb_module_baseline``) is module-scoped and does NOT touch
    ``pfb_due_ledger.json``, so without this each test would inherit the previous test's ledger —
    e.g. a dispatch's ``mark_ran`` leaving a future ``next_due``. That coupling is what let
    ``test_tick_skips_non_due_feed`` pass only because an earlier test had run. Wipe the ledger
    before every test so each one establishes its own state from a known-empty baseline.
    """
    # SmokeVM.ssh() is check=False, so verify the wipe took — a silently-failed rm would leave
    # the prior test's ledger in place and defeat the isolation this fixture exists to provide.
    result = deployed_vm.ssh("rm", "-f", LEDGER_PATH)
    if result.returncode != 0:
        raise AssertionError(
            f"_reset_ledger failed to wipe {LEDGER_PATH}: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

LEDGER_PATH = "/var/db/pfb_outpost/pfb_due_ledger.json"
_LEDGER_DIR = "/var/db/pfb_outpost"
_PHP = "/usr/local/bin/php"
_PFB_PHP = "/usr/local/www/pfblockerng/pfblockerng.php"
_PFB_EXTRA = "/usr/local/pkg/pfblockerng/pfblockerng_extra.inc"
_PFB_INC = "/usr/local/pkg/pfblockerng/pfblockerng.inc"

# A throwaway marker dropped in /var right before the reboot in test_tick_reboot_persists_ledger.
# Distinct from test_smoke_boot_reload.VAR_WIPE_SENTINEL — a different fixture, a different reboot.
# Its disappearance after the reboot is direct, implementation-agnostic proof that /var actually
# came up as a memory filesystem (MFS wipes /var on every boot); if it survived, use_mfs_tmpvar
# never engaged and the whole scenario would be a false positive.
_VAR_WIPE_SENTINEL = "/var/PFB_SMOKE_TICK_WIPE_SENTINEL"
_REBOOT_LEDGER_PROBE = "reboot_persistence_probe"

# What a failed check of the module's IpCase feed leaves: its header + family suffix, in the folder Core's IP feed stage
# downloads to (db/original); the PHP pass kept it in the action's (Deny) folder.
_FAIL_MARKER = "/var/db/pfblockerng/core/original/smoketick_v4.fail"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _pending_apply(vm: SmokeVM) -> bool:
    """Whether the Outpost holds a change that waits for an apply (what Core's scheduler applies)."""
    pre = "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\npfb_global();"
    return h._php_read_scalar(vm, pre, "pfb_core_update_pending_apply() ? '1' : '0'") == "1"


def _read_ledger(vm: SmokeVM) -> dict:
    """Return the parsed ledger as a dict (empty on absent/corrupt)."""
    raw = vm.ssh(f"cat {LEDGER_PATH} 2>/dev/null || echo '{{}}'").stdout
    try:
        return json.loads(raw.strip()) if raw.strip() else {}
    except json.JSONDecodeError:
        return {}


def _write_ledger_entry(vm: SmokeVM, job_key: str, last_run: int, next_due: int, jitter: int = 0) -> None:
    """Merge one entry into the on-box ledger via the package's own PHP ledger writer.

    pfSense ships no ``python3`` (python3.11 only, no symlink), and the product already owns the
    ledger format, so ``pfb_due_ledger_update_entry()`` (PHP) is the right tool — not a here-doc
    Python snippet, which silently no-op'd at rc=127 and left these writes ineffective.
    """
    snippet = (
        f"require_once('{_PFB_EXTRA}');"
        f"pfb_due_ledger_update_entry('{job_key}', static fn (): array => array("
        f"'last_run' => {int(last_run)}, 'next_due' => {int(next_due)}, 'jitter' => {int(jitter)}"
        f"), '{_LEDGER_DIR}');"
        "echo 'OK';"
    )
    result = h.php_eval(vm, snippet)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_write_ledger_entry failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


_ENABLE_CB_CFG = "installedpackages/pfblockerng/config/0/enable_cb"
# Neither the maintenance nor the tick before it keeps a due-ledger row (issue #3996): Core decides when it runs.
_RETIRED_TICK_ROWS = ("ss_refresh", "apply_reconcile", "_meta")
_RETIRED_VERBS = ("tick", "cron-tick", "ss_refresh")


def _tick_rows(ledger: dict) -> list[str]:
    return sorted(k for k in ledger if k in _RETIRED_TICK_ROWS or k.startswith("extra:"))


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.smoke
@pytest.mark.tick
@pytest.mark.timeout(240)  # disabled, enabled and repeated enabled apply
def test_tick_cron_entry_retired(deployed_vm: SmokeVM) -> None:
    """Saves leave no pfBlockerNG entry in root crontab, /etc/crontab or config.xml; Core owns every schedule."""
    vm = deployed_vm
    # deployed_vm is module-scoped: restore the master switch to whatever this module
    # was left in, never to a hardcoded state (the later tests here need it enabled).
    original_enabled = h.config_get(vm, _ENABLE_CB_CFG)
    try:
        # issue #4563: while the master switch is off, Core skips an Update; the save's apply still runs
        h.set_package_enabled(vm, False)
        h.reload_skipped(vm, "update")
        h.apply_update(vm)
        h.assert_no_pfb_cron_entry(vm, "disabled apply")

        h.set_package_enabled(vm, True)
        h.reload(vm, "update")
        h.assert_no_pfb_cron_entry(vm, "enabled apply")
        h.reload(vm, "update")
        h.assert_no_pfb_cron_entry(vm, "repeated enabled apply")
    finally:
        h.config_set(vm, _ENABLE_CB_CFG, original_enabled)
        h.reload(vm, "update")


@pytest.mark.smoke
@pytest.mark.tick
@pytest.mark.timeout(120)
def test_tick_verbs_are_retired(deployed_vm: SmokeVM) -> None:
    """The tick's verbs and the SafeSearch refresh are retired (#4599): each says so, exits 1 and starts nothing."""
    vm = deployed_vm
    h.wait_no_active_pfb_task(vm)
    before = h.core_update_view(vm)["update"]
    for verb in _RETIRED_VERBS:
        result = vm.ssh(_PHP, _PFB_PHP, verb, timeout=60)
        assert result.returncode == 1, f"{verb}: rc={result.returncode} {result.stdout!r} {result.stderr!r}"
        assert f"pfblockerng.php {verb}: retired: Core schedules every Update" in result.stderr, (
            f"{verb} must say it is retired; stderr={result.stderr!r}"
        )
    assert h.core_update_view(vm)["update"] == before, "a retired verb started an Update"


@pytest.mark.smoke
@pytest.mark.tick
@pytest.mark.timeout(900)  # salvage cap: the maintenance (180s ssh budget) + the apply that settles the change again
def test_maintenance_asks_core_for_no_update(deployed_vm: SmokeVM) -> None:
    """A pending change and a failed feed are Core's to act on: the maintenance asks Core for no Update (#4599).

    Scenario:
        Background: scheduled feed updates are ON and the module's smoketick feed group is enabled (the tick asked for a
            retry here).
            Given a change waits for an apply inside the apply window and the feed's `.fail` marker exists.
            When the quarter-hour maintenance verb runs.
            Then it exits 0, Core's last Update is the one before it, and the pending change and the marker stay.
    """
    vm = deployed_vm
    with h.scheduled_updates_on(vm):
        try:
            assert vm.ssh("mkdir", "-p", _FAIL_MARKER.rsplit("/", 1)[0]).returncode == 0
            assert vm.ssh("touch", _FAIL_MARKER).returncode == 0
            marked = h.php_eval(vm, f"require_once('{_PFB_INC}');pfb_global();pfb_mark_pending_changes();echo 'OK';")
            assert marked.returncode == 0 and "OK" in marked.stdout, f"marking a pending change failed: {marked}"
            assert _pending_apply(vm), "precondition: a change waits for an apply"
            h.wait_no_active_pfb_task(vm)
            before = h.core_update_view(vm)["update"]

            result = h.run_maintenance(vm)

            assert result.returncode == 0, f"maintenance rc={result.returncode} {result.stdout!r} {result.stderr!r}"
            assert h.core_update_view(vm)["update"] == before, "the maintenance asked Core for an Update"
            assert _pending_apply(vm), "the maintenance settled the pending change itself"
            assert vm.ssh("test", "-e", _FAIL_MARKER).returncode == 0, "the maintenance consumed the .fail marker"
        finally:
            vm.ssh("rm", "-f", _FAIL_MARKER)
            h.apply_update(vm)  # settle the change this test marked


@pytest.mark.smoke
@pytest.mark.tick
@pytest.mark.timeout(240)
def test_maintenance_wiped_ledger_regrows_no_duty_rows(deployed_vm: SmokeVM) -> None:
    """After a ledger wipe the maintenance keeps no ledger row of its own (issue #3996).

    Core owns every schedule, so the maintenance records nothing in the due ledger. The PHP scheduler's derived cache
    ('_meta', one 'extra:*' row per Extra) and the retired 'ss_refresh' / 'apply_reconcile' rows must not come back.
    """
    vm = deployed_vm
    wipe = vm.ssh("rm", "-f", LEDGER_PATH)
    assert wipe.returncode == 0, f"precondition: ledger wipe failed rc={wipe.returncode} {wipe.stderr!r}"
    assert _read_ledger(vm) == {}, f"precondition: the ledger must be empty; ledger={_read_ledger(vm)}"

    result = h.run_maintenance(vm)
    assert result.returncode == 0, f"maintenance rc={result.returncode} stderr={result.stderr!r}"

    ledger = _read_ledger(vm)
    assert _tick_rows(ledger) == [], f"the maintenance wrote retired ledger rows: {_tick_rows(ledger)}; ledger={ledger}"


@pytest.fixture
def mfs_var(deployed_vm: SmokeVM, request: pytest.FixtureRequest) -> Iterator[SmokeVM]:
    """Arrange test_tick_reboot_persists_ledger's documented Background: MFS /var.

    ``set_ramdisk`` only flips the ``use_mfs_tmpvar`` config flag; the reload that follows
    runs ``pfb_aliastables('conf')`` (pfblockerng.inc:13273, on every package sync), which
    registers the aliastables-restore earlyshellcmd because the flag is now on. /var only
    comes up as a memory filesystem after the REBOOT that follows — that is the state the
    reboot-persists scenario needs, so this fixture reboots to actually engage it (not just
    set the flag).

    Function-scoped so no other test inherits MFS /var: issue #762 is exactly that leak —
    a sibling module's ramdisk leg turns the flag off WITHOUT rebooting, so the previously
    engaged MFS /var kept running underneath this test, which never arranged its own
    Background and inherited whatever state came before it. Teardown reboots back to a
    disk-backed /var so it never leaks forward either.
    """
    vm = deployed_vm
    h.set_ramdisk(vm, True)
    try:
        h.reload(vm, "update")
        h.reboot_vm(vm)
    except Exception:
        # Arrange failed AFTER the flag write: best-effort revert so the persisted
        # use_mfs_tmpvar never outlives the failed arrange (the #762 leak class, relocated
        # to the failure path). No reboot — the box is already failing; don't compound it.
        try:
            h.set_ramdisk(vm, False)
        except Exception as exc:  # noqa: BLE001 -- cleanup on an already-failing path
            print(f"[smoke] mfs_var arrange-failure revert failed (non-fatal): {exc}")
        raise
    try:
        yield vm
    finally:
        # Failure-time capture FIRST (issue #774): the revert reboot below wipes the MFS
        # /var this test ran on, and the autouse _dump_vm_on_failure finalizes only AFTER
        # this fixture (reverse setup order — pinned by test_fixture_teardown_contract.py),
        # i.e. post-reboot, when that state is already gone. Dump here, pre-reboot, and
        # flag the node so the autouse dump doesn't print a second, post-reboot snapshot.
        rep = getattr(request.node, "_rep_call", None)
        if rep is not None and rep.failed:
            # Own try: dump_diagnostics is best-effort by contract, but a future probe
            # that raises here would skip the ramdisk revert AND the reboot below — a
            # worse leak than the one #774 fixes. Guard like the sibling steps.
            try:
                print("\n[smoke] mfs_var: failure-time diagnostics BEFORE the teardown reboot (issue #774)")
                h.dump_diagnostics(vm)
                request.node._pfb_failure_dumped = True  # type: ignore[attr-defined]
            except Exception as exc:  # noqa: BLE001 -- pre-revert diagnostics, never mask the test result
                print(f"[smoke] mfs_var pre-reboot diagnostics failed (non-fatal): {exc}")
        # Best-effort, mirrors test_smoke_boot_reload's deployed_vm teardown: never mask
        # the test result on cleanup failure.
        try:
            h.set_ramdisk(vm, False)
            h.reload(vm, "update")
        except Exception as exc:  # noqa: BLE001 -- teardown cleanup, never mask the test result
            print(f"[smoke] mfs_var ramdisk-off teardown failed (non-fatal): {exc}")
        # Own try (matches the #765 sibling teardowns): a flaky reload must not skip the
        # reboot — the one step that actually clears the running MFS /var once the flag is
        # off. Without it /var stays MFS and pollutes every module that runs next.
        try:
            h.reboot_vm(vm)
        except Exception as exc:  # noqa: BLE001 -- teardown cleanup, never mask the test result
            print(f"[smoke] mfs_var teardown reboot failed (non-fatal): {exc}")


@pytest.mark.reboot
@pytest.mark.tick
# Unlike the boot_reload siblings (which reboot in a FIXTURE, exempt from the workflow's
# 30s func-only body cap), this test reboots in its BODY too. The reboot helper first consumes
# the observable boottime-change event, then runs readiness with its own full budget; the
# mfs_var fixture reboots twice more (arrange + teardown) — exempt from the func-only cap,
# same as boot_reload's fixture reboots — so the body still contains exactly ONE reboot.
@pytest.mark.timeout(300)
def test_tick_reboot_persists_ledger(mfs_var: SmokeVM) -> None:
    """MFS /var restores the ledger file; a later maintenance run keeps its unrelated rows and writes no retired one.

    Scenario:
        Background: pfBlockerNG installed with MFS /var engaged (the ``mfs_var`` fixture).
            Given the ledger contains a unique persistence probe, and the aliastables archive has
            been refreshed to include it.
        When the VM reboots cleanly.
        Then the /var sentinel is gone (MFS actually engaged this reboot),
        And  the persistence probe is restored from the archive.
        When a real post-reboot maintenance run happens.
        Then the persistence probe remains byte-identical and the tick wrote no retired row
        ('ss_refresh', 'apply_reconcile', '_meta', 'extra:*') beside it.
    """
    vm = mfs_var

    now_ts = int(vm.ssh("date +%s").stdout.strip())
    persistence_probe = {"last_run": now_ts, "next_due": now_ts + (10 * 366 * 86400), "jitter": 0}

    _write_ledger_entry(vm, _REBOOT_LEDGER_PROBE, **persistence_probe)

    # Wipe any stale archive a sibling module left behind, so archive_exists() below can
    # only be true if this refresh wrote it.
    vm.ssh("rm", "-f", f"{h.ALIASARCHIVE}.zst", f"{h.ALIASARCHIVE}.bz2")
    assert not h.archive_exists(vm, h.ALIASARCHIVE), (
        f"precondition: stale {h.ALIASARCHIVE}.{{zst,bz2}} survived the wipe"
    )

    snippet = f"require_once('{_PFB_INC}');pfb_global();pfb_aliastables('update');echo 'OK';"
    result = h.php_eval(vm, snippet)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"pfb_aliastables('update') archive refresh failed: "
            f"rc={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}"
        )

    assert h.archive_exists(vm, h.ALIASARCHIVE), (
        f"precondition: {h.ALIASARCHIVE}.{{zst,bz2}} must exist after the archive refresh"
    )
    before = _read_ledger(vm)
    assert before.get(_REBOOT_LEDGER_PROBE) == persistence_probe, (
        f"precondition: persistence probe was not written; ledger={before}"
    )

    vm.ssh("/usr/bin/touch", _VAR_WIPE_SENTINEL)
    assert vm.ssh("test", "-e", _VAR_WIPE_SENTINEL).returncode == 0, (
        f"precondition: {_VAR_WIPE_SENTINEL} must exist before reboot"
    )

    h.reboot_vm(vm)

    var_mount = next(
        (ln for ln in vm.ssh("/sbin/mount").stdout.splitlines() if " on /var " in ln),
        "",
    )
    assert vm.ssh("test", "-e", _VAR_WIPE_SENTINEL).returncode != 0, (
        f"/var sentinel survived the reboot -- MFS did not engage; /var mount line: {var_mount!r}"
    )

    restored = _read_ledger(vm)
    assert restored.get(_REBOOT_LEDGER_PROBE) == persistence_probe, (
        f"ledger persistence probe missing after reboot; expected={persistence_probe} ledger={restored}"
    )

    tick_result = h.run_maintenance(vm)
    assert tick_result.returncode == 0, (
        f"post-reboot maintenance failed: rc={tick_result.returncode} stderr={tick_result.stderr!r}"
    )

    after = _read_ledger(vm)
    assert after.get(_REBOOT_LEDGER_PROBE) == persistence_probe, (
        f"persistence probe changed by the post-reboot tick; expected={persistence_probe} ledger={after}"
    )
    retired = _tick_rows(after)
    assert retired == [], (
        f"the post-reboot tick wrote retired ledger rows again (derived cache or old duty rows): {retired}; "
        f"ledger={after}"
    )
