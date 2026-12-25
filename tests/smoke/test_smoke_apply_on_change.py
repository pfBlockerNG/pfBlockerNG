"""Apply-on-change smoke test: Core applies a pending change at once, on a LIVE pfSense CE VM (ADR-04 harness).

Dispatch:
    gh workflow run smoke.yml -f pytest_marker="apply_on_change"

Core decides when to apply (issue #4599): told of a pending change (SettingsChanged with ``pendingApply``, what an
HA receive sends), it starts an `apply` Update, whatever the time of day (issue #5991). Core's scheduled work is off in
smoke (``.pfb_cron_disable``), which does not gate that notice, so the test drives the notice itself and waits for the
Update to end before it reads the ledger.
"""

import json
import os
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer
from .test_smoke_core_api import await_core_up

# Module mark: 'apply_on_change' on every test; 'smoke' per-test.
pytestmark = [pytest.mark.apply_on_change]


# ---------------------------------------------------------------------------
# Module-scoped deployed_vm: install the branch .pkg once for all tests
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:  # noqa: ARG001
    """Deploy the branch .pkg once for the apply_on_change module."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    h.use_system_dns_upstream(smoke_vm)
    # One real feed group, as a configured box has; the scenarios below arrange their own pending apply.
    feed_url = h.write_local_feed(smoke_vm, "smoke_apply_ip.txt", "192.0.2.20/32\n192.0.2.21/32\n")
    h.inject(smoke_vm, h.IpCase(aliasname="smokeapply", feed_url=feed_url, header="smokeapply", family="v4"))
    await_core_up(smoke_vm)
    try:
        yield smoke_vm
    finally:
        h.unblock_egress()
        h.collect_host_diagnostics(smoke_vm)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

LEDGER_PATH = "/var/db/pfb_outpost/pfb_due_ledger.json"
# The ledger lives at $pfb['outpostdir']/pfb_due_ledger.json (outpostdir = /var/db/pfb_outpost).
_LEDGER_DIR = "/var/db/pfb_outpost"
_PFB_EXTRA = "/usr/local/pkg/pfblockerng/pfblockerng_extra.inc"
# The first line the Core Updater writes to an Update's log (issue #4327 removed the PHP pass's UPDATE PROCESS lines):
# an ended `apply` Update whose log holds it ran its Update program, not merely cleared the flag.
_UPDATER_LINE = "Core Updater: settings revision"
# Outer bound on an Update Core runs: salvage only, never an assertion about duration.
_UPDATE_WATCHDOG = 300.0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _read_ledger(vm: SmokeVM) -> dict:
    """Return the parsed ledger from the box (empty on absent/corrupt)."""
    raw = vm.ssh(f"cat {LEDGER_PATH} 2>/dev/null || echo '{{}}'").stdout
    try:
        return json.loads(raw.strip()) if raw.strip() else {}
    except json.JSONDecodeError:
        return {}


def _write_ledger_entry(vm: SmokeVM, job_key: str, last_run: int, next_due: int, jitter: int = 0) -> None:
    """Write a single ledger entry via the package's own PHP ledger writer.

    pfSense ships no ``python3``, and the product already owns the ledger format, so
    ``pfb_due_ledger_update_entry()`` (PHP) is the right tool — not a here-doc Python snippet.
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


def _seed_pending_apply(vm: SmokeVM) -> None:
    """Mark the ledger's manual apply as pending, as a change that still waits for an apply does."""
    _write_ledger_entry(vm, "cron", last_run=0, next_due=0)
    result = h.php_eval(
        vm,
        f"require_once('{_PFB_EXTRA}');pfb_due_ledger_set_pending('cron', '{_LEDGER_DIR}');echo 'OK';",
    )
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_seed_pending_apply failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def _tell_core_pending(vm: SmokeVM) -> None:
    """Tell Core of the pending change, as an HA receive does; any apply it starts is admitted before the reply."""
    h.wait_no_active_pfb_task(vm)
    pre = "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\npfb_global();"
    told = "var_export(pfb_core_settings_changed(force: TRUE, pending_apply: TRUE), TRUE)"
    reason = h._php_read_scalar(vm, pre, told)
    assert reason == "NULL", f"Core was not told of the pending change: {reason}"


def _cron_ledger(vm: SmokeVM) -> dict | None:
    """Return the 'cron' entry from the ledger, or None if absent."""
    return _read_ledger(vm).get("cron")


def _is_pending(vm: SmokeVM) -> bool:
    """Return True iff the 'cron' ledger entry has pending_apply set."""
    entry = _cron_ledger(vm)
    return bool(entry and entry.get("pending_apply"))


def _notify_and_await_apply(vm: SmokeVM) -> dict:
    """Tell Core of the pending change and wait for the `apply` Update it starts; returns that Update's view.

    Core's last Update before the notice is the baseline: the view returned is the first newer one to have ended, and
    it must be an `apply`.
    """
    before = h.core_update_view(vm)["update"]
    _tell_core_pending(vm)
    view = h.await_core_update_end(vm, before=before, watchdog=_UPDATE_WATCHDOG)
    assert view["update"]["trigger"] == "apply", f"Core must start the apply; Core ran {view['update']}"
    return view


def _assert_apply_ran(vm: SmokeVM, view: dict) -> None:
    """The ended `apply` Update ran its Update program (issue #2506) to success: its log holds the Core Updater's first
    line, and Core recorded it succeeded."""
    assert view["update"]["result"] == "success", f"the apply Update did not succeed: {view['update']}"
    log = h.core_update_log(vm)
    assert _UPDATER_LINE in log, (
        f"the apply Update {view['update']} ended without running the Update program: no {_UPDATER_LINE!r} line in "
        f"its log:\n{log[-1500:]}"
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


@pytest.mark.smoke
@pytest.mark.apply_on_change
def test_pending_change_is_applied_at_once(deployed_vm: SmokeVM) -> None:
    """Core applies a pending change as soon as it is told of it.

    Scenario:
      Given a manual apply is pending.
      When Core is told of the pending change.
      Then pending_apply is cleared by the apply.
      And  Core ran an `apply` Update whose log holds the Core Updater's first line (issue #2506:
          proof the pending apply actually dispatched, not merely that the flag vanished).
    """
    vm = deployed_vm

    _seed_pending_apply(vm)
    assert _is_pending(vm), "before the notice: pending_apply must be set"
    view = _notify_and_await_apply(vm)

    assert not _is_pending(vm), f"after the apply Update: pending_apply must NOT be set; ledger={_read_ledger(vm)}"
    _assert_apply_ran(vm, view)
