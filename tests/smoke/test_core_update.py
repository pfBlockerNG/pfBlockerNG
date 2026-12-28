"""issue #3941: Core runs every Update, on a real pfSense box, after the package install.

* ``StartUpdate`` starts a manual Update: Core runs the Outpost's Update program, ``GetUpdate`` shows its log (the
  cursor is the opaque string ``next``) and ends ``running: false`` with the result ``success``;
* a second ``StartUpdate`` while one runs is ``conflict`` (409), and the one running is the first;
* a manual Update (what Run Now starts) moves the schedule's ``lastRun`` only when it checked the feeds' sources: it is
  the later of the last successful check, whatever started the Update (issue #5886), and the last completed scheduled
  run;
* the maintenance does not write the PHP scheduler's state file: Core owns the schedule, and ``GetSchedule`` shows
  the feed group the box has.

The module deploys the branch package once; the Core socket is awaited (bounded) before anything is asked of it.
test_core_scheduled_maintenance.py holds the apply and retry Updates Core's scheduler starts (issue #4599).
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Iterator
from typing import Any

import pytest

from . import helpers as h
from .conftest import SmokeVM
from .test_smoke_core_api import await_core_up

pytestmark = pytest.mark.smoke

# The PHP scheduler's state file and its lock (schedule_state_dir defaults to /usr/local/etc): retired at the install.
RETIRED_STATE = ("/usr/local/etc/pfb_schedule_state.json", "/usr/local/etc/pfb_schedule_state.json.lock")
LEDGER = "/var/db/pfb_outpost/pfb_due_ledger.json"
# Outer bound on an Update Core runs: salvage only, never an assertion about duration.
UPDATE_WATCHDOG = 600.0


@pytest.fixture(scope="module")
def core_vm(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    """The branch package deployed once, one feed group configured, and Core answering."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    feed_url = h.write_local_feed(smoke_vm, "smoke_core_update_ip.txt", "192.0.2.30/32\n192.0.2.31/32\n")
    h.inject(smoke_vm, h.IpCase(aliasname="smokecoreupd", feed_url=feed_url, header="smokecoreupd", family="v4"))
    await_core_up(smoke_vm)
    try:
        yield smoke_vm
    finally:
        h.collect_host_diagnostics(smoke_vm)


def await_idle(vm: SmokeVM) -> None:
    """Block until Core runs no Update, so a test starts from a quiet Core. The watchdog only salvages a stuck run."""
    deadline = time.monotonic() + UPDATE_WATCHDOG
    while h.core_update_view(vm)["running"]:
        if time.monotonic() > deadline:
            pytest.fail(f"STUCK: an Update still runs after {UPDATE_WATCHDOG:.0f}s: {h.core_update_view(vm)}")
        time.sleep(1)


def schedule_feeds(vm: SmokeVM) -> dict[str, Any] | None:
    """``GetSchedule``'s ``feeds`` entry (``None``: nothing is or will be due)."""
    reply = h.core_call(vm, "GetSchedule")
    assert reply["status"] == 200, f"GetSchedule did not answer 200: {reply}"
    feeds: dict[str, Any] | None = reply["body"]["feeds"]
    return feeds


def test_start_update_runs_a_manual_update_and_it_ends_with_its_log(core_vm: SmokeVM) -> None:
    """Given an idle Core, When StartUpdate asks for a manual Update, Then it ends `success` and GetUpdate has its log.

    Red when: StartUpdate is not served (no --update-cmd), the Update never ends, its result is not `success`, or its
    log (`update.log`) lacks the Core Updater's settings line.
    """
    vm = core_vm
    await_idle(vm)
    before = h.core_update_view(vm)["update"]

    reply = h.core_call(vm, "StartUpdate", {"trigger": "manual", "scope": "both"})
    assert reply["status"] == 200 and not reply["body"], f"StartUpdate was not admitted: {reply}"

    view = h.await_core_update_end(vm, before=before, watchdog=UPDATE_WATCHDOG)
    update = view["update"]
    assert view["running"] is False, f"GetUpdate must say the Update is over: {view}"
    asked = {key: update[key] for key in ("trigger", "scope", "forceParse", "forceDownload")}
    assert asked == {"trigger": "manual", "scope": "both", "forceParse": False, "forceDownload": "none"}, (
        f"the request: {update}"
    )
    assert update["result"] == "success", f"the manual Update did not succeed: {update}"
    assert update["finishedAt"] >= update["startedAt"] > 0, f"the Update's times: {update}"
    assert isinstance(view["next"], str), f"the cursor is a string (it exceeds 2^53): {view['next']!r}"

    log = h.core_update_log(vm)
    line = "Core Updater: settings revision"
    assert line in log, f"the Update's log has no {line!r} line:\n{log[-2000:]}"


def test_a_second_start_update_while_one_runs_gets_conflict(core_vm: SmokeVM) -> None:
    """Given an Update a pre hook holds, When a second StartUpdate arrives, Then it is `conflict` and the first runs.

    The hook holds the first Update until the test releases it, so the second call finds the gate taken (the Core
    Updater ends a pass with nothing to do faster than a second call arrives).

    Red when: the second Update is admitted (two passes would write the same files) or the refusal is another code.
    """
    vm = core_vm
    await_idle(vm)
    token = f"conflict{os.getpid()}"
    entered, release = h.hook_marker_path(token, "entered"), h.hook_marker_path(token, "release")
    hook = {
        "script": f"hook_pre_{token}.sh",
        "_body": f"#!/bin/sh\n/usr/bin/touch {entered}\nn=0\n"
        f"while [ ! -f {release} ] && [ $n -lt 150 ]; do /bin/sleep 1; n=$((n+1)); done\n",
        "when": "pre",
        "enabled": "on",
        "description": f"smoke {token} hold the Update",
        "timeout": "200",
    }
    vm.ssh("/bin/rm", "-f", entered, release)
    h.set_update_hooks(vm, [hook])
    try:
        before = h.core_update_view(vm)["update"]
        first = h.core_call(vm, "StartUpdate", {"trigger": "manual", "scope": "both"})
        assert first["status"] == 200, f"the first StartUpdate must be admitted: {first}"
        assert h.wait_until(lambda: h.hook_marker_exists(vm, entered), timeout=UPDATE_WATCHDOG), (
            "the pre hook never ran: the first Update does not hold the gate"
        )
        second = h.core_call(vm, "StartUpdate", {"trigger": "manual", "scope": "ip"})
        assert second["status"] == 409, f"a second Update while one runs must be refused with 409: {second}"
        assert second["body"]["error"]["code"] == "conflict", f"the second refusal's code: {second}"
        vm.ssh("/usr/bin/touch", release)
        view = h.await_core_update_end(vm, before=before, watchdog=UPDATE_WATCHDOG)
        update = view["update"]
        assert (update["scope"], update["result"]) == ("both", "success"), (
            f"the Update that ran is the first one (scope both), and it succeeded: {update}"
        )
    finally:
        vm.ssh("/usr/bin/touch", release)
        await_idle(vm)
        h.clear_update_hooks(vm)
        vm.ssh("/bin/rm", "-f", entered, release, f"{h.HOOK_SCRIPT_DIR}/hook_pre_{token}.sh")


def test_a_manual_update_moves_the_schedules_last_run_only_when_it_checks_the_feeds(core_vm: SmokeVM) -> None:
    """Given a scheduled feed group, When a manual Update (Run Now) runs, Then `lastRun` moves only with a download.

    `lastRun` is the later of the last successful check of a source, whatever started the Update (issue #5886), and
    the last completed scheduled run. A plain manual Update of a feed that is not due asks its source for nothing; a
    Force Download asks it.

    Red when: an Update that checked nothing counts as a check, or a manual check is not recorded.
    """
    vm = core_vm
    await_idle(vm)
    with h.scheduled_updates_on(vm):
        before = h.core_update_view(vm)["update"]
        feeds: dict[str, Any] | None = None
        # The first check saves the feed: without a saved copy a plain Update would ask the source too.
        for download in ("scheduled", "none", "scheduled"):
            reply = h.core_call(vm, "StartUpdate", {"trigger": "manual", "scope": "ip", "forceDownload": download})
            assert reply["status"] == 200, f"StartUpdate (forceDownload={download}) was not admitted: {reply}"
            view = h.await_core_update_end(vm, before=before, watchdog=UPDATE_WATCHDOG)
            before = view["update"]
            assert before["result"] == "success", f"the Update (forceDownload={download}) did not succeed: {before}"
            after = schedule_feeds(vm)
            assert after is not None, f"Core's schedule lost the feed group (forceDownload={download})"
            if feeds is None:
                feeds = after
            elif download == "none":
                assert after["lastRun"] == feeds["lastRun"], (
                    f"a manual Update that downloaded nothing moved lastRun: before={feeds} after={after}"
                )
            else:
                assert after["lastRun"] > feeds["lastRun"], (
                    f"the check of a forced download was not recorded: before={feeds} after={after}"
                )


def test_the_maintenance_does_not_write_the_php_schedule_state(core_vm: SmokeVM) -> None:
    """Given a feed group in Core's schedule, When the maintenance runs, Then no PHP schedule state is written.

    The PHP scheduler kept `pfb_schedule_state.json` (and a lock) beside its derived cache in the due ledger; Core
    keeps the schedule state now. The files are removed first, so a maintenance run that wrote them again is the only
    way they can be there.

    Red when: the maintenance writes the state file, its lock, or the ledger's schedule rows (`_meta`, `extra:*`) again.
    """
    vm = core_vm
    await_idle(vm)
    with h.scheduled_updates_on(vm):
        assert schedule_feeds(vm) is not None, "precondition: Core's schedule must hold the feed group"
        for path in RETIRED_STATE:
            assert vm.ssh("rm", "-f", path).returncode == 0, f"could not remove {path}"

        result = h.run_maintenance(vm)
        assert result.returncode == 0, f"the maintenance failed: rc={result.returncode} {result.stdout}{result.stderr}"
        await_idle(vm)

    for path in RETIRED_STATE:
        assert vm.ssh("test", "-e", path).returncode != 0, f"the maintenance wrote the retired schedule state {path}"
    ledger = vm.ssh("cat", LEDGER, timeout=30)
    retired = sorted(
        key
        for key in (json.loads(ledger.stdout) if ledger.returncode == 0 and ledger.stdout.strip() else {})
        if key == "_meta" or key.startswith("extra:")
    )
    assert retired == [], f"the maintenance wrote the PHP scheduler's derived cache into the ledger again: {retired}"
