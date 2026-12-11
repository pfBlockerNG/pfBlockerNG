"""Off-appliance regression tests for the oracles of the tick smoke tests (issue #3941).

The retry test must demand a `retry` Update after which the feed's `.fail` marker is gone (issue #4560: the PHP pass
line it once counted went with #4327); the reboot test must see the ledger's probe survive, the tick's own row regrow
and no retired schedule row come back.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
from copy import deepcopy
from types import SimpleNamespace
from typing import Any

import pytest

from tests.smoke import test_smoke_tick as tick

_BEFORE = {"trigger": "apply", "startedAt": 90, "finishedAt": 91, "result": "success"}


def _retry_fixture(
    monkeypatch: pytest.MonkeyPatch, *, marker_left: bool = False, trigger: str = "retry"
) -> tuple[dict[str, Any], tick.SmokeVM]:
    state: dict[str, Any] = {"ssh": [], "ticks": 0}

    class VM(tick.SmokeVM):
        def ssh(self, *args: str, timeout: float = 60.0) -> Any:
            state["ssh"].append(args)
            rc = 0 if args != ("test", "-e", tick._FAIL_MARKER) or marker_left else 1
            return SimpleNamespace(returncode=rc, stdout="", stderr="")

    @contextlib.contextmanager
    def scheduled_on(_vm: Any) -> Iterator[None]:
        yield

    def run_tick(_vm: Any) -> SimpleNamespace:
        state["ticks"] += 1
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(tick, "_drain_pending_apply", lambda _vm: None)
    monkeypatch.setattr(tick, "_run_tick", run_tick)
    monkeypatch.setattr(tick.h, "scheduled_updates_on", scheduled_on)
    monkeypatch.setattr(tick.h, "core_update_view", lambda _vm: {"update": _BEFORE})
    monkeypatch.setattr(
        tick.h,
        "await_core_update_end",
        lambda _vm, *, before, watchdog: {"running": False, "update": {**_BEFORE, "trigger": trigger, "startedAt": 99}},
    )
    monkeypatch.setattr(tick.h, "core_update_log", lambda _vm: "")
    monkeypatch.setattr(tick.h, "wait_no_active_pfb_task", lambda _vm: None)
    return state, VM("")


def test_a_retry_that_removed_the_fail_marker_is_accepted_and_the_marker_cleanup_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state, vm = _retry_fixture(monkeypatch)

    tick.test_tick_asks_core_to_retry_a_failed_feed(vm)

    assert state["ticks"] == 1
    assert ("touch", tick._FAIL_MARKER) in state["ssh"], "the .fail marker must be planted before the tick"
    assert state["ssh"][-1] == ("rm", "-f", tick._FAIL_MARKER), "the planted .fail marker must be removed again"


def test_an_update_that_is_not_a_retry_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    _state, vm = _retry_fixture(monkeypatch, trigger="apply")

    with pytest.raises(AssertionError, match="must ask Core for a retry"):
        tick.test_tick_asks_core_to_retry_a_failed_feed(vm)


def test_a_retry_that_left_the_fail_marker_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    state, vm = _retry_fixture(monkeypatch, marker_left=True)

    with pytest.raises(AssertionError, match="the feed did not run again"):
        tick.test_tick_asks_core_to_retry_a_failed_feed(vm)
    assert state["ssh"][-1] == ("rm", "-f", tick._FAIL_MARKER), "the cleanup must run on a failure too"


def _reboot_ledger_fixture(
    monkeypatch: pytest.MonkeyPatch,
    *,
    preserve_probe: bool = True,
    own_row: bool = False,
    derived_cache: bool = False,
) -> tuple[dict[str, Any], tick.SmokeVM]:
    state: dict[str, Any] = {"archive": None, "ledger": {}, "sentinel": False, "tick_calls": 0}

    class VM(tick.SmokeVM):
        def ssh(self, *args: str, timeout: float = 60.0) -> Any:
            if args == ("date +%s",):
                return SimpleNamespace(returncode=0, stdout="100\n", stderr="")
            if args[:3] == ("rm", "-f", tick.h.ALIASARCHIVE + ".zst"):
                state["archive"] = None
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if args == ("/usr/bin/touch", tick._VAR_WIPE_SENTINEL):
                state["sentinel"] = True
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if args == ("test", "-e", tick._VAR_WIPE_SENTINEL):
                return SimpleNamespace(returncode=0 if state["sentinel"] else 1, stdout="", stderr="")
            if args == ("/sbin/mount",):
                return SimpleNamespace(returncode=0, stdout="tmpfs on /var (rw)\n", stderr="")
            if args == (tick._PHP, tick._PFB_PHP, "tick"):
                state["tick_calls"] += 1
                if own_row:
                    state["ledger"]["ss_refresh"] = {"last_run": 100, "next_due": 1000, "jitter": 0}
                if derived_cache:
                    state["ledger"]["_meta"] = {"schema": 1}
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            raise AssertionError(args)

    def write_entry(_vm: Any, job_key: str, last_run: int, next_due: int, jitter: int = 0) -> None:
        state["ledger"][job_key] = {"last_run": last_run, "next_due": next_due, "jitter": jitter}

    def php_eval(_vm: Any, _snippet: str) -> Any:
        state["archive"] = deepcopy(state["ledger"])
        return SimpleNamespace(returncode=0, stdout="OK", stderr="")

    def reboot(_vm: Any) -> None:
        state["ledger"] = deepcopy(state["archive"])
        state["sentinel"] = False
        if not preserve_probe:
            state["ledger"].pop(tick._REBOOT_LEDGER_PROBE, None)

    monkeypatch.setattr(tick, "_read_ledger", lambda _vm: deepcopy(state["ledger"]))
    monkeypatch.setattr(tick, "_write_ledger_entry", write_entry)
    monkeypatch.setattr(tick.h, "archive_exists", lambda *_args: state["archive"] is not None)
    monkeypatch.setattr(tick.h, "php_eval", php_eval)
    monkeypatch.setattr(tick.h, "reboot_vm", reboot)
    monkeypatch.setattr(tick.h, "wait_no_active_pfb_task", lambda _vm: None)
    return state, VM("")


def test_reboot_ledger_oracle_accepts_file_persistence_when_the_tick_keeps_no_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state, vm = _reboot_ledger_fixture(monkeypatch)

    tick.test_tick_reboot_persists_ledger(vm)

    assert state["tick_calls"] == 1
    assert tick._REBOOT_LEDGER_PROBE in state["ledger"]


def test_reboot_ledger_oracle_rejects_lost_persistence_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    _state, vm = _reboot_ledger_fixture(monkeypatch, preserve_probe=False)

    with pytest.raises(AssertionError, match="persistence probe missing after reboot"):
        tick.test_tick_reboot_persists_ledger(vm)


def test_reboot_ledger_oracle_rejects_a_tick_that_keeps_a_retired_duty_row(monkeypatch: pytest.MonkeyPatch) -> None:
    _state, vm = _reboot_ledger_fixture(monkeypatch, own_row=True)

    with pytest.raises(AssertionError, match="retired"):
        tick.test_tick_reboot_persists_ledger(vm)


def test_reboot_ledger_oracle_rejects_the_retired_derived_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    _state, vm = _reboot_ledger_fixture(monkeypatch, derived_cache=True)

    with pytest.raises(AssertionError, match="derived cache"):
        tick.test_tick_reboot_persists_ledger(vm)
