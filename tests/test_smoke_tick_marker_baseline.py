"""Off-appliance regression tests for the oracles of the tick smoke tests (issues #3941, #4599).

The maintenance test must reject a maintenance run that asks Core for an Update or settles the pending change or the
failed feed itself; the reboot test must see the ledger's probe survive and no retired schedule row come back.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
from copy import deepcopy
from types import SimpleNamespace
from typing import Any

import pytest

from tests.smoke import test_smoke_tick as tick

_FEED_ID = "0f8fad5b-d9cb-469f-a165-70867728950e"
_FAIL_MARKER = f"{tick.h.PFB_COREDBDIR}/original/{_FEED_ID}.fail"
_BEFORE = {"trigger": "apply", "startedAt": 90, "finishedAt": 91, "result": "success"}


def _maintenance_fixture(
    monkeypatch: pytest.MonkeyPatch, *, asks: bool = False, settles: bool = False, consumes: bool = False
) -> tuple[dict[str, Any], tick.SmokeVM]:
    state: dict[str, Any] = {"ssh": [], "runs": 0, "update": _BEFORE, "pending": True, "marker": False}

    class VM(tick.SmokeVM):
        def ssh(self, *args: str, timeout: float = 60.0) -> Any:
            state["ssh"].append(args)
            if args == ("touch", _FAIL_MARKER):
                state["marker"] = True
            if args == ("test", "-e", _FAIL_MARKER):
                return SimpleNamespace(returncode=0 if state["marker"] else 1, stdout="", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

    @contextlib.contextmanager
    def scheduled_on(_vm: Any) -> Iterator[None]:
        yield

    def run_maintenance(_vm: Any) -> SimpleNamespace:
        state["runs"] += 1
        if asks:
            state["update"] = {**_BEFORE, "trigger": "apply", "startedAt": 99}
        if settles:
            state["pending"] = False
        if consumes:
            state["marker"] = False
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(tick.h, "run_maintenance", run_maintenance)
    monkeypatch.setattr(tick.h, "feed_stem", lambda _vm, _family, _name: _FEED_ID)
    monkeypatch.setattr(tick, "_pending_apply", lambda _vm: state["pending"])
    monkeypatch.setattr(tick.h, "scheduled_updates_on", scheduled_on)
    monkeypatch.setattr(tick.h, "php_eval", lambda _vm, _snippet: SimpleNamespace(returncode=0, stdout="OK", stderr=""))
    monkeypatch.setattr(tick.h, "core_update_view", lambda _vm: {"update": state["update"]})
    monkeypatch.setattr(tick.h, "apply_update", lambda _vm: state.setdefault("settled", True))
    monkeypatch.setattr(tick.h, "wait_no_active_pfb_task", lambda _vm: None)
    return state, VM("")


def test_a_maintenance_that_asks_nothing_and_leaves_both_is_accepted_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state, vm = _maintenance_fixture(monkeypatch)

    tick.test_maintenance_asks_core_for_no_update(vm)

    assert state["runs"] == 1
    assert ("rm", "-f", _FAIL_MARKER) in state["ssh"], "the planted .fail marker must be removed again"
    assert state.get("settled"), "the change the test marked must be settled again"


def test_a_maintenance_that_asks_core_for_an_update_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    _state, vm = _maintenance_fixture(monkeypatch, asks=True)

    with pytest.raises(AssertionError, match="asked Core for an Update"):
        tick.test_maintenance_asks_core_for_no_update(vm)


def test_a_maintenance_that_settles_the_change_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    _state, vm = _maintenance_fixture(monkeypatch, settles=True)

    with pytest.raises(AssertionError, match="settled the pending change"):
        tick.test_maintenance_asks_core_for_no_update(vm)


def test_a_maintenance_that_consumes_the_fail_marker_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    state, vm = _maintenance_fixture(monkeypatch, consumes=True)

    with pytest.raises(AssertionError, match="consumed the .fail marker"):
        tick.test_maintenance_asks_core_for_no_update(vm)
    assert ("rm", "-f", _FAIL_MARKER) in state["ssh"], "the cleanup must run on a failure too"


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
            if args == (tick.h.PHP_BIN, "-f", tick.h.PFB_INC, "core_maintenance"):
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
