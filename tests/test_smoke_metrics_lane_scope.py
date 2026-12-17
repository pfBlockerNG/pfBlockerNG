"""Off-appliance regression tests for the metrics smoke tests' lane oracle (issue #4560).

Core's log keeps the lines of a Core that was stopped and started again. Only the running Core's lines say whether its
metrics lane runs: a skip logged by a stopped Core must not make the switch-off tests wait for a runs-again line that
the running Core, whose lane never flipped, has no reason to log. The guest commands run here for real, against a copy
of the log.
"""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tests.smoke import test_smoke_metrics as metrics

_STOPPED_CORE = """\
pfb_outpost: 2026/12/10 22:26:54 serving the API on /var/run/pfb_core/api.sock
pfb_core: 2026/12/10 22:26:54 settings: adapter revision 2147249526766322
pfb_core: 2026/12/10 22:26:54 serving API v1 on the Outpost's link for uids [0]
pfb_core: 2026/12/10 22:27:00 the metrics lane skips its runs: the package is disabled or the export is off
pfb_core: 2026/12/10 22:27:01 stopped
pfb_outpost: 2026/12/10 22:27:01 stopped
"""
_RUNNING_CORE = """\
pfb_outpost: 2026/12/10 22:27:07 serving the API on /var/run/pfb_core/api.sock
pfb_core: 2026/12/10 22:27:08 settings: adapter revision 2506103624016835
pfb_core: 2026/12/10 22:27:08 serving API v1 on the Outpost's link for uids [0]
"""
_SKIP = "pfb_core: 2026/12/10 22:28:00 the metrics lane skips its runs: the package is disabled or the export is off\n"
_RUNS = "pfb_core: 2026/12/10 22:29:00 the metrics lane runs again: the package is enabled and the export is on\n"


def _core_log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, text: str) -> tuple[Path, metrics.SmokeVM]:
    log = tmp_path / "core.log"
    log.write_text(text)

    class VM(metrics.SmokeVM):
        def ssh(self, *args: str, timeout: float = 60.0) -> Any:
            command = " ".join(args).replace(metrics._CORE_LOG, shlex.quote(str(log)))
            return subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True, timeout=timeout)

    monkeypatch.setattr(metrics, "_MINUTE_CAP", 0.3)
    return log, VM("")


def test_a_skip_a_stopped_core_logged_does_not_hold_the_running_cores_lane(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _log, vm = _core_log(monkeypatch, tmp_path, _STOPPED_CORE + _RUNNING_CORE)

    metrics._await_lane_running(vm)


def test_the_running_cores_own_skip_still_holds_the_wait(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _log, vm = _core_log(monkeypatch, tmp_path, _STOPPED_CORE + _RUNNING_CORE + _SKIP)

    with pytest.raises(RuntimeError, match="metrics lane running"):
        metrics._await_lane_running(vm)


def test_a_skip_after_the_running_wait_ends_the_skip_wait(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    log, vm = _core_log(monkeypatch, tmp_path, _STOPPED_CORE + _RUNNING_CORE + _SKIP + _RUNS)
    baseline = metrics._await_lane_running(vm)
    log.write_text(log.read_text() + _SKIP)

    metrics._await_lane_skip(vm, baseline)


def test_no_new_skip_holds_the_skip_wait(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _log, vm = _core_log(monkeypatch, tmp_path, _STOPPED_CORE + _RUNNING_CORE + _SKIP + _RUNS)
    baseline = metrics._await_lane_running(vm)

    with pytest.raises(RuntimeError, match="metrics lane skips"):
        metrics._await_lane_skip(vm, baseline)


def test_a_core_restarted_after_the_running_wait_ends_the_skip_wait_with_its_first_skip(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    log, vm = _core_log(monkeypatch, tmp_path, _STOPPED_CORE + _RUNNING_CORE + _SKIP + _RUNS)
    baseline = metrics._await_lane_running(vm)
    log.write_text(log.read_text() + _RUNNING_CORE + _SKIP)

    metrics._await_lane_skip(vm, baseline)


def test_a_log_with_no_core_start_line_fails_loudly(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _log, vm = _core_log(monkeypatch, tmp_path, _SKIP + _RUNS)

    with pytest.raises(RuntimeError, match="no line of Core starting"):
        metrics._await_lane_running(vm)


def test_an_unreadable_log_fails_loudly(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    log, vm = _core_log(monkeypatch, tmp_path, _STOPPED_CORE + _RUNNING_CORE)
    log.unlink()

    with pytest.raises(RuntimeError, match="cannot read"):
        metrics._await_lane_running(vm)


def _replies(monkeypatch: pytest.MonkeyPatch, *replies: tuple[int, str]) -> metrics.SmokeVM:
    pending = list(replies)

    class VM(metrics.SmokeVM):
        def ssh(self, *args: str, timeout: float = 60.0) -> Any:
            returncode, stdout = pending.pop(0) if len(pending) > 1 else pending[0]
            return subprocess.CompletedProcess(args, returncode, stdout, "")

    monkeypatch.setattr(metrics, "_MINUTE_CAP", 0.3)
    return VM("")


def test_the_running_baseline_is_the_sample_that_showed_the_lane_running(monkeypatch: pytest.MonkeyPatch) -> None:
    vm = _replies(monkeypatch, (0, "2 0 0\n"), (0, "2 1 0\n"))

    assert metrics._await_lane_running(vm) == (2, 0)


def test_a_failed_read_that_printed_counts_fails_loudly(monkeypatch: pytest.MonkeyPatch) -> None:
    vm = _replies(monkeypatch, (255, "1 0 0\n"))

    with pytest.raises(RuntimeError, match="cannot read"):
        metrics._await_lane_running(vm)
