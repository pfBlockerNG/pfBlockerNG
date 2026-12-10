"""Off-appliance regression tests for the metrics smoke tests' lane oracle (issue #4560).

Core's log keeps the lines of a Core that was stopped and started again. Only the running Core's lines say whether its
metrics lane runs: a skip logged by a stopped Core must not make the switch-off tests wait for a runs-again line that
the running Core, whose lane never flipped, has no reason to log.
"""

from __future__ import annotations

import pytest

from tests.smoke import test_smoke_metrics as metrics

_STOPPED_CORE = """\
pfb_outpost: 2026/12/10 22:26:54 serving the API on /var/run/pfb_core/api.sock
pfb_core: 2026/12/10 22:26:54 settings: adapter revision 2147249526766322
pfb_core: 2026/12/10 22:26:54 serving API v1 on the Outpost's link for uid 0
pfb_core: 2026/12/10 22:27:00 the metrics lane skips its runs: the package is disabled or the export is off
pfb_core: 2026/12/10 22:27:01 stopped
pfb_outpost: 2026/12/10 22:27:01 stopped
"""
_RUNNING_CORE = """\
pfb_outpost: 2026/12/10 22:27:07 serving the API on /var/run/pfb_core/api.sock
pfb_core: 2026/12/10 22:27:08 settings: adapter revision 2506103624016835
pfb_core: 2026/12/10 22:27:08 serving API v1 on the Outpost's link for uid 0
"""
_SKIP = "pfb_core: 2026/12/10 22:28:00 the metrics lane skips its runs: the package is disabled or the export is off\n"
_RUNS = "pfb_core: 2026/12/10 22:29:00 the metrics lane runs again: the package is enabled and the export is on\n"


def _core_log(monkeypatch: pytest.MonkeyPatch, text: str) -> metrics.SmokeVM:
    def count_log_marker(_vm: object, path: str, marker: str, *, timeout: float = 30.0) -> int:
        assert path == metrics._CORE_LOG
        return text.count(marker)

    def read_log_file(_vm: object, path: str, *, timeout: float = 30.0) -> str:
        assert path == metrics._CORE_LOG
        return text

    monkeypatch.setattr(metrics, "_MINUTE_CAP", 0.3)
    monkeypatch.setattr(metrics.h, "count_log_marker", count_log_marker)
    monkeypatch.setattr(metrics.h, "read_log_file", read_log_file)
    return metrics.SmokeVM("")


def test_a_skip_a_stopped_core_logged_does_not_hold_the_running_cores_lane(monkeypatch: pytest.MonkeyPatch) -> None:
    vm = _core_log(monkeypatch, _STOPPED_CORE + _RUNNING_CORE)

    assert metrics._await_lane_running(vm) == 0


def test_the_running_cores_own_skip_still_holds_the_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    vm = _core_log(monkeypatch, _STOPPED_CORE + _RUNNING_CORE + _SKIP)

    with pytest.raises(RuntimeError, match="metrics lane running"):
        metrics._await_lane_running(vm)


def test_the_running_cores_skip_then_runs_again_lets_the_wait_through(monkeypatch: pytest.MonkeyPatch) -> None:
    vm = _core_log(monkeypatch, _STOPPED_CORE + _RUNNING_CORE + _SKIP + _RUNS)

    assert metrics._await_lane_running(vm) == 1


def test_a_skip_after_the_baseline_ends_the_skip_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    vm = _core_log(monkeypatch, _STOPPED_CORE + _RUNNING_CORE + _SKIP)

    metrics._await_lane_skip(vm, 0)
