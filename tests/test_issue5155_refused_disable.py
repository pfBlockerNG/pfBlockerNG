"""Issue #5155: a ``disable <seconds>`` command that is refused changes nothing.

``pfb_apply_control_command`` refuses a timed disable when its duration is out of range
(1-3600), when its timer cannot start, or while an earlier timed disable is still running.
A refused command leaves DNSBL on, and the reply says why; an accepted one turns it off.

Pure pytest, no live Unbound.
"""

from __future__ import annotations

from typing import Any

import pytest

import pfb_unbound as P


def _recorder(started: list[tuple[str, Any]]) -> Any:
    """A stand-in for python_control_start_thread that records (name, duration) and succeeds."""

    def start(name: str, _fcall: Any, arg1: Any, _arg2: Any) -> bool:
        started.append((name, arg1))
        return True

    return start


@pytest.mark.parametrize("duration", ["0", "3601", "60s", "-5"])
def test_disable_with_a_duration_out_of_range_leaves_dnsbl_on(duration: str, monkeypatch: Any) -> None:
    # Given: DNSBL is on and no timer would be started
    P.pfb["python_blacklist"] = True
    P.pfb["mod_threading"] = True
    started: list[tuple[str, Any]] = []
    monkeypatch.setattr(P, "python_control_start_thread", _recorder(started))

    # When: a disable command with an unusable duration is applied
    applied, msg = P.pfb_apply_control_command(["python_control", "disable", duration])

    # Then: it is refused with the reason, DNSBL stays on, and no timer starts
    assert applied is False, msg
    assert "out of range" in msg, msg
    assert P.pfb["python_blacklist"] is True, "DNSBL turned off by a refused command: {!r}".format(msg)
    assert started == [], "timer started: {}".format(started)


def test_disable_whose_timer_cannot_start_leaves_dnsbl_on(monkeypatch: Any) -> None:
    # Given: DNSBL is on and the timer thread cannot be started
    P.pfb["python_blacklist"] = True
    P.pfb["mod_threading"] = True
    monkeypatch.setattr(P, "python_control_thread", lambda _name: False)
    monkeypatch.setattr(P, "python_control_start_thread", lambda *_a: False)

    # When: a valid timed disable is applied
    applied, msg = P.pfb_apply_control_command(["python_control", "disable", "60"])

    # Then: it is refused with the reason and DNSBL stays on
    assert applied is False, msg
    assert "Thread failed" in msg, msg
    assert P.pfb["python_blacklist"] is True, "DNSBL turned off by a refused command: {!r}".format(msg)


def test_disable_while_an_earlier_timer_runs_changes_nothing(monkeypatch: Any) -> None:
    # Given: DNSBL is on (an enable followed an earlier timed disable whose timer still runs)
    P.pfb["python_blacklist"] = True
    P.pfb["mod_threading"] = True
    monkeypatch.setattr(P, "python_control_thread", lambda name: name == "sleep")
    started: list[tuple[str, Any]] = []
    monkeypatch.setattr(P, "python_control_start_thread", _recorder(started))

    # When: another timed disable is applied
    applied, msg = P.pfb_apply_control_command(["python_control", "disable", "60"])

    # Then: it is refused with the reason, DNSBL stays on, and no second timer starts
    assert applied is False, msg
    assert "Previous call still in progress" in msg, msg
    assert P.pfb["python_blacklist"] is True, "DNSBL turned off by a refused command: {!r}".format(msg)
    assert started == [], "timer started: {}".format(started)


def test_accepted_timed_disable_turns_dnsbl_off(monkeypatch: Any) -> None:
    # Given: DNSBL is on and the timer can start
    P.pfb["python_blacklist"] = True
    P.pfb["mod_threading"] = True
    monkeypatch.setattr(P, "python_control_thread", lambda _name: False)
    started: list[tuple[str, Any]] = []
    monkeypatch.setattr(P, "python_control_start_thread", _recorder(started))

    # When: a valid timed disable is applied
    applied, msg = P.pfb_apply_control_command(["python_control", "disable", "60"])

    # Then: DNSBL is off and one timer runs for the duration
    assert applied is True, msg
    assert msg == "Python_control: DNSBL disabled for 60 second(s)", msg
    assert P.pfb["python_blacklist"] is False
    assert started == [("sleep", 60)], "timers: {}".format(started)
