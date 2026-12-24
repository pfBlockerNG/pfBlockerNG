"""Issue #5951: the end of a timed ``addbypass`` does not undo a later command for the address.

``addbypass <ip> <seconds>`` exempts an address for a while. A later ``addbypass <ip>``
without a duration exempts it with no end, and a later ``removebypass <ip>`` ends the
exemption at once: when the earlier seconds are over, the address keeps what the last
command gave it. A Group Policy exemption of the address stays as well (#5152), and a
timer started before the module was loaded again does not change the new state.

The timer is captured when the command starts it and run at once, so no test waits on a
clock. Pure pytest, no live Unbound.
"""

from __future__ import annotations

from collections import defaultdict
from configparser import ConfigParser
from typing import Any

import pytest

import pfb_unbound as P

ADDR = "198.51.100.9"


@pytest.fixture
def timers(monkeypatch: Any) -> list[tuple[str, Any, Any, Any]]:
    """Capture each timer the command starts instead of running it on a thread. A captured timer counts as a
    running thread of its name until _end() runs it, as the thread does until its seconds are over."""
    started: list[tuple[str, Any, Any, Any]] = []
    running.clear()

    def start(name: str, fcall: Any, arg1: Any, arg2: Any) -> bool:
        started.append((name, fcall, arg1, arg2))
        running.append(name)
        return True

    P.pfb["mod_threading"] = True
    monkeypatch.setattr(P, "python_control_thread", lambda name: name in running)
    monkeypatch.setattr(P, "python_control_start_thread", start)
    return started


running: list[str] = []


def _command(*words: str) -> str:
    applied, msg = P.pfb_apply_control_command(["python_control", *words])
    assert applied is True, msg
    return msg


def _end(timer: tuple[str, Any, Any, Any]) -> None:
    """Run a captured timer to its end, as its thread does once its seconds are over."""
    name, fcall, _duration, arg = timer
    fcall(0, arg)
    running.remove(name)


def _configure(*rows: str) -> None:
    config = ConfigParser()
    config.add_section("GP_Bypass_List")
    for number, row in enumerate(rows):
        config.set("GP_Bypass_List", str(number), row)
    P._load_gp_bypass_list(config)


def _exempt() -> bool:
    return P.gpListDB.get(ADDR) is not None


def test_a_later_untimed_addbypass_keeps_the_address_exempt_when_the_timer_ends(
    timers: list[tuple[str, Any, Any, Any]],
) -> None:
    # Given: a timed addbypass exempted the address, and an addbypass without a duration followed it
    assert not _exempt()
    _command("addbypass", ADDR, "60")
    _command("addbypass", ADDR)
    assert len(timers) == 1, [t[0] for t in timers]

    # When: the timed command's seconds are over
    _end(timers.pop())

    # Then: the untimed exemption stays
    assert _exempt(), "the timer ended the later untimed exemption: {}".format(dict(P.gpListDB))


def test_removebypass_then_addbypass_keeps_the_address_exempt_when_the_timer_ends(
    timers: list[tuple[str, Any, Any, Any]],
) -> None:
    # Given: a timed addbypass, then removebypass, then addbypass without a duration
    _command("addbypass", ADDR, "60")
    _command("removebypass", ADDR)
    assert not _exempt(), "removebypass ends the exemption at once"
    _command("addbypass", ADDR)

    # When: the timed command's seconds are over
    _end(timers.pop())

    # Then: the last command decides
    assert _exempt(), "the timer ended the exemption the last command gave: {}".format(dict(P.gpListDB))


def test_removebypass_leaves_the_address_blocked_when_the_timer_ends(timers: list[tuple[str, Any, Any, Any]]) -> None:
    # Given: a timed addbypass, then removebypass
    _command("addbypass", ADDR, "60")
    _command("removebypass", ADDR)

    # When: the timed command's seconds are over
    _end(timers.pop())

    # Then: the address stays blocked
    assert not _exempt(), "the timer exempted the address again: {}".format(dict(P.gpListDB))


def test_a_group_policy_exemption_stays_when_a_later_command_and_the_timer_end(
    timers: list[tuple[str, Any, Any, Any]],
) -> None:
    # Given: the address is listed in [GP_Bypass_List], and a timed then an untimed addbypass named it
    _configure(ADDR)
    _command("addbypass", ADDR, "60")
    _command("addbypass", ADDR)

    # When: the timed command's seconds are over
    if timers:
        _end(timers.pop())

    # Then: the configured exemption stays
    assert _exempt(), "the configured exemption was removed: {}".format(dict(P.gpListDB))


@pytest.mark.parametrize("configured", [False, True], ids=["added-after-the-restart", "configured-after-the-restart"])
def test_a_timer_from_before_a_module_restart_leaves_the_new_exemption(
    configured: bool, timers: list[tuple[str, Any, Any, Any]]
) -> None:
    # Given: a timed addbypass exempted the address, then the module was loaded again: it rebuilds its exemptions
    # from its configuration (init_standard()), and an untimed addbypass or the configuration exempts the address
    _command("addbypass", ADDR, "60")
    earlier = timers.pop()
    P.gpListDB = defaultdict(str)
    if configured:
        _configure(ADDR)
    else:
        _configure()
        _command("addbypass", ADDR)
    assert _exempt()

    # When: the timer started before the restart ends
    _end(earlier)

    # Then: the exemption of the new state stays
    assert _exempt(), "a timer from before the restart removed the new exemption: {}".format(dict(P.gpListDB))


def test_a_second_timed_addbypass_is_refused_while_the_first_runs(timers: list[tuple[str, Any, Any, Any]]) -> None:
    # Given: a timed addbypass exempted the address, and its seconds are not over
    _command("addbypass", ADDR, "60")

    # When: a second timed addbypass names the address
    applied, msg = P.pfb_apply_control_command(["python_control", "addbypass", ADDR, "120"])

    # Then: it is refused, and the first command's end stands
    assert applied is False, msg
    assert msg.endswith("Previous call still in progress"), msg
    assert len(timers) == 1, [t[0] for t in timers]
    _end(timers.pop())
    assert not _exempt(), "the first timer did not end the exemption: {}".format(dict(P.gpListDB))


@pytest.mark.parametrize("between", ["removebypass", "addbypass"])
def test_a_timed_addbypass_after_a_later_command_runs_its_own_time(
    between: str, timers: list[tuple[str, Any, Any, Any]]
) -> None:
    # Given: a timed addbypass, then a removebypass or an untimed addbypass of the address, then a timed addbypass again
    _command("addbypass", ADDR, "60")
    _command(between, ADDR)
    msg = _command("addbypass", ADDR, "60")
    assert msg.endswith("for 60 second(s)"), msg
    assert len(timers) == 2, [t[0] for t in timers]
    first, second = timers

    # When: the first command's seconds are over
    _end(first)

    # Then: the address is still exempt
    assert _exempt(), "the first timer ended the exemption of the later commands: {}".format(dict(P.gpListDB))

    # And when the second command's seconds are over, the address is blocked again after a removebypass, and stays
    # exempt after the untimed addbypass
    _end(second)
    assert _exempt() is (between == "addbypass"), "after the second timer: {}".format(dict(P.gpListDB))
