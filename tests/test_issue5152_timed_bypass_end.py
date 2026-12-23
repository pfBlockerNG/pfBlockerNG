"""Issue #5152: when a timed ``addbypass`` ends, it removes only the exemption it added.

``addbypass <ip> <seconds>`` exempts an address for a while. When the timer ends, an
address that already had an exemption -- listed in ``[GP_Bypass_List]`` (in any spelling)
or added by an ``addbypass`` without a duration -- keeps it; an address the timed command
exempted loses it.

The timer is captured when the command starts it and run at once (duration 0), so no test
waits on a clock. Pure pytest, no live Unbound.
"""

from __future__ import annotations

from configparser import ConfigParser
from typing import Any

import pytest

import pfb_unbound as P


@pytest.fixture
def timers(monkeypatch: Any) -> list[tuple[str, Any, Any, Any]]:
    """Capture each timer the command starts instead of running it on a thread."""
    started: list[tuple[str, Any, Any, Any]] = []

    def start(name: str, fcall: Any, arg1: Any, arg2: Any) -> bool:
        started.append((name, fcall, arg1, arg2))
        return True

    P.pfb["mod_threading"] = True
    monkeypatch.setattr(P, "python_control_thread", lambda _name: False)
    monkeypatch.setattr(P, "python_control_start_thread", start)
    return started


def _configure(*rows: str) -> None:
    config = ConfigParser()
    config.add_section("GP_Bypass_List")
    for number, row in enumerate(rows):
        config.set("GP_Bypass_List", str(number), row)
    P._load_gp_bypass_list(config)


def _end_timer(timers: list[tuple[str, Any, Any, Any]]) -> None:
    """Run the one captured timer to its end, as its thread would after the duration."""
    assert len(timers) == 1, "timers started: {}".format([t[0] for t in timers])
    _name, fcall, _duration, key = timers.pop()
    fcall(0, key)


@pytest.mark.parametrize(
    ("configured", "typed", "key"),
    [
        ("192.0.2.10", "192.0.2.10", "192.0.2.10"),
        ("192.0.2.10/32", "192-0-2-10", "192.0.2.10"),
        ("2001:DB8:0::10", "2001:db8:0:0::10", "2001:db8::10"),
    ],
)
def test_timed_bypass_end_keeps_a_configured_exemption(
    configured: str, typed: str, key: str, timers: list[tuple[str, Any, Any, Any]]
) -> None:
    # Given: the address is listed in [GP_Bypass_List]
    _configure(configured)
    assert P.gpListDB.get(key) is not None, "configured entry missing: {}".format(dict(P.gpListDB))

    # When: a timed addbypass for it is applied and its timer ends
    applied, msg = P.pfb_apply_control_command(["python_control", "addbypass", typed, "60"])
    assert applied is True, msg
    _end_timer(timers)

    # Then: the configured exemption is still in place
    assert P.gpListDB.get(key) is not None, "configured exemption of {} removed: {}".format(key, dict(P.gpListDB))


def test_timed_bypass_end_keeps_an_untimed_exemption(timers: list[tuple[str, Any, Any, Any]]) -> None:
    # Given: an addbypass without a duration exempted the address
    applied, msg = P.pfb_apply_control_command(["python_control", "addbypass", "198.51.100.7"])
    assert applied is True, msg
    assert P.gpListDB.get("198.51.100.7") is not None

    # When: a timed addbypass for it is applied and its timer ends
    applied, msg = P.pfb_apply_control_command(["python_control", "addbypass", "198.51.100.7", "60"])
    assert applied is True, msg
    _end_timer(timers)

    # Then: the untimed exemption is still in place
    assert P.gpListDB.get("198.51.100.7") is not None, "untimed exemption removed: {}".format(dict(P.gpListDB))


def test_timed_bypass_end_removes_the_exemption_it_added(timers: list[tuple[str, Any, Any, Any]]) -> None:
    # Given: another address is configured; this one has no exemption
    _configure("192.0.2.10")
    assert P.gpListDB.get("198.51.100.20") is None

    # When: a timed addbypass for it is applied
    applied, msg = P.pfb_apply_control_command(["python_control", "addbypass", "198.51.100.20", "60"])
    assert applied is True, msg
    assert P.gpListDB.get("198.51.100.20") is not None, "timed exemption not added"

    # Then: its timer's end removes it and leaves the configured address alone
    _end_timer(timers)
    assert P.gpListDB.get("198.51.100.20") is None, "timed exemption kept: {}".format(dict(P.gpListDB))
    assert P.gpListDB.get("192.0.2.10") is not None, "configured exemption removed: {}".format(dict(P.gpListDB))
