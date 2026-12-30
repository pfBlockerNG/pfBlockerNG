"""Off-appliance tests of the on-box probe window in pfB-DNS's restart and upgrade tests (issues #3566, #4986).

The live tests ask the proxy for a listed name all the time while Core restarts, then judge every answer.
That means something only when the log covers the restart to its end: these cases pin that
`_Probe.stop()` waits for an answer newer than the call; cleanup via `abort()` never waits.
"""

from __future__ import annotations

import pytest

from tests.smoke import helpers as h
from tests.smoke import test_smoke_dns_proxy as dns

PERIOD = 0.2  # the probe's pause between two questions (an answer takes a few ms on top)
ANSWER = f"NOERROR:{h.NULL_IP4}"


class _Clock:
    """Controlled time for `helpers`: `sleep` advances `monotonic`, everything else is the real module."""

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def __getattr__(self, name: str) -> object:
        import time

        return getattr(time, name)


class _Guest:
    """The probe's log as the loop writes it on a guest: one row per PERIOD of the clock, from its first question."""

    def __init__(self, clock: _Clock) -> None:
        self.clock = clock
        self.began = clock.now
        self.killed: float | None = None
        self.silent_until = 0.0  # no answer before this time

    def log(self) -> str:
        end = self.clock.now if self.killed is None else self.killed
        count = int((end - self.began) / PERIOD + 1e-9) + 1
        asked = [self.began + i * PERIOD for i in range(count)]
        return "".join(
            f"{1_794_000_000 + int(at)} {'NONE:-' if 0 < at < self.silent_until else ANSWER}\n" for at in asked
        )


@pytest.fixture
def guest(monkeypatch: pytest.MonkeyPatch) -> tuple[_Clock, _Guest, dns._Probe]:
    clock = _Clock()
    guest = _Guest(clock)
    monkeypatch.setattr(h, "time", clock)
    monkeypatch.setattr(dns, "_cat", lambda _vm, _path: guest.log())

    def sh(_vm: object, script: str, **_kw: object) -> object:
        if "pkill" in script and guest.killed is None:
            guest.killed = clock.now
        return type("Done", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(dns, "_sh", sh)
    probe = dns._Probe(object(), "listed.example")  # type: ignore[arg-type]
    return clock, guest, probe


def test_the_stop_waits_for_the_end_of_the_silence(guest: tuple[_Clock, _Guest, dns._Probe]) -> None:
    """The log's last rows are misses (Core is still away for the probe): the stop waits until the VIP is back."""
    clock, guest_, probe = guest
    guest_.silent_until = 6.0
    clock.now += 4.0  # the restart
    rows = probe.stop()
    assert dns._answered(rows[-1].partition(" ")[2], h.NULL_IP4), rows
    assert dns._dns_gap(rows, h.NULL_IP4) == 6, rows


def test_the_stop_waits_for_an_answer_newer_than_the_call(guest: tuple[_Clock, _Guest, dns._Probe]) -> None:
    """A log full of answers may still miss the end of the restart: one more answer, and no longer wait than that."""
    clock, guest_, probe = guest
    clock.now += 2.0
    before = len(guest_.log().splitlines())
    rows = probe.stop()
    assert len(rows) > before, rows
    assert clock.now < 3.0, "the stop waited on after the new answer"


def test_a_failed_read_does_not_let_an_old_answer_end_the_stop(
    guest: tuple[_Clock, _Guest, dns._Probe], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first read of the log fails: the answers already in it are still old ones."""
    clock, guest_, probe = guest
    guest_.silent_until = 6.0
    clock.now += 4.0
    reads = iter([None])
    monkeypatch.setattr(dns, "_cat", lambda _vm, _path: next(reads, guest_.log()))
    rows = probe.stop()
    assert clock.now >= 6.0, f"stopped at {clock.now} s, before the VIP was back"
    assert dns._answered(rows[-1].partition(" ")[2], h.NULL_IP4), rows


def test_a_log_that_cannot_be_read_at_the_end_is_a_failure(
    guest: tuple[_Clock, _Guest, dns._Probe], monkeypatch: pytest.MonkeyPatch
) -> None:
    """No row says nothing about the answers: the stop must not hand out an empty log."""
    _clock, guest_, probe = guest
    monkeypatch.setattr(dns, "_cat", lambda _vm, _path: guest_.log() if guest_.killed is None else None)
    with pytest.raises(AssertionError, match="could not be read"):
        probe.stop()


def test_the_cleanup_stop_kills_at_once(guest: tuple[_Clock, _Guest, dns._Probe]) -> None:
    """The `finally` of a failed test stops the probe without waiting; a second stop returns the first read."""
    clock, _guest, probe = guest
    rows = probe.abort()
    assert clock.now == 0.0, "the cleanup stop waited on the clock"
    assert len(rows) == 1
    clock.now += 5.0
    assert probe.abort() == rows


def test_a_loop_that_logs_no_new_answer_fails_loudly_and_is_still_killed(
    guest: tuple[_Clock, _Guest, dns._Probe],
) -> None:
    """A loop that cannot log (the guest hung) is a failure of the wait, not a silent short read; the loop is killed."""
    clock, guest_, probe = guest
    guest_.log = lambda: ""  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="stuck/environment"):
        probe.stop()
    assert guest_.killed is not None, "the probe loop was left running after the wait gave up"
    assert 29.0 <= clock.now <= 31.0, f"expected the 30 s watchdog, got {clock.now} s"
