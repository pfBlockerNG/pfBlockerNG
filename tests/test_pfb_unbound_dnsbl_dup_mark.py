"""The duplicate mark of a dnsbl.log row always refers to the row written just before it (#5277).

Column 10 of a dnsbl.log row is ``+`` for a new event and ``-`` for a repeat of the event on the
row before it. The DNSBL table on Reports > Alerts shows no row for a ``-`` and adds it to the
count of the nearest ``+`` row above it, without comparing the two. So a ``-`` row must follow a
row of its own event:

- an IDN alert row (``_log_idn_alert()``) or an upstream block row (``_log_upstream_block()``)
  ends a run of repeated blocks, so the next repeat is a ``+`` again;
- the mark is chosen and the row queued in one step, so a row written by another thread cannot
  land between a repeat and the row it repeats.
"""

from __future__ import annotations

import threading
import types
from collections.abc import Callable
from typing import Any

import pytest

import pfb_unbound

CLIENT_REPEAT = "192.0.2.66"
CLIENT_OTHER = "192.0.2.50"
REPEATED_NAME = "c2.blocked.example"
OTHER_NAME = "ads.blocked.example"
ALERT_NAME = "xn--bnk-1ce.example"

# Columns of a dnsbl.log row read here.
NAME, CLIENT, B_TYPE, MARK = 2, 3, 5, 9

# Deadlock guard only: a thread that never reaches its row fails the test loudly.
GUARD_SECONDS = 10.0


def _decision() -> Any:
    return pfb_unbound.DnsblDecision(
        is_found=True,
        in_whitelist=False,
        in_hsts=False,
        null_blocking=False,
        nxdomain=False,
        log_type="1",
        b_type="DNSBL",
        p_type="Python",
        feed="feedX",
        group="groupY",
        b_eval="blocked.example",
    )


def _block(name: str = REPEATED_NAME, client: str = CLIENT_REPEAT) -> None:
    qstate = types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str=name + ".", qtype_str="A"),
        return_msg=None,
    )
    pfb_unbound.get_details_dnsbl("dnsbl", None, qstate, {"pfb_addr": client}, _decision())


def _alert() -> None:
    pfb_unbound._log_idn_alert(ALERT_NAME, CLIENT_OTHER, ("IDN", "IDN_Alerts", "xn--bnk-1ce [bաnk] Armenian"), "A")


def _upstream_block() -> None:
    pfb_unbound._log_upstream_block(OTHER_NAME, CLIENT_OTHER, pfb_unbound.UpstreamBlock("NXRA", "NXRA", ""), "A")


def _other_block() -> None:
    _block(OTHER_NAME, CLIENT_OTHER)


OTHER_ROWS: dict[str, Callable[[], None]] = {
    "idn-alert": _alert,
    "upstream-block": _upstream_block,
    "block-of-another-client": _other_block,
}


@pytest.fixture
def rows(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    # Given DNSBL logging on, no statistics databases, and dnsbl.log rows captured in order
    monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
    captured: list[list[str]] = []

    def capture(path: str, line: str) -> None:
        if path.endswith("dnsbl.log"):
            captured.append(line.split(","))

    monkeypatch.setattr(pfb_unbound, "pfb_log", capture)
    return captured


def _marks(rows: list[list[str]]) -> str:
    return "".join(row[MARK] for row in rows)


def _assert_repeats_follow_their_event(rows: list[list[str]]) -> None:
    # The Alerts page counts a "-" row on the row above it, so that row must be of the same event.
    for i, row in enumerate(rows):
        if row[MARK] != "-":
            continue
        above = rows[i - 1] if i else None
        assert above is not None and (above[NAME], above[CLIENT], above[B_TYPE]) == (
            row[NAME],
            row[CLIENT],
            row[B_TYPE],
        ), f"row {i} {row!r} is marked a repeat, but the row above it is {above!r}"


@pytest.mark.parametrize("write_other", list(OTHER_ROWS.values()), ids=list(OTHER_ROWS))
def test_a_row_of_another_event_ends_a_run_of_repeats(rows: list[list[str]], write_other: Any) -> None:
    # When a client repeats a block, another row is written, and the client repeats it again
    _block()
    _block()
    write_other()
    _block()
    _block()

    # Then the first repeat after that row starts a new run of its own
    assert _marks(rows) == "+-++-", f"expected marks '+-++-', got {_marks(rows)!r} in {rows!r}"
    _assert_repeats_follow_their_event(rows)


def test_alert_rows_are_never_repeats(rows: list[list[str]]) -> None:
    # When the same alert is written twice in a row
    _alert()
    _alert()

    # Then both rows are new events, as before, and a block after them is new too
    _block()
    assert _marks(rows) == "+++", f"expected marks '+++', got {_marks(rows)!r} in {rows!r}"


def test_repeats_still_follow_their_event_without_other_rows(rows: list[list[str]]) -> None:
    # When a client repeats a block with nothing in between
    _block()
    _block()
    _block()

    # Then the run is one new row and its repeats, as before
    assert _marks(rows) == "+--", f"expected marks '+--', got {_marks(rows)!r} in {rows!r}"


class _WatchedLock:
    """A lock that tells a condition when a thread starts waiting for it."""

    def __init__(self, progress: threading.Condition) -> None:
        self._lock = threading.Lock()
        self._progress = progress
        self.waiting = False

    def _wait(self) -> None:
        with self._progress:
            self.waiting = True
            self._progress.notify_all()
        self._lock.acquire()

    def __enter__(self) -> bool:
        if not self._lock.acquire(blocking=False):
            self._wait()
        return True

    def __exit__(self, *exc: object) -> None:
        self._lock.release()


@pytest.mark.parametrize("write_other", list(OTHER_ROWS.values()), ids=list(OTHER_ROWS))
def test_a_row_written_meanwhile_does_not_land_between_a_repeat_and_its_event(
    monkeypatch: pytest.MonkeyPatch, write_other: Any
) -> None:
    # Given a client whose block is already logged, and a lock the writers can be watched on
    monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
    progress = threading.Condition()
    lock = _WatchedLock(progress)
    monkeypatch.setattr(pfb_unbound, "_dnsbl_log_lock", lock, raising=False)
    rows: list[list[str]] = []
    other_done = threading.Event()
    errors: list[BaseException] = []
    other: list[threading.Thread] = []

    def run_other() -> None:
        try:
            write_other()
        except BaseException as e:  # reported by the main thread
            errors.append(e)
        finally:
            other_done.set()
            with progress:
                progress.notify_all()

    def capture(path: str, line: str) -> None:
        fields = line.split(",")
        if fields[CLIENT] == CLIENT_REPEAT and fields[MARK] == "-" and not other:
            # When the repeat's mark is chosen and, before its row is queued, another thread
            # writes a row: let it run until it has written that row or waits for the writer.
            other.append(threading.Thread(target=run_other, daemon=True))
            other[0].start()
            with progress:
                reached = progress.wait_for(lambda: other_done.is_set() or lock.waiting, GUARD_SECONDS)
            assert reached, "the other writer neither finished nor waited for the lock"
        rows.append(fields)

    monkeypatch.setattr(pfb_unbound, "pfb_log", capture)

    _block()
    _block()
    assert other, "the repeat was never logged"
    other[0].join(GUARD_SECONDS)
    assert not other[0].is_alive(), "the other writer did not finish"
    assert errors == [], f"the other writer failed: {errors!r}"

    # Then the repeat sits right under the row it repeats, and the other row comes after it
    assert len(rows) == 3, f"expected 3 rows, got {rows!r}"
    _assert_repeats_follow_their_event(rows)
    assert rows[1][CLIENT] == CLIENT_REPEAT, f"expected the repeat second, got {rows!r}"
