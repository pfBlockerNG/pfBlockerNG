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

import logging
import queue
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


def _block(name: str = REPEATED_NAME, client: str = CLIENT_REPEAT, decision: Any = None) -> None:
    qstate = types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str=name + ".", qtype_str="A"),
        return_msg=None,
    )
    pfb_unbound.get_details_dnsbl("dnsbl", None, qstate, {"pfb_addr": client}, decision or _decision())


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
    # When a client's block is logged, then the same alert twice in a row, then the block again
    _block()
    _alert()
    _alert()
    _block()

    # Then both alert rows are new events, as before, and the block after them is new too
    assert _marks(rows) == "++++", f"expected marks '++++', got {_marks(rows)!r} in {rows!r}"


def test_repeats_still_follow_their_event_without_other_rows(rows: list[list[str]]) -> None:
    # When a client repeats a block with nothing in between
    _block()
    _block()
    _block()

    # Then the run is one new row and its repeats, as before
    assert _marks(rows) == "+--", f"expected marks '+--', got {_marks(rows)!r} in {rows!r}"


def _filler() -> logging.LogRecord:
    return logging.LogRecord("filler", logging.INFO, "", 0, "filler", None, None)


def _dropping_queue(monkeypatch: pytest.MonkeyPatch, size: int) -> queue.Queue[logging.LogRecord]:
    # dnsbl.log rows go through the module's dropping queue handler, into a queue of this size
    monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
    monkeypatch.setitem(pfb_unbound.pfb, "log_dropped", 0)
    rows_queue: queue.Queue[logging.LogRecord] = queue.Queue(maxsize=size)
    logger = logging.getLogger("pfb.test.dnsbl-dup-mark")
    monkeypatch.setattr(logger, "handlers", [pfb_unbound._PfbDropQueueHandler(rows_queue)])
    monkeypatch.setattr(logger, "propagate", False)
    logger.setLevel(logging.INFO)
    monkeypatch.setitem(pfb_unbound.pfb_loggers, "/var/log/pfblockerng/dnsbl.log", logger)
    return rows_queue


def _drain(rows_queue: queue.Queue[logging.LogRecord], written: list[list[str]]) -> None:
    while not rows_queue.empty():
        written.append(rows_queue.get_nowait().getMessage().split(","))


def test_a_row_the_log_queue_drops_leaves_no_run_open(monkeypatch: pytest.MonkeyPatch) -> None:
    # Given dnsbl.log rows going through the module's dropping queue handler, with room for one row
    rows_queue = _dropping_queue(monkeypatch, 1)
    written: list[list[str]] = []

    def drain() -> None:
        _drain(rows_queue, written)

    # When another client's block is written, the client's block is dropped by a full queue,
    # and the client then repeats it
    _other_block()
    drain()
    rows_queue.put_nowait(_filler())
    _block()
    assert pfb_unbound.pfb["log_dropped"] == 1, "the client's first block was not dropped"
    rows_queue.get_nowait()
    _block()
    drain()

    # Then the repeat is written as a new row, not as a repeat under the other client's row
    assert [(row[CLIENT], row[MARK]) for row in written] == [(CLIENT_OTHER, "+"), (CLIENT_REPEAT, "+")], (
        f"expected the repeat as a new row, got {written!r}"
    )


def test_a_row_another_thread_loses_meanwhile_leaves_the_run_open(monkeypatch: pytest.MonkeyPatch) -> None:
    # Given room for the client's rows, and another log whose queue is full
    rows_queue = _dropping_queue(monkeypatch, 2)
    full_queue: queue.Queue[logging.LogRecord] = queue.Queue(maxsize=1)
    full_queue.put_nowait(_filler())
    other_log = pfb_unbound._PfbDropQueueHandler(full_queue)
    queue_row = pfb_unbound.pfb_log

    def queue_row_while_another_thread_loses_one(path: str, line: str) -> None:
        queue_row(path, line)
        other = threading.Thread(target=other_log.enqueue, args=(_filler(),), daemon=True)
        other.start()
        other.join(GUARD_SECONDS)
        assert not other.is_alive(), "the other thread did not return"

    monkeypatch.setattr(pfb_unbound, "pfb_log", queue_row_while_another_thread_loses_one)

    # When the client repeats a block while another thread's rows are dropped
    _block()
    _block()
    written: list[list[str]] = []
    _drain(rows_queue, written)

    # Then both of the client's rows were queued, and the repeat is still a repeat
    assert pfb_unbound.pfb["log_dropped"] == 2, "the other thread's rows were not dropped"
    assert _marks(written) == "+-", f"expected marks '+-', got {_marks(written)!r} in {written!r}"


class _Appends:
    """Stands in for open() in pfb_unbound: every append fails while ``failing`` is set."""

    def __init__(self, failing: bool) -> None:
        self.failing = failing
        self.lines: list[str] = []

    def __call__(self, path: str, mode: str = "r", encoding: str | None = None) -> Any:
        if self.failing:
            raise OSError("cannot append")
        return self

    def __enter__(self) -> Any:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def write(self, text: str) -> int:
        self.lines.append(text)
        return len(text)


@pytest.fixture
def no_log_pipeline(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    # Given the logging pipeline not running, so rows are appended to the file directly,
    # and the waits between append attempts recorded instead of taken
    monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
    monkeypatch.setattr(pfb_unbound, "pfb_loggers", {})
    waits: list[float] = []
    monkeypatch.setattr(pfb_unbound.time, "sleep", waits.append)
    return waits


def test_a_failed_direct_append_does_not_wait_while_the_lock_is_held(
    monkeypatch: pytest.MonkeyPatch, no_log_pipeline: list[float]
) -> None:
    # When a block's row cannot be appended
    monkeypatch.setattr(pfb_unbound, "open", _Appends(failing=True), raising=False)
    _block()

    # Then the writer gives up at once instead of waiting between retries with the lock held
    assert no_log_pipeline == [], f"expected no waits, got {no_log_pipeline!r}"


def test_other_logs_still_retry_a_failed_direct_append(
    monkeypatch: pytest.MonkeyPatch, no_log_pipeline: list[float]
) -> None:
    # When a row of another log cannot be appended
    monkeypatch.setattr(pfb_unbound, "open", _Appends(failing=True), raising=False)
    pfb_unbound.pfb_log("/var/log/pfblockerng/dns_reply.log", "row")

    # Then it is tried four times, with a wait after each failure, as before
    assert no_log_pipeline == [0.25] * 4, f"expected four waits, got {no_log_pipeline!r}"


def test_a_row_the_direct_append_loses_leaves_no_run_open(
    monkeypatch: pytest.MonkeyPatch, no_log_pipeline: list[float]
) -> None:
    # When another client's block is written, the client's block cannot be appended,
    # and the client then repeats it
    appends = _Appends(failing=False)
    monkeypatch.setattr(pfb_unbound, "open", appends, raising=False)
    _other_block()
    appends.failing = True
    _block()
    appends.failing = False
    _block()

    # Then the repeat is written as a new row, not as a repeat under the other client's row
    written = [line.rstrip("\n").split(",") for line in appends.lines]
    assert [(row[CLIENT], row[MARK]) for row in written] == [(CLIENT_OTHER, "+"), (CLIENT_REPEAT, "+")], (
        f"expected the repeat as a new row, got {written!r}"
    )


def test_the_writers_lock_keeps_other_threads_out() -> None:
    # Given the lock every dnsbl.log writer holds while it chooses its mark and queues its row
    lock = pfb_unbound._dnsbl_log_lock
    got: list[Any] = []

    def try_lock() -> None:
        try:
            got.append(lock.acquire(blocking=False))
        except Exception as e:  # a lock that cannot be taken at all is reported below
            got.append(e)

    # When another thread tries to take it while it is held
    with lock:
        other = threading.Thread(target=try_lock, daemon=True)
        other.start()
        other.join(GUARD_SECONDS)
    assert not other.is_alive(), "the other thread did not return"
    if got == [True]:
        lock.release()

    # Then that thread is kept out
    assert got == [False], f"expected the other thread to be kept out, got {got!r}"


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


class _DecisionThatCalls(pfb_unbound.DnsblDecision):
    """The same decision, which calls ``on_read`` the first time its text is read for the mark."""

    __qualname__ = "DnsblDecision"
    on_read: Callable[[], None] | None = None

    def __repr__(self) -> str:
        on_read, type(self).on_read = type(self).on_read, None
        if on_read is not None:
            on_read()
        return super().__repr__()


@pytest.mark.parametrize("write_other", list(OTHER_ROWS.values()), ids=list(OTHER_ROWS))
@pytest.mark.parametrize("meanwhile", ["mark-chosen", "row-queued"])
def test_a_row_written_meanwhile_does_not_land_between_a_repeat_and_its_event(
    monkeypatch: pytest.MonkeyPatch, write_other: Any, meanwhile: str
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

    def start_other() -> None:
        # Another thread writes a row: let it run until it has written that row or waits for the lock.
        other.append(threading.Thread(target=run_other, daemon=True))
        other[0].start()
        with progress:
            reached = progress.wait_for(lambda: other_done.is_set() or lock.waiting, GUARD_SECONDS)
        assert reached, "the other writer neither finished nor waited for the lock"

    def capture(path: str, line: str) -> None:
        fields = line.split(",")
        if meanwhile == "row-queued" and fields[CLIENT] == CLIENT_REPEAT and fields[MARK] == "-" and not other:
            start_other()
        rows.append(fields)

    monkeypatch.setattr(pfb_unbound, "pfb_log", capture)

    # When the client repeats its block, and another thread writes a row while the repeat's mark
    # is being chosen, or while its row is being queued
    _block()
    repeat = _DecisionThatCalls(**{f: getattr(_decision(), f) for f in pfb_unbound.DnsblDecision.__dataclass_fields__})
    if meanwhile == "mark-chosen":
        monkeypatch.setattr(_DecisionThatCalls, "on_read", start_other)
    _block(decision=repeat)
    assert other, "the repeat was never logged"
    other[0].join(GUARD_SECONDS)
    assert not other[0].is_alive(), "the other writer did not finish"
    assert errors == [], f"the other writer failed: {errors!r}"

    # Then the repeat sits right under the row it repeats, and the other row comes after it
    assert len(rows) == 3, f"expected 3 rows, got {rows!r}"
    _assert_repeats_follow_their_event(rows)
    assert rows[1][CLIENT] == CLIENT_REPEAT, f"expected the repeat second, got {rows!r}"
