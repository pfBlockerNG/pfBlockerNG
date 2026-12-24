"""dnsbl.log readers accept a row only once that row ends with a line break (issue #5875).

A row paused mid-write is returned whole on the next poll, including a pause inside a multi-byte character. A
finished row is taken while a later row is still unfinished. A finished row with too few fields is returned
unchanged by dnsbl_rows and rejected at once by the upstream-block reader, whose message shows that row. No row,
or a row that never ends, fails at the watchdog and the message shows the unfinished text.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Literal

import pytest
import test_gateway_e2e
import test_gateway_upstream_blocks
from frontend_helpers import WATCHDOG
from test_gateway_e2e import Running
from test_gateway_upstream_blocks import _logged_through, _rows, _upstream_blocks

Reader = Literal["dnsbl", "upstream"]
BOTH = pytest.mark.parametrize("reader", ["dnsbl", "upstream"], ids=["dnsbl_rows", "upstream_blocks"])


def _fields(name: str = "name.example", feed: str = "Blocked refused") -> list[str]:
    fields = [
        "DNSBL-python",
        "2026-12-24 12:00:00",
        name,
        "127.0.0.9",
        "Python",
        "Upstream_Block",
        "x",
        "EDE15 (Blocked)",
        feed,
        "+",
        "A",
        "UDP",
        "",
        "",
    ]
    assert len(fields) == 14
    return fields


def _line(fields: list[str]) -> str:
    return ",".join(fields) + "\n"


def _block(fields: list[str]) -> tuple[str, str, str, str, str]:
    return (fields[5], fields[7], fields[8], fields[3], fields[10])


def _running(tmp_path: Path) -> Running:
    return Running(None, ("", 0), tmp_path)


def _log(tmp_path: Path) -> Path:
    return tmp_path / "dnsbl.log"


def _patch_time(
    monkeypatch: pytest.MonkeyPatch,
    sleep: Callable[[float], None],
    monotonic: Callable[[], float] | None = None,
) -> None:
    for module in (test_gateway_e2e, test_gateway_upstream_blocks):
        monkeypatch.setattr(module.time, "sleep", sleep)
        if monotonic is not None:
            monkeypatch.setattr(module.time, "monotonic", monotonic)


def _pause(monkeypatch: pytest.MonkeyPatch, path: Path, rest: bytes) -> list[int]:
    polls: list[int] = []

    def sleep(_seconds: float) -> None:
        polls.append(len(polls) + 1)
        with path.open("ab") as handle:
            handle.write(rest)

    _patch_time(monkeypatch, sleep)
    return polls


def _expire(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    now = 0.0
    polls: list[int] = []

    def monotonic() -> float:
        return now

    def sleep(_seconds: float) -> None:
        nonlocal now
        polls.append(len(polls) + 1)
        now += WATCHDOG + 1

    _patch_time(monkeypatch, sleep, monotonic)
    return polls


def _assert_whole(reader: Reader, running: Running, fields: list[str]) -> None:
    if reader == "dnsbl":
        assert running.dnsbl_rows(1) == [fields]
        return
    _logged_through(running, fields[2])
    assert _rows(running) == [fields]
    assert _upstream_blocks(running, fields[2]) == [_block(fields)]


def _await_row(reader: Reader, running: Running, name: str) -> None:
    if reader == "dnsbl":
        running.dnsbl_rows(1)
        return
    _logged_through(running, name)


def _assert_paused_row(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    reader: Reader,
    prefix: bytes,
    rest: bytes,
    fields: list[str],
) -> None:
    whole = _line(fields).encode()
    assert prefix + rest == whole
    path = _log(tmp_path)
    path.write_bytes(prefix)
    polls = _pause(monkeypatch, path, rest)
    _assert_whole(reader, _running(tmp_path), fields)
    assert len(polls) == 1


def _assert_shows_row(message: str, fields: list[str]) -> None:
    assert ",".join(fields) in message or repr(fields) in message, message


def _assert_watchdog_shows(message: str, unfinished: str) -> None:
    assert "STUCK/ENVIRONMENT" in message, message
    if unfinished:
        assert unfinished in message, message
        return
    assert "''" in message or '""' in message, message


@BOTH
def test_a_row_paused_mid_field_is_returned_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reader: Reader
) -> None:
    fields = _fields()
    whole = _line(fields).encode()
    name = fields[2].encode()
    at = whole.index(name) + len(name) // 2
    _assert_paused_row(tmp_path, monkeypatch, reader, whole[:at], whole[at:], fields)


@BOTH
def test_a_row_paused_before_field_5_is_returned_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reader: Reader
) -> None:
    fields = _fields()
    whole = _line(fields).encode()
    prefix = ",".join(fields[:5]).encode()
    _assert_paused_row(tmp_path, monkeypatch, reader, prefix, whole[len(prefix) :], fields)


@BOTH
def test_a_row_paused_before_its_line_break_is_returned_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reader: Reader
) -> None:
    fields = _fields()
    whole = _line(fields).encode()
    _assert_paused_row(tmp_path, monkeypatch, reader, whole[:-1], whole[-1:], fields)


@BOTH
def test_a_row_paused_inside_a_multibyte_character_is_returned_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reader: Reader
) -> None:
    fields = _fields("caf\u00e9.example")
    whole = _line(fields).encode()
    at = whole.index("\u00e9".encode()) + 1
    prefix, rest = whole[:at], whole[at:]
    with pytest.raises(UnicodeDecodeError):
        prefix.decode()
    _assert_paused_row(tmp_path, monkeypatch, reader, prefix, rest, fields)


@BOTH
def test_a_finished_row_is_taken_while_the_next_row_is_unfinished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reader: Reader
) -> None:
    finished = _fields("done.example")
    pending = _line(_fields("done.example", feed="still writing")).encode()
    _log(tmp_path).write_bytes(_line(finished).encode() + pending[:-1])
    polls = _expire(monkeypatch)
    _assert_whole(reader, _running(tmp_path), finished)
    assert polls == []


def test_dnsbl_rows_returns_a_short_finished_row_unchanged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fields = _fields("short.example")[:5]
    _log(tmp_path).write_bytes(_line(fields).encode())
    polls = _expire(monkeypatch)
    assert _running(tmp_path).dnsbl_rows(1) == [fields]
    assert polls == []


def test_upstream_blocks_rejects_a_short_finished_row_and_shows_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fields = _fields("short.example")[:5]
    _log(tmp_path).write_bytes(_line(fields).encode())
    polls = _expire(monkeypatch)
    with pytest.raises(AssertionError) as raised:
        _logged_through(_running(tmp_path), fields[2])
    assert polls == []
    _assert_shows_row(str(raised.value), fields)


@BOTH
def test_no_row_fails_at_the_watchdog_and_the_message_shows_the_unfinished_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reader: Reader
) -> None:
    _log(tmp_path).write_bytes(b"")
    polls = _expire(monkeypatch)
    with pytest.raises(AssertionError) as raised:
        _await_row(reader, _running(tmp_path), "missing.example")
    assert polls
    _assert_watchdog_shows(str(raised.value), "")


@BOTH
def test_a_row_that_never_ends_fails_at_the_watchdog_and_the_message_shows_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reader: Reader
) -> None:
    unfinished = _line(_fields("never-ends.example"))[:-1]
    _log(tmp_path).write_bytes(unfinished.encode())
    polls = _expire(monkeypatch)
    with pytest.raises(AssertionError) as raised:
        _await_row(reader, _running(tmp_path), "never-ends.example")
    assert polls
    _assert_watchdog_shows(str(raised.value), unfinished)
