"""Repeatable py_error.log rows from the Unbound module.

A label that is not UTF-8 makes get_tld return "" and writes no Failed get_tld row,
however often the label is read. A MaxMind lookup that fails writes one row: the
exception text has CR and LF escaped (\\013 and \\010), that text is cut at 64 bytes,
and the row is written at most once per 30 seconds of time.monotonic.
A failure whose text holds a lone surrogate still writes one row, valid UTF-8, and
raises nothing. U+DCFF, the surrogateescape of byte 0xFF, is written as \\255.
"""

from __future__ import annotations

import threading
import types

import pytest

import pfb_unbound


@pytest.fixture(autouse=True)
def _reset_geoip_fail_logged() -> None:
    # The floor is module-global. A test must not inherit a latch another test left (#5064).
    pfb_unbound._geoip_fail_logged = float("-inf")


_INTERVAL = 30.0
_SHOWN_MAX = 64


class _Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _RaisingQinfo:
    @property
    def qname_list(self) -> list[str]:
        raise UnicodeDecodeError("utf-8", b"\xdc", 0, 1, "invalid continuation byte")


class _FailingReader:
    def __init__(self, message: str) -> None:
        self.message = message

    def get(self, _addr: str) -> None:
        raise RuntimeError(self.message)


def _shown(text: str) -> str:
    """The exception text on the failure row: CR and LF escaped, then cut at 64 bytes."""
    escaped = text.replace("\r", "\\013").replace("\n", "\\010")
    raw = escaped.encode()
    if len(raw) <= _SHOWN_MAX:
        return escaped
    cut = _SHOWN_MAX
    while cut > 0 and raw[cut] & 0xC0 == 0x80:
        cut -= 1
    return f"{raw[:cut].decode()}...({len(raw)} bytes)"


def _failure_line(message: str, addr: str) -> str:
    return f"[pfBlockerNG]: MaxMind Reader failed: {_shown(message)}: IP: {addr}\n"


def _a_reply(addr: tuple[int, int, int, int]) -> types.SimpleNamespace:
    body = bytes((0, 4, *addr))
    rrset = types.SimpleNamespace(
        rk=types.SimpleNamespace(type_str="A"),
        entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[body])),
    )
    return types.SimpleNamespace(an_numrrsets=1, rrsets=[rrset], ttl=60)


def test_a_label_that_is_not_utf8_writes_no_failed_get_tld_row(capsys: pytest.CaptureFixture[str]) -> None:
    qstate = types.SimpleNamespace(qinfo=_RaisingQinfo())
    for _ in range(3):
        got = pfb_unbound.get_tld(qstate)
        assert got == "", f"expected '', got {got!r}"

    err = capsys.readouterr().err
    rows = [line for line in err.splitlines() if "Failed get_tld" in line]
    assert rows == [], f"expected no Failed get_tld row, got {rows!r}"


def test_a_failed_geoip_lookup_is_one_escaped_row_per_interval(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    message = "lookup failed\n" + ("x" * 80)
    want = (
        "[pfBlockerNG]: MaxMind Reader failed: lookup failed\\010"
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx...(97 bytes): IP: 8.8.8.8\n"
    )
    clock = _Clock()
    monkeypatch.setattr(pfb_unbound.time, "monotonic", clock)
    monkeypatch.setitem(pfb_unbound.pfb, "python_reply", True)
    monkeypatch.setitem(pfb_unbound.pfb, "python_maxmind", True)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
    monkeypatch.setattr(pfb_unbound, "maxmindReader", _FailingReader(message), raising=False)
    monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *_args, **_kwargs: None)
    qstate = types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str="example.com.", qtype_str="A"),
        return_msg=None,
        return_rcode=0,
    )
    rep = _a_reply((8, 8, 8, 8))

    def lookup() -> None:
        pfb_unbound.get_details_reply("reply", None, qstate, rep, {"pfb_addr": "192.0.2.10"})

    lookup()
    lookup()
    clock.advance(_INTERVAL - 0.001)
    lookup()
    got = capsys.readouterr().err
    assert got == want, f"expected one escaped row {want!r}, got {got!r}"

    clock.advance(0.001)
    lookup()
    got = capsys.readouterr().err
    assert got == want, f"expected a second row once the interval has passed, got {got!r}"


def test_a_failed_geoip_lookup_whose_text_holds_a_lone_surrogate_writes_one_valid_row(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # U+DCFF is the surrogateescape of byte 0xFF. The failure row writes that byte as \255.
    message = "bad \udcff value"
    addr = "8.8.8.8"
    want = f"[pfBlockerNG]: MaxMind Reader failed: bad \\255 value: IP: {addr}\n"
    clock = _Clock()
    clock.now = 2_000_000.0
    monkeypatch.setattr(pfb_unbound.time, "monotonic", clock)
    monkeypatch.setitem(pfb_unbound.pfb, "python_reply", True)
    monkeypatch.setitem(pfb_unbound.pfb, "python_maxmind", True)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
    monkeypatch.setattr(pfb_unbound, "maxmindReader", _FailingReader(message), raising=False)
    monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *_args, **_kwargs: None)
    qstate = types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str="example.com.", qtype_str="A"),
        return_msg=None,
        return_rcode=0,
    )
    rep = _a_reply((8, 8, 8, 8))

    raised: Exception | None = None
    try:
        pfb_unbound.get_details_reply("reply", None, qstate, rep, {"pfb_addr": "192.0.2.10"})
    except Exception as exc:
        raised = exc

    assert raised is None, f"expected one valid row and no exception, got {raised!r}"
    got = capsys.readouterr().err
    try:
        got.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise AssertionError(f"expected a valid UTF-8 row, got {got!r}: {exc}") from exc
    assert got == want, f"expected one escaped row {want!r}, got {got!r}"


def test_a_failed_geoip_lookup_cuts_before_a_character_it_would_split(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # 63 ASCII bytes, then é (C3 A9 at offsets 63 and 64): a cut at 64 would split it.
    head = "a" * 63
    message = head + "é" + ("b" * 16)
    addr = "8.8.8.8"
    want = _failure_line(message, addr)
    clock = _Clock()
    clock.now = 3_000_000.0
    monkeypatch.setattr(pfb_unbound.time, "monotonic", clock)
    monkeypatch.setitem(pfb_unbound.pfb, "python_reply", True)
    monkeypatch.setitem(pfb_unbound.pfb, "python_maxmind", True)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
    monkeypatch.setattr(pfb_unbound, "maxmindReader", _FailingReader(message), raising=False)
    monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *_args, **_kwargs: None)
    qstate = types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str="example.com.", qtype_str="A"),
        return_msg=None,
        return_rcode=0,
    )

    pfb_unbound.get_details_reply("reply", None, qstate, _a_reply((8, 8, 8, 8)), {"pfb_addr": "192.0.2.10"})
    got = capsys.readouterr().err
    try:
        got.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise AssertionError(f"expected a valid UTF-8 row, got {got!r}: {exc}") from exc
    assert "é" not in got, f"the cut split or kept é: {got!r}"
    assert got == want, f"expected the row cut before é {want!r}, got {got!r}"


class _WindowTime(float):
    """One sample of the floor's clock. Its upper comparison waits until release.

    The floor reads the clock, then compares, then stores. Waiting before the clock returns lets the
    other lookup store first, and the row is already one. The wait is the upper bound, whose right side
    was read before the wait, and it is bounded so a lock around that check cannot sit forever.
    """

    def __new__(cls, value: float, entered: threading.Event, release: threading.Event) -> _WindowTime:
        obj = float.__new__(cls, value)
        obj._entered = entered
        obj._release = release
        obj._paused = False
        return obj

    def __ge__(self, other: float) -> bool:
        return float.__ge__(self, other)

    def __lt__(self, other: float) -> bool:
        if not self._paused:
            self._paused = True
            self._entered.set()
            self._release.wait(2.0)
        return float.__lt__(self, other)


class _InterleavingClock:
    def __init__(self) -> None:
        self.now = 5_000_000.0
        self.entered = threading.Event()
        self.release = threading.Event()
        self._first = True
        self._mu = threading.Lock()

    def __call__(self) -> float:
        with self._mu:
            first = self._first
            self._first = False
            current = self.now
        if not first:
            return current
        return _WindowTime(current, self.entered, self.release)


def test_two_threads_in_one_interval_log_one_geoip_failure_row(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Two lookups in one interval write one row. The first waits inside its window check until the
    # second has logged, or 0.5 s. The bound is what lets the second proceed when it needs a lock the
    # first still holds.
    clock = _InterleavingClock()
    monkeypatch.setattr(pfb_unbound.time, "monotonic", clock)
    want = "[pfBlockerNG]: MaxMind Reader failed: lookup failed: IP: 8.8.8.8\n"
    second_done = threading.Event()

    def log_first() -> None:
        pfb_unbound._log_geoip_failure(RuntimeError("lookup failed"), "8.8.8.8")

    def log_second() -> None:
        pfb_unbound._log_geoip_failure(RuntimeError("lookup failed"), "8.8.8.8")
        second_done.set()

    first = threading.Thread(target=log_first)
    second = threading.Thread(target=log_second)
    first.start()
    assert clock.entered.wait(2.0), "the first lookup did not reach its window check"
    second.start()
    second_done.wait(0.5)
    clock.release.set()
    first.join(2.0)
    second.join(2.0)
    assert not first.is_alive()
    assert not second.is_alive()
    got = capsys.readouterr().err
    assert got == want, f"expected one row {want!r}, got {got!r}"
