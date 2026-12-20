"""The GeoIP failure row names the looked-up value, not only the exception (#5064).

The value is cut at 64 bytes on a character boundary first, then passed through
_log_text, and CR/LF become \\013 and \\010, so the row is one valid line. A lone
surrogate outside U+DC80..U+DCFF still writes that one row and raises nothing.
"""

from __future__ import annotations

import types

import pytest

import pfb_unbound

_SHOWN_MAX = 64


class _Clock:
    def __init__(self) -> None:
        self.now = 4_000_000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _FailingReader:
    def __init__(self, message: str) -> None:
        self.message = message

    def get(self, _addr: str) -> None:
        raise RuntimeError(self.message)


def _value_on_the_row(addr: str) -> str:
    """Cut the value at 64 bytes, then _log_text, then CR/LF. A short value is not cut."""
    raw = addr.encode("utf-8")
    if len(raw) <= _SHOWN_MAX:
        shown = addr
    else:
        cut = _SHOWN_MAX
        while cut > 0 and raw[cut] & 0xC0 == 0x80:
            cut -= 1
        shown = f"{raw[:cut].decode()}...({len(raw)} bytes)"
    escaped = pfb_unbound._log_text(shown)
    return escaped.replace("\r", "\\013").replace("\n", "\\010")


def _txt_reply(addr: str) -> types.SimpleNamespace:
    # convert_other walks length-prefixed labels. One dot splits the scoped address into two.
    head, tail = addr.split(".", 1)
    body = bytes([len(head.encode("latin-1"))]) + head.encode("latin-1")
    body += bytes([len(tail.encode("latin-1"))]) + tail.encode("latin-1")
    payload = len(body).to_bytes(2, "big") + body
    data = types.SimpleNamespace(count=1, rr_data=[payload])
    rrset = types.SimpleNamespace(rk=types.SimpleNamespace(type_str="TXT"), entry=types.SimpleNamespace(data=data))
    return types.SimpleNamespace(an_numrrsets=1, rrsets=[rrset], ttl=60)


def _a_reply() -> types.SimpleNamespace:
    body = bytes((0, 4, 8, 8, 8, 8))
    rrset = types.SimpleNamespace(
        rk=types.SimpleNamespace(type_str="A"),
        entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[body])),
    )
    return types.SimpleNamespace(an_numrrsets=1, rrsets=[rrset], ttl=60)


def _arm(monkeypatch: pytest.MonkeyPatch, clock: _Clock, message: str) -> None:
    pfb_unbound._geoip_fail_logged = float("-inf")
    monkeypatch.setattr(pfb_unbound.time, "monotonic", clock)
    monkeypatch.setitem(pfb_unbound.pfb, "python_reply", True)
    monkeypatch.setitem(pfb_unbound.pfb, "python_maxmind", True)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
    monkeypatch.setattr(pfb_unbound, "maxmindReader", _FailingReader(message), raising=False)
    monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *_args, **_kwargs: None)


def test_a_long_scoped_address_with_a_line_break_is_one_cut_row(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A scoped address ipaddress accepts, with CR/LF inside the first 64 bytes and more past them."""
    prefix = "2001:4860:4860::8888%a\r\n"
    addr = (prefix + "b" * 80)[:63] + "." + ("c" * 40)
    assert len(addr.encode("utf-8")) > _SHOWN_MAX
    want = f"[pfBlockerNG]: MaxMind Reader failed: lookup failed: IP: {_value_on_the_row(addr)}\n"
    clock = _Clock()
    _arm(monkeypatch, clock, "lookup failed")
    qstate = types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str="example.com.", qtype_str="TXT"),
        return_msg=None,
        return_rcode=0,
    )

    pfb_unbound.get_details_reply("reply", None, qstate, _txt_reply(addr), {"pfb_addr": "192.0.2.10"})

    got = capsys.readouterr().err
    assert got == want, f"expected one cut row {want!r}, got {got!r}"
    assert got.count("\n") == 1 and "\r" not in got, f"expected one physical line, got {got!r}"


def test_a_surrogate_outside_the_escaped_byte_range_still_writes_one_valid_row(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """U+D800 and U+DFFF are not surrogateescape bytes. The row is still one valid line."""
    clock = _Clock()
    qstate = types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str="example.com.", qtype_str="A"),
        return_msg=None,
        return_rcode=0,
    )
    mismatches: list[str] = []
    for message in ("bad \ud800 value", "bad \udfff value"):
        _arm(monkeypatch, clock, message)
        raised: Exception | None = None
        try:
            pfb_unbound.get_details_reply("reply", None, qstate, _a_reply(), {"pfb_addr": "192.0.2.10"})
        except Exception as exc:
            raised = exc
        got = capsys.readouterr().err
        if raised is not None:
            mismatches.append(f"{message!r}: expected one valid row and no exception, got {raised!r}")
            clock.advance(31.0)
            continue
        try:
            got.encode("utf-8")
        except UnicodeEncodeError as exc:
            mismatches.append(f"{message!r}: expected valid UTF-8, got {got!r}: {exc}")
        else:
            if got.count("\n") != 1 or "\r" in got or any(0xD800 <= ord(ch) <= 0xDFFF for ch in got):
                mismatches.append(f"{message!r}: expected one row with the surrogate escaped, got {got!r}")
        clock.advance(31.0)
    assert not mismatches, "expected vs actual:\n" + "\n".join(mismatches)
