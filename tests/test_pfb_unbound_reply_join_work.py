"""The text of a reply's records is joined once for the DNS Reply log (issue #5712).

``get_details_reply()`` added each record to a string that held all the earlier ones, so the characters copied grew with
the square of the number of records. The test counts the characters copied, not the time.
"""

from __future__ import annotations

from typing import Any

import pytest

import pfb_unbound

from .test_pfb_unbound_reply_log_cap import _log_reply, _reply, _rr, _strings


def _dname(*labels: bytes) -> bytes:
    return _strings(*labels) + b"\x00"


class _Counted(str):
    """Record text that counts the characters of every string made from it by ``+`` or a strip."""

    copied = 0

    @classmethod
    def _made(cls, text: str) -> _Counted:
        cls.copied += len(text)
        return cls(text)

    def __add__(self, other: str) -> _Counted:
        return self._made(str.__add__(self, other))

    def __radd__(self, other: str) -> _Counted:
        return self._made(str.__add__(other, self))

    def strip(self, chars: Any = None) -> _Counted:
        return self._made(str.strip(self, chars))

    def rstrip(self, chars: Any = None) -> _Counted:
        return self._made(str.rstrip(self, chars))


def _copied(monkeypatch: pytest.MonkeyPatch, records: int) -> tuple[int, str]:
    """Characters copied while a PTR reply of this many names is logged, and the logged Resolved column."""
    name = _dname(b"host", b"example")
    monkeypatch.setattr(pfb_unbound, "convert_other", lambda _x: _Counted("host.example"))
    monkeypatch.setattr(_Counted, "copied", 0)
    _raw, fields = _log_reply(monkeypatch, "q.example.", "PTR", _reply([("PTR", [_rr(name)] * records)]))
    return _Counted.copied, fields[8]


def test_ten_times_the_records_copy_about_ten_times_the_text(monkeypatch: pytest.MonkeyPatch) -> None:
    few, few_logged = _copied(monkeypatch, 40)
    many, many_logged = _copied(monkeypatch, 400)

    assert few_logged == "|".join(["host.example"] * 40)
    assert many_logged == ("|".join(["host.example"] * 400))[:997] + "..."
    assert few > 0, "fixture: the counter sees the record text"
    assert many <= 12 * few, f"40 records copied {few} characters, 400 copied {many}"


@pytest.mark.parametrize(
    ("texts", "logged"),
    [
        (["a", "b"], "a|b"),
        (["|a|", "|b|"], "a||b"),
        (["a", "|", "||", "b"], "a|b"),
        (["|", "||", "b"], "b"),
        (["|", "|"], "|"),
        (["a||b", "c||"], "a||b|c"),
    ],
)
def test_separators_in_record_text_are_trimmed_as_before(
    monkeypatch: pytest.MonkeyPatch, texts: list[str], logged: str
) -> None:
    left = iter(texts)
    monkeypatch.setattr(pfb_unbound, "convert_other", lambda _x: next(left))

    _raw, fields = _log_reply(monkeypatch, "q.example.", "PTR", _reply([("PTR", [_rr(b"\x00")] * len(texts))]))

    assert fields[8] == logged


def test_record_text_after_an_address_or_dnssec_is_joined_onto_it(monkeypatch: pytest.MonkeyPatch) -> None:
    text = ("PTR", [_rr(_dname(b"x")), _rr(_dname(b"y"))])

    for first, logged in (
        (("A", [_rr(bytes([192, 0, 2, 41]))]), "192.0.2.41|x|y"),
        (("DS", [_rr(b"\x00")]), "DNSSEC|x|y"),
    ):
        _raw, fields = _log_reply(monkeypatch, "q.example.", "PTR", _reply([text, first, text]))
        assert fields[8] == logged
