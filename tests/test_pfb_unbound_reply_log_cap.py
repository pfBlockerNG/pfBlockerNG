"""A large answer is logged as a bounded excerpt in dns_reply.log.

A zone owner chooses the TXT answer a LAN client's query returns. ``get_details_reply()``
used to concatenate every record of every answer set into the reply column, so one query
could append hundreds of kilobytes to the log. The reply column is now capped, ends with a
visible marker when it was cut, and stays one CSV row.
"""

from __future__ import annotations

from .test_cve_2026_78902_reply_rrtypes import _log_reply, _reply, _rr, _strings

REPLY_COLUMN_MAX = 1000


def test_a_large_txt_answer_is_logged_as_a_bounded_excerpt(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    one_record = _rr(_strings(*[b"A" * 63] * 10))  # 630 bytes of TXT strings
    rep = _reply([("TXT", [one_record] * 100)])  # 100 records: about 64 KB of answer

    raw, fields = _log_reply(monkeypatch, "q.example.", "TXT", rep)

    assert len(fields[8]) <= REPLY_COLUMN_MAX, f"reply column is {len(fields[8])} characters"
    assert fields[8].endswith("..."), "a cut reply must say so"
    assert len(raw) < 2 * REPLY_COLUMN_MAX, "the whole row stays small"
    assert "\n" not in raw


def test_a_record_dropped_after_a_column_filled_exactly_is_still_marked(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    exact = _rr(_strings(*([b"A" * 63] * 15 + [b"B" * 40])))  # logged as exactly 1,000 characters
    whole, fields = _log_reply(monkeypatch, "q.example.", "TXT", _reply([("TXT", [exact])]))
    assert len(fields[8]) == REPLY_COLUMN_MAX and not fields[8].endswith("..."), (
        f"before-state: the record alone fills the column, got {len(fields[8])} characters ending {fields[8][-6:]!r}"
    )

    _raw, fields = _log_reply(monkeypatch, "q.example.", "TXT", _reply([("TXT", [exact, _rr(_strings(b"next"))])]))

    assert len(fields[8]) <= REPLY_COLUMN_MAX, f"reply column is {len(fields[8])} characters"
    assert fields[8].endswith("..."), f"the dropped record must be marked, the column ends {fields[8][-6:]!r}"


def test_a_small_answer_is_logged_whole(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    rep = _reply([("TXT", [_rr(_strings(b"v=spf1", b"-all"))])])

    _raw, fields = _log_reply(monkeypatch, "q.example.", "TXT", rep)

    assert fields[8] == "v=spf1.-all"


def test_an_address_after_a_long_answer_still_replaces_it(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    long_txt = _rr(_strings(*[b"x" * 63] * 20))  # fills the reply column on its own
    rep = _reply([("TXT", [long_txt] * 30), ("A", [_rr(bytes([192, 0, 2, 41]))])])

    _raw, fields = _log_reply(monkeypatch, "q.example.", "A", rep)

    assert fields[8] == "192.0.2.41", "the cap must stop the chain growing, not hide the address that follows"


def test_an_escaped_reply_column_is_capped_after_escaping_and_never_ends_inside_an_escape(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    one_record = _rr(_strings(*[b"\x1b" * 63] * 4))  # each control byte is logged as a four-character escape
    rep = _reply([("TXT", [one_record] * 20)])

    raw, fields = _log_reply(monkeypatch, "q.example.", "TXT", rep)

    assert len(fields[8]) <= REPLY_COLUMN_MAX, f"reply column is {len(fields[8])} characters after escaping"
    assert fields[8].endswith("..."), "a cut reply must say so"
    body = fields[8][:-3]
    assert body.endswith("\\027"), "the cut falls between escapes, not inside one"
    assert "\x1b" not in raw
