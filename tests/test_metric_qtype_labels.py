"""DNS query-type metric labels stay inside a fixed set (#5065).

A named type keeps its name. TYPE<n> is kept below 256 and for 256-266, 61440, 32768 and 32769.
Every other number is OTHER, so one transport, listener and client holds at most 271 labels.
The registry of 2026-12-07 assigns 265 AIDISCA, 266 AIINDEX and the temporary 61440 DELEG.
"""

from __future__ import annotations

from dns_proxy.dnswire import type_str

from pfb_unbound import _metric_qtype

# 0..255, the assigned types 256-266, 61440 and 32768-32769, plus OTHER.
_LABEL_CAP = 271


class _Info:
    def __init__(self, number: int) -> None:
        self.qtype = number


class _Query:
    def __init__(self, number: int) -> None:
        self.qinfo = _Info(number)


def test_presented_type_strings_use_the_bounded_label() -> None:
    """A presented TYPE string is bounded. Digits that are not ASCII stay the presented name."""
    samples = (
        ("TYPE65280", "OTHER"),
        ("TYPE264", "TYPE264"),
        ("TYPE265", "TYPE265"),
        ("TYPE266", "TYPE266"),
        ("TYPE267", "OTHER"),
        ("TYPE61439", "OTHER"),
        ("TYPE61440", "TYPE61440"),
        ("TYPE61441", "OTHER"),
        ("TYPE32769", "TYPE32769"),
        ("TYPE32770", "OTHER"),
        ("URI", "URI"),
        ("TYPE²", "TYPE²"),
        ("TYPE0123", "TYPE123"),
        ("TYPE070000", "OTHER"),
        ("TYPE70000", "OTHER"),
    )
    mismatches: list[str] = []
    for presented, want in samples:
        try:
            got = _metric_qtype(None, None, presented)
        except Exception as exc:
            mismatches.append(f"{presented!r}: expected {want!r} and no exception, actual {type(exc).__name__}: {exc}")
            continue
        if got != want:
            mismatches.append(f"{presented!r}: expected {want!r}, actual {got!r}")
    assert not mismatches, "expected vs actual:\n" + "\n".join(mismatches)


def test_presented_type_strings_stay_within_the_label_cap() -> None:
    """Every wire-codec type string lands in a set of at most 271 labels."""
    labels = {_metric_qtype(None, None, type_str(number)) for number in range(65536)}
    distinct = len(labels)
    assert distinct <= _LABEL_CAP, f"distinct labels: expected at most {_LABEL_CAP}, actual {distinct}"


def test_an_unknown_type_string_uses_the_query_number() -> None:
    """Unknown follows the query number. A name that is already known stays that name."""
    mismatches: list[str] = []
    samples = (
        (65400, "OTHER"),
        (256, "TYPE256"),
        (264, "TYPE264"),
        (265, "TYPE265"),
        (266, "TYPE266"),
        (267, "OTHER"),
        (61439, "OTHER"),
        (61440, "TYPE61440"),
        (61441, "OTHER"),
        (32768, "TYPE32768"),
        (32769, "TYPE32769"),
        (32770, "OTHER"),
        (65280, "OTHER"),
        (65535, "OTHER"),
        (28, "TYPE28"),
        (1, "TYPE1"),
        (0, "TYPE0"),
    )
    for number, want in samples:
        got = _metric_qtype(None, _Info(number), "Unknown")
        if got != want:
            mismatches.append(f"Unknown qtype {number}: expected {want!r}, actual {got!r}")
    # The query on the state wins over the one passed beside it.
    got = _metric_qtype(_Query(265), _Info(1), "Unknown")
    if got != "TYPE265":
        mismatches.append(f"Unknown qstate 265: expected 'TYPE265', actual {got!r}")
    got = _metric_qtype(None, _Info(1), "A")
    if got != "A":
        mismatches.append(f"presented name: expected 'A', actual {got!r}")
    got = _metric_qtype(None, _Info(65), "HTTPS")
    if got != "HTTPS":
        mismatches.append(f"presented name: expected 'HTTPS', actual {got!r}")
    got = _metric_qtype(None, None, "Unknown")
    if got != "":
        mismatches.append(f"Unknown with no query: expected '', actual {got!r}")
    assert not mismatches, "expected vs actual:\n" + "\n".join(mismatches)
