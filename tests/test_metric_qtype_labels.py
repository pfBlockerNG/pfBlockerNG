"""DNS query-type metric labels stay inside a fixed set (#5065).

A named type keeps its name. TYPE<n> is kept below 256 and for 256-264, 32768 and 32769.
Every other number is OTHER, so one transport, listener and client holds at most 268 labels.
"""

from __future__ import annotations

from dns_proxy.dnswire import type_str

from pfb_unbound import _metric_qtype

# IANA types at and above 256 that still get their own TYPE<n> label.
_ASSIGNED = frozenset(range(256, 265)) | frozenset({32768, 32769})
_LABEL_CAP = 256 + len(_ASSIGNED) + 1


class _Info:
    def __init__(self, number: int) -> None:
        self.qtype = number


class _Query:
    def __init__(self, number: int) -> None:
        self.qinfo = _Info(number)


def _bounded(presented: str, number: int) -> str:
    """The label for one presented type string and, when that string is Unknown, one number."""
    if presented != "Unknown":
        digits = presented[4:] if presented.startswith("TYPE") else ""
        if digits.isdigit() and str(int(digits)) == digits and int(digits) <= 65535:
            number = int(digits)
        else:
            return presented
    if number < 256 or number in _ASSIGNED:
        return f"TYPE{number}"
    return "OTHER"


def test_every_type_number_keeps_a_name_or_a_bounded_type_label() -> None:
    """Every number 0..65535, presented the way the wire codec names it, uses the bounded label."""
    mismatches: list[str] = []
    labels: set[str] = set()
    extra = 0
    for number in range(65536):
        presented = type_str(number)
        got = _metric_qtype(None, _Info(number), presented)
        want = _bounded(presented, number)
        labels.add(got)
        if got == want:
            continue
        if len(mismatches) < 8:
            mismatches.append(f"number {number} presented {presented!r}: expected {want!r}, actual {got!r}")
        else:
            extra += 1
    distinct = len(labels)
    if distinct > _LABEL_CAP:
        mismatches.append(f"distinct labels: expected at most {_LABEL_CAP}, actual {distinct}")
    detail = "expected vs actual:\n" + "\n".join(mismatches)
    if extra:
        detail += f"\n... and {extra} more"
    assert not mismatches, detail


def test_an_unknown_type_string_uses_the_query_number() -> None:
    """Unknown follows the query number. A name that is already known stays that name."""
    mismatches: list[str] = []
    samples = (
        (65400, "OTHER"),
        (265, "OTHER"),
        (256, "TYPE256"),
        (264, "TYPE264"),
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
    if got != "OTHER":
        mismatches.append(f"Unknown qstate 265: expected 'OTHER', actual {got!r}")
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
