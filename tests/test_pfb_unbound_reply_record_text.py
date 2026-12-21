"""Record text in the DNS Reply log's Resolved column never reads as a value the column writes itself (issue #5233).

``get_details_reply()`` fills the Resolved column with an address (A, AAAA), ``DNSSEC`` (DNSKEY, DS), the text of any
other record, or a value of its own: ``NXDOMAIN`` for an answer section with no records, an RCODE name, ``SOA``,
``NSEC3`` or ``noAAAA``. Record text that is empty, or whose first part is one of those values or an address, now starts
with ``|``, which joined record text never does, so ``NXDOMAIN`` in the column means the lookup had no answer and an
address there came from an A or AAAA record.
"""

from __future__ import annotations

import csv
import types
from typing import Any

import pytest

import pfb_unbound


def _strings(*strings: bytes) -> bytes:
    return b"".join(bytes([len(s)]) + s for s in strings)


def _rr(body: bytes) -> bytes:
    # unbound rr_data: 2-byte RDATA length, then the RDATA.
    return len(body).to_bytes(2, "big") + body


def _reply(rrsets: list[tuple[str, list[bytes]]]) -> Any:
    sets = [
        types.SimpleNamespace(
            rk=types.SimpleNamespace(type_str=rtype),
            entry=types.SimpleNamespace(data=types.SimpleNamespace(count=len(rdata), rr_data=rdata)),
        )
        for rtype, rdata in rrsets
    ]
    return types.SimpleNamespace(an_numrrsets=len(sets), rrsets=sets, ttl=300)


def _resolved(monkeypatch: pytest.MonkeyPatch, qtype: str, rep: Any, *, rcode: int = 0) -> str:
    """The Resolved column of the row get_details_reply() writes for this reply."""
    monkeypatch.setitem(pfb_unbound.pfb, "python_reply", True)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
    monkeypatch.setitem(pfb_unbound.pfb, "python_maxmind", False)
    monkeypatch.setitem(pfb_unbound.pfb, "mod_ipaddress", True)
    monkeypatch.setattr(pfb_unbound, "rcodeDB", dict(pfb_unbound._RCODE_NAMES), raising=False)
    lines: list[str] = []
    monkeypatch.setattr(
        pfb_unbound, "pfb_log", lambda path, line: lines.append(line) if path.endswith("dns_reply.log") else None
    )
    qstate = types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str="q.example.", qtype_str=qtype), return_msg=None, return_rcode=rcode
    )

    pfb_unbound.get_details_reply("reply", None, qstate, rep, {"pfb_addr": "192.0.2.7"})

    (raw,) = lines
    fields = next(csv.reader([raw]))
    assert len(fields) == 13, fields
    return fields[8]


def _txt(*strings: bytes) -> Any:
    return _reply([("TXT", [_rr(_strings(*strings))])])


def test_a_txt_answer_whose_text_is_nxdomain_is_not_logged_as_an_nxdomain_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    no_answer = _resolved(monkeypatch, "TXT", _reply([]))
    assert no_answer == "NXDOMAIN", f"before-state: a reply with no answer records reads NXDOMAIN, got {no_answer!r}"

    answered = _resolved(monkeypatch, "TXT", _txt(b"NXDOMAIN", b"", b"more text"))

    assert answered == "|NXDOMAIN", f"an answered lookup must not read as one with no answer, got {answered!r}"


def test_txt_text_of_only_the_separator_is_not_logged_as_nxdomain(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _resolved(monkeypatch, "TXT", _txt(b"|")) == "|"
    assert _resolved(monkeypatch, "TXT", _txt(b"||")) == "|"


@pytest.mark.parametrize(
    "text",
    [
        "NXDOMAIN",
        "NXDOMAIN ",
        " NXDOMAIN",
        "SOA",
        "NSEC3",
        "noAAAA",
        "DNSSEC",
        "Refused",
        "NoError",
        "ServFail",
        "BADCOOKIE",
        "8.8.8.8",
        " 8.8.8.8 ",
        "2001:db8::1",
        "fe80::1%eth0",
    ],
)
def test_txt_text_that_reads_as_one_of_the_columns_own_values_is_marked(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    got = _resolved(monkeypatch, "TXT", _txt(text.encode()))

    assert got == "|" + text, f"TXT text {text!r} was logged as {got!r}"


def test_text_the_column_never_writes_itself_is_not_marked(monkeypatch: pytest.MonkeyPatch) -> None:
    got = {text: _resolved(monkeypatch, "TXT", _txt(text.encode())) for text in ("NODATA", "NS", "8.8.8", "1.2.3.4.5")}

    assert got == {text: text for text in got}


def test_a_name_whose_labels_read_as_an_address_is_marked(monkeypatch: pytest.MonkeyPatch) -> None:
    cname = _rr(_strings(b"8", b"8", b"8", b"8") + b"\x00")

    assert _resolved(monkeypatch, "CNAME", _reply([("CNAME", [cname])])) == "|8.8.8.8"


def test_an_address_after_record_text_is_not_marked(monkeypatch: pytest.MonkeyPatch) -> None:
    text = _rr(_strings(b"hello"))
    aaaa = _rr(bytes.fromhex("20010db8000000000000000000000041"))

    assert _resolved(monkeypatch, "A", _reply([("TXT", [text]), ("A", [_rr(bytes([192, 0, 2, 41]))])])) == "192.0.2.41"
    assert _resolved(monkeypatch, "AAAA", _reply([("TXT", [text]), ("AAAA", [aaaa])])) == "2001:db8::41"


class _Countries:
    def __init__(self) -> None:
        self.asked: list[str] = []

    def get(self, addr: str) -> dict[str, Any]:
        self.asked.append(addr)
        return {"country": {"iso_code": "ZZ"}}


def test_record_text_that_reads_as_an_address_gets_no_country(monkeypatch: pytest.MonkeyPatch) -> None:
    reader = _Countries()
    monkeypatch.setattr(pfb_unbound, "maxmindReader", reader, raising=False)
    lines: list[str] = []
    monkeypatch.setitem(pfb_unbound.pfb, "python_reply", True)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
    monkeypatch.setitem(pfb_unbound.pfb, "python_maxmind", True)
    monkeypatch.setitem(pfb_unbound.pfb, "mod_ipaddress", True)
    monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append(line))
    qstate = types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str="q.example.", qtype_str="TXT"), return_msg=None, return_rcode=0
    )

    for rep in (_reply([("A", [_rr(bytes([8, 8, 8, 8]))])]), _txt(b"8.8.8.8")):
        pfb_unbound.get_details_reply("reply", None, qstate, rep, {"pfb_addr": "192.0.2.7"})

    rows = [next(csv.reader([line]))[8:10] for line in lines]
    assert rows == [["8.8.8.8", "ZZ"], ["|8.8.8.8", "unk"]], rows
    assert reader.asked == ["8.8.8.8"], f"only the A record's address is looked up, asked {reader.asked}"


@pytest.mark.parametrize("text", ["fd00::1%|x", "2001:4860:4860::8888%|x", "::1% ", "::ffff:10.1.2.3%|z"])
def test_an_address_whose_scope_holds_the_separator_or_a_blank_is_marked(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    got = _resolved(monkeypatch, "TXT", _txt(text.encode()))

    assert got == "|" + text, f"TXT text {text!r} was logged as {got!r}"


@pytest.mark.parametrize("text", ["nxdomain", "Nxdomain", "SERVFAIL", "REFUSED", "soa", "Dnssec", "NOAAAA"])
def test_the_columns_own_values_are_matched_whatever_their_case(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    """The Alerts and Reports filters match the Resolved column case-insensitively, so the mark does too."""
    got = _resolved(monkeypatch, "TXT", _txt(text.encode()))

    assert got == "|" + text, f"TXT text {text!r} was logged as {got!r}"


def test_a_cname_target_of_a_lowercase_status_word_is_marked(monkeypatch: pytest.MonkeyPatch) -> None:
    cname = _rr(_strings(b"nxdomain") + b"\x00")

    assert _resolved(monkeypatch, "CNAME", _reply([("CNAME", [cname])])) == "|nxdomain"


def test_only_the_first_part_of_joined_record_text_decides(monkeypatch: pytest.MonkeyPatch) -> None:
    rep = _reply([("TXT", [_rr(_strings(b"NXDOMAIN")), _rr(_strings(b"hello"))])])
    assert _resolved(monkeypatch, "TXT", rep) == "|NXDOMAIN|hello"

    rep = _reply([("TXT", [_rr(_strings(b"hello")), _rr(_strings(b"NXDOMAIN"))])])
    assert _resolved(monkeypatch, "TXT", rep) == "hello|NXDOMAIN"

    rep = _reply([("TXT", [_rr(_strings(b"|")), _rr(_strings(b"SOA"))])])
    assert _resolved(monkeypatch, "TXT", rep) == "|SOA", "text that trims to nothing leaves the next text first"


def test_txt_text_of_nxdomain_is_not_rewritten_as_soa_for_an_soa_query(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _resolved(monkeypatch, "SOA", _reply([])) == "SOA", "before-state: an SOA query with no answer reads SOA"

    assert _resolved(monkeypatch, "SOA", _txt(b"NXDOMAIN")) == "|NXDOMAIN"


def test_values_that_do_not_come_from_record_text_are_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    a = _rr(bytes([192, 0, 2, 41]))
    nxdomain_text = _rr(_strings(b"NXDOMAIN"))
    assert _resolved(monkeypatch, "A", _reply([("A", [a])])) == "192.0.2.41"
    assert _resolved(monkeypatch, "DS", _reply([("DS", [_rr(b"\x00\x01\x08\x02")])])) == "DNSSEC"
    assert _resolved(monkeypatch, "A", _reply([("TXT", [nxdomain_text]), ("A", [a])])) == "192.0.2.41"
    assert _resolved(monkeypatch, "A", _reply([("A", [a]), ("TXT", [nxdomain_text])])) == "192.0.2.41|NXDOMAIN"
    assert _resolved(monkeypatch, "A", _reply([("DS", [_rr(b"\x00")]), ("TXT", [nxdomain_text])])) == "DNSSEC|NXDOMAIN"


def test_text_before_a_dnssec_record_does_not_mark_the_dnssec_value(monkeypatch: pytest.MonkeyPatch) -> None:
    rep = _reply(
        [
            ("TXT", [_rr(_strings(b"hello"))]),
            ("DS", [_rr(b"\x00")]),
            ("TXT", [_rr(_strings(b"NXDOMAIN"))]),
        ]
    )

    assert _resolved(monkeypatch, "DS", rep) == "DNSSEC|NXDOMAIN"


def test_ordinary_record_text_is_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _resolved(monkeypatch, "TXT", _txt(b"v=spf1", b"-all")) == "v=spf1.-all"
    assert _resolved(monkeypatch, "TXT", _txt(b"nxdomains")) == "nxdomains"
    assert _resolved(monkeypatch, "CNAME", _reply([("CNAME", [_rr(_strings(b"Refused", b"example") + b"\x00")])])) == (
        "Refused.example"
    )
    # Rdata the name walk cannot read stays Unknown, as for MX.
    assert _resolved(
        monkeypatch, "MX", _reply([("MX", [_rr(b"\x00\x0a" + _strings(b"mx", b"example") + b"\x00")])])
    ) == ("Unknown")


def test_an_error_rcode_still_names_the_rcode(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _resolved(monkeypatch, "TXT", _txt(b"hello"), rcode=5) == "Refused"
    assert _resolved(monkeypatch, "TXT", _txt(b"NXDOMAIN"), rcode=2) == "ServFail"
