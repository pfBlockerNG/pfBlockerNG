"""A compressed name is decoded once per message, for every record type (issue #5140).

Packets are hand-built. A bytes subclass counts reads of the shared name, so the once-per-message
rule is observed through parse() rather than timed. A pointer into a later label of an earlier name
is decoded once the first time something points there; that earlier name has already read those bytes.
"""

from __future__ import annotations

import struct

import dnswire
import pytest
from dnswire import WireError

IN = dnswire.CLASS_IN
QNAME = b"\x03www\x07example\x03com\x00"  # offset 12 in every packet this file builds that way
QNAME_TEXT = "www.example.com."
PTR_Q = b"\xc0\x0c"
SUFFIX = QNAME[4:]  # example.com, one label into the question, at offset 16
SUFFIX_AT = 16
PTR_MID = struct.pack("!H", 0xC000 | SUFFIX_AT)
MANY = 200
SOA_NUMS = struct.pack("!IIIII", 1, 2, 3, 4, 5)
OPAQUE = b"\xab\xcd"
RECORDS = 16

# (id, rtype, rdata on the wire, rdata after expansion). Name rdata points at the question name.
CASES = [
    ("A", dnswire.TYPE_A, bytes([192, 0, 2, 1]), bytes([192, 0, 2, 1])),
    ("NS", dnswire.TYPE_NS, PTR_Q, QNAME),
    ("MD", 3, PTR_Q, QNAME),
    ("MF", 4, PTR_Q, QNAME),
    ("CNAME", dnswire.TYPE_CNAME, PTR_Q, QNAME),
    ("SOA", dnswire.TYPE_SOA, PTR_Q + PTR_Q + SOA_NUMS, QNAME + QNAME + SOA_NUMS),
    ("MB", 7, PTR_Q, QNAME),
    ("MG", 8, PTR_Q, QNAME),
    ("MR", 9, PTR_Q, QNAME),
    ("NULL", 10, OPAQUE, OPAQUE),
    ("PTR", dnswire.TYPE_PTR, PTR_Q, QNAME),
    ("MINFO", 14, PTR_Q + PTR_Q, QNAME + QNAME),
    ("MX", dnswire.TYPE_MX, struct.pack("!H", 10) + PTR_Q, struct.pack("!H", 10) + QNAME),
    ("TXT", dnswire.TYPE_TXT, b"\x05hello", b"\x05hello"),
    ("SIG", 24, OPAQUE, OPAQUE),
    ("AAAA", dnswire.TYPE_AAAA, bytes(15) + b"\x01", bytes(15) + b"\x01"),
    ("SRV", 33, struct.pack("!HHH", 1, 2, 3) + b"\x03srv\x00", struct.pack("!HHH", 1, 2, 3) + b"\x03srv\x00"),
    ("DNAME", 39, OPAQUE, OPAQUE),
    ("OPT", dnswire.TYPE_OPT, b"", b""),
    ("DS", 43, OPAQUE, OPAQUE),
    ("RRSIG", dnswire.TYPE_RRSIG, OPAQUE, OPAQUE),
    ("NSEC", 47, OPAQUE, OPAQUE),
    ("DNSKEY", 48, OPAQUE, OPAQUE),
    ("NSEC3", 50, OPAQUE, OPAQUE),
    ("NSEC3PARAM", 51, OPAQUE, OPAQUE),
    ("SVCB", 64, OPAQUE, OPAQUE),
    ("HTTPS", 65, OPAQUE, OPAQUE),
    ("ANY", 255, OPAQUE, OPAQUE),
]


class CountingBytes(bytes):
    """bytes that count each octet read by parse(); struct reads of the header do not count."""

    reads: list[int]

    def __new__(cls, source: bytes) -> CountingBytes:
        obj = bytes.__new__(cls, source)
        obj.reads = [0] * len(source)
        return obj

    def __getitem__(self, item: int | slice) -> int | bytes:  # type: ignore[override]
        if isinstance(item, int):
            index = item if item >= 0 else len(self) + item
            self.reads[index] += 1
        else:
            start, stop, step = item.indices(len(self))
            for index in range(start, stop, step):
                self.reads[index] += 1
        return bytes.__getitem__(self, item)


def _hdr(qd: int = 0, an: int = 0, ns: int = 0, ar: int = 0) -> bytes:
    return struct.pack("!HHHHHH", 0xABCD, 0x8180, qd, an, ns, ar)


def _rr(owner: bytes, rtype: int, rdata: bytes, ttl: int = 60, rclass: int = IN) -> bytes:
    return owner + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def _question(name: bytes, qtype: int = dnswire.TYPE_A) -> bytes:
    return name + struct.pack("!HH", qtype, IN)


def _parse_counted(packet: bytes) -> tuple[dnswire.Message, list[int]]:
    counted = CountingBytes(packet)
    return dnswire.parse(counted), counted.reads


def _shared_owner_packet(rtype: int, rdata: bytes, count: int = RECORDS) -> bytes:
    """One question name, then `count` records whose owner is a pointer at that name."""
    record = _rr(PTR_Q, rtype, rdata)
    return _hdr(1, count) + _question(QNAME) + record * count


def _pointer_chain(count: int) -> bytes:
    """One question `a.`, then `count` owners each a pointer at the previous owner."""
    out = bytearray(_hdr(1, count) + _question(b"\x01a\x00"))
    previous = 12
    for _ in range(count):
        here = len(out)
        out += _rr(struct.pack("!H", 0xC000 | previous), 10, b"")
        previous = here
    return bytes(out)


@pytest.mark.parametrize(("rtype", "rdata", "expected"), [case[1:] for case in CASES], ids=[case[0] for case in CASES])
def test_shared_compressed_owner_is_decoded_once_for_every_record_type(
    rtype: int, rdata: bytes, expected: bytes
) -> None:
    """Every answer owner is the question name, name rdata is expanded, and that name is read once."""
    message, reads = _parse_counted(_shared_owner_packet(rtype, rdata))
    assert [rr.name for rr in message.answers] == [QNAME_TEXT] * RECORDS
    assert [rr.rdata for rr in message.answers] == [expected] * RECORDS
    assert [rr.rtype for rr in message.answers] == [rtype] * RECORDS
    seen = max(reads[12 : 12 + len(QNAME)])
    assert seen == 1, f"shared owner decoded {seen} times, expected once"


def test_one_reply_decodes_each_shared_name_once_across_sections() -> None:
    """Two names, reused from answers, authority and additional, are each read once."""
    name_b = b"\x02ns\x07example\x03com\x00"
    name_b_at = 12 + len(_question(QNAME))
    ptr_b = struct.pack("!H", 0xC000 | name_b_at)
    answers = b"".join(
        (
            _rr(name_b, dnswire.TYPE_A, bytes([192, 0, 2, 2])),
            _rr(PTR_Q, dnswire.TYPE_A, bytes([192, 0, 2, 1])),
            _rr(PTR_Q, dnswire.TYPE_NS, ptr_b),
            _rr(ptr_b, dnswire.TYPE_MX, struct.pack("!H", 10) + PTR_Q),
        )
    )
    authority = _rr(ptr_b, dnswire.TYPE_SOA, PTR_Q + ptr_b + SOA_NUMS)
    additional = _rr(PTR_Q, dnswire.TYPE_TXT, b"\x01x") + _rr(PTR_Q, dnswire.TYPE_AAAA, bytes(16))
    packet = _hdr(1, 4, 1, 2) + _question(QNAME) + answers + authority + additional
    assert packet[12 : 12 + len(QNAME)] == QNAME
    assert packet[name_b_at : name_b_at + len(name_b)] == name_b

    message, reads = _parse_counted(packet)
    assert [rr.name for rr in message.answers] == ["ns.example.com.", QNAME_TEXT, QNAME_TEXT, "ns.example.com."]
    assert message.answers[2].rdata == name_b
    assert message.answers[3].rdata == struct.pack("!H", 10) + QNAME
    assert message.authority[0].name == "ns.example.com."
    assert message.authority[0].rdata == QNAME + name_b + SOA_NUMS
    assert [rr.name for rr in message.additional] == [QNAME_TEXT, QNAME_TEXT]
    seen_a = max(reads[12 : 12 + len(QNAME)])
    seen_b = max(reads[name_b_at : name_b_at + len(name_b)])
    assert (seen_a, seen_b) == (1, 1), f"names decoded {(seen_a, seen_b)} times, expected once each"


def test_shared_suffix_behind_a_local_label_is_decoded_once() -> None:
    """`www` + a pointer at one suffix reads that suffix once and still yields www.example.com."""
    suffix = b"\x07example\x03com\x00"
    owner = b"\x03www\xc0\x0c"
    record = _rr(owner, dnswire.TYPE_A, bytes([192, 0, 2, 1]))
    packet = _hdr(1, RECORDS) + _question(suffix) + record * RECORDS
    message, reads = _parse_counted(packet)
    assert message.questions[0].name == "example.com."
    assert [rr.name for rr in message.answers] == ["www.example.com."] * RECORDS
    seen = max(reads[12 : 12 + len(suffix)])
    assert seen == 1, f"shared suffix decoded {seen} times, expected once"


def test_a_chain_of_127_pointers_reads_the_target_once() -> None:
    """127 backward pointers are still the name a., and the target label is read once."""
    packet = _pointer_chain(127)
    message, reads = _parse_counted(packet)
    assert [rr.name for rr in message.answers] == ["a."] * 127
    seen = max(reads[12:15])
    assert seen == 1, f"chain target decoded {seen} times, expected once"


def test_a_chain_of_128_pointers_is_still_refused() -> None:
    with pytest.raises(WireError, match="more than 127 compression pointers"):
        dnswire.parse(_pointer_chain(128))


def test_loops_and_bad_pointers_stay_refused_after_a_name_is_decoded() -> None:
    """A name earlier in the packet must not make a loop, a forward pointer, or a short pointer succeed."""
    question = _question(b"\x01a\x00")
    head = _hdr(1, 1) + question
    owner_at = len(head)
    self_pointer = head + _rr(struct.pack("!H", 0xC000 | owner_at), dnswire.TYPE_A, bytes(4))
    forward = head + _rr(struct.pack("!H", 0xC000 | (owner_at + 12)), dnswire.TYPE_A, b"\x01b\x00\x00")
    # q1 is a real name; q2 points forward at q3 and q3 points back at q2.
    mutual = _hdr(3) + question + b"\xc0\x19" + struct.pack("!HH", 1, 1) + b"\xc0\x13" + struct.pack("!HH", 1, 1)
    # The owner is a real pointer; the NS rdata is a pointer whose second octet is missing. A one-byte
    # packet never gets this far: the record-count check rejects it first.
    truncated = _hdr(1, 1) + question + _rr(b"\xc0\x0c", dnswire.TYPE_NS, b"\xc0")
    for packet in (self_pointer, forward, mutual, truncated):
        with pytest.raises(WireError, match="pointer"):
            dnswire.parse(packet)


def _suffix_reads(packet: bytes) -> tuple[dnswire.Message, int]:
    assert packet[SUFFIX_AT : SUFFIX_AT + len(SUFFIX)] == SUFFIX
    message, reads = _parse_counted(packet)
    return message, max(reads[SUFFIX_AT : SUFFIX_AT + len(SUFFIX)])


def test_owners_pointing_into_the_middle_of_an_earlier_name_reuse_that_suffix() -> None:
    """200 owners that point at example.com inside www.example.com are that suffix.

    The question reads those bytes, and the first pointer decodes that offset. Every later owner reuses
    it, so the suffix is read twice, not once per record.
    """
    record = _rr(PTR_MID, dnswire.TYPE_A, bytes([192, 0, 2, 1]))
    message, seen = _suffix_reads(_hdr(1, MANY) + _question(QNAME) + record * MANY)
    assert message.questions[0].name == QNAME_TEXT
    assert [rr.name for rr in message.answers] == ["example.com."] * MANY
    assert [rr.rdata for rr in message.answers] == [bytes([192, 0, 2, 1])] * MANY
    assert seen == 2, f"suffix decoded {seen} times, expected twice"


def test_a_local_label_in_front_of_a_middle_pointer_reuses_the_suffix() -> None:
    """`ftp` plus a pointer at example.com inside the question is ftp.example.com on every record.

    The shared suffix is read twice (the question, then the first pointer), not once per record.
    """
    owner = b"\x03ftp" + PTR_MID
    record = _rr(owner, dnswire.TYPE_A, bytes([192, 0, 2, 1]))
    message, seen = _suffix_reads(_hdr(1, MANY) + _question(QNAME) + record * MANY)
    assert [rr.name for rr in message.answers] == ["ftp.example.com."] * MANY
    assert seen == 2, f"suffix decoded {seen} times, expected twice"


def test_name_rdata_pointing_into_the_middle_of_an_earlier_name_is_reused() -> None:
    """NS and SOA rdata that point at example.com inside the question expand to that suffix.

    The question reads the suffix and the first rdata pointer decodes that offset. Later name fields reuse
    it, so the suffix is read twice, not once per field.
    """
    fields = [
        (dnswire.TYPE_NS, PTR_MID, SUFFIX),
        (dnswire.TYPE_SOA, PTR_MID + PTR_MID + SOA_NUMS, SUFFIX + SUFFIX + SOA_NUMS),
    ]
    for rtype, rdata, expected in fields:
        packet = _hdr(1, MANY) + _question(QNAME) + _rr(PTR_Q, rtype, rdata) * MANY
        message, seen = _suffix_reads(packet)
        kind = dnswire.type_str(rtype)
        assert [rr.name for rr in message.answers] == [QNAME_TEXT] * MANY, kind
        assert [rr.rdata for rr in message.answers] == [expected] * MANY, kind
        assert seen == 2, f"{kind} suffix decoded {seen} times, expected twice"


def test_a_label_added_to_a_maximal_name_is_still_refused() -> None:
    """A pointer at a 255-octet name plus one local label is still longer than a name may be."""
    longest = b"\x01a" * 127 + b"\x00"
    packet = _hdr(1, 1) + _question(longest) + _rr(b"\x01b\xc0\x0c", dnswire.TYPE_NS, b"\x00")
    with pytest.raises(WireError, match="255"):
        dnswire.parse(packet)
