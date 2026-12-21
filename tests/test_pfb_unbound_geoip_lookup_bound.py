"""The DNS Reply log's GeoIP column reads only what the row needs from the database (#5215).

The lookup runs in the reply callback, before the answer goes out. It reads the country code, or the continent
code when the record has no country, and stops: it never decodes the rest of the record. Its work per reply is
fixed whatever the record holds; a record it cannot read within that work, or a code longer than a country code,
shows as ``unk`` and writes the usual rate-limited failure row.

The databases here are written by tests/mmdb_writer.py, so the dev box needs no MaxMind module.
"""

from __future__ import annotations

import csv
import ipaddress
import types
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

import pfb_unbound
from tests.mmdb_writer import Data, Pairs, Ptr, database, encode

# --- the reply path -----------------------------------------------------------------------------------------------


def _a_reply(addr: str) -> types.SimpleNamespace:
    packed = ipaddress.ip_address(addr).packed
    rr_type = "A" if len(packed) == 4 else "AAAA"
    body = len(packed).to_bytes(2, "big") + packed
    rrset = types.SimpleNamespace(
        rk=types.SimpleNamespace(type_str=rr_type),
        entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[body])),
    )
    return types.SimpleNamespace(an_numrrsets=1, rrsets=[rrset], ttl=60)


@dataclass
class Reply:
    """get_details_reply() armed with a database, its rows and its failure lines."""

    rows: list[str]
    monkeypatch: pytest.MonkeyPatch
    capsys: pytest.CaptureFixture[str]
    path: Path

    def open(self, raw: bytes) -> Any:
        self.path.write_bytes(raw)
        reader = pfb_unbound.open_country_db(str(self.path))
        self.monkeypatch.setattr(pfb_unbound, "maxmindReader", reader, raising=False)
        return reader

    def iso(self, addr: str) -> str:
        """The GeoIP column of the row written for an answer of ``addr``."""
        self.rows.clear()
        qstate = types.SimpleNamespace(
            qinfo=types.SimpleNamespace(qname_str="geo.example.", qtype_str="A" if "." in addr else "AAAA"),
            return_msg=None,
            return_rcode=0,
        )
        pfb_unbound.get_details_reply("reply", None, qstate, _a_reply(addr), {"pfb_addr": "192.0.2.10"})
        assert len(self.rows) == 1, f"expected one row, got {self.rows!r}"
        return next(csv.reader([self.rows[0]]))[9]

    def failures(self) -> str:
        return self.capsys.readouterr().err


@pytest.fixture
def reply(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Iterator[Reply]:
    rows: list[str] = []
    monkeypatch.setattr(pfb_unbound, "_geoip_fail_logged", float("-inf"))
    monkeypatch.setitem(pfb_unbound.pfb, "python_reply", True)
    monkeypatch.setitem(pfb_unbound.pfb, "python_maxmind", True)
    monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
    monkeypatch.setattr(pfb_unbound, "pfb_log", lambda _log, line: rows.append(line))
    armed = Reply(rows, monkeypatch, capsys, tmp_path / "GeoLite2-Country.mmdb")
    yield armed
    reader = getattr(pfb_unbound, "maxmindReader", None)
    if reader is not None and hasattr(reader, "close"):
        reader.close()


def _country(iso: str, name: str = "Sweden") -> dict[str, Any]:
    return {"geoname_id": 2661886, "is_in_european_union": True, "iso_code": iso, "names": {"en": name, "de": name}}


def _record(iso: str) -> dict[str, Any]:
    return {
        "continent": {"code": "EU", "geoname_id": 6255148, "names": {"en": "Europe"}},
        "country": _country(iso),
        "registered_country": _country(iso),
    }


# --- what the row shows -------------------------------------------------------------------------------------------


def test_the_country_code_of_an_ordinary_record_is_shown_for_ipv4_and_ipv6_answers(reply: Reply) -> None:
    data = Data()
    se, de = data.add(_record("SE")), data.add(_record("DE"))
    reply.open(database(data, {"89.160.0.0/16": se, "2a02:2000::/24": de}))

    got = (reply.iso("89.160.20.112"), reply.iso("2a02:2000::1"), reply.iso("1.1.1.1"))

    assert got == ("SE", "DE", "unk"), f"expected (SE, DE, unk), got {got!r}"
    assert reply.failures() == "", "an ordinary record writes no failure row"


def test_the_continent_code_is_shown_when_the_record_has_no_country(reply: Reply) -> None:
    data = Data()
    only_continent = data.add({"continent": {"code": "AS", "names": {"en": "Asia"}}})
    country_without_code = data.add({"continent": {"code": "AS"}, "country": {"names": {"en": "?"}}})
    neither = data.add({"location": {"accuracy_radius": 100}})
    reply.open(
        database(data, {"1.0.0.0/24": only_continent, "1.0.1.0/24": country_without_code, "1.0.2.0/24": neither})
    )

    got = (reply.iso("1.0.0.1"), reply.iso("1.0.1.1"), reply.iso("1.0.2.1"))

    # As before: a country without iso_code is unk, not its continent.
    assert got == ("AS", "unk", "unk"), f"expected (AS, unk, unk), got {got!r}"


def test_a_country_after_the_continent_and_behind_pointers_is_still_found(reply: Reply) -> None:
    data = Data()
    se = data.add("SE")
    country = data.add(Pairs([("names", {"en": "Sweden"}), ("iso_code", Ptr(se))]))
    record = data.add(Pairs([("continent", {"code": "EU"}), ("country", Ptr(country))]))
    reply.open(database(data, {"89.160.0.0/16": record}))

    assert reply.iso("89.160.20.112") == "SE"


# --- a fixed amount of work per reply -----------------------------------------------------------------------------


def test_a_record_whose_keys_repeat_thousands_of_times_reads_only_the_first_country_code(
    reply: Reply, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Given a record naming ``country`` 2,000 times, each a map naming ``iso_code`` 2,000 times,
    when an answer falls in it, then the first code is shown, read within 16 fields, not 4 million."""
    data = Data()
    se = data.add("SE")
    inner = data.add_raw(encode(Pairs([("iso_code", Ptr(se))] * 2000)))
    record = data.add_raw(encode(Pairs([("country", Ptr(inner))] * 2000)))
    reply.open(database(data, {"89.160.0.0/16": record}))
    monkeypatch.setattr(pfb_unbound, "_GEOIP_FIELDS_MAX", 16)

    assert reply.iso("89.160.20.112") == "SE"
    assert reply.failures() == "", "the first country code is within the work allowed"


def test_a_record_with_too_many_fields_before_its_country_is_unk_and_one_failure_row(reply: Reply) -> None:
    data = Data()
    filler = Pairs([(f"k{i}", i) for i in range(5000)])
    record = data.add(Pairs([("traits", filler), ("country", {"iso_code": "SE"})]))
    ordinary = data.add(_record("DE"))
    reply.open(database(data, {"89.160.0.0/16": record, "2.160.0.0/16": ordinary}))

    got = (reply.iso("89.160.20.112"), reply.iso("89.160.20.113"), reply.iso("2.160.0.1"))

    assert got == ("unk", "unk", "DE"), f"expected (unk, unk, DE), got {got!r}"
    err = reply.failures()
    assert err.count("MaxMind Reader failed") == 1, f"expected one rate-limited failure row, got {err!r}"
    assert "IP: 89.160.20.112" in err, f"expected the looked-up address in the row, got {err!r}"


def test_a_code_longer_than_a_country_code_is_unk(reply: Reply) -> None:
    data = Data()
    long_code = data.add({"country": {"iso_code": "S" * 100_000}})
    reply.open(database(data, {"89.160.0.0/16": long_code}))

    assert reply.iso("89.160.20.112") == "unk"
    assert "MaxMind Reader failed" in reply.failures()


def test_a_pointer_to_a_pointer_or_past_the_data_is_unk(reply: Reply) -> None:
    data = Data()
    se = data.add("SE")
    hop = data.add(Ptr(se))
    twice = data.add({"country": {"iso_code": Ptr(hop)}})
    outside = data.add({"country": {"iso_code": Ptr(10_000_000)}})
    reply.open(database(data, {"1.0.0.0/24": twice, "1.0.1.0/24": outside}))

    got = (reply.iso("1.0.0.1"), reply.iso("1.0.1.1"))

    assert got == ("unk", "unk"), f"expected (unk, unk), got {got!r}"


def test_an_ipv4_only_database_answers_ipv4_and_shows_unk_for_ipv6(reply: Reply) -> None:
    data = Data()
    se = data.add(_record("SE"))
    reply.open(database(data, {"89.160.0.0/16": se}, ip_version=4))

    got = (reply.iso("89.160.20.112"), reply.iso("2a02:2000::1"))

    assert got == ("SE", "unk"), f"expected (SE, unk), got {got!r}"


# --- opening ------------------------------------------------------------------------------------------------------


def test_a_file_that_is_not_a_maxmind_database_is_not_opened(tmp_path: Path) -> None:
    path = tmp_path / "GeoLite2-Country.mmdb"
    for raw in (b"", b"not a database" * 100, b"\xab\xcd\xefMaxMind.com" + encode({"node_count": 1})):
        path.write_bytes(raw)
        with pytest.raises(ValueError):
            pfb_unbound.open_country_db(str(path))


def test_a_closed_database_shows_unk(reply: Reply) -> None:
    data = Data()
    se = data.add(_record("SE"))
    reader = reply.open(database(data, {"89.160.0.0/16": se}))
    assert reply.iso("89.160.20.112") == "SE"

    reader.close()

    assert reader.closed is True
    assert reply.iso("89.160.20.112") == "unk"


# --- the format, as MaxMind writes it -----------------------------------------------------------------------------

MAXMIND_TEST_DB = Path(__file__).resolve().parent / "smoke" / "fixtures" / "GeoLite2-Country.mmdb"


def test_maxminds_test_database_gives_the_codes_the_maxminddb_module_gives(reply: Reply) -> None:
    """MaxMind's own test database (28-bit records, IPv6 tree): the codes maxminddb 3.3.0 returns for it."""
    reply.open(MAXMIND_TEST_DB.read_bytes())
    want = {
        "2.125.160.216": "GB",
        "89.160.20.112": "SE",
        "216.160.83.56": "US",
        "202.196.224.1": "PH",
        "2001:2e8::1": "JP",
        "2a02:d7c0::1": "FR",
        "1.1.1.1": "unk",
    }

    got = {addr: reply.iso(addr) for addr in want}

    assert got == want, f"expected {want!r}, got {got!r}"


@pytest.mark.parametrize("record_size", [24, 28, 32])
def test_every_record_size_finds_its_networks(reply: Reply, record_size: int) -> None:
    data = Data()
    se, de = data.add(_record("SE")), data.add(_record("DE"))
    # Pad the data so the records point past 2^24 and the 28-bit nibbles carry.
    data.add_raw(bytes(1 << 24) if record_size > 24 else b"")
    late = data.add(_record("FR"))
    networks = {"89.160.0.0/16": se, "2a02:2000::/24": de}
    if record_size > 24:
        # 2/8 ends on a left record, 131/8 on a right one.
        networks["2.0.0.0/8"] = networks["131.0.0.0/8"] = late
    reply.open(database(data, networks, record_size=record_size))

    got = tuple(reply.iso(addr) for addr in ("89.160.20.112", "2a02:2000::1", "2.1.1.1", "131.1.1.1"))

    want = ("SE", "DE") + (("FR", "FR") if record_size > 24 else ("unk", "unk"))
    assert got == want, f"expected {want!r}, got {got!r}"


# --- what is read and what is stepped over ------------------------------------------------------------------------


def test_a_value_behind_a_pointer_is_stepped_over_not_read(reply: Reply) -> None:
    data = Data()
    big = data.add(Pairs([(f"k{i}", i) for i in range(5000)]))
    record = data.add(Pairs([("traits", Ptr(big)), ("country", {"iso_code": "SE"})]))
    reply.open(database(data, {"89.160.0.0/16": record}))

    assert reply.iso("89.160.20.112") == "SE"
    assert reply.failures() == ""


def test_the_first_of_a_repeated_continent_counts(reply: Reply) -> None:
    data = Data()
    record = data.add(Pairs([("continent", {"code": "AS"}), ("continent", {"code": "EU"})]))
    reply.open(database(data, {"1.0.0.0/24": record}))

    assert reply.iso("1.0.0.1") == "AS"


def test_an_ipv6_answer_in_an_ipv4_only_database_is_unk_even_where_its_bits_lead_to_a_record(reply: Reply) -> None:
    data = Data()
    se = data.add(_record("SE"))
    reply.open(database(data, {"89.160.0.0/16": se}, ip_version=4))

    # 59a0:: starts with the bits of 89.160.
    assert reply.iso("59a0::1") == "unk"


MARKER = b"\xab\xcd\xefMaxMind.com"


def _with_metadata(tmp_path: Path, meta: bytes) -> str:
    """A database with no networks, room for a 256-node tree, and ``meta`` as its metadata section."""
    data = Data()
    data.add_raw(bytes(256 * 6))
    whole = database(data, {}, ip_version=4)
    path = tmp_path / "GeoLite2-Country.mmdb"
    path.write_bytes(whole[: whole.rindex(MARKER) + len(MARKER)] + meta)
    return str(path)


def _counts() -> bytes:
    # major version 2, record_size 24, ip_version 4, then node_count 256 as a two-byte uint16 (0x01 0x00).
    return (
        encode("binary_format_major_version")
        + encode(2)
        + encode("record_size")
        + encode(24)
        + encode("ip_version")
        + encode(4)
        + encode("node_count")
        + bytes([(5 << 5) | 2, 1, 0])
    )


def test_a_database_whose_metadata_is_cut_short_is_not_opened(tmp_path: Path) -> None:
    """Cut one byte, node_count would read as 1, a count the file could hold: it must be refused, not misread."""
    whole = bytes([(7 << 5) | 4]) + _counts()
    pfb_unbound.open_country_db(_with_metadata(tmp_path, whole)).close()

    with pytest.raises(ValueError):
        pfb_unbound.open_country_db(_with_metadata(tmp_path, whole[:-1]))


def test_metadata_whose_last_value_runs_past_the_file_is_not_opened(tmp_path: Path) -> None:
    """The counts are all there; a later value declares 10 bytes and has 3."""
    whole = bytes([(7 << 5) | 5]) + _counts() + encode("database_type") + encode("GeoLite2-X")
    pfb_unbound.open_country_db(_with_metadata(tmp_path, whole)).close()

    with pytest.raises(ValueError):
        pfb_unbound.open_country_db(_with_metadata(tmp_path, whole[:-7]))


def test_a_record_whose_last_value_runs_past_the_data_is_unk_with_a_failure_row(reply: Reply) -> None:
    """The last value of the record declares a two-byte string and has one byte before the metadata."""
    data = Data()
    record = data.add_raw(bytes([(7 << 5) | 1]) + encode("traits") + bytes([(2 << 5) | 2]) + b"X")
    reply.open(database(data, {"89.160.0.0/16": record}))

    assert reply.iso("89.160.20.112") == "unk"
    err = reply.failures()
    assert "MaxMind Reader failed" in err, f"expected a failure row, got {err!r}"


def test_a_continent_before_the_country_is_only_stepped_over(reply: Reply, monkeypatch: pytest.MonkeyPatch) -> None:
    """The continent is read only for a record with no country: an odd continent ahead of a country costs one
    step over it and never hides the country's code."""
    data = Data()
    numeric_code = data.add(Pairs([("continent", {"code": 6255148}), ("country", {"iso_code": "SE"})]))
    names = Pairs([(f"n{i}", "x") for i in range(10)] + [("code", "EU")])
    long_continent = data.add(Pairs([("continent", names), ("country", {"iso_code": "DE"})]))
    reply.open(database(data, {"1.0.0.0/24": numeric_code, "1.0.1.0/24": long_continent}))
    # The long continent is 1 + 2 * 11 fields; read and then stepped over, it would not fit in 40.
    monkeypatch.setattr(pfb_unbound, "_GEOIP_FIELDS_MAX", 40)

    got = (reply.iso("1.0.0.1"), reply.iso("1.0.1.1"))

    assert got == ("SE", "DE"), f"expected (SE, DE), got {got!r}"
    assert reply.failures() == "", "neither record fails"


def test_a_database_of_another_major_format_version_is_not_opened(tmp_path: Path) -> None:
    data = Data()
    se = data.add(_record("SE"))
    path = tmp_path / "GeoLite2-Country.mmdb"
    path.write_bytes(database(data, {"89.160.0.0/16": se}, major_version=2))
    pfb_unbound.open_country_db(str(path)).close()
    path.write_bytes(database(data, {"89.160.0.0/16": se}, major_version=3))

    with pytest.raises(ValueError):
        pfb_unbound.open_country_db(str(path))


def test_a_code_is_read_through_each_pointer_size(reply: Reply) -> None:
    """1-, 2-, 3- and 4-byte pointers: their offsets start at 0, 2048 and 526336, then plain."""
    data = Data()
    se = data.add("SE")
    data.add_raw(bytes(2048))
    de = data.add("DE")
    data.add_raw(bytes(526336))
    fr = data.add("FR")
    targets = ((se, 1), (de, 2), (fr, 3), (se, 4))
    records = [data.add({"country": {"iso_code": Ptr(offset, size)}}) for offset, size in targets]
    reply.open(database(data, {f"1.0.{i}.0/24": record for i, record in enumerate(records)}))

    got = tuple(reply.iso(f"1.0.{i}.1") for i in range(len(records)))

    assert got == ("SE", "DE", "FR", "SE"), f"expected (SE, DE, FR, SE), got {got!r}"


# --- the file's layout: where the metadata starts and what the search tree may point at ----------------------------


def _meta(node_count: int, *extra: tuple[str, Any]) -> bytes:
    counts = [("binary_format_major_version", 2), ("record_size", 24), ("ip_version", 4), ("node_count", node_count)]
    return encode(Pairs(counts + list(extra)))


def test_the_last_copy_of_the_metadata_marker_starts_the_metadata(reply: Reply) -> None:
    """A copy of the marker inside the data section is data, not the start of the metadata."""
    data = Data()
    se = data.add(_record("SE"))
    data.add_raw(MARKER + _meta(1))
    reply.open(database(data, {"89.160.0.0/16": se}, ip_version=4))

    assert reply.iso("89.160.20.112") == "SE"


def test_metadata_that_starts_more_than_128_kib_before_the_end_is_not_found(tmp_path: Path) -> None:
    near = _meta(256, ("description", {"en": "x" * 1000}))
    pfb_unbound.open_country_db(_with_metadata(tmp_path, near)).close()

    with pytest.raises(ValueError):
        pfb_unbound.open_country_db(_with_metadata(tmp_path, _meta(256, ("description", {"en": "x" * 140_000}))))


@pytest.mark.parametrize("node_count", [0, 100_000])
def test_a_node_count_of_zero_or_past_the_file_is_not_opened(tmp_path: Path, node_count: int) -> None:
    pfb_unbound.open_country_db(_with_metadata(tmp_path, _meta(256))).close()

    with pytest.raises(ValueError):
        pfb_unbound.open_country_db(_with_metadata(tmp_path, _meta(node_count)))


def test_a_pointer_into_the_metadata_is_unk(reply: Reply) -> None:
    """The data section ends at the marker: a pointer past it does not read the metadata's strings."""

    def build(offset: int) -> bytes:
        data = Data()
        record = data.add({"country": {"iso_code": Ptr(offset, 4)}})
        return database(data, {"89.160.0.0/16": record}, ip_version=4)

    first = build(0)
    data_start = first.index(bytes(16)) + 16  # the search tree, then 16 zero bytes, then the data
    target = first.index(encode("test"), first.rindex(MARKER))  # a string in the metadata's description
    reply.open(build(target - data_start))

    assert reply.iso("89.160.20.112") == "unk"
    assert "outside its data section" in reply.failures()


def test_a_search_tree_record_pointing_into_the_gap_before_the_data_is_unk(reply: Reply) -> None:
    data = Data()
    data.add(_record("SE"))
    # A data offset of -11 makes the record node_count + 5, inside the 16 bytes between tree and data.
    reply.open(database(data, {"89.160.0.0/16": -11}, ip_version=4))

    assert reply.iso("89.160.20.112") == "unk"
    assert "search tree" in reply.failures()


def test_a_long_string_stepped_over_before_the_country_keeps_the_walk_in_step(reply: Reply) -> None:
    """Strings of 285 bytes and more carry a two-byte size; 65,821 and more, three."""
    data = Data()
    record = data.add(Pairs([("note", "x" * 300), ("more", "y" * 70_000), ("country", {"iso_code": "SE"})]))
    reply.open(database(data, {"89.160.0.0/16": record}, ip_version=4))

    assert reply.iso("89.160.20.112") == "SE"
