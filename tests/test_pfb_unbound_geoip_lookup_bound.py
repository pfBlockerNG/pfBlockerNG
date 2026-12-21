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
