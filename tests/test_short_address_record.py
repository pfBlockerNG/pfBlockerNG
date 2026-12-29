"""Issue #4942: logging a reply must never fail the DNS query. Unbound turns an exception from operate() into a module
error, so a record too short for its type, or any other failure to log, cost the client its answer."""

from __future__ import annotations

import csv
from types import SimpleNamespace
from typing import Any

import pytest
from unboundmodule import MODULE_EVENT_MODDONE, MODULE_FINISHED

import pfb_unbound

TYPES = {"A": 1, "AAAA": 28}
SHORT = [("A", b""), ("A", bytes(3)), ("AAAA", b""), ("AAAA", bytes(15))]
SHORT_IDS = ["a-empty", "a-3-bytes", "aaaa-empty", "aaaa-15-bytes"]


@pytest.fixture(autouse=True)
def rows(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    settings = {
        "safeSearchDB": False,
        "sqlite3_resolver_con": False,
        "python_reply": True,
        "mod_ipaddress": True,
        "python_maxmind": False,
    }
    for key, value in settings.items():
        monkeypatch.setitem(pfb_unbound.pfb, key, value)
    logged: list[str] = []
    monkeypatch.setattr(pfb_unbound, "pfb_log", lambda _path, line: logged.append(line))
    return logged


def _resolved(rtype: str, address: bytes) -> Any:
    """A query that Unbound has just resolved to one record."""
    data = SimpleNamespace(count=1, rr_data=[len(address).to_bytes(2, "big") + address])
    rrset = SimpleNamespace(rk=SimpleNamespace(type_str=rtype), entry=SimpleNamespace(data=data))
    return SimpleNamespace(
        qinfo=SimpleNamespace(
            qname_str="q.example.", qtype=TYPES[rtype], qtype_str=rtype, qname_list=["q", "example", ""]
        ),
        mesh_info=SimpleNamespace(reply_list=SimpleNamespace(query_reply=SimpleNamespace(addr="192.0.2.7"), next=None)),
        return_msg=SimpleNamespace(rep=SimpleNamespace(an_numrrsets=1, rrsets=[rrset], ttl=300)),
        return_rcode=0,
        ext_state={},
    )


@pytest.mark.parametrize(("rtype", "address"), SHORT, ids=SHORT_IDS)
def test_a_record_too_short_for_its_type_is_logged_as_unknown(rows: list[str], rtype: str, address: bytes) -> None:
    qstate = _resolved(rtype, address)
    assert pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None) is True
    assert qstate.ext_state == {0: MODULE_FINISHED}
    assert [fields[6:9] for fields in csv.reader(rows)] == [["q.example", "192.0.2.7", "Unknown"]]


def test_a_whole_address_is_still_logged(rows: list[str]) -> None:
    for rtype, address in (("A", bytes([192, 0, 2, 1])), ("AAAA", bytes([0x20, 1, 0xD, 0xB8, *bytes(11), 1]))):
        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, _resolved(rtype, address), None)
    assert [fields[8] for fields in csv.reader(rows)] == ["192.0.2.1", "2001:db8::1"]


def test_a_short_aaaa_record_logged_as_unknown_writes_no_compress_error(
    rows: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """Issue #5075: a short AAAA record is already Unknown. Compressing that word is not a parse error."""
    qstate = _resolved("AAAA", bytes(15))
    assert pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None) is True
    assert qstate.ext_state == {0: MODULE_FINISHED}
    assert [fields[8] for fields in csv.reader(rows)] == ["Unknown"]
    assert "Failed to compress IPv6" not in capsys.readouterr().err


def test_a_whole_aaaa_record_is_compressed_without_an_error(
    rows: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    pfb_unbound.operate(0, MODULE_EVENT_MODDONE, _resolved("AAAA", bytes([0x20, 1, 0xD, 0xB8, *bytes(11), 1])), None)
    assert [fields[8] for fields in csv.reader(rows)] == ["2001:db8::1"]
    assert "Failed to compress IPv6" not in capsys.readouterr().err


def test_an_aaaa_value_that_is_not_an_address_still_writes_the_compress_error(
    rows: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Issue #5075: a value that is not an address, and is not already Unknown, is still reported."""
    monkeypatch.setattr(pfb_unbound, "convert_ipv6", lambda _record: "not-an-address")
    qstate = _resolved("AAAA", bytes(16))
    assert pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None) is True
    assert [fields[8] for fields in csv.reader(rows)] == ["not-an-address"]
    assert "Failed to compress IPv6: not-an-address" in capsys.readouterr().err


def test_a_reply_that_cannot_be_logged_does_not_fail_the_query(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(*_args: Any) -> bool:
        raise RuntimeError("no row")

    monkeypatch.setattr(pfb_unbound, "get_details_reply", broken)
    qstate = _resolved("A", bytes([192, 0, 2, 1]))
    assert pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None) is True
    assert qstate.ext_state == {0: MODULE_FINISHED}
    assert "no row" in capsys.readouterr().err
