"""Issue #4942: logging a reply must never fail the DNS query. Unbound turns an exception from operate() into a module
error, so a record too short for its type, or any other failure to log, cost the client its answer (release/3.3)."""

from __future__ import annotations

import builtins
from types import SimpleNamespace
from typing import Any

import pytest

import pfb_unbound

MODULE_EVENT_MODDONE = 5
TYPES = {"A": 1, "AAAA": 28}
SHORT = [("A", b""), ("A", bytes(3)), ("AAAA", b""), ("AAAA", bytes(15))]
SHORT_IDS = ["a-empty", "a-3-bytes", "aaaa-empty", "aaaa-15-bytes"]


@pytest.fixture(autouse=True)
def rows(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    monkeypatch.setattr(builtins, "MODULE_EVENT_MODDONE", MODULE_EVENT_MODDONE, raising=False)
    settings = {
        "python_blacklist": False,
        "sqlite3_resolver_con": False,
        "python_reply": True,
        "mod_ipaddress": True,
        "python_maxmind": False,
    }
    for key, value in settings.items():
        monkeypatch.setitem(pfb_unbound.pfb, key, value)
    monkeypatch.setattr(pfb_unbound, "noAAAADB", {}, raising=False)
    monkeypatch.setattr(pfb_unbound, "rcodeDB", {}, raising=False)
    logged: list[str] = []
    monkeypatch.setattr(
        pfb_unbound, "log_entry", lambda line, path: logged.append(line) if path.endswith("dns_reply.log") else None
    )
    return logged


def _resolved(rtype: str, address: bytes) -> Any:
    """A query that Unbound has just resolved to one record."""
    data = SimpleNamespace(count=1, rr_data=[len(address).to_bytes(2, "big") + address])
    rrset = SimpleNamespace(rk=SimpleNamespace(type_str=rtype), entry=SimpleNamespace(data=data))
    return SimpleNamespace(
        qinfo=SimpleNamespace(qname_str="q.example.", qtype=TYPES[rtype], qtype_str=rtype),
        mesh_info=SimpleNamespace(
            reply_list=SimpleNamespace(query_reply=SimpleNamespace(addr="192.0.2.7"), next=None)
        ),
        return_msg=SimpleNamespace(rep=SimpleNamespace(an_numrrsets=1, rrsets=[rrset], ttl=300)),
        return_rcode=0,
        ext_state={},
    )


@pytest.mark.parametrize(("rtype", "address"), SHORT, ids=SHORT_IDS)
def test_a_record_too_short_for_its_type_is_logged_as_unknown(rows: list[str], rtype: str, address: bytes) -> None:
    qstate = _resolved(rtype, address)
    assert pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None) is True
    assert qstate.ext_state == {0: builtins.MODULE_FINISHED}
    assert [row.split(",")[6:9] for row in rows] == [["q.example", "192.0.2.7", "Unknown"]]


def test_a_whole_address_is_still_logged(rows: list[str]) -> None:
    for rtype, address in (("A", bytes([192, 0, 2, 1])), ("AAAA", bytes([0x20, 1, 0xD, 0xB8, *bytes(11), 1]))):
        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, _resolved(rtype, address), None)
    assert [row.split(",")[8] for row in rows] == ["192.0.2.1", "2001:db8::1"]


def test_a_reply_that_cannot_be_logged_does_not_fail_the_query(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(*_args: Any) -> bool:
        raise RuntimeError("no row")

    monkeypatch.setattr(pfb_unbound, "get_details_reply", broken)
    qstate = _resolved("A", bytes([192, 0, 2, 1]))
    assert pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None) is True
    assert qstate.ext_state == {0: builtins.MODULE_FINISHED}
    assert "no row" in capsys.readouterr().err
