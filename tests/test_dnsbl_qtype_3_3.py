"""Issue #4606: a listed name is blocked for every query type, and each block is
logged with its real query type (release/3.3 Python decider)."""

from __future__ import annotations

import builtins
from types import SimpleNamespace
from typing import Any

import pytest

import pfb_unbound

MODULE_WAIT_MODULE = 2
MODULE_EVENT_MODDONE = 5
VIP4 = "10.10.10.1"
VIP6 = "::ffff:a0a:a01"

# Unbound's own type text (sldns_rr_descript) for the query types used below.
TYPE_TEXT = {
    1: "A",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    13: "HINFO",
    28: "AAAA",
    35: "NAPTR",
    43: "DS",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    50: "NSEC3",
    255: "ANY",
    257: "CAA",
    65399: "TYPE65399",
}


class _Msg:
    """Records each synthetic reply operate() builds."""

    instances: list[_Msg] = []

    def __init__(self, qname: str, qtype: int, qclass: int, flags: int) -> None:
        self.qname, self.qtype = qname, qtype
        self.answer: list[str] = []
        _Msg.instances.append(self)

    def set_return_msg(self, qstate: Any) -> bool:
        qstate.return_msg = SimpleNamespace(rep=SimpleNamespace(security=0), synthetic=self)
        return True


@pytest.fixture
def dnsbl(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """DNSBL on, c2.com listed as a zone, evil.com as a domain, ok.c2.com
    whitelisted; returns the dnsbl.log rows operate() writes, split into fields."""
    _Msg.instances = []
    for name, value in {
        "DNSMessage": _Msg,
        "MODULE_WAIT_MODULE": MODULE_WAIT_MODULE,
        "MODULE_EVENT_MODDONE": MODULE_EVENT_MODDONE,
        "RR_TYPE_ANY": 255,
        "log_err": lambda _m: None,
    }.items():
        monkeypatch.setattr(builtins, name, value, raising=False)
    for key, value in {
        "noAAAADB": False,
        "safeSearchDB": False,
        "python_control": False,
        "python_blacklist": True,
        "gpListDB": False,
        "python_cname": False,
        "python_blocking": True,
        "dataDB": True,
        "zoneDB": True,
        "whiteDB": True,
        "regexDB": False,
        "hstsDB": False,
        "python_tld": False,
        "python_tlds": ["com"],
        "python_idn": False,
        "python_tld_seg": 1,
        "python_nolog": False,
        "python_reply": False,
        "sqlite3_resolver_con": False,
        "sqlite3_dnsbl_con": False,
        "dnsbl_ipv4": VIP4,
        "dnsbl_ipv6": VIP6,
    }.items():
        monkeypatch.setitem(pfb_unbound.pfb, key, value)
    for name, value in {
        "dataDB": {"evil.com": {"log": "1", "index": 0}},
        "zoneDB": {"c2.com": {"log": "1", "index": 0}},
        "whiteDB": {"ok.c2.com": False},
        "feedGroupIndexDB": {0: {"feed": "TestFeed", "group": "TestGroup"}},
        "hstsDB": {},
        "regexDB": {},
        "gpListDB": {},
        "noAAAADB": {},
        "safeSearchDB": {},
        "dnsblDB": {},
        "excludeDB": [],
        "excludeAAAADB": [],
        "excludeSS": [],
    }.items():
        monkeypatch.setattr(pfb_unbound, name, value, raising=False)
    monkeypatch.setattr(pfb_unbound, "write_sqlite", lambda *_a: None)
    monkeypatch.setattr(pfb_unbound, "get_details_reply", lambda *_a: True)
    rows: list[list[str]] = []

    def _log(line: str, path: str) -> None:
        if path.endswith("/dnsbl.log"):
            rows.append(line.split(","))

    monkeypatch.setattr(pfb_unbound, "log_entry", _log)
    return rows


def _qstate(qname: str, qtype: int, client: str | None = "192.168.1.66", is_valrec: int = 0) -> SimpleNamespace:
    reply = None if client is None else SimpleNamespace(query_reply=SimpleNamespace(addr=client), next=None)
    return SimpleNamespace(
        qinfo=SimpleNamespace(
            qname_str=qname,
            qtype=qtype,
            qtype_str=TYPE_TEXT[qtype],
            qname_list=[*qname.rstrip(".").split("."), ""],
        ),
        mesh_info=SimpleNamespace(reply_list=reply),
        return_msg=None,
        return_rcode=None,
        ext_state={},
        no_cache_store=0,
        is_valrec=is_valrec,
    )


def _assert_blocked_nodata(qstate: SimpleNamespace, what: str) -> None:
    # 3.3's block reply for a non-address type: NOERROR with an empty answer.
    assert qstate.ext_state.get(0) == builtins.MODULE_FINISHED, (
        f"{what}: expected ext_state {builtins.MODULE_FINISHED!r}, got {qstate.ext_state.get(0)!r}"
    )
    assert qstate.return_rcode == builtins.RCODE_NOERROR, f"{what}: expected NOERROR, got {qstate.return_rcode!r}"
    assert len(_Msg.instances) == 1, f"{what}: expected one synthetic reply, got {len(_Msg.instances)}"
    assert _Msg.instances[0].answer == [], f"{what}: expected an empty answer, got {_Msg.instances[0].answer!r}"


@pytest.mark.parametrize("qtype", [6, 10, 12, 13, 35, 43, 46, 48, 257, 65399])
@pytest.mark.parametrize("qname", ["evil.com.", "data.c2.com."])
def test_listed_name_is_blocked_for_any_query_type(dnsbl: list[list[str]], qname: str, qtype: int) -> None:
    # Given a domain-listed or zone-listed name, When a client asks any non-address type,
    # Then it gets the NODATA block reply instead of being resolved upstream.
    qstate = _qstate(qname, qtype)
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, qstate, None)
    _assert_blocked_nodata(qstate, f"{qname} {TYPE_TEXT[qtype]}")


@pytest.mark.parametrize(
    ("qtype", "client"),
    [(1, "192.168.1.66"), (28, "192.168.1.66"), (255, "2001:db8::66"), (10, "192.168.1.66"), (43, "2001:db8::66"),
     (65399, "192.168.1.66")],
)
def test_each_block_writes_one_row_with_its_query_type(dnsbl: list[list[str]], qtype: int, client: str) -> None:
    # The dnsbl.log row carries the client and the query type as Unbound names it (field 10).
    qstate = _qstate("data.c2.com.", qtype, client)
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, qstate, None)
    assert len(dnsbl) == 1, f"expected one dnsbl.log row, got {dnsbl!r}"
    row = dnsbl[0]
    expected = {0: "DNSBL-python", 2: "data.c2.com", 3: client, 6: "TestGroup", 7: "c2.com", 8: "TestFeed"}
    assert {i: row[i] for i in expected} == expected, f"expected {expected!r}, got {row!r}"
    assert row[10:] == [TYPE_TEXT[qtype]], f"expected type field {[TYPE_TEXT[qtype]]!r}, got {row[10:]!r}"


def test_address_block_shapes_are_unchanged(dnsbl: list[list[str]]) -> None:
    # A/AAAA/ANY keep the DNSBL VIP sinkhole.
    answers = {}
    for qtype in (1, 28, 255):
        _Msg.instances = []
        pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, _qstate("evil.com.", qtype), None)
        answers[qtype] = _Msg.instances[-1].answer
    expected = {
        1: [f"evil.com. 3600 IN A {VIP4}"],
        28: [f"evil.com. 3600 IN AAAA {VIP6}"],
        255: [f"evil.com. 3600 IN A {VIP4}", f"evil.com. 3600 IN AAAA {VIP6}"],
    }
    assert answers == expected, f"expected {expected!r}, got {answers!r}"


@pytest.mark.parametrize("qtype", [6, 10, 43, 48, 257])
def test_whitelisted_name_below_a_listed_zone_resolves_for_any_type(dnsbl: list[list[str]], qtype: int) -> None:
    qstate = _qstate("ok.c2.com.", qtype)
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, qstate, None)
    assert qstate.ext_state.get(0) == MODULE_WAIT_MODULE, f"expected WAIT_MODULE, got {qstate.ext_state.get(0)!r}"
    assert (_Msg.instances, dnsbl) == ([], []), f"expected no reply and no row, got {(_Msg.instances, dnsbl)!r}"


@pytest.mark.parametrize("event", [builtins.MODULE_EVENT_NEW, builtins.MODULE_EVENT_PASS])
@pytest.mark.parametrize("qtype", [10, 43, 48])
def test_resolver_own_validation_lookup_resolves_uncached(dnsbl: list[list[str]], qtype: int, event: int) -> None:
    # Given c2.com listed, When Unbound's validator itself (is_valrec, no client) asks
    # its DS, DNSKEY or key-tag NULL, Then the lookup resolves so names below it keep
    # validating, its answer stays out of the shared cache, and nothing is logged.
    qstate = _qstate("c2.com.", qtype, client=None, is_valrec=1)
    pfb_unbound.operate(0, event, qstate, None)
    assert qstate.ext_state.get(0) == MODULE_WAIT_MODULE, f"expected WAIT_MODULE, got {qstate.ext_state.get(0)!r}"
    assert qstate.no_cache_store == 1, f"expected no_cache_store 1, got {qstate.no_cache_store!r}"
    assert (_Msg.instances, dnsbl) == ([], []), f"expected no reply and no row, got {(_Msg.instances, dnsbl)!r}"


@pytest.mark.parametrize("qtype", [10, 43, 48])
def test_resolver_own_validation_answer_is_kept_at_moddone(dnsbl: list[list[str]], qtype: int) -> None:
    resolved = SimpleNamespace(rep=SimpleNamespace(security=0))
    qstate = _qstate("c2.com.", qtype, client=None, is_valrec=1)
    qstate.return_msg = resolved
    pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
    assert qstate.ext_state.get(0) == builtins.MODULE_FINISHED, f"expected FINISHED, got {qstate.ext_state.get(0)!r}"
    assert qstate.return_msg is resolved, f"expected the resolved answer, got {qstate.return_msg!r}"
    assert qstate.no_cache_store == 1, f"expected no_cache_store 1, got {qstate.no_cache_store!r}"
    assert dnsbl == [], f"expected no dnsbl.log row, got {dnsbl!r}"


@pytest.mark.parametrize("qtype", [6, 46, 47, 50, 257])
def test_resolver_own_lookup_of_other_types_is_blocked(dnsbl: list[list[str]], qtype: int) -> None:
    qstate = _qstate("c2.com.", qtype, client=None, is_valrec=1)
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, qstate, None)
    _assert_blocked_nodata(qstate, TYPE_TEXT[qtype])


@pytest.mark.parametrize("is_valrec", [0, 1])
@pytest.mark.parametrize("qtype", [10, 43, 48])
@pytest.mark.parametrize("client", ["192.168.1.66", "2001:db8::66", "127.0.0.1"])
def test_client_dnssec_query_for_a_listed_zone_is_blocked(
    dnsbl: list[list[str]], client: str, qtype: int, is_valrec: int
) -> None:
    # Any query that carries a client address is the client's, loopback included.
    qstate = _qstate("c2.com.", qtype, client, is_valrec)
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, qstate, None)
    _assert_blocked_nodata(qstate, f"{TYPE_TEXT[qtype]} from {client} valrec={is_valrec}")


@pytest.mark.parametrize("qtype", [10, 43, 48])
def test_clientless_dnssec_lookup_not_raised_by_the_validator_is_blocked(dnsbl: list[list[str]], qtype: int) -> None:
    # e.g. a prefetch of a cached DS: no client and no validator flag, so it fails closed.
    qstate = _qstate("c2.com.", qtype, client=None, is_valrec=0)
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, qstate, None)
    _assert_blocked_nodata(qstate, TYPE_TEXT[qtype])
    assert [r[3] for r in dnsbl] == ["127.0.0.1"], f"expected one 127.0.0.1 row, got {dnsbl!r}"


def test_tld_allow_lets_the_validator_key_tag_signal_through(dnsbl: list[list[str]]) -> None:
    # RFC 8145 key-tag signal "_ta-<tags>." (NULL) is sent by the validator; TLD Allow must not answer it.
    pfb_unbound.pfb["python_tld"] = True
    qstate = _qstate("_ta-4f66.", 10, client=None, is_valrec=1)
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, qstate, None)
    assert qstate.ext_state.get(0) == MODULE_WAIT_MODULE, f"expected WAIT_MODULE, got {qstate.ext_state.get(0)!r}"
    assert qstate.no_cache_store == 1, f"expected no_cache_store 1, got {qstate.no_cache_store!r}"
    assert (_Msg.instances, dnsbl) == ([], []), f"expected no reply and no row, got {(_Msg.instances, dnsbl)!r}"


def test_dnsbl_disabled_passes_any_type(dnsbl: list[list[str]]) -> None:
    pfb_unbound.pfb["python_blacklist"] = False
    qstate = _qstate("evil.com.", 10)
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, qstate, None)
    assert qstate.ext_state.get(0) == MODULE_WAIT_MODULE, f"expected WAIT_MODULE, got {qstate.ext_state.get(0)!r}"
    assert _Msg.instances == [], f"expected no synthetic reply, got {_Msg.instances!r}"


def test_back_to_back_blocks_of_different_types_are_not_duplicates(dnsbl: list[list[str]]) -> None:
    # The Alerts page hides rows marked '-' (duplicate); a CAA block after an A block of
    # the same name is a new event, a repeated CAA block is not.
    for qtype in (1, 257, 257):
        pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, _qstate("evil.com.", qtype), None)
    got = [(r[9], r[10]) for r in dnsbl]
    expected = [("+", "A"), ("+", "CAA"), ("-", "CAA")]
    assert got == expected, f"expected {expected!r}, got {got!r}"


@pytest.mark.parametrize(("qtype", "rows"), [(1, 0), (28, 0), (255, 0), (257, 1), (10, 1)])
def test_python_nolog_still_logs_blocks_the_webserver_never_sees(
    dnsbl: list[list[str]], qtype: int, rows: int
) -> None:
    # With logging left to the DNSBL webserver, an address block is logged when the client
    # connects to the VIP; a non-address block points the client nowhere, so Python logs it.
    pfb_unbound.pfb["python_nolog"] = True
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, _qstate("evil.com.", qtype), None)
    assert [r[10] for r in dnsbl] == [TYPE_TEXT[qtype]] * rows, f"expected {rows} row(s), got {dnsbl!r}"


@pytest.mark.parametrize("qtype", [6, 12])
def test_reverse_names_stay_unevaluated(dnsbl: list[list[str]], qtype: int) -> None:
    pfb_unbound.zoneDB["1.168.192.in-addr.arpa"] = {"log": "1", "index": 0}
    qstate = _qstate("5.1.168.192.in-addr.arpa.", qtype)
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, qstate, None)
    assert qstate.ext_state.get(0) == MODULE_WAIT_MODULE, f"expected WAIT_MODULE, got {qstate.ext_state.get(0)!r}"
    assert (_Msg.instances, dnsbl) == ([], []), f"expected no reply and no row, got {(_Msg.instances, dnsbl)!r}"


def test_python_nolog_still_logs_null_blocks(dnsbl: list[list[str]]) -> None:
    # A null block (0.0.0.0) never reaches the webserver either, so Python logs it.
    pfb_unbound.dataDB["null.com"] = {"log": "0", "index": 0}
    pfb_unbound.pfb["python_nolog"] = True
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, _qstate("null.com.", 1), None)
    assert _Msg.instances[-1].answer == ["null.com. 3600 IN A 0.0.0.0"], f"got {_Msg.instances[-1].answer!r}"
    assert [r[10] for r in dnsbl] == ["A"], f"expected one A row, got {dnsbl!r}"


def test_a_name_matching_the_duplicate_marker_key_is_evaluated_normally(dnsbl: list[list[str]]) -> None:
    # The duplicate marker must not be mistaken for a blocked name called "last-event".
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, _qstate("evil.com.", 1), None)
    qstate = _qstate("last-event.", 1)
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, qstate, None)
    assert qstate.ext_state.get(0) == MODULE_WAIT_MODULE, f"expected WAIT_MODULE, got {qstate.ext_state.get(0)!r}"
