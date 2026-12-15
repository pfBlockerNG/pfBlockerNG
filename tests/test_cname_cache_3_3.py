"""Issue #4720: Unbound answers later queries from its cache without running operate(), so it must never store an answer
that goes through a listed name. The module sees each upstream reply before Unbound stores anything from it, and sets
the TTL the cache goes by to 0 (release/3.3 Python decider)."""

from __future__ import annotations

import builtins
import re
from types import SimpleNamespace
from typing import Any

import pytest

import pfb_unbound

MODULE_WAIT_MODULE = 2
MODULE_EVENT_MODDONE = 5
A, PTR, DS, DNSKEY, HTTPS = 1, 12, 43, 48, 65


@pytest.fixture(autouse=True)
def dnsbl(monkeypatch: pytest.MonkeyPatch) -> None:
    """DNSBL and CNAME Validation on; listed.com listed as a host, zoned.com with its subdomains."""
    for name, value in {
        "MODULE_WAIT_MODULE": MODULE_WAIT_MODULE,
        "MODULE_EVENT_MODDONE": MODULE_EVENT_MODDONE,
        "RR_TYPE_ANY": 255,
    }.items():
        monkeypatch.setattr(builtins, name, value, raising=False)
    for key, value in {
        "rr_types": (A, 28, 255, 5, PTR, HTTPS),
        "noAAAADB": False,
        "safeSearchDB": False,
        "python_control": False,
        "python_blacklist": True,
        "gpListDB": False,
        "python_cname": True,
        "python_blocking": True,
        "dataDB": True,
        "zoneDB": True,
        "whiteDB": True,
        "regexDB": False,
        "hstsDB": False,
        "python_tld": False,
        "python_tlds": [],
        "python_tld_seg": 1,
        "python_idn": False,
        "dnsbl_ipv4": "10.10.10.1",
        "dnsbl_ipv6": "::",
    }.items():
        monkeypatch.setitem(pfb_unbound.pfb, key, value)
    for name, value in {
        "dataDB": {"listed.com": {"log": "1", "index": 0}, "allowed.com": {"log": "1", "index": 0}},
        "zoneDB": {"zoned.com": {"log": "1", "index": 0}},
        "whiteDB": {"allowed.com": False},
        "regexDB": {},
        "feedGroupIndexDB": {0: {"feed": "Feed", "group": "Group"}},
        "dnsblDB": {},
        "excludeDB": [],
    }.items():
        monkeypatch.setattr(pfb_unbound, name, value, raising=False)
    for name in ("get_details_reply", "get_details_dnsbl", "write_sqlite"):
        monkeypatch.setattr(pfb_unbound, name, lambda *_a: True)


def _rrset(kind: str, data: bytes) -> Any:
    return SimpleNamespace(
        rk=SimpleNamespace(type_str=kind),
        entry=SimpleNamespace(data=SimpleNamespace(count=1, rr_data=[data], ttl=300)),
    )


def _cname(target: str) -> Any:
    wire = b"".join(bytes([len(label)]) + label.encode() for label in target.split(".")) + b"\0"
    return _rrset("CNAME", len(wire).to_bytes(2, "big") + wire)


def _reply(*targets: str, address: bool = False, question: str = "alias.com", qtype: int = A) -> Any:
    rrsets = [_cname(target) for target in targets]
    if address:
        rrsets.append(_rrset("A", b"\0\4\xc0\0\2\1"))
    return SimpleNamespace(
        qinfo=SimpleNamespace(qname_str=f"{question}.", qtype=qtype),
        rep=SimpleNamespace(an_numrrsets=len(rrsets), rrsets=rrsets, ttl=300, security=0),
    )


def _kept_out_of_the_cache(reply: Any) -> bool:
    """Whether this upstream reply reaches Unbound's cache with every TTL at 0."""
    assert pfb_unbound.inplace_cb_query_response(None, reply) is True
    ttls = {reply.rep.ttl, *(rrset.entry.data.ttl for rrset in reply.rep.rrsets)}
    assert ttls in ({0}, {300}), f"a mixed reply: {ttls!r}"
    return ttls == {0}


def _blocked(name: str, *targets: str) -> bool:
    """Whether the module blocks a client's A query for the name, when resolution gives this chain."""
    qstate = SimpleNamespace(
        qinfo=SimpleNamespace(qname_str=f"{name}.", qtype=A, qtype_str="A", qname_list=[*name.split("."), ""]),
        mesh_info=SimpleNamespace(
            reply_list=SimpleNamespace(query_reply=SimpleNamespace(addr="192.168.1.77"), next=None)
        ),
        return_msg=_reply(question=name),  # nothing is resolved yet
        return_rcode=None,
        ext_state={},
        no_cache_store=0,
    )
    for event in (builtins.MODULE_EVENT_NEW, MODULE_EVENT_MODDONE):
        pfb_unbound.operate(0, event, qstate, None)
        assert qstate.ext_state[0] != builtins.MODULE_ERROR
        if qstate.ext_state[0] == builtins.MODULE_FINISHED:
            break
        qstate.return_msg = _reply(*targets, address=True, question=name)
    return qstate.return_rcode is not None  # only a block sets it


@pytest.mark.parametrize("accepted", [True, False])
def test_unbound_calls_the_module_for_each_upstream_reply(monkeypatch: pytest.MonkeyPatch, accepted: bool) -> None:
    registered: list[Any] = []

    def register(result: bool) -> Any:
        return lambda callback, _env, _id: registered.append(callback) or result

    for hook, result in {"reply": True, "reply_cache": True, "reply_local": True, "query_response": accepted}.items():
        monkeypatch.setattr(builtins, f"register_inplace_cb_{hook}", register(result), raising=False)
    # A refused last hook ends init_standard() before it needs a live Unbound.
    monkeypatch.setattr(builtins, "register_inplace_cb_reply_servfail", register(False), raising=False)
    assert pfb_unbound.init_standard(0, None) is False
    assert registered[-2:] == [pfb_unbound.inplace_cb_query_response, pfb_unbound.inplace_cb_reply_servfail]


@pytest.mark.parametrize(
    ("targets", "address"),
    [
        (["listed.com"], False),
        (["listed.com"], True),
        (["mid.net", "listed.com"], True),
        (["sub.zoned.com"], True),
        (["Listed.COM"], True),
    ],
    ids=["lone-cname", "with-address", "two-hops", "zone-listed", "mixed-case"],
)
def test_a_reply_that_leads_to_a_listed_name_is_not_cached(targets: list[str], address: bool) -> None:
    assert _kept_out_of_the_cache(_reply(*targets, address=address))


def test_the_listed_names_own_reply_is_not_cached() -> None:
    # Its address comes in a reply of its own when a chain leads to it.
    assert _kept_out_of_the_cache(_reply(question="LISTED.com", address=True))


@pytest.mark.parametrize("allowed_by", ["cname-validation-off", "whitelisted-alias"])
def test_an_allowed_chain_through_a_listed_name_is_not_cached_either(allowed_by: str) -> None:
    # Unbound stores each step of the chain, and the listed name would be answered from there.
    if allowed_by == "whitelisted-alias":
        pfb_unbound.whiteDB["alias.com"] = False
    else:
        pfb_unbound.pfb["python_cname"] = False
    assert _kept_out_of_the_cache(_reply("listed.com"))


def test_a_chain_found_by_a_query_type_that_is_never_blocked_is_not_cached() -> None:
    # A CNAME stored for one type is reused for every other type.
    assert _kept_out_of_the_cache(_reply("listed.com", qtype=257))


def test_replies_that_reach_no_blocked_name_stay_cached() -> None:
    pfb_unbound.dataDB["1.2.0.192.in-addr.arpa"] = {"log": "1", "index": 0}
    replies = {
        "unlisted": _reply("fine.net", address=True),
        "whitelisted": _reply("allowed.com", address=True),
        "no-cname": _reply(address=True),
        "reverse-lookup": _reply(question="1.2.0.192.in-addr.arpa", qtype=PTR, address=True),
        # operate() never blocks these: names below a listed one need them to validate.
        "ds": _reply(question="listed.com", qtype=DS, address=True),
        "dnskey": _reply(question="zoned.com", qtype=DNSKEY, address=True),
    }
    assert [name for name, reply in replies.items() if _kept_out_of_the_cache(reply)] == []


def test_a_chain_to_a_listed_name_stays_cached_with_dnsbl_off() -> None:
    pfb_unbound.pfb["python_blacklist"] = False
    assert not _kept_out_of_the_cache(_reply("listed.com"))


@pytest.mark.parametrize("rule", ["tld-allow", "idn", "regex"])
def test_a_name_blocked_by_a_rule_is_not_cached(rule: str) -> None:
    target = {"tld-allow": "target.ai", "idn": "xn--pple-43d.com", "regex": "ads.net"}[rule]
    pfb_unbound.pfb.update(
        {
            "python_tld": rule == "tld-allow",
            "python_tlds": ["com", "net"],
            "python_idn": rule == "idn",
            "regexDB": rule == "regex",
        }
    )
    pfb_unbound.regexDB["rule"] = re.compile("^ads")
    assert _kept_out_of_the_cache(_reply(target))
    assert not _kept_out_of_the_cache(_reply("fine.com"))


@pytest.mark.parametrize("target", ["x.ads-tracker13.com", "x.a-much-longer-tracker-name.com"], ids=["13", "26"])
def test_a_listed_target_with_a_long_label_is_blocked_and_not_cached(target: str) -> None:
    # A label's length byte of 13 or more is no printable separator (#717).
    pfb_unbound.zoneDB[target.split(".", 1)[1]] = {"log": "1", "index": 0}
    assert _kept_out_of_the_cache(_reply(target))
    assert _blocked("alias.com", target)


def test_tld_allow_keeps_caching_the_root_and_allowed_targets() -> None:
    pfb_unbound.pfb.update({"python_tld": True, "python_tlds": ["com", "net"]})
    assert not _kept_out_of_the_cache(_reply(question="", qtype=2, address=True)), "the root's own NS"
    assert not _kept_out_of_the_cache(_reply("foo.azurewebsites.net", address=True)), "a 13-byte label"


def test_a_cname_target_reads_as_unbound_prints_a_name() -> None:
    # Unbound prints any other byte as "?" (dname_str). A raw newline or comma would forge a dnsbl.log line.
    label = b"a-Z_9*\n\r\0,.| \x7f\xe9"
    wire = bytes([len(label)]) + label + b"\3com\0"
    reply = _reply(address=True)
    reply.rep.rrsets[0] = _rrset("CNAME", len(wire).to_bytes(2, "big") + wire)
    assert pfb_unbound.get_cname_targets(reply.rep) == ["a-z_9*?????????.com"]


@pytest.mark.parametrize(
    "wire",
    [b"", b"\0", b"\0\1\0", b"\0\2\xc0\x0c", b"\0\4\x3fabc"],
    ids=["empty", "length-only", "root", "pointer", "overrun"],
)
def test_a_malformed_cname_names_no_target(wire: bytes) -> None:
    reply = _reply(address=True)
    reply.rep.rrsets[0] = _rrset("CNAME", wire)
    assert pfb_unbound.get_cname_targets(reply.rep) == []


@pytest.mark.parametrize("response", [None, SimpleNamespace(qinfo=None, rep=None)], ids=["timeout", "no-reply"])
def test_no_upstream_reply_is_harmless(response: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert pfb_unbound.inplace_cb_query_response(None, response) is True
    assert capsys.readouterr().err == ""


def test_an_alias_of_a_listed_name_is_blocked_on_every_query() -> None:
    for query in (1, 2, 3):
        assert _kept_out_of_the_cache(_reply("listed.com")), f"query {query}"
        assert _blocked("alias.com", "listed.com"), f"query {query}"


def test_a_listed_name_stays_blocked_after_a_whitelisted_alias_of_it_resolved() -> None:
    pfb_unbound.whiteDB["alias.com"] = False
    assert not _blocked("alias.com", "listed.com"), "the whitelisted alias itself"
    assert _blocked("listed.com"), "the listed name"
    assert _kept_out_of_the_cache(_reply("listed.com")), "the next reply"


def test_a_target_stays_blocked_by_tld_allow_after_an_alias_in_an_allowed_tld_resolved() -> None:
    pfb_unbound.pfb.update({"python_tld": True, "python_tlds": ["com"]})
    assert not _blocked("alias.com", "target.ai"), "the alias"
    assert _blocked("target.ai")


def test_an_allowed_name_stays_allowed() -> None:
    assert [_blocked(name) for name in ("fine.com", "fine.com", "allowed.com", "allowed.com")] == [False] * 4


def test_a_whitelisted_alias_stays_allowed_after_the_listed_name_was_blocked() -> None:
    pfb_unbound.whiteDB["alias.com"] = False
    assert _blocked("listed.com"), "the listed name"
    assert not _blocked("alias.com", "listed.com"), "the whitelisted alias"


def test_a_repeated_block_adds_one_row_to_the_reports_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    rows: list[Any] = []
    monkeypatch.setattr(pfb_unbound, "write_sqlite", lambda _db, _group, row: rows.append(row))
    for _ in range(3):
        assert _blocked("alias.com", "listed.com")
    assert rows == [["DNSBL_CNAME", "alias.com", "Group", "listed.com", "Feed"]]


def test_an_alias_that_rotates_between_listed_targets_adds_one_row_to_the_reports_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows: list[Any] = []
    monkeypatch.setattr(pfb_unbound, "write_sqlite", lambda _db, _group, row: rows.append(row))
    for target in ("listed.com", "sub.zoned.com") * 2:
        assert _blocked("alias.com", target)
    assert len(rows) == 1, f"got {rows!r}"
