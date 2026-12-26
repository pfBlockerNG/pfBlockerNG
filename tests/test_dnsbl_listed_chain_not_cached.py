"""Issue #4659: Unbound answers later queries from its message cache without running operate(), so it must never store
an answer that goes through a listed name. The module sees each upstream reply before Unbound stores anything from it,
and sets the TTL the cache goes by to 0. That no Unbound module stores such an answer is proven in
tests/dns_proxy/test_module_cache_hits.py.
"""

from __future__ import annotations

import types

import pytest

import pfb_unbound
from tests.test_pfb_unbound import (
    MODULE_EVENT_MODDONE,
    _regex_entry,
    _rr_dname,
    add_data,
    add_white,
    add_zone,
    make_qstate,
)


@pytest.fixture(autouse=True)
def _listed(monkeypatch: pytest.MonkeyPatch) -> None:
    """DNSBL and CNAME Validation on, listed.com listed."""
    for key in ("python_blacklist", "python_blocking", "python_cname"):
        pfb_unbound.pfb[key] = True
    add_data("listed.com", log="1", index=0)
    monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)


def _rrset(kind: str, data: bytes) -> types.SimpleNamespace:
    return types.SimpleNamespace(
        rk=types.SimpleNamespace(type_str=kind),
        entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[data], ttl=300)),
    )


def _reply(*targets: str, address: bool = False, question: str = "alias.com", qtype: int = 1) -> types.SimpleNamespace:
    rrsets = [_rrset("CNAME", _rr_dname(target)) for target in targets]
    if address:
        rrsets.append(_rrset("A", b"\0\4\xc0\0\2\1"))
    return types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str=f"{question}.", qtype=qtype),
        rep=types.SimpleNamespace(an_numrrsets=len(rrsets), rrsets=rrsets, ttl=300, flags=0),
    )


def _kept_out_of_the_cache(reply: types.SimpleNamespace) -> bool:
    """Whether this upstream reply, seen while alias.com is resolved, reaches Unbound's cache with every TTL at 0."""
    assert pfb_unbound.inplace_cb_query_response(make_qstate("alias.com."), reply) is True
    ttls = {reply.rep.ttl, *(rrset.entry.data.ttl for rrset in reply.rep.rrsets)}
    assert ttls in ({0}, {300}), f"a mixed reply: {ttls!r}"
    return ttls == {0}


def _blocked_after_resolution(name: str, *targets: str) -> bool:
    answer = _reply(*targets, address=True)
    qstate = make_qstate(f"{name}.", return_msg=answer)
    pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
    return qstate.return_msg is not answer  # a block replaces the real answer


@pytest.mark.parametrize(
    ("targets", "address"),
    [(["listed.com"], False), (["listed.com"], True), (["mid.net", "listed.com"], True)],
    ids=["lone-cname", "with-address", "two-hops"],
)
def test_a_reply_that_leads_to_a_listed_name_is_not_cached(targets: list[str], address: bool) -> None:
    assert _kept_out_of_the_cache(_reply(*targets, address=address))


def test_the_listed_names_own_reply_is_not_cached() -> None:
    # Its address comes in a reply of its own when a chain, or a bypassed client, leads to it.
    assert _kept_out_of_the_cache(_reply(question="LISTED.com", address=True))


def _empty_reply(question: str, *authority: str, rcode: int = 0, qtype: int = 1) -> types.SimpleNamespace:
    reply = _reply(question=question, qtype=qtype)
    reply.rep.flags, reply.rep.ns_numrrsets = rcode, len(authority)
    reply.rep.rrsets = [_rrset(kind, b"") for kind in authority]
    return reply


def _stored(reply: types.SimpleNamespace) -> bool:
    """Whether Unbound stores this empty reply: it goes by the reply's own TTL."""
    assert pfb_unbound.inplace_cb_query_response(make_qstate("alias.com."), reply) is True
    assert reply.rep.ttl in (0, 300), f"got {reply.rep.ttl!r}"
    return bool(reply.rep.ttl)


@pytest.mark.parametrize("rcode", [0, 3], ids=["nodata", "nxdomain"])
@pytest.mark.parametrize("authority", [["SOA"], ["SOA", "NSEC"], []], ids=["soa", "signed", "none"])
def test_an_empty_reply_for_a_listed_name_is_not_cached(authority: list[str], rcode: int) -> None:
    # Issue #6089: Unbound follows an alias to it, and a direct query later must reach operate().
    assert not _stored(_empty_reply("listed.com", *authority, rcode=rcode))


def test_an_empty_reply_for_a_name_that_is_let_through_stays_cached() -> None:
    add_data("allowed.com", log="1", index=0)
    add_white("allowed.com", wildcard=False)
    add_data("1.2.0.192.in-addr.arpa", log="1", index=0)
    replies = {
        "unlisted": _empty_reply("fine.net", "SOA"),
        "below": _empty_reply("www.listed.com", "SOA", rcode=3),
        "whitelisted": _empty_reply("allowed.com", "SOA"),
        "reverse-lookup": _empty_reply("1.2.0.192.in-addr.arpa", "SOA", rcode=3, qtype=12),
        "ds": _empty_reply("listed.com", "SOA", qtype=43),
        "dnskey": _empty_reply("listed.com", "SOA", qtype=48),
    }
    assert {name: _stored(reply) for name, reply in replies.items()} == dict.fromkeys(replies, True)


def test_the_servers_of_a_listed_zone_stay_cached() -> None:
    # The names below it are not listed. Unbound stores these records by their own TTL.
    delegation = _empty_reply("listed.com", "NS")
    assert not _stored(delegation)
    assert [rrset.entry.data.ttl for rrset in delegation.rep.rrsets] == [300]


@pytest.mark.parametrize("allowed_by", ["cname-validation-off", "whitelisted-alias"])
def test_an_allowed_chain_through_a_listed_name_is_not_cached_either(allowed_by: str) -> None:
    if allowed_by == "whitelisted-alias":
        add_white("alias.com", wildcard=False)
    else:
        pfb_unbound.pfb["python_cname"] = False
    assert _kept_out_of_the_cache(_reply("listed.com"))


def test_replies_that_reach_no_blocked_name_stay_cached() -> None:
    add_data("allowed.com", log="1", index=0)
    add_white("allowed.com", wildcard=False)
    add_data("1.2.0.192.in-addr.arpa", log="1", index=0)
    replies = {
        "unlisted": _reply("fine.net", address=True),
        "whitelisted": _reply("allowed.com", address=True),
        "no-cname": _reply(address=True),
        "reverse-lookup": _reply(question="1.2.0.192.in-addr.arpa", qtype=12, address=True),
        "delegated-reverse-lookup": _reply("1.1.0.192.in-addr.arpa", question="1.0.0.192.in-addr.arpa", qtype=12),
        # operate() lets these resolve: names below an exact-listed zone need them to validate.
        "ds": _reply(question="listed.com", qtype=43, address=True),
        "dnskey": _reply(question="listed.com", qtype=48, address=True),
        "unlisted-ds-alias": _reply("fine.net", question="other.com", qtype=43),
        "unlisted-dnskey-alias": _reply("fine.net", question="other.com", qtype=48),
    }
    assert [name for name, reply in replies.items() if _kept_out_of_the_cache(reply)] == []


@pytest.mark.parametrize("qtype", [43, 48], ids=["ds", "dnskey"])
def test_the_ds_and_dnskey_of_a_zone_listed_name_are_not_cached(qtype: int) -> None:
    # Only an exact entry lets them through (#4606); operate() blocks them under a zone entry.
    add_zone("zoned.com", log="1", index=0)
    assert _kept_out_of_the_cache(_reply(question="zoned.com", qtype=qtype, address=True))


def test_a_chain_to_a_listed_name_stays_cached_with_dnsbl_off() -> None:
    pfb_unbound.pfb["python_blacklist"] = False
    assert not _kept_out_of_the_cache(_reply("listed.com"))


def test_an_alias_of_a_listed_reverse_name_is_blocked_and_not_cached() -> None:
    # Only a reverse lookup itself is exempt from DNSBL.
    reverse = "1.2.0.192.in-addr.arpa"
    add_data(reverse, log="1", index=0)
    assert _kept_out_of_the_cache(_reply(reverse))  # first, as in Unbound: the block is remembered for alias.com
    assert _blocked_after_resolution("alias.com", reverse)


@pytest.mark.parametrize("qtype", [1, 16, 28], ids=["a", "txt", "aaaa"])
def test_a_listed_in_addr_arpa_name_is_not_cached_for_a_type_other_than_ptr(qtype: int) -> None:
    # Issue #5999: only the PTR query is a reverse lookup.
    host = "host.8.8.8.in-addr.arpa"
    add_data(host, log="1", index=0)
    assert _kept_out_of_the_cache(_reply(question=host, qtype=qtype, address=True))
    assert not _kept_out_of_the_cache(_reply(question=host, qtype=12, address=True)), "the reverse lookup"


@pytest.mark.parametrize("qtype", [2, 6, 43, 48, 255], ids=["ns", "soa", "ds", "dnskey", "any"])
def test_no_type_but_ptr_of_a_listed_in_addr_arpa_zone_is_cached(qtype: int) -> None:
    add_zone("8.8.8.in-addr.arpa", log="1", index=0)
    assert _kept_out_of_the_cache(_reply(question="host.8.8.8.in-addr.arpa", qtype=qtype, address=True))


def test_an_in_addr_arpa_alias_of_a_listed_name_is_blocked_and_not_cached() -> None:
    alias = "alias.8.8.8.in-addr.arpa"
    assert _kept_out_of_the_cache(_reply("listed.com", question=alias))
    assert _blocked_after_resolution(alias, "listed.com")
    # A reverse lookup is exempt only without a CNAME (issue #6065): this chain is judged like any other.
    assert _kept_out_of_the_cache(_reply("listed.com", question=alias, qtype=12)), "the reverse lookup"


@pytest.mark.parametrize(
    ("question", "qtype"),
    [("listed.com", 43), ("listed.com", 48), ("1.2.0.192.in-addr.arpa", 12)],
    ids=["ds", "dnskey", "ptr"],
)
def test_the_cname_of_a_type_that_is_let_through_is_not_cached(question: str, qtype: int) -> None:
    add_data("1.2.0.192.in-addr.arpa", log="1", index=0)
    assert _kept_out_of_the_cache(_reply("fine.net", question=question, qtype=qtype))


def test_a_listed_ipv6_reverse_name_is_blocked_and_not_cached() -> None:
    reverse = "8.b.d.0.1.0.0.2.ip6.arpa"  # only in-addr.arpa is exempt
    add_data(reverse, log="1", index=0)
    assert _kept_out_of_the_cache(_reply(question=reverse, qtype=12, address=True))
    assert _blocked_after_resolution(reverse)


def test_the_reply_for_a_bare_tld_does_not_lift_its_tld_allow_block() -> None:
    pfb_unbound.pfb["tld_allow"] = True
    pfb_unbound.pfb["tld_allow_list"] = ["com"]
    assert _kept_out_of_the_cache(_reply(question="ai", address=True))
    assert _blocked_after_resolution("ai")


def test_no_upstream_reply_is_harmless(capsys: pytest.CaptureFixture[str]) -> None:
    assert pfb_unbound.inplace_cb_query_response(make_qstate("alias.com."), None) is True, "the upstream timed out"
    assert capsys.readouterr().err == ""


def test_a_listed_name_stays_blocked_after_a_whitelisted_alias_of_it_resolved() -> None:
    add_white("alias.com", wildcard=False)
    _kept_out_of_the_cache(_reply("listed.com"))
    assert not _blocked_after_resolution("alias.com", "listed.com"), "the whitelisted alias itself"
    assert _blocked_after_resolution("listed.com"), "the listed name"


def test_every_listed_name_on_a_whitelisted_chain_stays_blocked() -> None:
    add_data("listed2.com", log="1", index=0)
    add_white("alias.com", wildcard=False)
    _kept_out_of_the_cache(_reply("listed.com", "listed2.com"))
    assert not _blocked_after_resolution("alias.com", "listed.com", "listed2.com"), "the whitelisted alias itself"
    direct = {name: _blocked_after_resolution(name) for name in ("listed.com", "listed2.com")}
    assert direct == {"listed.com": True, "listed2.com": True}


def test_a_listed_confusable_target_of_a_whitelisted_alias_stays_blocked_and_is_reported_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alerts: list[str] = []
    monkeypatch.setattr(pfb_unbound, "_log_idn_alert", lambda name, *a, **k: alerts.append(k.get("cname") or name))
    pfb_unbound.pfb["idn_mode"] = pfb_unbound.IDN_MODE_CONFUSABLE
    pfb_unbound.pfb["python_idn_block_malicious"] = False
    pfb_unbound.pfb["python_idn_escalate_suspicious"] = False
    confusable = "xn--pple-43d.com"
    pfb_unbound._snapshot.regex_db["rule"] = _regex_entry("^xn--pple")
    pfb_unbound.pfb["regexDB"] = True
    add_white("alias.com", wildcard=False)
    for _ in range(2):
        assert _kept_out_of_the_cache(_reply(confusable))
        assert not _blocked_after_resolution("alias.com", confusable), "the whitelisted alias itself"
    assert _blocked_after_resolution(confusable), "the listed name"
    assert alerts == [confusable], f"got {alerts!r}"


def test_a_confusable_target_is_still_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    alerts: list[str] = []
    monkeypatch.setattr(pfb_unbound, "_log_idn_alert", lambda name, *a, **k: alerts.append(k.get("cname") or name))
    pfb_unbound.pfb["idn_mode"] = pfb_unbound.IDN_MODE_CONFUSABLE
    pfb_unbound.pfb["python_idn_block_malicious"] = False
    pfb_unbound.pfb["python_idn_escalate_suspicious"] = False
    confusable = "xn--pple-43d.com"
    assert not _kept_out_of_the_cache(_reply(confusable))
    _blocked_after_resolution("alias.com", confusable)
    assert alerts == [confusable], f"got {alerts!r}"
