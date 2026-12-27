"""Issue #4659: the DNSBL module inside a REAL Unbound (Docker), the 4.0 mode with pfB-DNS off.

Unbound stores the real answer of a CNAME chain, and of every name on it, before the module can judge the chain, and
answers later queries from that cache without running the module's operate(). A listed name must stay blocked there
too, and the answers of names that are not listed must keep coming from the cache.

Issue #4663: so must a SafeSearch redirect, which Unbound has to store itself. Storing it from Python waits for a cache
lock while holding the GIL, and that deadlocked Unbound. The real answer of a SafeSearch name must not be stored at all.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import socket
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path

import dnswire
import pytest
from dot_helpers import retry_on_taken_port
from frontend_constants import (
    BLOCKED,
    BYPASSED_CLIENT,
    DNSBL_IPV4,
    DNSBL_IPV6,
    FILTERED_CLIENT,
    GP_BYPASS_INI,
    SAFESEARCH_CSV,
    write_module_dir,
)
from frontend_helpers import WATCHDOG, FakeAuthoritative, FakeUnbound, UpstreamVerdict, build_query, udp_exchange
from test_integration_unbound import LogTail, _docker, _launch_unbound, _require_image

OTHER_CLIENT = "127.0.0.7"
WHITELISTED_ALIAS = "whitelisted.example."
REVERSE_ZONE = "8.8.8.in-addr.arpa."
A, AAAA, HTTPS = dnswire.TYPE_A, dnswire.TYPE_AAAA, 65
PTR, DS, DNSKEY = 12, 43, 48
LET_THROUGH = {DS: "ds-blocked.example.", DNSKEY: "dnskey-blocked.example.", PTR: f"9.{REVERSE_ZONE}"}  # listed too
IPV4_ONLY = "ipv4-only.example."  # listed too
# Listed too. The upstream has no record of the asked type for them (RCODE 0), or no such name (3).
EMPTY = {
    (rtype, rcode, soa): f"empty-{rtype}-{rcode}-{int(soa)}.example."
    for rtype in (A, AAAA)
    for rcode in (0, 3)
    for soa in (True, False)
}
EMPTY_FOR_BYPASSED = {0: "bypassed-nodata.example.", 3: "bypassed-nxdomain.example."}  # listed too
PARENT, DELEGATED = "parent.example.", "delegated.example."  # listed too, but no name below them is
SAFESEARCH_PARENTS = """parent-fixed.example,198.51.100.21,2001:db8::21
parent-cname.example,cname,parent-target.example,198.51.100.14,2001:db8::14
"""
REAL = {A: "192.0.2.99", AAAA: "2001:db8::99"}
SINKHOLE = {A: DNSBL_IPV4, AAAA: DNSBL_IPV6}


def _rr(name: str, rtype: int, address: str) -> str:
    return f"{name} 300 IN {'A' if rtype == A else 'AAAA'} {address}"


def _chain(alias: str, target: str, rtype: int) -> list[str]:
    return [f"{alias} 300 IN CNAME {target}", _rr(target, rtype, REAL[rtype])]


SERVE_EXPIRED = ("python iterator", "stub", "yes")  # modules, the zone's clause, serve-expired


@dataclass
class DnsblUnbound:
    validates: bool
    maps: bool  # DNS64
    port: int
    upstream: FakeUnbound
    authoritative: FakeAuthoritative

    def resolves_to(self, alias: str, target: str, rtype: int) -> None:
        chain = _chain(alias, target, rtype)
        self.upstream.zone |= {(alias, rtype): chain, (target, rtype): chain[1:]}

    def ask(self, client: str, name: str, rtype: int, *, cd: bool = False) -> list[tuple[str, int, bytes]]:
        wire = build_query(name, rtype, cd=cd)
        reply = asyncio.run(udp_exchange(("127.0.0.1", self.port), wire, source=client))[0]
        message = dnswire.parse(reply)
        assert message.rcode in (0, 3), f"neither NOERROR nor NXDOMAIN: {message!r}"
        answers = message.answers
        assert all(rr.ttl for rr in answers), f"the client got the cache's TTL of 0: {answers!r}"
        return [(rr.name, rr.rtype, rr.rdata) for rr in answers]


def _records(*texts: str) -> list[tuple[str, int, bytes]]:
    return [(rr.name, rr.rtype, rr.rdata) for rr in map(dnswire.rr_from_text, texts)]


def _blocked(name: str, rtype: int) -> list[tuple[str, int, bytes]]:
    return _records(_rr(name, rtype, SINKHOLE[rtype]))


@pytest.fixture(
    scope="module",
    params=[
        ("python validator iterator", "forward", "no"),
        ("python iterator", "forward", "no"),
        ("python dns64 validator iterator", "forward", "no"),
        SERVE_EXPIRED,
    ],
    ids=["dnssec", "no-dnssec", "dns64", "recursion-serve-expired"],
)
def dnsbl(request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Iterator[DnsblUnbound]:
    """Unbound with the shipped module loaded as pfSense loads it, BLOCKED and the names marked above
    listed, WHITELISTED_ALIAS whitelisted and BYPASSED_CLIENT bypassed."""
    _require_image()
    modules, clause, serve_expired = request.param
    # A query joins one under way only in the same thread.
    threads = 4 if "validator" in modules and "dns64" not in modules else 1
    shaped: Path = tmp_path_factory.mktemp("dnsbl-module")
    write_module_dir(shaped)
    with (shaped / "pfb_unbound.ini").open("a", encoding="utf-8") as ini:
        ini.write(GP_BYPASS_INI)
    (shaped / "pfb_py_ss.txt").write_text(SAFESEARCH_CSV + SAFESEARCH_PARENTS, encoding="utf-8")
    listed = (*LET_THROUGH.values(), IPV4_ONLY, *EMPTY.values(), *EMPTY_FOR_BYPASSED.values(), PARENT, DELEGATED)
    with (shaped / "pfb_py_raw" / "feed.txt").open("a", encoding="utf-8") as feed:
        feed.writelines(f"{name.rstrip('.')}\n" for name in listed)
    sources = json.loads((shaped / "pfb_py_sources.json").read_text(encoding="utf-8"))
    sources["config"]["user_whitelist"] = [WHITELISTED_ALIAS.rstrip(".")]
    (shaped / "pfb_py_sources.json").write_text(json.dumps(sources), encoding="utf-8")
    conf_dir = tmp_path_factory.mktemp("dnsbl-conf") / "conf"
    shutil.copytree(shaped, conf_dir)  # the container cannot follow the shaped dir's symlinks
    upstream = FakeUnbound({})
    authoritative = FakeAuthoritative(upstream)

    def start(port: int) -> tuple[int, str, LogTail] | None:
        (conf_dir / "unbound.conf").write_text(
            f"""server:
    interface: 127.0.0.1@{port}
    access-control: 127.0.0.0/8 allow_snoop
    do-ip6: no
    do-not-query-localhost: no
    directory: "/module"
    chroot: ""
    username: ""
    pidfile: ""
    use-syslog: no
    logfile: ""
    verbosity: 1
    num-threads: {threads}
    serve-expired: {serve_expired}
    serve-expired-client-timeout: 1800
    module-config: "{modules}"
python:
    python-script: "pfb_unbound.py"
{clause}-zone:
    name: "example."
    {clause}-addr: 127.0.0.1@{authoritative.port}
{clause}-zone:
    name: "{REVERSE_ZONE}"
    {clause}-addr: 127.0.0.1@{authoritative.port}
""",
            encoding="utf-8",
        )
        # the module writes beside its script, so it runs on a copy inside the container
        script = "mkdir -p /var/log/pfblockerng && cp -r /conf /module && exec unbound -d -c /module/unbound.conf"
        return _launch_unbound(port, conf_dir, "sh", "-c", script)

    try:
        port, name, tail = retry_on_taken_port(start)
        try:
            yield DnsblUnbound("validator" in modules, "dns64" in modules, port, upstream, authoritative)
        finally:
            _docker("rm", "-f", name)
            tail.close()
    finally:
        authoritative.close()


@pytest.mark.parametrize("rtype", [A, AAAA], ids=["A", "AAAA"])
def test_an_alias_of_a_listed_name_stays_blocked_for_every_client(dnsbl: DnsblUnbound, rtype: int) -> None:
    alias = f"alias-{rtype}.example."
    dnsbl.resolves_to(alias, BLOCKED, rtype)
    first = dnsbl.ask(FILTERED_CLIENT, alias, rtype)
    assert first == _blocked(alias, rtype), f"first query: {first!r}"
    again = {client: dnsbl.ask(client, alias, rtype) for client in (FILTERED_CLIENT, OTHER_CLIENT)}
    assert again == dict.fromkeys(again, _blocked(alias, rtype)), f"repeat queries: {again!r}"


@pytest.mark.parametrize("rtype", [A, AAAA], ids=["A", "AAAA"])
def test_a_listed_name_stays_blocked_after_a_chain_through_it_was_resolved(dnsbl: DnsblUnbound, rtype: int) -> None:
    alias = f"through-{rtype}.example."
    dnsbl.resolves_to(alias, BLOCKED, rtype)
    # A validating Unbound serves the target's unvalidated answer only to a client that sets CD.
    chain = dnsbl.ask(FILTERED_CLIENT, alias, rtype, cd=dnsbl.validates)
    assert chain == _blocked(alias, rtype), f"the chain: {chain!r}"
    answer = dnsbl.ask(FILTERED_CLIENT, BLOCKED, rtype, cd=dnsbl.validates)
    assert answer == _blocked(BLOCKED, rtype), f"the listed name itself: {answer!r}"


@pytest.mark.parametrize("rtype", [A, AAAA], ids=["A", "AAAA"])
def test_a_listed_name_stays_blocked_after_an_allowed_alias_of_it_resolved(dnsbl: DnsblUnbound, rtype: int) -> None:
    dnsbl.resolves_to(WHITELISTED_ALIAS, BLOCKED, rtype)
    # The first query makes the module remember its verdict, so only Unbound's cache can change the last answer.
    names = (BLOCKED, WHITELISTED_ALIAS, WHITELISTED_ALIAS, BLOCKED)
    answers = [dnsbl.ask(FILTERED_CLIENT, name, rtype, cd=dnsbl.validates) for name in names]
    real, sinkhole = _records(*_chain(WHITELISTED_ALIAS, BLOCKED, rtype)), _blocked(BLOCKED, rtype)
    assert answers == [sinkhole, real, real, sinkhole], f"in order: {answers!r}"


def test_a_bypassed_client_gets_the_real_answer_and_leaves_the_block_in_place(dnsbl: DnsblUnbound) -> None:
    alias = "bypass.example."
    dnsbl.resolves_to(alias, BLOCKED, A)
    asked = [(c, dnsbl.ask(c, alias, A)) for c in (BYPASSED_CLIENT, FILTERED_CLIENT, FILTERED_CLIENT, BYPASSED_CLIENT)]
    real, sinkhole = _records(*_chain(alias, BLOCKED, A)), _blocked(alias, A)
    assert [answer for _, answer in asked] == [real, sinkhole, sinkhole, real], f"in order: {asked!r}"


def test_a_bypassed_clients_answer_for_the_listed_name_itself_reaches_nobody_else(dnsbl: DnsblUnbound) -> None:
    real = _rr(BLOCKED, A, REAL[A])
    dnsbl.upstream.zone[(BLOCKED, A)] = [real]
    asked = [dnsbl.ask(client, BLOCKED, A) for client in (BYPASSED_CLIENT, FILTERED_CLIENT)]
    assert asked == [_records(real), _blocked(BLOCKED, A)], f"in order: {asked!r}"


@pytest.mark.parametrize("first", [DS, DNSKEY, PTR], ids=["DS", "DNSKEY", "PTR"])
def test_the_cname_of_a_type_that_is_let_through_decides_no_other_query(dnsbl: DnsblUnbound, first: int) -> None:
    """These types of a listed name resolve. Unbound uses a cached CNAME for every type of a name."""
    name, target = LET_THROUGH[first], f"type{first}-target.example."
    cname = f"{name} 300 IN CNAME {target}"
    dnsbl.resolves_to(name, target, A)
    dnsbl.upstream.zone[(name, first)] = [cname]
    let_through = dnsbl.ask(FILTERED_CLIENT, name, first, cd=dnsbl.validates)
    asked = [
        dnsbl.ask(client, name, A, cd=dnsbl.validates)
        for client in (FILTERED_CLIENT, BYPASSED_CLIENT, FILTERED_CLIENT, OTHER_CLIENT)
    ]
    assert let_through[:1] == _records(cname), f"the first query: {let_through!r}"
    real, sinkhole = _records(*_chain(name, target, A)), _blocked(name, A)
    assert asked == [sinkhole, real, sinkhole, sinkhole], f"in order: {asked!r}"


@pytest.mark.parametrize(
    "order",
    [
        "filtered bypassed",
        "bypassed filtered",
        "filtered bypassed filtered",
        "bypassed filtered bypassed",
    ],
)
@pytest.mark.parametrize("rtype", [A, AAAA], ids=["A", "AAAA"])
def test_a_filtered_client_that_shares_a_query_is_blocked(
    dnsbl: DnsblUnbound, monkeypatch: pytest.MonkeyPatch, order: str, rtype: int
) -> None:
    """Issue #6074: Unbound joins a query to an equal one that is under way, and all its clients get one answer."""
    target = IPV4_ONLY if rtype == AAAA and dnsbl.maps else BLOCKED
    held = A if rtype == AAAA and dnsbl.maps else rtype  # DNS64 asks for A itself
    alias = f"shared-{order.replace(' ', '-')}-{rtype}.example."
    chain = _chain(alias, target, held)
    dnsbl.upstream.zone |= {(alias, held): chain, (target, held): chain[1:]}
    if held != rtype:
        dnsbl.upstream.zone |= {(alias, rtype): chain[:1], (target, rtype): []}
    asked, release = threading.Event(), threading.Event()
    answer = dnsbl.upstream.answer

    def hold(wire: bytes) -> bytes:
        if [(q.name.lower(), q.qtype) for q in dnswire.parse(wire).questions] == [(alias, held)]:
            asked.set()
            release.wait(5)
        return answer(wire)

    monkeypatch.setattr(dnsbl.upstream, "answer", hold)
    got: list[tuple[str, list[tuple[str, int, bytes]]]] = []

    def ask(client: str) -> None:
        got.append(
            (client, dnsbl.ask({"filtered": FILTERED_CLIENT, "bypassed": BYPASSED_CLIENT}[client], alias, rtype))
        )

    threads = [threading.Thread(target=ask, args=(client,)) for client in order.split()]
    try:
        for thread in threads:
            thread.start()
            assert asked.wait(5), "the first query never reached the upstream"
            time.sleep(0.1)  # lets it join; one that comes later is judged alone
    finally:
        release.set()
        for thread in threads:
            thread.join(20)
    assert len(got) == len(threads), f"no answer: {got!r}"
    real = {_records(chain[-1])[0][2]} | (
        {_records(_rr(target, AAAA, "64:ff9b::192.0.2.99"))[0][2]} if dnsbl.maps else set()
    )
    leaked = [(client, rrs) for client, rrs in got if client == "filtered" and real & {rr[2] for rr in rrs}]
    assert leaked == [], f"in order {order}: {got!r}"


@pytest.mark.parametrize("filtered_first", [False, True], ids=["bypassed-first", "filtered-first"])
@pytest.mark.parametrize("alias", [None, "ipv4-only-alias"], ids=["itself", "alias"])
def test_dns64_maps_a_listed_name_for_a_bypassed_client_only(
    dnsbl: DnsblUnbound, alias: str | None, filtered_first: bool
) -> None:
    """Issue #6070: DNS64 asks for the A record itself, in a query that has no client."""
    name = f"{alias}-{int(filtered_first)}.example." if alias else IPV4_ONLY
    cname = [f"{name} 300 IN CNAME {IPV4_ONLY}"] if alias else []
    address = _rr(IPV4_ONLY, A, REAL[A])
    dnsbl.upstream.zone |= {(IPV4_ONLY, A): [address], (IPV4_ONLY, AAAA): []}
    dnsbl.upstream.zone |= {(name, A): [*cname, address], (name, AAAA): cname}
    order = [BYPASSED_CLIENT, FILTERED_CLIENT, OTHER_CLIENT, BYPASSED_CLIENT]
    if filtered_first:
        order = [FILTERED_CLIENT, *order]
    answers = [(client, dnsbl.ask(client, name, AAAA)) for client in order]
    mapped = [_rr(IPV4_ONLY, AAAA, "64:ff9b::192.0.2.99")] if dnsbl.maps else []  # REAL[A] in the prefix of DNS64
    real, sinkhole = _records(*cname, *mapped), _blocked(name, AAAA)
    assert answers == [(c, real if c == BYPASSED_CLIENT else sinkhole) for c in order], f"in order: {answers!r}"
    assert dnsbl.ask(FILTERED_CLIENT, name, A) == _blocked(name, A), "an A query afterwards"


def test_a_filtered_client_that_joins_dns64s_own_query_is_blocked(
    dnsbl: DnsblUnbound, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The A query DNS64 makes for a bypassed client's AAAA query is one a client's A query can join."""
    alias = "joins-dns64.example."
    chain = _chain(alias, IPV4_ONLY, A)
    dnsbl.upstream.zone |= {
        (alias, A): chain,
        (IPV4_ONLY, A): chain[1:],
        (alias, AAAA): chain[:1],
        (IPV4_ONLY, AAAA): [],
    }
    asked, release = threading.Event(), threading.Event()
    answer = dnsbl.upstream.answer

    def hold(wire: bytes) -> bytes:
        if [(q.name.lower(), q.qtype) for q in dnswire.parse(wire).questions] == [(alias, A)]:
            asked.set()
            release.wait(5)
        return answer(wire)

    monkeypatch.setattr(dnsbl.upstream, "answer", hold)
    first = threading.Thread(target=dnsbl.ask, args=(BYPASSED_CLIENT, alias, AAAA if dnsbl.maps else A))
    got: list[list[tuple[str, int, bytes]]] = []
    second = threading.Thread(target=lambda: got.append(dnsbl.ask(FILTERED_CLIENT, alias, A)))
    first.start()
    try:
        assert asked.wait(5), "the A query for the bypassed client never reached the upstream"
        second.start()
        time.sleep(0.1)  # lets it join; one that comes later is judged alone
    finally:
        release.set()
        first.join(20)
        second.join(20)
    assert got == [_blocked(alias, A)]


def test_a_chain_that_reaches_no_listed_name_is_answered_from_the_cache(dnsbl: DnsblUnbound) -> None:
    alias, target = "fine.example.", "fine-target.example."
    dnsbl.resolves_to(alias, target, A)
    first = dnsbl.ask(FILTERED_CLIENT, alias, A)
    assert first == _records(*_chain(alias, target, A)), f"first query: {first!r}"
    asked_upstream = len(dnsbl.upstream.queries)
    again = [dnsbl.ask(client, name, A) for client in (FILTERED_CLIENT, OTHER_CLIENT) for name in (alias, target)]
    assert again == [first, first[1:]] * 2, f"repeat queries: {again!r}"
    assert len(dnsbl.upstream.queries) == asked_upstream, f"asked again: {dnsbl.upstream.queries[asked_upstream:]!r}"


@pytest.mark.parametrize("soa", [True, False], ids=["soa", "no-soa"])
@pytest.mark.parametrize("rcode", [0, 3], ids=["nodata", "nxdomain"])
@pytest.mark.parametrize("rtype", [A, AAAA], ids=["A", "AAAA"])
def test_a_listed_name_stays_blocked_after_an_alias_of_it_led_to_an_empty_answer(
    dnsbl: DnsblUnbound, monkeypatch: pytest.MonkeyPatch, rtype: int, rcode: int, soa: bool
) -> None:
    """Issue #6089: Unbound follows the alias and stores the empty answer for the listed name."""
    listed = EMPTY[(rtype, rcode, soa)]
    verdict = UpstreamVerdict(rcode)
    monkeypatch.setitem(dnsbl.upstream.verdicts, listed, verdict if soa else replace(verdict, authority=()))
    for alias in (f"alias-of-{listed}", WHITELISTED_ALIAS):
        cname = f"{alias} 300 IN CNAME {listed}"
        dnsbl.upstream.zone |= {(alias, asked): [cname] for asked in (A, AAAA)}  # a recursing Unbound asks A first
        first = dnsbl.ask(FILTERED_CLIENT, alias, rtype, cd=dnsbl.validates)
        expected = _records(cname) if alias == WHITELISTED_ALIAS else _blocked(alias, rtype)
        assert first == expected, f"the alias: {first!r}"
        answers = {cd: dnsbl.ask(OTHER_CLIENT, listed, rtype, cd=cd) for cd in (dnsbl.validates, False)}
        assert answers == dict.fromkeys(answers, _blocked(listed, rtype)), f"the listed name, by CD: {answers!r}"


@pytest.mark.parametrize("rcode", [0, 3], ids=["nodata", "nxdomain"])
def test_a_bypassed_clients_empty_answer_reaches_nobody_else(
    dnsbl: DnsblUnbound, monkeypatch: pytest.MonkeyPatch, rcode: int
) -> None:
    name = EMPTY_FOR_BYPASSED[rcode]
    monkeypatch.setitem(dnsbl.upstream.verdicts, name, UpstreamVerdict(rcode))
    asked = [dnsbl.ask(client, name, A, cd=dnsbl.validates) for client in (BYPASSED_CLIENT, FILTERED_CLIENT)]
    assert asked == [[], _blocked(name, A)], f"in order: {asked!r}"


@pytest.mark.parametrize(
    ("name", "answer"),
    [
        (PARENT, _blocked(PARENT, A)),
        ("parent-fixed.example.", _records(_rr("parent-fixed.example.", A, "198.51.100.21"))),
        (
            "parent-cname.example.",
            _records(*_chain("parent-cname.example.", "parent-target.example.", A)),
        ),
    ],
    ids=["listed", "safesearch-fixed-address", "safesearch-cname"],
)
def test_a_lookup_of_a_name_below_leaves_the_answer_of_the_name_itself(
    dnsbl: DnsblUnbound, monkeypatch: pytest.MonkeyPatch, name: str, answer: list[tuple[str, int, bytes]]
) -> None:
    """Issue #6089: a recursing Unbound asks for each name above the asked one first, and stores those answers."""
    monkeypatch.setitem(dnsbl.upstream.verdicts, name, UpstreamVerdict(0))
    below = [f"{label}.{name}" for label in ("first", "second")]
    dnsbl.upstream.zone |= {(host, A): [_rr(host, A, REAL[A])] for host in (*below, "parent-target.example.")}
    asked = [dnsbl.ask(FILTERED_CLIENT, host, A) for host in (below[0], name, below[1])]
    real = [_records(_rr(host, A, REAL[A])) for host in below]
    assert asked == [real[0], answer, real[1]], f"in order: {asked!r}"
    asked_upstream = len(dnsbl.upstream.queries)
    again = [dnsbl.ask(FILTERED_CLIENT, host, A) for host in below]
    assert again == real, f"repeat queries: {again!r}"
    assert len(dnsbl.upstream.queries) == asked_upstream, f"asked again: {dnsbl.upstream.queries[asked_upstream:]!r}"


@pytest.mark.parametrize(
    ("name", "rtype"),
    [(LET_THROUGH[DS], DS), (LET_THROUGH[DNSKEY], DNSKEY), (LET_THROUGH[PTR], PTR), ("unlisted.example.", A)],
    ids=["DS", "DNSKEY", "PTR", "unlisted"],
)
def test_an_empty_answer_that_is_let_through_comes_from_the_cache(
    dnsbl: DnsblUnbound, monkeypatch: pytest.MonkeyPatch, name: str, rtype: int
) -> None:
    monkeypatch.setitem(dnsbl.upstream.verdicts, name, UpstreamVerdict(0))
    first = dnsbl.ask(FILTERED_CLIENT, name, rtype)
    asked_upstream = len(dnsbl.upstream.queries)
    again = dnsbl.ask(OTHER_CLIENT, name, rtype)
    assert (first, again) == ([], []), f"in order: {(first, again)!r}"
    assert len(dnsbl.upstream.queries) == asked_upstream, f"asked again: {dnsbl.upstream.queries[asked_upstream:]!r}"


@pytest.mark.parametrize("dnsbl", [SERVE_EXPIRED], ids=["recursion-serve-expired"], indirect=True)
def test_unbound_remembers_the_servers_of_a_listed_zone(dnsbl: DnsblUnbound, monkeypatch: pytest.MonkeyPatch) -> None:
    """The parent zone names them in a reply without an answer, and the names below are not listed."""
    server = "ns.elsewhere.example."
    delegation = replace(dnswire.rr_from_text(f"{DELEGATED} 300 IN CNAME {server}"), rtype=2)  # NS
    monkeypatch.setitem(dnsbl.upstream.verdicts, DELEGATED, UpstreamVerdict(0, ra=False, authority=(delegation,)))
    dnsbl.upstream.zone[(server, A)] = [f"{server} 300 IN A 127.0.0.250"]  # nothing answers there
    followed, answer = threading.Event(), dnsbl.upstream.answer

    def watch(wire: bytes) -> bytes:
        if dnswire.parse(wire).questions[0].name.lower() == server:
            followed.set()
        return answer(wire)

    monkeypatch.setattr(dnsbl.upstream, "answer", watch)
    unbound = ("127.0.0.1", dnsbl.port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.sendto(build_query(f"below.{DELEGATED}", A), unbound)
        assert followed.wait(WATCHDOG), "STUCK/ENVIRONMENT: Unbound never looked for the server"
    # Without RD, Unbound names the servers it knows. When it knows none, it gives no answer in time.
    reply = asyncio.run(udp_exchange(unbound, build_query(f"below.{DELEGATED}", A, rd=False)))[0]
    known = [(rr.name, rr.rtype, rr.rdata) for rr in dnswire.parse(reply).authority]
    assert known[:1] == [(DELEGATED, delegation.rtype, delegation.rdata)], f"got {dnswire.parse(reply)!r}"


DUCK, SAFE_DUCK = "duck.example.", "safe.duck.example."
SAFE_ANSWER = _records(f"{DUCK} 300 IN CNAME {SAFE_DUCK}", _rr(SAFE_DUCK, A, "192.0.2.88"))


@pytest.mark.parametrize("client", [BYPASSED_CLIENT, FILTERED_CLIENT], ids=["bypassed", "filtered"])
@pytest.mark.parametrize("rtype", [A, AAAA], ids=["A", "AAAA"])
@pytest.mark.parametrize("name", [DUCK, "fixed.example.", "doh.example."], ids=["cname", "fixed-address", "nxdomain"])
def test_a_safesearch_name_and_its_alias_each_keep_their_own_answer(
    dnsbl: DnsblUnbound, name: str, rtype: int, client: str
) -> None:
    """An alias can be another service, which the safe address does not serve."""
    alias = f"alias-{name}"
    dnsbl.resolves_to(alias, name, rtype)
    safe_address = {A: "192.0.2.88", AAAA: "2001:db8::88"}[rtype]
    dnsbl.upstream.zone[(SAFE_DUCK, rtype)] = [_rr(SAFE_DUCK, rtype, safe_address)]
    real = _records(*_chain(alias, name, rtype))
    listed = {
        DUCK: _records(f"{DUCK} 300 IN CNAME {SAFE_DUCK}", _rr(SAFE_DUCK, rtype, safe_address)),
        "fixed.example.": _records(_rr("fixed.example.", rtype, {A: "198.51.100.20", AAAA: "2001:db8::20"}[rtype])),
        "doh.example.": [],
    }[name]
    # CD gets a validating Unbound to answer from what it has not validated yet.
    asked = [
        (client, alias, False),
        (client, alias, True),
        (FILTERED_CLIENT, name, True),
        (FILTERED_CLIENT, name, False),
    ]
    answers = [dnsbl.ask(who, what, rtype, cd=cd) for who, what, cd in [*asked, *asked]]
    assert answers == [real, real, listed, listed] * 2, f"in order: {answers!r}"


@pytest.mark.parametrize("first", [HTTPS, dnswire.TYPE_CNAME], ids=["HTTPS", "CNAME"])
@pytest.mark.parametrize("rtype", [A, AAAA], ids=["A", "AAAA"])
def test_a_question_of_another_type_first_changes_no_safesearch_answer(
    dnsbl: DnsblUnbound, rtype: int, first: int
) -> None:
    """Browsers ask for HTTPS and for addresses. A CNAME that answers the one must not decide the other."""
    alias, listed_alias = f"type{first}-{rtype}.example.", f"www.{DUCK}"
    dnsbl.upstream.zone[(DUCK, first)] = []
    for name in (alias, listed_alias):
        dnsbl.resolves_to(name, DUCK, rtype)
        dnsbl.upstream.zone[(name, first)] = [f"{name} 300 IN CNAME {DUCK}"]
    safe = _rr(SAFE_DUCK, rtype, {A: "192.0.2.88", AAAA: "2001:db8::88"}[rtype])
    dnsbl.upstream.zone[(SAFE_DUCK, rtype)] = [safe]
    dnsbl.ask(FILTERED_CLIENT, DUCK, rtype)  # its redirect is cached
    answers = []
    for name in (alias, listed_alias):
        dnsbl.ask(FILTERED_CLIENT, name, first)
        answers.append(dnsbl.ask(FILTERED_CLIENT, name, rtype))
    expected = [_records(*_chain(alias, DUCK, rtype)), _records(f"{listed_alias} 300 IN CNAME {SAFE_DUCK}", safe)]
    assert answers == expected, f"the alias, then the listed name: {answers!r}"


@pytest.mark.parametrize("name", [DUCK, "fixed.example."], ids=["cname", "fixed-address"])
def test_an_empty_real_answer_does_not_replace_a_safesearch_answer(dnsbl: DnsblUnbound, name: str) -> None:
    alias = f"empty-{name}"
    safe = {DUCK: _rr(SAFE_DUCK, AAAA, "2001:db8::88"), "fixed.example.": _rr(name, AAAA, "2001:db8::20")}[name]
    dnsbl.upstream.zone |= {
        (alias, HTTPS): [f"{alias} 300 IN CNAME {name}"],
        (alias, AAAA): [f"{alias} 300 IN CNAME {name}"],
        (SAFE_DUCK, AAAA): [_rr(SAFE_DUCK, AAAA, "2001:db8::88")],
    }
    dnsbl.upstream.verdicts[name] = UpstreamVerdict(0)  # NODATA, with the SOA that lets Unbound store it
    try:
        for rtype in (HTTPS, AAAA):
            dnsbl.ask(FILTERED_CLIENT, alias, rtype, cd=dnsbl.validates)
        answer = dnsbl.ask(FILTERED_CLIENT, name, AAAA, cd=dnsbl.validates)
    finally:
        del dnsbl.upstream.verdicts[name]
    expected = _records(*([f"{name} 300 IN CNAME {SAFE_DUCK}"] if name == DUCK else []), safe)
    assert answer == expected, f"the listed name: {answer!r}"


def test_a_safesearch_redirect_is_cached(dnsbl: DnsblUnbound) -> None:
    dnsbl.upstream.zone |= {
        (DUCK, A): [_rr(DUCK, A, REAL[A])],
        (SAFE_DUCK, A): [_rr(SAFE_DUCK, A, "192.0.2.88")],
    }
    first = dnsbl.ask(FILTERED_CLIENT, DUCK, A)
    assert first == SAFE_ANSWER, f"first query: {first!r}"
    asked_upstream = len(dnsbl.upstream.queries)
    again = [dnsbl.ask(client, DUCK, A) for client in (FILTERED_CLIENT, OTHER_CLIENT)]
    assert again == [SAFE_ANSWER] * 2, f"repeat queries: {again!r}"
    assert len(dnsbl.upstream.queries) == asked_upstream, f"asked again: {dnsbl.upstream.queries[asked_upstream:]!r}"


def test_a_cached_safesearch_redirect_answers_no_other_type_of_the_name(dnsbl: DnsblUnbound) -> None:
    """Issue #4686: Unbound answers any type from a cached CNAME. A mail server must still get the name's own TXT
    (SPF) and MX records after a client was redirected."""
    txt = f'{DUCK} 300 IN TXT "v=spf1 -all"'
    dnsbl.upstream.zone |= {
        (DUCK, A): [_rr(DUCK, A, REAL[A])],
        (SAFE_DUCK, A): [_rr(SAFE_DUCK, A, "192.0.2.88")],
        (DUCK, dnswire.TYPE_TXT): [txt],
    }
    assert dnsbl.ask(FILTERED_CLIENT, DUCK, A) == SAFE_ANSWER, "the redirect"
    answers = [dnsbl.ask(FILTERED_CLIENT, DUCK, dnswire.TYPE_TXT) for _ in range(2)]
    assert answers == [_records(txt)] * 2, f"TXT after the redirect: {answers!r}"
    assert dnsbl.ask(OTHER_CLIENT, DUCK, A) == SAFE_ANSWER, "the redirect after the TXT"


@pytest.mark.parametrize("rtype", [HTTPS, 64], ids=["HTTPS", "SVCB"])
def test_a_safesearch_name_with_a_fixed_address_gets_no_service_binding(dnsbl: DnsblUnbound, rtype: int) -> None:
    """Issue #4682: the same for a row that holds the safe address itself."""
    fixed = "fixed.example."
    sent = len(dnsbl.upstream.queries)
    before = dnsbl.ask(FILTERED_CLIENT, fixed, rtype)
    assert dnsbl.ask(FILTERED_CLIENT, fixed, A) == _records(_rr(fixed, A, "198.51.100.20")), "the safe address"
    after = dnsbl.ask(FILTERED_CLIENT, fixed, rtype)
    assert (before, after) == ([], []), f"before and after the address: {(before, after)!r}"
    asked = [(q.name, q.qtype) for wire in dnsbl.upstream.queries[sent:] for q in dnswire.parse(wire).questions]
    assert (fixed, rtype) not in asked, f"asked the upstream: {asked!r}"


@pytest.mark.parametrize("rtype", [HTTPS, 64], ids=["HTTPS", "SVCB"])
def test_a_safesearch_redirect_name_gets_no_service_binding(dnsbl: DnsblUnbound, rtype: int) -> None:
    """Issue #4686: an HTTPS or SVCB record carries the name's real addresses as hints, so the question gets an empty
    answer, before and after the redirect is cached, and never goes to the upstream."""
    dnsbl.upstream.zone |= {
        (DUCK, A): [_rr(DUCK, A, REAL[A])],
        (SAFE_DUCK, A): [_rr(SAFE_DUCK, A, "192.0.2.88")],
    }
    sent = len(dnsbl.upstream.queries)
    before = dnsbl.ask(FILTERED_CLIENT, DUCK, rtype)
    assert dnsbl.ask(FILTERED_CLIENT, DUCK, A) == SAFE_ANSWER, "the redirect"
    after = dnsbl.ask(FILTERED_CLIENT, DUCK, rtype)
    assert (before, after) == ([], []), f"before and after the redirect: {(before, after)!r}"
    asked = [(q.name, q.qtype) for wire in dnsbl.upstream.queries[sent:] for q in dnswire.parse(wire).questions]
    assert (DUCK, rtype) not in asked, f"asked the upstream: {asked!r}"


def test_an_aaaa_question_for_a_safesearch_name_that_is_an_alias_upstream_is_redirected(dnsbl: DnsblUnbound) -> None:
    """Issue #4686: with qname minimisation, Unbound first asks the name's A for an AAAA question and follows the CNAME
    in that reply as the question's own. The redirect must replace that reply, or the real alias is followed and the
    client gets the baked address instead of the safe target's."""
    name, target, cdn = "nodata.example.", "nodata-target.example.", "cdn.elsewhere.example."
    safe = _rr(target, AAAA, "2001:db8::88")
    dnsbl.upstream.zone |= {
        (name, A): [f"{name} 300 IN CNAME {cdn}", _rr(cdn, A, REAL[A])],
        (name, AAAA): [f"{name} 300 IN CNAME {cdn}", _rr(cdn, AAAA, REAL[AAAA])],
        (cdn, A): [_rr(cdn, A, REAL[A])],
        (cdn, AAAA): [_rr(cdn, AAAA, REAL[AAAA])],
        (target, AAAA): [safe],
    }
    answer = dnsbl.ask(FILTERED_CLIENT, name, AAAA)
    assert answer == _records(f"{name} 300 IN CNAME {target}", safe), f"the AAAA answer: {answer!r}"


@pytest.mark.parametrize("dnsbl", [SERVE_EXPIRED], ids=["recursion-serve-expired"], indirect=True)
def test_an_expired_safesearch_redirect_is_served_while_the_upstream_is_silent(dnsbl: DnsblUnbound) -> None:
    name, target, alias = "silent.example.", "silent-target.example.", "silent-alias.example."
    redirect = [f"{name} 1 IN CNAME {target}", f"{target} 1 IN A 192.0.2.66"]
    dnsbl.upstream.zone |= {
        (name, A): [f"{name} 1 IN A {REAL[A]}"],
        (target, A): redirect[1:],
        (alias, A): [f"{alias} 1 IN CNAME {name}", f"{name} 1 IN A {REAL[A]}"],
    }
    assert dnsbl.ask(FILTERED_CLIENT, name, A) == _records(*redirect)
    dnsbl.ask(FILTERED_CLIENT, alias, A)
    time.sleep(2)
    gate = dnsbl.authoritative.gate = threading.Event()
    try:
        answer = dnsbl.ask(FILTERED_CLIENT, name, A)
    finally:
        gate.set()
        dnsbl.authoritative.gate = None
    assert answer == _records(*redirect), f"after it expired: {answer!r}"


def test_a_safesearch_redirect_does_not_hang_unbound(dnsbl: DnsblUnbound) -> None:
    """The answer expires every second, so one thread resolves the name while the others serve it from the cache."""
    name = "big.example."  # not a name whose answer an earlier test left in the cache
    dnsbl.upstream.zone |= {(n, A): [f"{n} 1 IN A 192.0.2.77"] for n in (name, "big-target.example.")}
    expected = _records(f"{name} 1 IN CNAME big-target.example.", _rr("big-target.example.", A, "192.0.2.77"))
    stop = time.monotonic() + 10
    failures: list[BaseException] = []

    def client() -> None:
        try:
            while time.monotonic() < stop and not failures:
                answer = dnsbl.ask(OTHER_CLIENT, name, A)
                assert answer == expected, f"not the redirect: {answer!r}"
        except BaseException as exc:
            failures.append(exc)

    clients = [threading.Thread(target=client) for _ in range(16)]
    for thread in clients:
        thread.start()
    for thread in clients:
        thread.join()
    assert failures == [], f"Unbound stopped answering correctly: {failures!r}"
