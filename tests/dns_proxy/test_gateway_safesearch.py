"""SafeSearch's chase through the REAL Go gateway, the REAL decider and a real Unbound (Docker): a target without an
address gives the client the target's own reply (issue #4688), over either transport. test_gateway_chase.py has the
target that is too big for a datagram; test_gateway_e2e.py the redirect itself.
"""

from __future__ import annotations

import asyncio

import dnswire
import pytest
from frontend_helpers import UPSTREAM_SOA, UpstreamVerdict, build_query, tcp_exchange, udp_exchange
from test_gateway_e2e import Running, _answers, acl_text, gateway, gateway_binary  # noqa: F401  (fixtures)
from test_integration_unbound import ALLOWED_CLIENT, ALLOWED_CLIENT_TCP, RunningUnbound, unbound  # noqa: F401

SOA = dnswire.rr_from_text(UPSTREAM_SOA)


@pytest.mark.parametrize("transport", ["udp", "tcp"])
@pytest.mark.parametrize(("case", "rcode"), [("nodata", 0), ("nxdomain", 3), ("servfail", 2)])
def test_a_safesearch_target_without_an_address_gives_the_client_the_targets_reply(
    safesearch_csv: None,
    gateway: Running,  # noqa: F811
    unbound: RunningUnbound,  # noqa: F811
    transport: str,
    case: str,
    rcode: int,
) -> None:
    name, target = f"{case}-{transport}.example.", f"{case}-{transport}-target.example."
    unbound.zone[(name, dnswire.TYPE_A)] = [f"{name} 300 IN A 192.0.2.51"]
    unbound.verdicts[target] = UpstreamVerdict(rcode)
    mark = unbound.tail.mark()
    client = ALLOWED_CLIENT if transport == "udp" else ALLOWED_CLIENT_TCP
    exchange = udp_exchange if transport == "udp" else tcp_exchange

    wire = asyncio.run(exchange(gateway.server, build_query(name), source=client))[0]

    reply = dnswire.parse(wire)
    negative = rcode != 2  # an error is the bare rcode
    assert reply.rcode == rcode
    assert _answers(wire) == ([(name, dnswire.TYPE_CNAME, dnswire.encode_name(target))] if negative else [])
    assert [(rr.name, rr.rtype, rr.rdata) for rr in reply.authority] == (
        [(SOA.name, SOA.rtype, SOA.rdata)] if negative else []
    )
    unbound.tail.wait_for(f"{client} {target} A IN", since=mark)  # the chase happened, as the client
