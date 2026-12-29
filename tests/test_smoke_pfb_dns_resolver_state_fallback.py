"""Off-appliance test of what the EDNS size reading of the live Resolver state module waits for (issue #6352).

While pfB-DNS forwards to its fallback servers, the upstream server sees pfB-DNS's own query, not Unbound's.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import cast

import pytest

from tests.smoke import helpers as h
from tests.smoke import test_smoke_pfb_dns_resolver_state as state
from tests.smoke.conftest import STUB_DNS_A, _StubDnsServer


def test_the_size_is_read_once_unbound_serves_again(monkeypatch: pytest.MonkeyPatch) -> None:
    """Given a restarting Core, then the fallback in use, When the size is read, Then the query waits for its end."""
    events: list[str] = []
    replies: list[dict[str, object]] = [
        {"status": 0, "body": None, "error": "refused"},
        {"status": 200, "body": {"unbound": True, "fallbackActive": True}, "error": None},
        {"status": 200, "body": {"unbound": True, "fallbackActive": False}, "error": None},
    ]

    def core_call(_vm: object, method: str) -> dict[str, object]:
        events.append(method)
        return replies.pop(0)

    def query(_client: object, _name: str) -> tuple[h.DnsAnswer, str]:
        events.append("query")
        return h.DnsAnswer("NOERROR", [STUB_DNS_A]), ""

    monkeypatch.setattr(h, "core_call", core_call)
    monkeypatch.setattr(h.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(state, "_query", query)
    rig = cast(state.Rig, SimpleNamespace(vm=object(), client=object()))
    stub = cast(_StubDnsServer, SimpleNamespace(_build_response=None))

    state._advertised_size(rig, stub)

    assert events == ["GetUpstreamState"] * 3 + ["query"]
