"""A reply from Unbound that does not parse, and a chase reply that does not parse, each log one
traceback per SILENCE_LOG_INTERVAL however often the query is asked. The client still gets SERVFAIL.
"""

from __future__ import annotations

import asyncio
import struct
from typing import Any

import dnswire
import pfb_dns_proxy
import pytest
import unbound_shim as shim
from frontend_helpers import build_query

CLIENT = "192.0.2.10"
NAME = "allowed.example."


def _unreadable() -> bytes:
    """A header plus a label that claims 5 octets and carries 2: the question does not parse."""
    return struct.pack("!HHHHHH", 0x4242, dnswire.QR | dnswire.RD | dnswire.RA, 1, 0, 0, 0) + bytes(
        [5, ord("a"), ord("b")]
    )


class _Wait:
    def operate(self, mid: int, _event: int, qstate: Any, _qdata: Any) -> bool:
        qstate.ext_state[mid] = shim.MODULE_WAIT_MODULE
        return True


class _Chase:
    def operate(self, mid: int, _event: int, qstate: Any, _qdata: Any) -> bool:
        planted = shim.DNSMessage(qstate.qinfo.qname_str, qstate.qinfo.qtype, shim.RR_CLASS_IN, shim.PKT_QR)
        planted.answer.append(f"{qstate.qinfo.qname_str} 3600 IN CNAME target.example.")
        assert planted.set_return_msg(qstate), "the planted CNAME must encode"
        qstate.ext_state[mid] = shim.MODULE_RESTART_NEXT
        return True


def _ask(frontend: pfb_dns_proxy.Frontend, forward: Any) -> bytes:
    reply = asyncio.run(frontend.resolve(build_query(NAME), CLIENT, forward))
    assert reply is not None, "expected a SERVFAIL, got no reply"
    parsed = dnswire.parse(reply)
    assert parsed.rcode == pfb_dns_proxy.RCODE_SERVFAIL, f"expected SERVFAIL, got rcode {parsed.rcode}"
    return reply


def _floor(clock: Any, module: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    # The floor belongs to one Frontend. This test keeps that one object for every ask (#5064).
    logged: list[object] = []
    monkeypatch.setattr(shim, "log_err", logged.append)
    garbage = _unreadable()
    frontend = pfb_dns_proxy.Frontend(module)

    async def forward(_wire: bytes) -> bytes:
        return garbage

    _ask(frontend, forward)
    _ask(frontend, forward)
    clock.advance(pfb_dns_proxy.SILENCE_LOG_INTERVAL - 0.001)
    _ask(frontend, forward)
    assert len(logged) == 1, f"expected 1 traceback inside the interval, got {len(logged)}: {logged!r}"
    clock.advance(0.001)
    _ask(frontend, forward)
    assert len(logged) == 2, f"expected 2 tracebacks once the interval has passed, got {len(logged)}: {logged!r}"


def test_a_reply_that_does_not_parse_is_logged_once_per_interval(clock: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _floor(clock, _Wait(), monkeypatch)


def test_a_chase_reply_that_does_not_parse_is_logged_once_per_interval(
    clock: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _floor(clock, _Chase(), monkeypatch)
