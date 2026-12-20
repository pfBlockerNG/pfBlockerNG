"""The unreadable-reply floor belongs to one Frontend (#5064).

Another Frontend, or a latch left at this clock, does not swallow its first line.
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


def test_one_frontends_unreadable_reply_does_not_silence_anothers(clock: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    logged: list[object] = []
    monkeypatch.setattr(shim, "log_err", logged.append)
    clock.now = 1_000_000.0
    garbage = _unreadable()

    async def forward(_wire: bytes) -> bytes:
        return garbage

    for _ in range(2):
        reply = asyncio.run(pfb_dns_proxy.Frontend(_Wait()).resolve(build_query(NAME), CLIENT, forward))
        parsed = dnswire.parse(reply or b"")
        assert parsed.rcode == pfb_dns_proxy.RCODE_SERVFAIL, f"expected SERVFAIL, got rcode {parsed.rcode}"

    assert len(logged) == 2, f"expected each Frontend to log its own unreadable reply, got {len(logged)}: {logged!r}"
