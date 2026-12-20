"""An unreadable reply in reply-log mode is reported once, and a later different failure still is (#5064)."""

from __future__ import annotations

import asyncio
import csv
import struct
from typing import Any

import dnswire
import pfb_dns_proxy
import pytest
import unbound_shim as shim
from frontend_constants import ALLOWED
from frontend_helpers import FakeUnbound, build_query

CLIENT = "192.0.2.10"


def _header_with_a_truncated_question(rcode: int) -> bytes:
    return struct.pack("!HHHHHH", 0x1234, dnswire.QR | dnswire.RD | dnswire.RA | rcode, 1, 0, 0, 0) + bytes(
        [5, ord("a"), ord("b")]
    )


def test_an_unreadable_reply_is_reported_once_and_a_later_failure_still_is(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import dns_reply_log

    log = dns_reply_log.ReplyLog()
    rows: list[tuple[str, str]] = []
    logged: list[object] = []
    monkeypatch.setattr(log.module, "pfb_log", lambda name, line: rows.append((name, line)))
    monkeypatch.setattr(shim, "log_err", logged.append)
    wire = _header_with_a_truncated_question(3)
    frontend = pfb_dns_proxy.Frontend(None, reply_log=log)

    async def unreadable(_query: bytes) -> bytes:
        return wire

    try:
        for _ in range(2):
            got = asyncio.run(frontend.resolve(build_query(ALLOWED), CLIENT, unreadable))
            assert got == wire, f"expected the unreadable reply relayed unchanged, got {got!r}"
        reply_rows = []
        for name, line in rows:
            if not name.endswith("dns_reply.log"):
                continue
            parsed = next(csv.reader([line]))
            if len(parsed) > 2 and parsed[2] == "reply":
                reply_rows.append(line)
        reports = [str(item) for item in logged if "DNS Reply logging failed" in str(item)]
        assert len(reply_rows) == 2, f"expected a header row per unreadable reply, got {reply_rows!r}"
        assert len(reports) == 1, f"expected the unreadable reply reported once, got {reports!r}"

        def broken(*_args: Any, **_kwargs: Any) -> bool:
            raise RuntimeError("disk full")

        monkeypatch.setattr(log.module, "get_details_reply", broken)
        zone = {(ALLOWED, dnswire.TYPE_A): [f"{ALLOWED} 300 IN A 192.0.2.77"]}

        async def answered(query: bytes) -> bytes:
            # FakeUnbound.__call__ is async. Returning the call without awaiting hands the proxy a coroutine.
            return await FakeUnbound(zone)(query)

        answered_reply = asyncio.run(frontend.resolve(build_query(ALLOWED), CLIENT, answered))
        assert answered_reply is not None, "expected the answer through, got no reply"
        reports = [str(item) for item in logged if "DNS Reply logging failed" in str(item)]
        assert len(reports) == 2, f"expected the later failure reported too, got {reports!r}"
        assert "disk full" in reports[1], f"expected the later failure's own text, got {reports!r}"
    finally:
        log.close()
