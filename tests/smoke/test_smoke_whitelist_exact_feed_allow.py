"""Live proof (issue #5920): an exact DNSBL Whitelist line keeps the names below it that a feed exception opened.

A feed lists ``||t^``, ``||b.t^`` and its exception ``@@||t^``, so ``t`` and every name below it
resolve. The DNSBL Whitelist line ``t`` (exact, no leading dot) took that away: ``b.t`` was blocked.
On a real pfSense VM, with the line in place, ``b.t`` reaches the stub upstream, and a Custom List
block of ``c.t`` still beats the feed exception.
"""

from __future__ import annotations

import pytest

from . import helpers as h
from .conftest import STUB_DNS_A, SmokeVM, _MockFeedServer
from .test_smoke_abp import deployed_vm as deployed_vm

pytestmark = pytest.mark.smoke


def test_exact_whitelist_line_keeps_the_feed_exception_below_it(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """RED (before the fix): ``b.t`` is blocked. GREEN (after): ``t`` and ``b.t`` resolve, ``c.t`` stays blocked."""
    t = h.unique_domain("wlexact")
    below = f"b.{t}"
    custom = f"c.{t}"
    body = h.abp_feed(f"||{t}^", f"||{below}^", f"@@||{t}^")
    feed_url = h.write_local_feed(deployed_vm, "smoke_wl_exact.txt", body)
    spec = h.DnsblCase(
        aliasname="smokewlexact",
        feed_url=feed_url,
        header="smokewlexact",
        mode=h.DnsblMode.VIP,
        whitelist=[t],
        custom_domains=[custom],
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        answers = {name: h.dns_probe_client(client_vm, name, "A") for name in (t, below, custom)}
        assert h.resolves_to(answers[t], STUB_DNS_A), f"{t} must resolve via the stub, got {answers[t]}"
        assert h.resolves_to(answers[below], STUB_DNS_A), (
            f"{below} is opened by @@||{t}^; the exact Whitelist line {t} must not block it, got {answers[below]}"
        )
        assert h.is_vip(answers[custom]), (
            f"the Custom List block of {custom} must beat the feed exception: {answers[custom]}"
        )
