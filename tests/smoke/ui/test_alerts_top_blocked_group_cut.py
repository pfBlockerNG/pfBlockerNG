"""Tier-A ``ui_render``: a windowed Top Blocked Group counts every block of a group before the table is cut (#5164).

In a bounded time range, DNSBL Block Stats counts Top Blocked Group from the window's ``dnsbl.log`` rows, and a table is
cut to the 10002 values it lists first. This seeds more than 10002 groups on the box, stamped by the box's own clock
inside the last 24 hours, one of them with its blocks spread over three block types, and reads the group panel of the
page's stats data. The collector is pinned hermetically in ``tests/php/DnsblGroupBlockedWindowTest.php``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_dns_stats_review import _csv, _stats_log

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

ALERTS = "/pfblockerng/pfblockerng_alerts.php"
SPREAD_GROUP = "CutSpreadGroup"


def _row(stamp: str, group: str, mode: str = "DNSBL") -> str:
    return _csv(
        [
            "DNSBL-python",
            stamp,
            "blocked.example",
            "192.0.2.60",
            "Python",
            mode,
            group,
            "blocked.example",
            "F",
            "+",
            "A",
        ]
    )


def test_top_blocked_group_counts_a_spread_group_whole_and_keeps_the_cut_count(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """Given 10001 groups with 2 blocks each, 2 groups with 1, and one group with 3 blocks of three block types,

    When  DNSBL Block Stats shows the last 24 hours,
    Then  Top Blocked Group lists the spread group with its 3 blocks and names the 10004 groups the window held.
    """
    stamp = helpers._php_read_scalar(smoke_vm, "", "date('Y-m-d H:i:s', time() - 2 * 3600)")
    contents = "".join(_row(stamp, f"CutFill{n}") * 2 for n in range(10001))
    contents += _row(stamp, "CutOnceA") + _row(stamp, "CutOnceB")
    contents += "".join(_row(stamp, SPREAD_GROUP, mode) for mode in ("DNSBL", "TLD", "DNSBL_TLD"))
    with _stats_log(smoke_vm, "dnsbl.log", "pfbdnsblstat", contents):
        guard = PhpErrorLogGuard(smoke_vm)
        guard.snapshot()
        path = f"{ALERTS}?view=dnsbl_stat&range=24"
        response = webui.get(path)
        result = evaluate_render(path, response.status_code, response.text, ("DNSBL Block Stats",))
        assert result.ok, f"Tier-A render oracle failed for the DNSBL stats page: {result.detail}"

        data = webui.get(f"{path}&stats_data=1")
        assert data.status_code == 200, f"stats data returned {data.status_code}"
        payload = data.json()
        assert payload["total"] == 20007, f"every row of the window is an event, got total {payload['total']!r}"
        group = next(panel for panel in payload["panels"] if panel["id"] == "dnsblgpblock")["html"]
        assert "[ 10004 ]" in group, f"the cut panel must name the 10004 groups it held, panel head: {group[:1500]!r}"
        assert SPREAD_GROUP in group, f"the group with the most blocks must be listed, panel head: {group[:1500]!r}"
        guard.assert_no_growth()
