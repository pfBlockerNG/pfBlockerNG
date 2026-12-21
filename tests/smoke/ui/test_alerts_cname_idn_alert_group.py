"""Tier-A ``ui_render``: an IDN alert on a CNAME target is not counted as a block in Top Blocked Group (#5295).

With CNAME Validation on and IDN Blocking set to Confusable, an alert on a CNAME target is logged
under the queried name with the mode ``Homoglyph_Alert_CNAME``. In a bounded time range, DNSBL Block
Stats counts Top Blocked Group from the window's ``dnsbl.log`` rows and leaves IDN alerts out, since
they are not blocks. This seeds such rows on the box, stamped by the box's own clock inside the last
24 hours, and reads the group panel of the page's stats data. The collector is pinned hermetically in
``tests/php/DnsblGroupBlockedWindowTest.php``; the rows ``pfb_unbound.py`` writes in
``tests/test_pfb_unbound_cname_idn_alert.py``.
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
BLOCKED_GROUP = "CnameIdnBlocked"
ALERT_GROUP = "CnameIdnAlertOnly"


def _row(stamp: str, group: str, mode: str, evaluated: str) -> str:
    return _csv(
        ["DNSBL-python", stamp, "cname-alias.com", "192.0.2.50", "Python", mode, group, evaluated, "Feed", "+", "A"]
    )


def test_cname_target_alerts_are_not_counted_in_top_blocked_group(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    stamp = helpers._php_read_scalar(smoke_vm, "", "date('Y-m-d H:i:s', time() - 2 * 3600)")
    contents = (
        _row(stamp, BLOCKED_GROUP, "DNSBL_CNAME", "cname-blocked.com")
        + _row(stamp, ALERT_GROUP, "Homoglyph_Alert_CNAME", "xn--bnk-1ce.com")
        + _row(stamp, ALERT_GROUP, "Homoglyph_Alert_CNAME", "xn--bnk-1ce.com")
    )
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
        assert payload["total"] == 3, f"every row of the window is an event, got total {payload['total']!r}"
        group = next(panel for panel in payload["panels"] if panel["id"] == "dnsblgpblock")["html"]
        assert BLOCKED_GROUP in group, f"the CNAME block's group must be counted, panel html: {group!r}"
        assert ALERT_GROUP not in group, f"an alert on a CNAME target is not a block, panel html: {group!r}"
        modes = next(panel for panel in payload["panels"] if panel["id"] == "dnsblmode")["html"]
        assert "Homoglyph_Alert_CNAME" in modes, f"the alerts stay in the other tables, panel html: {modes!r}"
        guard.assert_no_growth()
