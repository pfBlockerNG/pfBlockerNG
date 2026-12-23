"""Reports > Alerts: the filter button of a Top TLD row lists the events its row counts (issue #5390).

Tier B (``ui_e2e``): DNSBL events under a TLD of their own are logged: a plain name, a name with an ``xn--`` label, a
CNAME block of a name under the TLD, and a CNAME block whose target alone is under it. The DNSBL Stats view counts
the first three under the TLD; its filter button, posted as the page posts it, lists those three and not the fourth.
The button's pattern is pinned hermetically by ``tests/php/AlertsTopTldFilterTest.php``.
"""

from __future__ import annotations

import html
import re
import uuid
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import evaluate_render
from .test_alerts import _post_action
from .test_dns_stats_review import _csv, _stats_data, _stats_log
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

_BUTTON = re.compile(
    r'name="filterlogentries_submit_dnsbltld"[^>]* value="([^"]*)" title="Filter Alerts for \[ ([^ ]+) \]"'
)


def test_the_top_tld_button_lists_the_events_its_row_counts(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given three events whose queried name is under a TLD, and one whose CNAME target alone is under it,

    When  the report is filtered by the button of that TLD's row in the DNSBL Stats view,
    Then  the three events are listed and the fourth is not.
    """
    vm = smoke_vm
    tag = uuid.uuid4().hex[:10]
    tld = f"uitld{tag}"
    plain, idn, alias = f"p{tag}.example.{tld}", f"i{tag}.xn--bcher-kva.{tld}", f"c{tag}.example.{tld}"
    other = f"o{tag}.example.org"
    rows = [
        (plain, "DNSBL", plain),
        (idn, "DNSBL", idn),
        (alias, "DNSBL_CNAME", f"t{tag}.cdn.com"),
        (other, "DNSBL_CNAME", f"e{tag}.cdn.{tld}"),
    ]
    log = "".join(
        _csv(
            [
                "DNSBL-python",
                "2030-01-15 09:00:00",
                name,
                "192.0.2.1",
                "Python",
                mode,
                "UitldGroup",
                evaluated,
                "UitldFeed",
                "+",
                "A",
            ]
        )
        for name, mode, evaluated in rows
    )
    with _stats_log(vm, "dnsbl.log", "pfbdnsblstat", log):
        panels = "".join(panel["html"] for panel in _stats_data(webui, "dnsbl_stat")["panels"])
        buttons = {data: value for value, data in _BUTTON.findall(panels)}
        assert tld in buttons, f"the Top TLD panel has no row for {tld!r}: {sorted(buttons)!r}"

        resp = _post_action(
            webui, {"filterlogentries_submit_dnsbltld": html.unescape(buttons[tld]), "alert_view": "alert"}
        )
        assert not looks_like_login_page(resp.text), "the filter POST returned the login form (session lost)"
        page = "/pfblockerng/pfblockerng_alerts.php"
        result = evaluate_render(page, resp.status_code, resp.text, ("Alert Settings",))
        assert result.ok, f"Tier-A render oracle failed for the filtered report: {result.detail}"
        shown = {name for name in (plain, idn, alias, other) if name in resp.text}
        assert shown == {plain, idn, alias}, f"the button of {tld!r} lists {sorted(shown)!r}"
