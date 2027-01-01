"""Reports > Alerts: a Stats filter button lists the rows of its value, and no other (issues #6842, #5871 and #5928).

Tier B (``ui_e2e``): DNSBL and DNS Reply events are logged under names that hold a ``\\DDD`` escape (as the resolver
writes an escaped character) or a ``+``, each next to the name the button's value would match if it were read as a
pattern, and under a name that another name contains. The filter button of each name's Stats row, posted as the page
posts it, lists that name and not the other. The button's value is pinned hermetically by
``tests/php/StatsFilterButtonLiteralTest.php``.
"""

from __future__ import annotations

import html
import re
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

PAGE = "/pfblockerng/pfblockerng_alerts.php"


def _names() -> list[tuple[str, str]]:
    """Pairs of a logged name and the name its value matches when read as a pattern, or anywhere in a name."""
    escaped, plus, part = helpers.unique_domain("lit"), helpers.unique_domain("lit"), helpers.unique_domain("lit")
    return [(f"e\\173x.{escaped}", f"e{{x.{escaped}"), (f"a+b.{plus}", f"ab.{plus}"), (part, f"www.{part}")]


def _buttons(webui: WebUI, view: str, stat: str) -> dict[str, str]:
    """The filter button values of the Stats panel `stat`, by the value their row shows."""
    button = re.compile(
        rf'name="filterlogentries_submit_{stat}"[^>]* value="([^"]*)" title="Filter Alerts for \[ (.+?) \]"'
    )
    panels = "".join(panel["html"] for panel in _stats_data(webui, view)["panels"])
    return {html.unescape(data): html.unescape(value) for value, data in button.findall(panels)}


def _filtered(webui: WebUI, stat: str, value: str) -> str:
    """The report filtered by a Stats button, without its form fields: those show the filter itself, not a row."""
    resp = _post_action(webui, {f"filterlogentries_submit_{stat}": value, "alert_view": "alert"})
    assert not looks_like_login_page(resp.text), "the filter POST returned the login form (session lost)"
    result = evaluate_render(PAGE, resp.status_code, resp.text, ("Alert Settings",))
    assert result.ok, f"Tier-A render oracle failed for the filtered report: {result.detail}"
    return re.sub(r"<input\b[^>]*>", "", resp.text)


def test_a_dnsbl_domain_button_lists_the_rows_of_its_name(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given DNSBL events of a name with an escape or a '+', and of the name its value would match as a pattern,

    When  the report is filtered by the button of the name's Top Blocked Domain row,
    Then  the event of that name is listed and the other is not.
    """
    pairs = _names()
    log = "".join(
        _csv(
            [
                "DNSBL-python",
                "2030-01-15 09:00:00",
                name,
                "192.0.2.1",
                "Python",
                "DNSBL",
                "LitGroup",
                name,
                "LitFeed",
                "+",
                "A",
            ]
        )
        for pair in pairs
        for name in pair
    )
    with _stats_log(smoke_vm, "dnsbl.log", "pfbdnsblstat", log):
        buttons = _buttons(webui, "dnsbl_stat", "dnsbldomain")
        for name, other in pairs:
            row = f"{name},DNSBL"  # the row of a blocked name and its type
            assert row in buttons, f"the Top Blocked Domain panel has no row for {row!r}: {sorted(buttons)!r}"
            page = _filtered(webui, "dnsbldomain", buttons[row])
            shown = {n for n in (name, other) if html.escape(n) in page}
            assert shown == {name}, f"the button of {name!r} lists {sorted(shown)!r}"


def test_a_reply_domain_button_lists_the_rows_of_its_name(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given DNS Reply events of a name with an escape or a '+', and of the name its value would match as a pattern,

    When  the report is filtered by the button of the name's Top Reply Domain row,
    Then  the event of that name is listed and the other is not.
    """
    pairs = _names()
    log = "".join(
        _csv(["DNS-reply", "2030-01-15 09:00:00", "cache", "A", "A", "300", name, "192.0.2.1", "192.0.2.53", "US"])
        for pair in pairs
        for name in pair
    )
    with _stats_log(smoke_vm, "dns_reply.log", "pfbdnsblreplystat", log):
        buttons = _buttons(webui, "dnsbl_reply_stat", "replydomain")
        for name, other in pairs:
            assert name in buttons, f"the Top Reply Domain panel has no row for {name!r}: {sorted(buttons)!r}"
            page = _filtered(webui, "replydomain", buttons[name])
            shown = {n for n in (name, other) if html.escape(n) in page}
            assert shown == {name}, f"the button of {name!r} lists {sorted(shown)!r}"


def test_a_long_ttl_and_a_lower_level_tld_button_list_their_rows(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given DNS Reply events with a ten-digit TTL, and replies for a 2nd-level name and a name under it (issue #5928),

    When  the report is filtered by the Top Reply TTL button of that TTL, and by the Top Reply TLD 2nd level button,
    Then  the TTL button lists the event of that TTL and not the one of another, and the TLD button lists both names.
    """
    apex = helpers.unique_domain("lvl")
    rows = [
        ("1700000000", f"t1.{helpers.unique_domain('ttl')}", "192.0.2.71"),
        ("1500000000", f"t2.{helpers.unique_domain('ttl')}", "192.0.2.72"),
        ("300", apex, "192.0.2.73"),
        ("300", f"www.{apex}", "192.0.2.74"),
    ]
    log = "".join(
        _csv(["DNS-reply", "2030-01-15 09:00:00", "cache", "A", "A", ttl, name, source, "192.0.2.53", "US"])
        for ttl, name, source in rows
    )
    with _stats_log(smoke_vm, "dns_reply.log", "pfbdnsblreplystat", log):
        ttl_buttons = _buttons(webui, "dnsbl_reply_stat", "replyttl")
        assert "1700000000" in ttl_buttons, (
            f"the Top Reply TTL panel has no row for 1700000000: {sorted(ttl_buttons)!r}"
        )
        page = _filtered(webui, "replyttl", ttl_buttons["1700000000"])
        assert rows[0][1] in page, "the TTL button leaves out the event of its TTL"
        assert rows[1][1] not in page, "the TTL button lists the event of another TTL"

        tld_buttons = _buttons(webui, "dnsbl_reply_stat", "replytld2")
        assert apex in tld_buttons, (
            f"the Top Reply TLD 2nd level panel has no row for {apex!r}: {sorted(tld_buttons)!r}"
        )
        page = _filtered(webui, "replytld2", tld_buttons[apex])
        assert "192.0.2.73" in page, "the TLD button leaves out the reply for the name itself"
        assert "192.0.2.74" in page, "the TLD button leaves out the reply for the name under it"
