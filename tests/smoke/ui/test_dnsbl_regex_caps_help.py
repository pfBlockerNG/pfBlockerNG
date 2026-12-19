"""Tier-A ``ui_render`` coverage: the DNS > DNSBL page tells the admin the regex limits.

A regex rule is served within caps on its own program, judged on its own; a feed download of too many regex rules is
refused and the feed keeps its previous version. The help of the Regex List and of "Limit regex length to 200
characters" states them, states no total per feed, and no longer says a pattern of any length is used.
The oracle is the rendered page over the authenticated webConfigurator session.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

DNSBL_PAGE = "/pfblockerng/pfblockerng_dnsbl.php"


def test_the_dnsbl_page_states_the_regex_caps(webui: WebUI) -> None:
    """Given the DNS > DNSBL page
    When it is rendered
    Then both regex help texts state the 5,000-instruction rule cap and the 16,384-byte length cap, the Regex List help the per-feed count cap,
    and neither a total per feed"""
    resp = webui.get(DNSBL_PAGE)
    assert resp.status_code == 200, f"the page did not render: {resp.status_code}"
    html = resp.text
    assert html.count("5,000 instructions") >= 2, "the Regex List and the length-cap help must state the rule cap"
    assert "10,000 regex rules" in html, "the Regex List help must state the per-feed regex count cap"
    assert "50,000 instructions" in html, "the Regex List help must state the per-feed instruction ceiling"
    assert html.count("16,384 bytes") >= 2, "the Regex List and the length-cap help must state the length cap"
    assert "whatever its length" not in html, "the length-cap help still says any length is used"
    assert "judged on its own" in html, "the Regex List help must say each rule is judged on its own"
    assert "add up to" not in html, "a help text still states a budget per feed"
    assert "of any length" not in html, "the length-cap help still says no size bound applies"
