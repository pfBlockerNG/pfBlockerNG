"""Tier-A ``ui_render`` coverage: the DNSBL page names its servers and TLDs rightly (issue #6446).

The DoT server of BlahDNS in Japan showed the host of the Finnish one, so a user who picked it read the wrong name.
The oracle is the rendered page over the authenticated webConfigurator session.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render


def test_the_lists_of_the_dnsbl_page_show_the_right_names(webui: WebUI) -> None:
    resp = webui.get("/pfblockerng/pfblockerng_dnsbl.php")

    assert resp.status_code == 200, f"the page did not render: {resp.status_code}"
    assert not looks_like_login_page(resp.text)
    for name in (
        "BlahDNS DoT Japan [dot-jp.blahdns.com]",
        "AhaDNS Blitz Los Angeles DoH [doh.la.ahadns.net]",
        "(asia) ABUDHABI",
        "AC (Ascension Island)",
    ):
        assert name in resp.text, f"the page does not show {name}"
