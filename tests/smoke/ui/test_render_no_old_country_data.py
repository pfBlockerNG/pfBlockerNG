"""No page offers a choice that keeps old MaxMind country data (issue #5907).

Tier A (``ui_render``): the IP page has no MaxMind CSV Updates switch, and the feed group editor's help says that
HOLD and Never are not offered for GeoIP feeds. The choices themselves are in ``test_category_edit.py`` and
``test_browser_category_edit.py``.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest

from .render_oracle import evaluate_render

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

_IP = "/pfblockerng/pfblockerng_ip.php"
_EDITOR = "/pfblockerng/pfblockerng_category_edit.php"


def _text(body: str) -> str:
    return " ".join(re.sub(r"<[^>]+>", "", body).split())


def test_the_ip_page_has_no_maxmind_csv_switch(webui: WebUI) -> None:
    resp = webui.get(_IP)
    result = evaluate_render(_IP, resp.status_code, resp.text, ("MaxMind GeoIP configuration",))
    assert result.ok, f"Tier-A render oracle failed for {_IP}: {result.detail}"
    assert "MaxMind License Key" in _text(resp.text), "the MaxMind settings are not on the page"
    for retired in ('name="database_cc"', "MaxMind CSV Updates"):
        assert retired not in resp.text, f"the retired switch is still offered: {retired}"


@pytest.mark.parametrize(("gtype", "says"), [("ipv4", True), ("ipv6", True), ("dnsbl", False)])
def test_the_editor_help_names_the_choices_geoip_feeds_lack(webui: WebUI, gtype: str, says: bool) -> None:
    resp = webui.get(_EDITOR, params={"type": gtype})
    result = evaluate_render(_EDITOR, resp.status_code, resp.text, ("Update Frequency",))
    assert result.ok, f"Tier-A render oracle failed for {_EDITOR}?type={gtype}: {result.detail}"
    text = _text(resp.text)
    for sentence in (
        "Not offered for a GeoIP feed: MaxMind requires current data.",
        "A group that has only GeoIP feeds is not offered Never.",
    ):
        assert (sentence in text) is says, f"{gtype}: {sentence!r} on the page: {sentence in text}, want {says}"
