"""The Custom List help of an IP group says what Suppression drops from resolved addresses (issue #5516).

Tier A (``ui_render``): the add-group page of each type is rendered and its Custom List section read. The text is also
pinned off the box by ``tests/php/CustomListSuppressionHelpTest.php``.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest

from .render_oracle import evaluate_render

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

_HELP = (
    "In a Deny group with Suppression enabled on IP, Enable Domain/AS keeps no private, "
    "reserved or suppressed address. To block such an address, enter it directly in the Custom List of a Deny group "
    "without Enable Domain/AS."
)


@pytest.mark.parametrize(("gtype", "shown"), [("ipv4", True), ("ipv6", True), ("dnsbl", False)])
def test_custom_list_help_names_what_suppression_drops(webui: WebUI, gtype: str, shown: bool) -> None:
    page = f"/pfblockerng/pfblockerng_category_edit.php?type={gtype}&act=addgroup"
    resp = webui.get(page)
    result = evaluate_render(page, resp.status_code, resp.text, ("Custom List",))
    assert result.ok, f"Tier-A render oracle failed for {page}: {result.detail}"
    text = " ".join(re.sub(r"<[^>]+>", "", resp.text).split())
    assert (_HELP in text) is shown, f"{gtype}: expected the Suppression help shown={shown}"
    login = "enter the Source as rsync://user:password@host/module/path." in text  # the Format help (issue #5865)
    assert login is shown, f"{gtype}: expected the RSync login help shown={shown}, got {login}"


def test_the_cidr_limit_help_leaves_out_geoip_feeds(webui: WebUI) -> None:
    """Issue #5861: a list's own Suppression CIDR Limit does not cut the networks of a GeoIP feed."""
    page = "/pfblockerng/pfblockerng_category_edit.php?type=ipv4&act=addgroup"
    resp = webui.get(page)
    result = evaluate_render(page, resp.status_code, resp.text, ("Suppression CIDR Limit",))
    assert result.ok, f"Tier-A render oracle failed for {page}: {result.detail}"
    text = " ".join(re.sub(r"<[^>]+>", "", resp.text).split())
    want = "this limits the CIDR size for this whole IPv4 alias (excluding GeoIP feeds and Custom List entries)."
    assert want in text, "expected the help of Suppression CIDR Limit to leave out GeoIP feeds"
