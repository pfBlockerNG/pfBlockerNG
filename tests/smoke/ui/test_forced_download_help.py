"""The help of a feed's HOLD state names the forced download of all feeds, which fetches it again (issue #5857).

Tier A (``ui_render``): the add-group page of each type is rendered. The text is also pinned off the box by
``tests/php/ForcedDownloadHelpTest.php``.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest

from .render_oracle import evaluate_render

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

_HELP = "Download List only once. To download it again, set Force download to All feeds on Update."


@pytest.mark.parametrize("gtype", ["ipv4", "ipv6", "dnsbl"])
def test_hold_help_names_the_forced_download(webui: WebUI, gtype: str) -> None:
    page = f"/pfblockerng/pfblockerng_category_edit.php?type={gtype}&act=addgroup"
    resp = webui.get(page)
    result = evaluate_render(page, resp.status_code, resp.text, ("HOLD",))
    assert result.ok, f"Tier-A render oracle failed for {page}: {result.detail}"
    text = " ".join(re.sub(r"<[^>]+>", "", resp.text).split())
    assert _HELP in text, f"{gtype}: expected the HOLD help {_HELP!r}"
