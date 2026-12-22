"""The IP page's De-Duplication help says that Custom List entries are not de-duplicated (issue #5292).

Tier A (``ui_render``): the IP page is rendered and its De-Duplication help read. The text is also pinned off the box
by ``tests/php/DeDuplicationCustomListHelpTest.php``.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest

from .render_oracle import evaluate_render

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

_PAGE = "/pfblockerng/pfblockerng_ip.php"
_HELP = (
    "Remove duplicate addresses across Deny lists so the same host is listed only once. "
    "Applies to IPv4 and IPv6 Deny lists. Custom List entries are not de-duplicated."
)


def test_dedup_help_says_custom_list_entries_are_kept(webui: WebUI) -> None:
    resp = webui.get(_PAGE)
    result = evaluate_render(_PAGE, resp.status_code, resp.text, ("De-Duplication",))
    assert result.ok, f"Tier-A render oracle failed for {_PAGE}: {result.detail}"
    text = " ".join(re.sub(r"<[^>]+>", "", resp.text).split())
    assert _HELP in text, f"the De-Duplication help does not read {_HELP!r}"
