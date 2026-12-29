"""Tier-A ``ui_render`` coverage: the pages tell the admin the limits of a regular expression.

A regex rule is served within limits on its own program, judged on its own. The help of a Custom Source of regular
expressions states them, that of "Limit regex length to 200 characters" names the main ones, and neither says that a
pattern of any length is used. The oracle is the rendered page over the authenticated webConfigurator session.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render


@pytest.mark.parametrize(
    "path", ["/pfblockerng/pfblockerng_feed_edit.php?type=dnsbl&new=typed", "/pfblockerng/pfblockerng_dnsbl.php"]
)
def test_the_page_states_the_regex_limits(webui: WebUI, path: str) -> None:
    resp = webui.get(path)
    assert resp.status_code == 200, f"the page did not render: {resp.status_code}"
    assert "5,000 instructions" in resp.text and "1,024 bytes" in resp.text, f"{path} does not state the limits"
    assert "of any length" not in resp.text and "whatever its length" not in resp.text, (
        f"{path}: no limit on the length"
    )
