"""Tier-A render check: an input error is escaped once (issue #6385).

pfSense's ``print_input_errors()`` escapes each error itself. A page that escapes the error first shows ``&amp;`` and
``&gt;`` to the user as text. The link ``act=addgroup`` of the group editor names a group that the feeds catalog does
not have, so the page shows an error that holds the name as it was sent, without a save.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .render_oracle import input_errors_block
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render


def test_an_input_error_holds_an_ampersand_escaped_once(webui: WebUI) -> None:
    """The ``&`` of the name is ``&amp;`` in the page, which the browser shows as ``&``."""
    response = webui.get(
        "/pfblockerng/pfblockerng_category_edit.php", params={"type": "ipv4", "act": "addgroup", "atype": "Go&ne"}
    )

    assert response.status_code == 200, response.status_code
    assert not looks_like_login_page(response.text)
    errors = input_errors_block(response.text)
    assert errors is not None, "the page shows no input error"
    assert "Go&amp;ne" in errors, errors
    assert "&amp;amp;" not in errors, errors
