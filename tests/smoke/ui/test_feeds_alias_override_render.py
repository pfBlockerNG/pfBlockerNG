"""The Feeds page prints a feed group's alias override encoded.

A stored ``feed_<alias>`` value can come from an XMLRPC sync peer, so a value that holds
markup is shown as text and never reaches the page as markup.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

FEEDS_PAGE = "/pfblockerng/pfblockerng_feeds.php?type=ipv4"
OVERRIDE_PATH = "installedpackages/pfblockerngglobal/feed_pri1"
MARKUP = '"><img src=x title=t>'


def test_feeds_alias_override_is_encoded(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A synced override that holds markup is encoded in the text, link and title it appears in."""
    saved = helpers.config_get_state(smoke_vm, OVERRIDE_PATH)
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()
    try:
        helpers.config_set(smoke_vm, OVERRIDE_PATH, MARKUP)
        response = webui.get(FEEDS_PAGE)
        assert response.status_code == 200, f"Feeds GET returned {response.status_code}"
        assert not looks_like_login_page(response.text), "Feeds GET returned the login form"
        assert "&lt;img src=x title=t&gt;" in response.text, "the override is not shown (the check would be vacuous)"
        assert "<img src=x" not in response.text, "the override reached the page as markup"
        guard.assert_no_growth()
    finally:
        helpers.config_restore_state(smoke_vm, OVERRIDE_PATH, saved)
