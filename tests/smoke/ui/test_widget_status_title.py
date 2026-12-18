"""The dashboard widget prints its DNSBL status line encoded.

The line names the VIP and the DNSBL web server ports, which are settings. A port value that holds
markup is shown as text in the title and runs nothing.
"""

from __future__ import annotations

import base64
import re
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

WIDGET_PAGE = "/widgets/widgets/pfblockerng.widget.php"
CFG_DNSBL = "installedpackages/pfblockerngdnsblsettings/config/0"
PORT_PATH = f"{CFG_DNSBL}/pfb_dnsport"
ENABLE_PATH = "installedpackages/pfblockerng/config/0/enable_cb"
MARKUP = '"><img src=x title=t>'


def test_widget_poll_answer_is_plain_text(webui: WebUI) -> None:
    """The poll answer is lines of plain text; opened as a page it is not read as HTML."""
    response = webui.get(f"{WIDGET_PAGE}?getNewWidget=1")
    assert response.status_code == 200, f"widget poll returned {response.status_code}"
    assert not looks_like_login_page(response.text), "widget poll returned the login form"
    assert response.headers.get("Content-Type", "").startswith("text/plain"), response.headers.get("Content-Type")
    assert response.headers.get("X-Content-Type-Options", "").lower() == "nosniff"
    assert "DNSBLSTATUS||" in response.text, "the poll answer carries the status lines"


def test_widget_dnsbl_status_title_is_encoded(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A setting that holds markup reaches the widget's title as text, never as markup."""
    paths = [PORT_PATH, ENABLE_PATH] + [
        f"{CFG_DNSBL}/{name}" for name in ("pfb_dnsbl", "global_log", "pfb_regex", "pfb_regex_list")
    ]
    saved = {path: helpers.config_get_state(smoke_vm, path) for path in paths}
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()
    try:
        # DNSBL is on, and a built-in block demands the VIP, so the status line names the ports.
        helpers.ensure_dnsbl_vip(smoke_vm)
        helpers.set_package_enabled(smoke_vm, True)
        helpers.set_dnsbl_enabled(smoke_vm, True)
        helpers.config_set(smoke_vm, f"{CFG_DNSBL}/global_log", "enabled")
        helpers.config_set(smoke_vm, f"{CFG_DNSBL}/pfb_regex", "on")
        helpers.config_set(smoke_vm, f"{CFG_DNSBL}/pfb_regex_list", base64.b64encode(b"pfb3539inert\n").decode("ascii"))
        # One real reload wires Unbound, which the status line needs before it reads "Active".
        helpers.reload(smoke_vm, "updatednsbl")
        # The widget reads the port from the configuration on each request, so the markup value goes in last.
        helpers.config_set(smoke_vm, PORT_PATH, MARKUP)
        response = webui.get(WIDGET_PAGE)
        assert response.status_code == 200, f"widget GET returned {response.status_code}"
        assert not looks_like_login_page(response.text), "widget GET returned the login form"
        cell = re.search(r'<td[^>]*title="([^"]*)"[^>]*><i class="DNSBLSTATUS', response.text)
        assert cell is not None, "the DNSBL status cell is missing from the widget"
        title = cell.group(1)
        assert "DNSBL is Active on vip:" in title, f"the status line does not name the VIP and ports: {title!r}"
        assert "&lt;img src=x" in title, f"the setting is not shown as text in the title: {title!r}"
        assert "<" not in title, f"the DNSBL title holds markup: {title!r}"
        assert "<img src=x" not in response.text, "the setting reached the widget as markup"
        guard.assert_no_growth()
    finally:
        for path, state in saved.items():
            helpers.config_restore_state(smoke_vm, path, state)
