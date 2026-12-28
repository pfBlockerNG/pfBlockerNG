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


def _dnsbl_status_title(webui: WebUI) -> str:
    """The DNSBL icon's title, which is the status line the widget prints."""
    response = webui.get(WIDGET_PAGE)
    assert response.status_code == 200, f"widget GET returned {response.status_code}"
    assert not looks_like_login_page(response.text), "widget GET returned the login form"
    cell = re.search(r'<td[^>]*title="([^"]*)"[^>]*><i class="DNSBLSTATUS', response.text)
    assert cell is not None, "the DNSBL status cell is missing from the widget"
    return cell.group(1)


def _arm_demanded_dnsbl(smoke_vm: helpers.SmokeVM) -> dict[str, tuple[bool, str]]:
    """DNSBL live, with a block that answers with the VIP, and the settings this changes saved."""
    paths = [
        PORT_PATH,
        ENABLE_PATH,
        f"{CFG_DNSBL}/pfb_dnsvip4",
        f"{CFG_DNSBL}/pfb_dnsvip6",
        f"{CFG_DNSBL}/pfb_dnsvip_auto",
        *(f"{CFG_DNSBL}/{name}" for name in ("pfb_dnsbl", "global_log", "pfb_regex", "pfb_regex_list")),
    ]
    saved = {path: helpers.config_get_state(smoke_vm, path) for path in paths}
    helpers.ensure_dnsbl_vip(smoke_vm)
    helpers.set_package_enabled(smoke_vm, True)
    helpers.set_dnsbl_enabled(smoke_vm, True)
    helpers.config_set(smoke_vm, f"{CFG_DNSBL}/global_log", "enabled")
    helpers.config_set(smoke_vm, f"{CFG_DNSBL}/pfb_regex", "on")
    helpers.config_set(smoke_vm, f"{CFG_DNSBL}/pfb_regex_list", base64.b64encode(b"pfb3539inert\n").decode("ascii"))
    helpers.reload(smoke_vm, "updatednsbl")
    return saved


def _restore(smoke_vm: helpers.SmokeVM, saved: dict[str, tuple[bool, str]]) -> None:
    for path, state in saved.items():
        helpers.config_restore_state(smoke_vm, path, state)


def test_widget_dnsbl_status_names_an_ipv6_vip_alone(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """An IPv6 VIP with no IPv4 VIP is the address the status line names (issue #6254)."""
    saved = _arm_demanded_dnsbl(smoke_vm)
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()
    try:
        helpers.set_dnsbl_vip6(smoke_vm, True)
        helpers.config_set(smoke_vm, f"{CFG_DNSBL}/pfb_dnsvip4", "")
        title = _dnsbl_status_title(webui)
        assert f"on vip: {helpers.DNSBL_VIP6} ports:" in title, f"the status line does not name the IPv6 VIP: {title!r}"
        assert helpers.DEFAULT_DNSBL_VIP4 not in title, f"the empty IPv4 VIP is still named: {title!r}"
        assert "||" not in title and "\n" not in title, f"the status line can split the poll payload: {title!r}"
        guard.assert_no_growth()
    finally:
        helpers.set_dnsbl_vip6(smoke_vm, False)
        _restore(smoke_vm, saved)


def test_widget_dnsbl_status_names_both_vips(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """When both VIPs are set, the status line names both (issue #6254)."""
    saved = _arm_demanded_dnsbl(smoke_vm)
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()
    try:
        helpers.set_dnsbl_vip6(smoke_vm, True)
        title = _dnsbl_status_title(webui)
        both = f"on vip: {helpers.DEFAULT_DNSBL_VIP4} and {helpers.DNSBL_VIP6} ports:"
        assert both in title, f"the status line does not name both VIPs: {title!r}"
        guard.assert_no_growth()
    finally:
        helpers.set_dnsbl_vip6(smoke_vm, False)
        _restore(smoke_vm, saved)


def test_widget_dnsbl_status_omits_the_vip_when_none_is_set(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """With neither VIP set, the status line has no VIP part (issue #6254). Auto VIP keeps DNSBL on for that read."""
    saved = _arm_demanded_dnsbl(smoke_vm)
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()
    try:
        helpers.config_set(smoke_vm, f"{CFG_DNSBL}/pfb_dnsvip_auto", "on")
        helpers.config_set(smoke_vm, f"{CFG_DNSBL}/pfb_dnsvip4", "")
        helpers.config_set(smoke_vm, f"{CFG_DNSBL}/pfb_dnsvip6", "")
        title = _dnsbl_status_title(webui)
        assert title == "DNSBL is Active.", f"the status line still names a VIP: {title!r}"
        assert "vip:" not in title
        guard.assert_no_growth()
    finally:
        _restore(smoke_vm, saved)
