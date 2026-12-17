"""Tier-A ``ui_render`` coverage for #4777: the HAProxy backend snippet shows the saved SPOA listen address.

A save that refuses ``spoa_listen`` renders the form again from the submission: the field keeps the refused value, the
snippet shows the saved one. A saved value that is not valid shows as the default, which Core listens on instead. Both
tests write the config, so they are marked ``ui_e2e`` too and ride the isolation net.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

PAGE = "/pfblockerng/pfblockerng_ip.php"
LISTEN = "installedpackages/pfblockerngipsettings/config/0/spoa_listen"
DEFAULT = "127.0.0.1:10090"
SAVED = "127.0.0.1:10091"
REFUSED = "192.0.2.1:9000"


@pytest.mark.ui_render
@pytest.mark.ui_e2e
def test_a_refused_listen_address_keeps_the_saved_address_in_the_backend_snippet(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    original = helpers.config_get_state(smoke_vm, LISTEN)
    try:
        # a saved address other than the default, so a snippet that always shows the default fails too
        helpers.config_set(smoke_vm, LISTEN, SAVED)
        response = webui.post(PAGE, {"spoa_listen": REFUSED}, timeout=120.0)
        assert response.status_code == 200, f"IP save answered HTTP {response.status_code}"
        assert not looks_like_login_page(response.text), "IP save returned the login form"
        assert "HAProxy SPOA Listen Address must be" in response.text, "the listen address was not refused"
        assert f'value="{REFUSED}"' in response.text, "the field does not keep the refused address"
        assert f"server pfb-core {REFUSED} check" not in response.text, "the snippet shows the refused address"
        assert f"server pfb-core {SAVED} check" in response.text, "the snippet does not show the saved address"
        assert helpers.config_get(smoke_vm, LISTEN) == SAVED, "the refused address was stored"
    finally:
        helpers.config_restore_state(smoke_vm, LISTEN, original)


@pytest.mark.ui_render
@pytest.mark.ui_e2e
def test_an_invalid_saved_address_shows_the_default_in_the_backend_snippet(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    original = helpers.config_get_state(smoke_vm, LISTEN)
    try:
        helpers.config_set(smoke_vm, LISTEN, REFUSED)
        response = webui.get(PAGE)
        assert response.status_code == 200, f"IP page answered HTTP {response.status_code}"
        assert not looks_like_login_page(response.text), "IP page returned the login form"
        assert f"server pfb-core {REFUSED} check" not in response.text, "the snippet shows the invalid address"
        assert f"server pfb-core {DEFAULT} check" in response.text, "the snippet does not show the default address"
    finally:
        helpers.config_restore_state(smoke_vm, LISTEN, original)
