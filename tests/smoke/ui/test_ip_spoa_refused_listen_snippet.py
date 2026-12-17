"""Tier-A ``ui_render`` coverage for #4777: a refused SPOA listen address never reaches the HAProxy backend snippet.

A save that refuses ``spoa_listen`` renders the form again from the submission. The snippets still describe the address
Core listens on, the saved one, never the refused submission.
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
DEFAULT_LISTEN = "127.0.0.1:10090"
REFUSED = "192.0.2.1:9000"


@pytest.mark.ui_render
def test_a_refused_listen_address_keeps_the_saved_address_in_the_backend_snippet(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    original = helpers.config_get_state(smoke_vm, LISTEN)
    stored = helpers.config_get(smoke_vm, LISTEN)
    saved = stored or DEFAULT_LISTEN
    try:
        response = webui.post(PAGE, {"spoa_listen": REFUSED}, timeout=120.0)
        assert response.status_code == 200, f"IP save answered HTTP {response.status_code}"
        assert not looks_like_login_page(response.text), "IP save returned the login form"
        assert "HAProxy SPOA Listen Address must be" in response.text, "the listen address was not refused"
        assert f"server pfb-core {REFUSED} check" not in response.text, "the snippet shows the refused address"
        assert f"server pfb-core {saved} check" in response.text, "the snippet does not show the saved address"
        assert helpers.config_get(smoke_vm, LISTEN) == stored, "the refused address was stored"
    finally:
        helpers.config_restore_state(smoke_vm, LISTEN, original)
