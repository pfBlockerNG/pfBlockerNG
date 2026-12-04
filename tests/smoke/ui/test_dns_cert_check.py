"""An Encrypted save on DNS General checks each server's certificate and shows what it covers (issue #4410).

The save always goes through; Core bounds the check, so a server that cannot be reached is shown as not checked
rather than holding the save. The marks for covered and uncovered items are pinned hermetically by
PfbDnsUpstreamPanelsTest; this is the live path: save, redirect, Core's CheckUpstreamCertificates, the panel. The
oracle for the save is config.xml read back.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import NO_INPUT_ERRORS
from .test_dns_general_forms import DNS_GENERAL_PAGE, SAVE_TIMEOUT, _both_parts_seeded, _stored
from .test_dnsbl_follows_pfb_dns import _errors_text
from .test_render_smoke import _read_config_paths, _write_config_paths

if TYPE_CHECKING:
    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

KEYS = {
    name: helpers.dns_config_path(name)
    for name in ("pfb_dns_transport", "pfb_dns_mode", "pfb_dns_servers", "pfb_dns_custom_servers")
}
UNREACHABLE = "192.0.2.9"  # RFC 5737 TEST-NET-1: no route, so no handshake


def test_an_encrypted_save_goes_through_and_shows_an_unreachable_server_as_not_checked(
    webui: WebUI, smoke_vm: SmokeVM
) -> None:
    """Given both parts of DNS General stored, Normal
    When  the page is saved Standalone, Custom with an unreachable server, Encrypted
    Then  the save is stored, and the page it returns to shows the certificate check with that server not checked
    """
    with _both_parts_seeded(smoke_vm):
        prior = _read_config_paths(smoke_vm, list(KEYS.values()))
        try:
            saved = webui.post(
                DNS_GENERAL_PAGE,
                {
                    "pfb_dns_mode": "standalone",
                    "pfb_dns_servers": "custom",
                    "pfb_dns_custom_servers": UNREACHABLE,
                    "pfb_dns_transport": "encrypted",
                },
                timeout=SAVE_TIMEOUT,
            )

            assert _errors_text(saved.text) == NO_INPUT_ERRORS, f"the save was refused: {_errors_text(saved.text)}"
            stored = _stored(smoke_vm, list(KEYS.values()))
            assert stored[KEYS["pfb_dns_transport"]] == "encrypted", f"the save did not store Encrypted: {stored}"
            assert base64.b64decode(stored[KEYS["pfb_dns_custom_servers"]]).decode() == UNREACHABLE, stored
            panel = (
                saved.text[saved.text.index('id="pfb-dns-certcheck"') :]
                if 'id="pfb-dns-certcheck"' in saved.text
                else ""
            )
            assert panel, f"the page after an Encrypted save has no certificate check (url {saved.url})"
            assert f"encrypted://{UNREACHABLE}" in panel and "Not checked" in panel, (
                f"the unreachable server is not shown as not checked: {panel[:600]!r}"
            )
        finally:
            _write_config_paths(smoke_vm, prior)
