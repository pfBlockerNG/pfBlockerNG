"""A save on DNS General checks each encrypted server's certificate over that server's own transport (issue #4410).

The save always goes through; Core bounds the check. A row that forces its transport (here Encrypted (DoT)) whose
handshake fails is shown as that transport failing, with why and no certificate mark (no certificate was read), so
the user sees whether the transport they forced works; an Encrypted (Auto) row that reaches nothing is "not
checked". The marks for covered and uncovered items are pinned hermetically by PfbDnsUpstreamPanelsTest and
PfbDnsTransportLabelsTest; this is the live path: save, redirect, Core's CheckUpstreamCertificates, the panel. The
oracle for the save is config.xml read back.
"""

from __future__ import annotations

import base64
import json
import re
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
FORCED = "192.0.2.9"  # RFC 5737 TEST-NET-1: no route, so no handshake
AUTO = "192.0.2.10"
RED = "fa-times-circle text-danger"
GREEN = "fa-check-circle text-success"


def _row(panel: str, server: str) -> str:
    """The certificate check's table row for server."""
    row = re.search(rf"<tr><td>{re.escape(server)}</td>.*?</tr>", panel, re.S)
    assert row, f"the certificate check has no row for {server}: {panel[:800]!r}"
    return row.group(0)


def test_a_save_shows_a_forced_transport_that_fails_as_failing_and_an_auto_server_out_of_reach_as_not_checked(
    webui: WebUI, smoke_vm: SmokeVM
) -> None:
    """Given both parts of DNS General stored
    When  the page is saved Standalone, Custom with two unreachable rows, Encrypted (DoT) and Encrypted (Auto)
    Then  the save is stored, and the page it returns to shows the DoT row failing with why and no mark, and the
          Auto row not checked
    """
    with _both_parts_seeded(smoke_vm):
        prior = _read_config_paths(smoke_vm, list(KEYS.values()))
        try:
            saved = webui.post(
                DNS_GENERAL_PAGE,
                {
                    "pfb_dns_mode": "standalone",
                    "pfb_dns_servers": "custom",
                    "pfb_dns_transport": "normal",
                    "pfb_dns_server_host-0": "",
                    "pfb_dns_server_address-0": FORCED,
                    "pfb_dns_server_transport-0": "dot",
                    "pfb_dns_server_descr-0": "",
                    "pfb_dns_server_host-1": "",
                    "pfb_dns_server_address-1": AUTO,
                    "pfb_dns_server_transport-1": "auto",
                    "pfb_dns_server_descr-1": "",
                },
                timeout=SAVE_TIMEOUT,
            )

            assert _errors_text(saved.text) == NO_INPUT_ERRORS, f"the save was refused: {_errors_text(saved.text)}"
            stored = _stored(smoke_vm, list(KEYS.values()))
            assert [r["address"] for r in json.loads(base64.b64decode(stored[KEYS["pfb_dns_custom_servers"]]))] == [
                FORCED,
                AUTO,
            ], stored
            marker = 'id="pfb-dns-certcheck"'
            panel = saved.text[saved.text.index(marker) :] if marker in saved.text else ""
            assert panel, f"the page after the save has no certificate check (url {saved.url})"
            forced = _row(panel, f"dot://{FORCED}:853")
            assert "The DoT handshake failed: dot: " in forced and "Not checked" not in forced, (
                f"the forced DoT row is not shown failing, with why: {forced!r}"
            )
            assert RED not in forced and GREEN not in forced, (
                f"the forced DoT row read no certificate, yet has marks: {forced!r}"
            )
            auto = _row(panel, f"auto://{AUTO}")
            assert "Not checked" in auto and RED not in auto, f"the Auto row is not shown not checked: {auto!r}"
        finally:
            _write_config_paths(smoke_vm, prior)
