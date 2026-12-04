"""DNS General's Transport is Normal or Encrypted, and the page shows the upstream servers' state (issue #4410).

A single transport stored before #4410 keeps its behaviour: DoT, DoH or DoQ shows (and saves) as Encrypted. The
upstream panel reads Core's GetUpstreamState when the page renders; with pfB-DNS off nothing is forwarded, and the
panel says so. The oracle for a save is config.xml read back over SSH, never the HTTP body.
"""

from __future__ import annotations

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

TRANSPORT = helpers.dns_config_path("pfb_dns_transport")


def _transport_options(html: str) -> tuple[list[str], list[str]]:
    """The Transport select's option values, and the selected ones."""
    select = re.search(r'<select\b[^>]*\bname="pfb_dns_transport"[^>]*>(.*?)</select>', html, re.S)
    assert select, "DNS General has no Transport select"
    options = re.findall(r"<option\b[^>]*>", select.group(1))
    values = [m.group(1) for o in options if (m := re.search(r'\bvalue="([^"]*)"', o))]
    selected = [m.group(1) for o in options if "selected" in o and (m := re.search(r'\bvalue="([^"]*)"', o))]
    return values, selected


@pytest.mark.ui_render
def test_transport_is_normal_or_encrypted_a_stored_doq_shows_encrypted_and_the_upstream_panel_renders(
    webui: WebUI, smoke_vm: SmokeVM
) -> None:
    """Given DoQ stored before #4410 and pfB-DNS off
    When  DNS General renders
    Then  Transport offers Normal and Encrypted only, with Encrypted selected,
          and the upstream panel says nothing is forwarded
    """
    prior = _read_config_paths(smoke_vm, [TRANSPORT])
    try:
        _write_config_paths(smoke_vm, {TRANSPORT: "doq"})
        html = webui.get(DNS_GENERAL_PAGE).text
        values, selected = _transport_options(html)
        assert (values, selected) == (["normal", "encrypted"], ["encrypted"]), (
            f"Transport options {values}, selected {selected}; want normal and encrypted, encrypted selected"
        )
        assert 'id="pfb-dns-upstreams"' in html, "DNS General has no upstream servers panel"
        assert 'id="pfb-dns-upstreams-none"' in html, (
            "with pfB-DNS off the upstream panel does not say nothing is forwarded"
        )
    finally:
        _write_config_paths(smoke_vm, prior)


@pytest.mark.ui_e2e
def test_saving_encrypted_stores_it_and_the_page_shows_it_selected(webui: WebUI, smoke_vm: SmokeVM) -> None:
    """Given both parts of DNS General stored with Transport Normal
    When  the page is saved with Transport Encrypted
    Then  config.xml holds encrypted, and the page shows Encrypted selected
    """
    with _both_parts_seeded(smoke_vm):
        prior = _read_config_paths(smoke_vm, [TRANSPORT])
        try:
            _write_config_paths(smoke_vm, {TRANSPORT: "normal"})
            assert _stored(smoke_vm, [TRANSPORT])[TRANSPORT] == "normal", "before-state: Normal is stored"

            saved = webui.post(DNS_GENERAL_PAGE, {"pfb_dns_transport": "encrypted"}, timeout=SAVE_TIMEOUT)

            assert _errors_text(saved.text) == NO_INPUT_ERRORS, f"the save was refused: {_errors_text(saved.text)}"
            assert _stored(smoke_vm, [TRANSPORT])[TRANSPORT] == "encrypted", "the save did not store Encrypted"
            assert _transport_options(webui.get(DNS_GENERAL_PAGE).text)[1] == ["encrypted"], "Encrypted is not selected"
        finally:
            _write_config_paths(smoke_vm, prior)
