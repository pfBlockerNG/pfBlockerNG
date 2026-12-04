"""DNS General gives every DNS server row its own transport, and shows the upstream servers' state (issue #4410).

The transport is one of Normal, Encrypted (Auto), Encrypted (DoQ), Encrypted (DoH) and Encrypted (DoT): one for the
System servers, and one on each custom server row next to its server and description. The upstream panel reads Core's
GetUpstreamState when the page renders; with pfB-DNS off nothing is forwarded, and the panel says so. The oracle for a
save is config.xml read back over SSH, never the HTTP body.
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

TRANSPORT = helpers.dns_config_path("pfb_dns_transport")
ROWS = helpers.dns_config_path("pfb_dns_custom_servers")
OPTIONS = ["normal", "auto", "doq", "doh", "dot"]


def _select(html: str, name: str) -> tuple[list[str], list[str]]:
    """A select's option values, and the selected ones."""
    select = re.search(rf'<select\b[^>]*\bname="{re.escape(name)}"[^>]*>(.*?)</select>', html, re.S)
    assert select, f"DNS General has no {name} select"
    options = re.findall(r"<option\b[^>]*>", select.group(1))
    values = [m.group(1) for o in options if (m := re.search(r'\bvalue="([^"]*)"', o))]
    selected = [m.group(1) for o in options if "selected" in o and (m := re.search(r'\bvalue="([^"]*)"', o))]
    return values, selected


def _input_value(html: str, name: str) -> str | None:
    """A text input's value, or None when the page has no such input."""
    tag = re.search(rf'<input\b[^>]*\bname="{re.escape(name)}"[^>]*>', html)
    if not tag:
        return None
    value = re.search(r'\bvalue="([^"]*)"', tag.group(0))
    return value.group(1) if value else ""


def _rows(rows: list[dict[str, str]]) -> str:
    return base64.b64encode(json.dumps(rows, separators=(",", ":")).encode()).decode()


@pytest.mark.ui_render
def test_the_system_transport_and_each_custom_row_offer_the_five_transports_and_show_what_is_stored(
    webui: WebUI, smoke_vm: SmokeVM
) -> None:
    """Given Encrypted (DoQ) stored for the System servers, two custom rows stored, and pfB-DNS off
    When  DNS General renders
    Then  the System transport and each row offer the five transports with the stored one selected, each row shows
          its server and description, and the upstream panel says nothing is forwarded
    """
    prior = _read_config_paths(smoke_vm, [TRANSPORT, ROWS])
    stored = [
        {"server": "9.9.9.9 dns.quad9.net", "transport": "dot", "descr": "Quad9"},
        {"server": "https://dns.example/dns-query", "transport": "doh", "descr": ""},
    ]
    try:
        _write_config_paths(smoke_vm, {TRANSPORT: "doq", ROWS: _rows(stored)})
        html = webui.get(DNS_GENERAL_PAGE).text
        assert _select(html, "pfb_dns_transport") == (OPTIONS, ["doq"]), (
            f"System transport {_select(html, 'pfb_dns_transport')}; want the five, Encrypted (DoQ) selected"
        )
        for i, row in enumerate(stored):
            shown = _select(html, f"pfb_dns_server_transport-{i}")
            assert shown == (OPTIONS, [row["transport"]]), (
                f"row {i} transport {shown}; want {row['transport']} selected"
            )

            got = (_input_value(html, f"pfb_dns_server-{i}"), _input_value(html, f"pfb_dns_server_descr-{i}"))
            assert got == (row["server"], row["descr"]), f"row {i} shows {got}, want {row}"
        assert 'id="pfb-dns-upstreams-none"' in html, "with pfB-DNS off the upstream panel shows servers"
    finally:
        _write_config_paths(smoke_vm, prior)


@pytest.mark.ui_e2e
def test_saving_custom_rows_stores_each_server_with_its_transport_and_description(
    webui: WebUI, smoke_vm: SmokeVM
) -> None:
    """Given both parts of DNS General stored, the System transport Normal, no custom row
    When  the page is saved with Encrypted (Auto) for the System servers and two custom rows
    Then  config.xml holds Encrypted (Auto) and the two rows, in order, each with its transport and description
    """
    with _both_parts_seeded(smoke_vm):
        prior = _read_config_paths(smoke_vm, [TRANSPORT, ROWS])
        try:
            _write_config_paths(smoke_vm, {TRANSPORT: "normal", ROWS: ""})
            saved = webui.post(
                DNS_GENERAL_PAGE,
                {
                    "pfb_dns_transport": "auto",
                    "pfb_dns_server-0": "192.0.2.53",
                    "pfb_dns_server_transport-0": "normal",
                    "pfb_dns_server_descr-0": "office",
                    "pfb_dns_server-1": "https://dns.example:8443/q",
                    "pfb_dns_server_transport-1": "doh",
                    "pfb_dns_server_descr-1": "",
                },
                timeout=SAVE_TIMEOUT,
            )

            assert _errors_text(saved.text) == NO_INPUT_ERRORS, f"the save was refused: {_errors_text(saved.text)}"
            stored = _stored(smoke_vm, [TRANSPORT, ROWS])
            assert stored[TRANSPORT] == "auto", f"the save did not store Encrypted (Auto): {stored}"
            assert json.loads(base64.b64decode(stored[ROWS])) == [
                {"server": "192.0.2.53", "transport": "normal", "descr": "office"},
                {"server": "https://dns.example:8443/q", "transport": "doh", "descr": ""},
            ], f"the stored rows are not the two posted: {stored[ROWS]!r}"
        finally:
            _write_config_paths(smoke_vm, prior)
