"""DNS General gives every DNS server row its own transport (issue #4410).

The transport is one of Normal, Encrypted (Auto), Encrypted (DoQ), Encrypted (DoH) and Encrypted (DoT): one for the
System servers, and one on each custom server row next to its Hostname, IP Address and description. DNS > Status
reads Core's GetUpstreamState when it renders; with pfB-DNS off nothing is forwarded, and its panel says so. A row is
checked as it is typed, through DNS General's own endpoint, and shows DNS > Status's check table for that row. The
oracle for a save is config.xml read back over SSH, never the HTTP body.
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
from .test_dns_server_check import _cells
from .test_dnsbl_follows_pfb_dns import _errors_text
from .test_render_smoke import _read_config_paths, _write_config_paths
from .webui import extract_csrf_token

if TYPE_CHECKING:
    from ..conftest import SmokeVM
    from .webui import WebUI

TRANSPORT = helpers.dns_config_path("pfb_dns_transport")
ROWS = helpers.dns_config_path("pfb_dns_custom_servers")
OPTIONS = ["normal", "auto", "doq", "doh", "dot"]
CUSTOM_OPTIONS = [*OPTIONS, "odoh"]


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
    Then  the System Transport and each row offer the five transports with the stored one selected, each row shows
          its Hostname, IP Address and description, and DNS > Status's upstream panel says nothing is forwarded
    """
    prior = _read_config_paths(smoke_vm, [TRANSPORT, ROWS])
    stored = [
        {"transport": "dot", "host": "dns.quad9.net", "address": "9.9.9.9", "descr": "Quad9"},
        {"transport": "doh", "host": "dns.example:8443", "address": "", "descr": ""},
    ]
    try:
        _write_config_paths(smoke_vm, {TRANSPORT: "doq", ROWS: _rows(stored)})
        html = webui.get(DNS_GENERAL_PAGE).text
        assert _select(html, "pfb_dns_transport") == (OPTIONS, ["doq"]), (
            f"System Transport {_select(html, 'pfb_dns_transport')}; want the five, Encrypted (DoQ) selected"
        )
        for i, row in enumerate(stored):
            shown = _select(html, f"pfb_dns_server_transport-{i}")
            assert shown == (CUSTOM_OPTIONS, [row["transport"]]), (
                f"row {i} transport {shown}; want {row['transport']} selected"
            )

            got = tuple(_input_value(html, f"pfb_dns_server_{field}-{i}") for field in ("host", "address", "descr"))
            assert got == (row["host"], row["address"], row["descr"]), f"row {i} shows {got}, want {row}"
        widths = [
            re.search(rf'col-sm-(\d+)[^"]*">\s*<(?:select|input)\b[^>]*\bid="pfb_dns_server_{field}-0"', html)
            for field in ("transport", "host", "address", "descr")
        ]
        assert [int(w.group(1)) if w else None for w in widths] == [2, 3, 2, 2], f"row widths {widths}; want 2, 3, 2, 2"
        assert "A save checks the certificate" not in html, "the help still says a save checks the certificates"
        status = webui.get("/pfblockerng/pfblockerng_dns_status.php").text
        assert 'id="pfb-dns-upstreams-none"' in status, "with pfB-DNS off the upstream panel shows servers"
    finally:
        _write_config_paths(smoke_vm, prior)


@pytest.mark.ui_e2e
def test_saving_custom_rows_stores_each_server_with_its_transport_and_description(
    webui: WebUI, smoke_vm: SmokeVM
) -> None:
    """Given both parts of DNS General stored, the System Transport Normal, no custom row
    When  the page is saved with Encrypted (Auto) for the System servers and two custom rows, the Normal one still
          posting a Hostname (the page hides it)
    Then  config.xml holds Encrypted (Auto) and the two rows, in order, each with its transport, Hostname, IP Address
          and description, the Normal row without its Hostname
    """
    with _both_parts_seeded(smoke_vm):
        prior = _read_config_paths(smoke_vm, [TRANSPORT, ROWS])
        try:
            _write_config_paths(smoke_vm, {TRANSPORT: "normal", ROWS: ""})
            saved = webui.post(
                DNS_GENERAL_PAGE,
                {
                    "pfb_dns_transport": "auto",
                    "pfb_dns_server_host-0": "left.example",
                    "pfb_dns_server_address-0": "192.0.2.53",
                    "pfb_dns_server_transport-0": "normal",
                    "pfb_dns_server_descr-0": "office",
                    "pfb_dns_server_host-1": "dns.example:8443",
                    "pfb_dns_server_address-1": "",
                    "pfb_dns_server_transport-1": "doh",
                    "pfb_dns_server_descr-1": "",
                },
                timeout=SAVE_TIMEOUT,
            )

            assert _errors_text(saved.text) == NO_INPUT_ERRORS, f"the save was refused: {_errors_text(saved.text)}"
            stored = _stored(smoke_vm, [TRANSPORT, ROWS])
            assert stored[TRANSPORT] == "auto", f"the save did not store Encrypted (Auto): {stored}"
            assert json.loads(base64.b64decode(stored[ROWS])) == [
                {"transport": "normal", "host": "", "address": "192.0.2.53", "descr": "office"},
                {"transport": "doh", "host": "dns.example:8443", "address": "", "descr": ""},
            ], f"the stored rows are not the two posted: {stored[ROWS]!r}"
        finally:
            _write_config_paths(smoke_vm, prior)


def _check_row(webui: WebUI, transport: str, host: str, address: str) -> dict[str, object]:
    """POST one custom server row to DNS General's live check, with the page's own CSRF token, and return its JSON."""
    token = extract_csrf_token(webui.get(DNS_GENERAL_PAGE).text)
    resp = webui.session.post(
        webui.url(DNS_GENERAL_PAGE + "?ajax=dnsrow"),
        data={"__csrf_magic": token, "transport": transport, "host": host, "address": address},
        verify=webui._verify,
        timeout=SAVE_TIMEOUT,
    )
    assert resp.status_code == 200 and resp.headers.get("Content-Type", "").startswith("application/json"), (
        f"the live check answered {resp.status_code} {resp.headers.get('Content-Type')}: {resp.text[:400]!r}"
    )
    body = resp.json()
    assert isinstance(body, dict), body
    return body


@pytest.mark.ui_e2e
def test_the_live_check_answers_a_malformed_row_with_the_saves_reasons_and_checks_a_well_formed_one_over_its_transport(
    webui: WebUI,
) -> None:
    """Given DNS General
    When  its live check is asked about a row the save would refuse, then about an encrypted row out of reach
    Then  the first answer is the save's reasons, at once; the second is Core's check of that row, its address
          failing over the forced DoT with why, in DNS > Status's table
    """
    bad = _check_row(webui, "dot", "9.9.9.9", "not an address")
    assert bad["errors"] == [
        'IP Address "not an address" is not one IPv4 or IPv6 address.',
        'Hostname "9.9.9.9" is not valid. Enter a full DNS name without a port, for example dns.example.net. '
        "An IP address is not accepted.",
    ], bad

    # RFC 5737 TEST-NET-1: no route, so no reply
    out_of_reach = _check_row(webui, "dot", "dns.example", "192.0.2.9")
    assert out_of_reach["errors"] == [], out_of_reach
    server, _, transport, works, reason = _cells(str(out_of_reach["html"]), "192.0.2.9")
    assert (server, transport, works) == ("dns.example", "DoT", "fails") and reason.startswith("dot: "), out_of_reach
