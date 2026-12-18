"""DNS > Status checks every encrypted server in use with a verified DNS query (issue #4410, owner 2026-12-04).

DNS General is configuration: a save with an encrypted server goes through and returns with a link to DNS > Status.
The Status tab shows the upstream state when it renders and loads the check by AJAX afterwards, so the page never
waits on it: one table row per address, the transport that answered or failed, and why not. A row that forces its
transport (here Encrypted (DoT)) is tried over it alone; an Encrypted (Auto) row is tried over each transport. The
table's markup is pinned hermetically by PfbDnsUpstreamPanelsTest; this is the live path: save, redirect, the Status
page, Core's CheckUpstreamServers. The oracle for the save is config.xml read back.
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
from .webui import extract_csrf_token

if TYPE_CHECKING:
    from ..conftest import SmokeVM
    from .webui import WebUI

DNS_STATUS_PAGE = "/pfblockerng/pfblockerng_dns_status.php"
KEYS = {
    name: helpers.dns_config_path(name)
    for name in ("pfb_dns_transport", "pfb_dns_mode", "pfb_dns_servers", "pfb_dns_custom_servers")
}
FORCED = "192.0.2.9"  # RFC 5737 TEST-NET-1: no route, so no reply
AUTO = "192.0.2.10"
RED = "fa-times-circle text-danger"
GREEN = "fa-check-circle text-success"
ROWS = {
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
}


def _cells(html: str, address: str) -> list[str]:
    """The check table's row for address, each cell's text; the Works cell as works or fails."""
    row = re.search(rf"<tr><td>[^<]*</td><td>{re.escape(address)}</td>.*?</tr>", html, re.S)
    assert row, f"the check has no row for {address}: {html[:800]!r}"
    cells = re.findall(r"<td>(.*?)</td>", row.group(0), re.S)
    return [
        "works" if GREEN in c else "fails" if RED in c else re.sub(r"<[^>]+>", "", c).replace("&amp;", "&")
        for c in cells
    ]


def _check(webui: WebUI) -> str:
    """POST DNS > Status's check, with the page's own CSRF token, and return its HTML."""
    token = extract_csrf_token(webui.get(DNS_STATUS_PAGE).text)
    resp = webui.session.post(
        webui.url(DNS_STATUS_PAGE + "?ajax=check"),
        data={"__csrf_magic": token},
        verify=webui._verify,
        timeout=SAVE_TIMEOUT,
    )
    assert resp.status_code == 200 and resp.headers.get("Content-Type", "").startswith("application/json"), (
        f"the check answered {resp.status_code} {resp.headers.get('Content-Type')}: {resp.text[:400]!r}"
    )
    body = resp.json()
    assert isinstance(body, dict) and isinstance(body.get("html"), str), body
    return body["html"]


@pytest.mark.ui_render
def test_a_save_with_an_encrypted_server_links_to_dns_status_which_checks_nothing_while_pfb_dns_is_off(
    webui: WebUI, smoke_vm: SmokeVM
) -> None:
    """Given both parts of DNS General stored, pfB-DNS off
    When  the page is saved Standalone, Custom with an Encrypted (DoT) and an Encrypted (Auto) row
    Then  the save is stored and the page it returns to links to DNS > Status, with no status of its own
    When  DNS > Status renders
    Then  it shows the upstream state, and in place of the check that pfB-DNS is off, linking DNS General; nothing
          is checked (the check with pfB-DNS on is test_dns_ddr_status's browser test)
    """
    with _both_parts_seeded(smoke_vm):
        prior = _read_config_paths(smoke_vm, list(KEYS.values()))
        try:
            saved = webui.post(DNS_GENERAL_PAGE, ROWS, timeout=SAVE_TIMEOUT)

            assert _errors_text(saved.text) == NO_INPUT_ERRORS, f"the save was refused: {_errors_text(saved.text)}"
            stored = _stored(smoke_vm, list(KEYS.values()))
            assert [r["address"] for r in json.loads(base64.b64decode(stored[KEYS["pfb_dns_custom_servers"]]))] == [
                FORCED,
                AUTO,
            ], stored
            assert f'href="{DNS_STATUS_PAGE}"' in saved.text and "to check the servers" in saved.text, (
                f"the page after the save does not link to DNS > Status (url {saved.url})"
            )
            for gone in (
                'id="pfb-dns-servercheck',
                'id="pfb-dns-upstreams"',
                'id="pfb-dns-status"',
                'id="pfb-dns-clear-cache"',
            ):
                assert gone not in saved.text, f"DNS General still shows {gone}"

            status = webui.get(DNS_STATUS_PAGE).text
            assert 'id="pfb-dns-upstreams"' in status, "DNS > Status has no upstream state"
            off = re.search(r'<p id="pfb-dns-servercheck-off">(.*?)</p>', status, re.S)
            assert off and f'href="{DNS_GENERAL_PAGE}"' in off.group(1), "DNS > Status does not say pfB-DNS is off"
            assert (
                'id="pfb-dns-servercheck-body"' not in status
                and "ajax=check" not in status.split("pfb-dns-servercheck-off")[1]
            ), "DNS > Status checks the servers while pfB-DNS is off"
        finally:
            _write_config_paths(smoke_vm, prior)


def _row_check(webui: WebUI, n: int) -> str:
    """POST DNS General's live check of ROWS' row n, with the page's own CSRF token, and return its HTML."""
    token = extract_csrf_token(webui.get(DNS_GENERAL_PAGE).text)
    row = {f: ROWS[f"pfb_dns_server_{f}-{n}"] for f in ("transport", "host", "address", "descr")}
    resp = webui.session.post(
        webui.url(DNS_GENERAL_PAGE + "?ajax=dnsrow"),
        data={"__csrf_magic": token, **row},
        verify=webui._verify,
        timeout=SAVE_TIMEOUT,
    )
    assert resp.status_code == 200, f"the row check answered {resp.status_code}: {resp.text[:400]!r}"
    body = resp.json()
    assert isinstance(body, dict) and body.get("errors") == [] and isinstance(body.get("html"), str), body
    return body["html"]


@pytest.mark.ui_e2e
def test_the_check_tries_a_forced_transport_alone_and_auto_over_each_with_why_each_address_fails(
    webui: WebUI, smoke_vm: SmokeVM
) -> None:
    """Given a stored Standalone, Custom setup with an Encrypted (DoT) and an Encrypted (Auto) row out of reach, and
          pfB-DNS on in the configuration but serving nothing (Core holds it off; the Resolver is not moved)
    When  DNS > Status's check is asked
    Then  it says there is nothing to check, as pfB-DNS asks no upstream server itself: Core checks the servers of
          the plan in effect
    When  DNS General checks each row
    Then  the DoT row's address fails over DoT, with Go's reason; the Auto row's address fails over Encrypted
          (Auto), with each transport's reason
    """
    with _both_parts_seeded(smoke_vm):
        enable = helpers.dns_config_path("pfb_dns")
        prior = _read_config_paths(smoke_vm, [*KEYS.values(), enable])
        try:
            saved = webui.post(DNS_GENERAL_PAGE, ROWS, timeout=SAVE_TIMEOUT)
            assert _errors_text(saved.text) == NO_INPUT_ERRORS, f"the save was refused: {_errors_text(saved.text)}"
            helpers.config_set(smoke_vm, enable, "on")  # DNS > Status asks Core only while pfB-DNS is on

            html = _check(webui)
            assert 'id="pfb-dns-servercheck-none"' in html, f"DNS > Status checked servers not in use: {html[:600]!r}"

            server, _, transport, works, reason = _cells(_row_check(webui, 0), FORCED)
            assert (server, transport, works) == (FORCED, "DoT", "fails") and reason.startswith("dot: "), (
                f"the forced DoT row: {[server, transport, works, reason]}"
            )
            server, _, transport, works, reason = _cells(_row_check(webui, 1), AUTO)
            assert (server, transport, works) == (AUTO, "Encrypted (Auto)", "fails"), [server, transport, works, reason]
            assert all(f"{t}: " in reason for t in ("doq", "dot")), (
                f"the Auto row's reason names each transport: {reason}"
            )
        finally:
            _write_config_paths(smoke_vm, prior)
