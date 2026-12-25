"""Tier-B proof of the Traffic Simulator on the Diagnostics page (issue #4301).

The form is posted on a firewall with a DNSBL feed, an IP list that blocks one address, and a Group Policy "Kids" for
the LAN client (civm) that denies one more domain. The page must say, from the live Core and the live firewall rules:

* that Kids' client does not get the denied domain, by which policy and where to change it, while the client beside it
  reaches it; civm's own DNS query is answered as the page says;
* that the feed blocks its domain for both, and that the IP list's firewall rule stops the blocked address;
* that a name has no IPv6 address, and that a connection of the firewall itself comes in on no interface;
* without a client, the answer of Baseline alone, and no answer about the firewall;
* what is wrong with a value that it cannot use.

In a browser, "Copy report" puts the report on the clipboard. The words themselves are PfbSimulatorTest's.
"""

from __future__ import annotations

import html
import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, NamedTuple

import pytest

from .. import helpers
from ..conftest import CLIENT_LAN_IP, PFSENSE_LAN_IP, SmokeVM, _StubDnsServer
from .render_oracle import input_errors_block
from .test_browser_feeds import JS_TIMEOUT_MS, _open, _shot

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Page

    from .webui import WebUI

PAGE = "/pfblockerng/pfblockerng_diagnostics.php"
OTHER_CLIENT = "192.168.1.20"
FREE_IP, BLOCKED_IP = "198.51.100.77", "198.51.100.88"
IP_ALIAS = "pfB_smoke4301_v4"


class Names(NamedTuple):
    denied: str  # by Kids alone; it resolves to FREE_IP
    listed: str  # by the DNSBL feed


@pytest.fixture
def names(deployed_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[Names]:
    """The lists and the policy, applied. The suite puts the settings back (``_ui_pfb_isolation``)."""
    vm = deployed_vm
    names = Names(helpers.unique_domain("sim4301denied"), helpers.unique_domain("sim4301listed"))
    # Not a host override: pfB-DNS answers the firewall's own names before any policy
    stub_dns.set_records(names.denied, a=(FREE_IP,))
    helpers.unblock_egress()
    try:
        helpers.use_system_dns_upstream(vm)
        helpers.inject(
            vm,
            helpers.DnsblCase(
                aliasname="smoke4301",
                feed_url=helpers.write_local_feed(vm, "smoke4301_dnsbl.txt", f"{names.listed}\n"),
                header="smoke4301dns",
            ),
        )
        feed = helpers.write_local_feed(vm, "smoke4301_ip.txt", f"{BLOCKED_IP}\n")
        helpers.inject_ip_lists(vm, [helpers.IpCase(aliasname="smoke4301", feed_url=feed, header="smoke4301ip")])
        stored = helpers.php_eval(
            vm,
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
            # As the page's administrator: PfbConfig::write() refuses a caller without a web session
            "if (!function_exists('isAllowedPage')) { function isAllowedPage($page) { return TRUE; } }\n"
            f"config_set_path('{helpers.CFG_IP_SETTINGS}/outbound_interface', 'lan');\n"
            "write_config('pfBlockerNG smoke: block for the LAN (#4301)');\n"
            f"$no = pfb_policy_user_group_save(['name' => 'Kids', 'networks' => '{CLIENT_LAN_IP}']);\n"
            "$group = array_column(pfb_core_policy_clients_settings()['userGroups'], 'id', 'name')['Kids'] ?? '';\n"
            "$post = ['name' => 'Kids', 'enabled' => 'on', 'userGroups' => [$group], 'top1mCount' => '1000',\n"
            f"    'logging' => 'disabled_log', 'deny' => '{names.denied}']\n"
            "    + array_fill_keys(array_keys(pfb_policy_features()), 'fallthrough');\n"
            "$no = array_merge($no, pfb_policy_save($post));\n"
            "echo $no ? 'REFUSED ' . implode('; ', $no) : 'STORED';",
        )
        assert "STORED" in stored.stdout, f"{stored.stdout!r} {stored.stderr!r}"
        helpers.reload(vm, "update")
        helpers.apply_filter_sync(vm)
        yield names
    finally:
        helpers.reset(vm)


def _simulate(webui: WebUI, target: str, client: str = "", **fields: str) -> str:
    """The page after the form was sent."""
    response = webui.post(
        PAGE,
        {"sim_target": target, "sim_client": client} | {f"sim_{name}": value for name, value in fields.items()},
        submit=("simulate", "Simulate"),
        timeout=120.0,
    )
    assert response.status_code == 200
    return response.text


def _report(page: str) -> str:
    """The report of a simulation, which has every word of the result."""
    assert not input_errors_block(page), input_errors_block(page)
    found = re.search(r'<textarea id="pfb-sim-report"[^>]*>(.*?)</textarea>', page, re.DOTALL)
    assert found, page[:3000]
    report = html.unescape(found[1])
    print(report, flush=True)
    return report


@pytest.mark.ui_e2e
def test_the_page_says_why_a_client_does_not_reach_a_target(
    webui: WebUI, names: Names, deployed_vm: SmokeVM, client_vm: SmokeVM
) -> None:
    reached = "The connection reaches the target, as far as this firewall decides it."
    no_address = "The client does not reach the target: DNS gives it no address."

    # One domain, two clients: only Kids' policy denies it
    page = _simulate(webui, f"https://{names.denied}/x", CLIENT_LAN_IP)
    report = _report(page)
    assert no_address in report and f"Kids blocks the domain: {names.denied}" in report
    assert f"Take {names.denied} out of the denied domains of Kids." in report
    solutions = page[page.index('id="pfb-sim-solutions"') :]
    link = re.search(r'href="(/pfblockerng/pfblockerng_group_policies\.php\?act=policy&amp;id=[^"]+)"', solutions)
    assert link, solutions[:1500]
    assert 'value="Kids"' in webui.get(html.unescape(link[1])).text, "the link does not open the policy"
    answer = helpers.dns_probe_client(client_vm, names.denied)
    assert helpers.is_null_ip(answer), f"civm got {answer!r}, and the page says that Kids is blocked"

    report = _report(_simulate(webui, f"https://{names.denied}/x", OTHER_CLIENT))
    assert reached in report and f"Firewall: {FREE_IP} [Passed]" in report

    # A feed's domain is blocked for both; an IP list's address by its firewall rule
    for client in (CLIENT_LAN_IP, OTHER_CLIENT):
        report = _report(_simulate(webui, names.listed, client))
        assert no_address in report and f"blocks the domain: {names.listed}" in report
    report = _report(_simulate(webui, BLOCKED_IP, OTHER_CLIENT, port="8443"))
    assert "The client does not reach the target: the firewall stops the connection." in report
    assert "Connection: TCP 8443, in on LAN" in report
    assert f'Firewall: {BLOCKED_IP} [Blocked]: Rejected by "{IP_ALIAS}".' in report
    assert reached in _report(_simulate(webui, FREE_IP, OTHER_CLIENT))

    # An IPv4-only name has no IPv6 address, which is no block
    report = _report(_simulate(webui, names.denied, OTHER_CLIENT, qtype="AAAA"))
    assert "DNS gives the client no IPv6 address of the target. Simulate again with Query Type A for IPv4." in report

    # The firewall's own address: the connection starts there, and comes in on no interface
    report = _report(_simulate(webui, FREE_IP, PFSENSE_LAN_IP))
    assert "Connection: TCP 443, from this firewall" in report and reached in report
    assert "In on" not in report

    # A client behind an IPsec policy, which is no route: the routing table names the WAN for it
    policy = "10.99.43.0/24 0.0.0.0/0 any -P in"
    try:
        added = deployed_vm.ssh(
            "/bin/sh", "-c", f"echo 'spdadd {policy} ipsec esp/tunnel/192.0.2.43-{PFSENSE_LAN_IP}/require;' | setkey -c"
        )
        assert added.returncode == 0, added.stderr
        assert "Connection: TCP 443, in on enc0" in _report(_simulate(webui, FREE_IP, "10.99.43.5"))
    finally:
        deployed_vm.ssh("/bin/sh", "-c", f"echo 'spddelete {policy};' | setkey -c")

    # Without a client: Baseline, which does not deny the domain, and no firewall
    report = _report(_simulate(webui, names.denied))
    assert "Client: none" in report and "Kids blocks" not in report
    assert "Whether the client reaches the target is not known." in report

    # A value that cannot be used is refused, and stays in the form
    page = _simulate(webui, "", "kid's tablet", port="70000")
    errors = html.unescape(input_errors_block(page) or "")
    assert all(f"{field}: enter" in errors for field in ("Target", "Client", "Port")), errors
    assert 'id="pfb-sim-result"' not in page and "tablet" in page

    # pfSense takes any text after the % of a link-local address, and puts it into a shell command
    page = _simulate(webui, FREE_IP, "fe80::1%;id>x")
    assert "Client: enter" in html.unescape(input_errors_block(page) or "")


@pytest.mark.ui_browser
def test_copy_report_puts_the_report_on_the_clipboard(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, names: Names
) -> None:
    page = browser_page
    _open(page, webui, PAGE)
    page.get_by_label("Target", exact=True).fill(f"https://{names.denied}/")
    page.get_by_label("Client", exact=True).fill(CLIENT_LAN_IP)
    page.get_by_role("button", name="Simulate").click()
    report = page.get_by_label("Report", exact=True)
    report.wait_for(timeout=JS_TIMEOUT_MS * 6)
    _shot(page, screenshot_dir, "traffic_simulator_blocked")
    page.get_by_role("button", name="Copy report").click()
    assert page.get_by_role("status").inner_text() == "Copied."
    page.evaluate("document.body.appendChild(Object.assign(document.createElement('textarea'), {id: 'paste'})).focus()")
    page.keyboard.press("Control+V")
    assert page.locator("#paste").input_value() == report.input_value() != ""
