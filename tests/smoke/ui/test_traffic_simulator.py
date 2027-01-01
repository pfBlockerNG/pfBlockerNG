"""Tier-B proof of the Traffic Simulator on the Diagnostics page (issue #4301).

The form is posted on a firewall with a DNSBL feed, an IP list that blocks one address, and a Group Policy "Kids" for
the LAN client (civm) with a DNSBL group of its own that denies one more domain. The page must say, from the live Core
and the live firewall rules:

* that Kids' client does not get the denied domain, and by which policy, while the client beside it
  reaches it; civm's own DNS query is answered as the page says;
* that the feed blocks its domain for both, and that the IP list's firewall rule stops the blocked address;
* that a name has no IPv6 address, and that a connection of the firewall itself comes in on no interface;
* without a client, the answer of Baseline alone, and no answer about the firewall;
* what is wrong with a value that it cannot use.

A row of Reports links to the form with the values of the row: a DNSBL row, and an IP row of a connection that came in,
which is then simulated in that direction. The link fills in the form and asks nothing.

In a browser, "Copy Report" puts the report on the clipboard, each row of the page has a label, and the result can be
read in the light and the dark theme (issue #6705). The words themselves are PfbSimulatorTest's.

A result that can be turned around has a link that opens a box with the changes that do it (issue #6739). The
changes of DNS lists are made here as the box says, and the page then says the opposite.
"""

from __future__ import annotations

import html
import re
import subprocess
import uuid
from collections.abc import Iterator
from typing import TYPE_CHECKING, NamedTuple

import pytest

from .. import helpers
from ..conftest import CLIENT_LAN_IP, PFSENSE_LAN_IP, SmokeVM, _StubDnsServer
from .render_oracle import input_errors_block
from .test_browser_feeds import JS_TIMEOUT_MS, _open, _shot
from .webui import row_containing

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Page

    from .webui import WebUI

PAGE = "/pfblockerng/pfblockerng_diagnostics.php"
REPORTS = "/pfblockerng/pfblockerng_alerts.php"
OTHER_CLIENT = "192.168.1.20"
FREE_IP, BLOCKED_IP = "198.51.100.77", "198.51.100.88"
IP_ALIAS = "pfB_smoke4301_v4"


DARK_THEME = """() => new Promise(done => {
    const link = [...document.querySelectorAll('link[rel=stylesheet]')].find(l => /\\/css\\/pfSense/.test(l.href));
    link.addEventListener('load', () => setTimeout(done, 800));
    link.href = '/css/pfSense-dark.css';
})"""
# The contrast ratio of WCAG between the text of an element and what is painted behind it
CONTRAST = """element => {
    const parse = color => {
        const [r, g, b, a = 1] = color.match(/[\\d.]+/g).map(Number);
        return [r, g, b, a];
    };
    const over = (top, below) => [0, 1, 2].map(i => top[i] * top[3] + below[i] * (1 - top[3])).concat(1);
    const layers = [];
    for (let e = element; e; e = e.parentElement) {
        layers.push(parse(getComputedStyle(e).backgroundColor));
    }
    const back = layers.reduceRight((below, top) => over(top, below), [255, 255, 255, 1]);
    const light = color => {
        const linear = c => c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
        const [r, g, b] = color.slice(0, 3).map(c => linear(c / 255));
        return 0.2126 * r + 0.7152 * g + 0.0722 * b + 0.05;
    };
    const [a, b] = [light(over(parse(getComputedStyle(element).color), back)), light(back)];
    return Math.max(a, b) / Math.min(a, b);
}"""


class Names(NamedTuple):
    denied: str  # by Kids alone; it resolves to FREE_IP
    listed: str  # by the DNSBL feed
    free: str  # by nobody; it resolves to FREE_IP


@pytest.fixture
def names(deployed_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[Names]:
    """The lists and the policy, applied. The suite puts the settings back (``_ui_pfb_isolation``)."""
    vm = deployed_vm
    names = Names(*(helpers.unique_domain(f"sim4301{use}") for use in ("denied", "listed", "free")))
    # Not a host override: pfB-DNS answers the firewall's own names before any policy
    for name in names:
        stub_dns.set_records(name, a=(FREE_IP,))
    helpers.unblock_egress()
    own = f"smoke4301{uuid.uuid4().hex[:8]}"  # Core keeps what it has of a feed until a day has passed
    other = [helpers.unique_domain("sim4301other")]
    kids = helpers.policy_group_php(
        "Kids_Ads", [("Permit", other), ("Deny", [names.denied])], names=("Kids_Allowed", "Kids_Blocked")
    )
    everyone = helpers.policy_group_php(
        "Ads_Basic", [("Permit", other), ("Deny", other)], names=("Allowed", "Blocked"), baseline=True
    )
    try:
        helpers.use_system_dns_upstream(vm)
        helpers.inject(
            vm,
            helpers.DnsblCase(
                aliasname="smoke4301",
                feed_url=helpers.write_local_feed(vm, f"{own}.txt", f"{names.listed}\n"),
                header=own,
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
            f"{kids}{everyone}"
            "$group = array_column(pfb_core_policy_clients_settings()['userGroups'], 'id', 'name')['Kids'] ?? '';\n"
            "$post = ['name' => 'Kids', 'enabled' => 'on', 'userGroups' => [$group], 'top1mCount' => '1000',\n"
            "    'blockResponse' => 'null', 'logBlocks' => 'on', 'dnsblGroups' => ['Kids_Ads']]\n"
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
    assert no_address in report and "- Blocked by Kids.\n" in report and "   - Policy: Kids; Group: " in report
    answer = helpers.dns_probe_client(client_vm, names.denied)
    assert helpers.is_null_ip(answer), f"civm got {answer!r}, and the page says that Kids is blocked"

    report = _report(_simulate(webui, f"https://{names.denied}/x", OTHER_CLIENT))
    assert reached in report and f"Firewall: {FREE_IP} [Passed]" in report

    # A feed's domain is blocked for both; an IP list's address by its firewall rule
    for client in (CLIENT_LAN_IP, OTHER_CLIENT):
        report = _report(_simulate(webui, names.listed, client))
        assert no_address in report and "- Blocked by " in report
    report = _report(_simulate(webui, BLOCKED_IP, OTHER_CLIENT, port="8443"))
    assert "The client does not reach the target: the firewall stops the connection." in report
    assert "Connection: TCP 8443, in on LAN" in report
    assert "Firewall [Blocked]\n" in report and f"; Result: Rejected; Rule: {IP_ALIAS} auto rule" in report
    assert reached in _report(_simulate(webui, FREE_IP, OTHER_CLIENT))

    # An IPv4-only name has no IPv6 address, which is no block
    report = _report(_simulate(webui, names.denied, OTHER_CLIENT, qtype="AAAA"))
    assert "DNS gives the client no IPv6 address for the target." in report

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
    assert "Client: none" in report and "by Kids" not in report
    assert "Whether the client reaches the target is unknown." in report

    # A value that cannot be used is refused, and stays in the form
    page = _simulate(webui, "", "kid's tablet", port="70000")
    errors = html.unescape(input_errors_block(page) or "")
    assert all(f"{field}: enter" in errors for field in ("Target", "Client", "Port")), errors
    assert 'id="pfb-sim-result"' not in page and "tablet" in page

    # pfSense takes any text after the % of a link-local address, and puts it into a shell command
    page = _simulate(webui, FREE_IP, "fe80::1%;id>x")
    assert "Client: enter" in html.unescape(input_errors_block(page) or "")


class Rows(NamedTuple):
    wan: str  # the device
    wan_ip: str
    asked: str  # the domain of the DNSBL row


@pytest.fixture
def rows(smoke_vm: SmokeVM) -> Iterator[Rows]:
    """Two rows as Core logs them: a name that DNSBL blocked, and a connection from BLOCKED_IP to the WAN."""
    vm = smoke_vm
    wan, wan_ip = (
        helpers._php_read_scalar(vm, "", f"{read}('wan')").strip()
        for read in ("get_real_interface", "get_interface_ip")
    )
    rows = Rows(wan, wan_ip, helpers.unique_domain("sim4301row"))
    dnsbl = (
        f"DNSBL-python,2026-12-26 10:00:00,{rows.asked},{CLIENT_LAN_IP},Python,DNSBL,smoke4301,{rows.asked},"
        "smoke4301dns,+,AAAA"
    )
    ip = (
        f"2026-12-26 10:00:01,1770004301,{rows.wan},WAN,block,4,6,TCP-S,{BLOCKED_IP},{rows.wan_ip},51234,22,in,Unk,"
        f"{IP_ALIAS},{BLOCKED_IP},smoke4301ip_v4,Unknown,Unknown,Unknown,,,+"
    )
    logs = {"dnsbl.log": [dnsbl], "ip_block.log": [ip], "unified.log": [dnsbl, f"Block,{ip}"]}
    sizes: dict[str, str] = {}
    try:
        for name, lines in logs.items():
            path = helpers.pfb_log_path(name)
            helpers.ensure_core_log(vm, path)
            size = vm.ssh("stat", "-f", "%z", path)
            assert size.returncode == 0, size.stderr
            sizes[path] = size.stdout.strip()
            added = subprocess.run(
                vm.ssh_argv("tee", "-a", path),
                input="\n".join(lines) + "\n",
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            assert added.returncode == 0, added.stderr
        yield rows
    finally:
        restored = [vm.ssh("/usr/bin/truncate", "-s", before, path) for path, before in sizes.items()]
        assert all(done.returncode == 0 for done in restored), restored


def _value(page: str, field: str) -> str:
    """What the form has in ``sim_<field>``."""
    control = re.search(
        rf'<input[^>]*name="sim_{field}"[^>]*>|<select[^>]*name="sim_{field}".*?</select>', page, re.DOTALL
    )
    assert control, field
    value = re.search(
        r'value="([^"]*)"[^>]*\bselected\b' if control[0].startswith("<select") else r'value="([^"]*)"', control[0]
    )
    return html.unescape(value[1]) if value else ""


@pytest.mark.ui_e2e
def test_a_row_of_reports_opens_the_simulator_with_its_values(webui: WebUI, names: Names, rows: Rows) -> None:
    fields = ("target", "client", "direction", "qtype", "proto", "port", "interface", "time")
    want = {
        f"sim_target={rows.asked}&": (rows.asked, CLIENT_LAN_IP, "out", "AAAA", "tcp", "", "", "2026-12-26T10:00"),
        f"sim_target={rows.wan_ip}&": (rows.wan_ip, BLOCKED_IP, "in", "A", "tcp", "22", "wan", "2026-12-26T10:00"),
    }
    for view in ("alert", "unified"):
        reports = webui.get(f"{REPORTS}?view={view}").text
        for needle, values in want.items():
            link = re.search(
                rf'href="({PAGE}\?{re.escape(html.escape(needle))}[^"]*)"', row_containing(reports, html.escape(needle))
            )
            assert link, (view, needle)
            page = webui.get(html.unescape(link[1])).text
            assert tuple(_value(page, field) for field in fields) == values, (view, link[1])
            assert 'id="pfb-sim-linked"' in page and 'id="pfb-sim-result"' not in page

    # The connection that came in: the list judges where it comes from
    came = {"direction": "in", "port": "22", "interface": "wan"}
    report = _report(_simulate(webui, rows.wan_ip, BLOCKED_IP, **came))
    assert "Direction: Incoming" in report and "Connection: TCP 22, in on WAN" in report
    assert (
        "Blocked by a pfBlockerNG IP list." in report
        and f"List: {IP_ALIAS}; Action: Deny Both; Entry: {BLOCKED_IP}; " in report
    )
    assert "Firewall [Blocked]" in report
    assert "Not in any IP list." in _report(_simulate(webui, rows.wan_ip, FREE_IP, **came))
    refused = html.unescape(input_errors_block(_simulate(webui, names.denied, FREE_IP, **came)) or "")
    assert "Target must be an IPv4 or IPv6 address when the connection comes in." in refused, refused

    # A link that nobody of Reports made
    page = webui.get(f"{PAGE}?sim_target=%22%3E%3Cscript%3E4301&sim_client[]=x&sim_interface=nope").text
    assert "<script>4301" not in page and _value(page, "target") == '"><script>4301'
    assert 'id="pfb-sim-linked"' not in webui.get(PAGE).text


@pytest.mark.ui_browser
def test_the_icon_of_a_row_opens_the_simulator(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, names: Names, rows: Rows
) -> None:
    page = browser_page
    for view in ("alert", "unified"):
        _open(page, webui, f"{REPORTS}?view={view}")
        _shot(page, screenshot_dir, f"traffic_simulator_{view}_rows")
    with page.expect_popup() as opened:
        page.locator(f'a[href*="sim_target={rows.wan_ip}&"]').first.click()
    form = opened.value
    form.locator("#pfb-sim-linked").wait_for(timeout=JS_TIMEOUT_MS)
    form.get_by_role("button", name="Simulate").click()
    report = form.get_by_label("Report", exact=True)
    report.wait_for(timeout=JS_TIMEOUT_MS * 6)
    _shot(form, screenshot_dir, "traffic_simulator_incoming")
    assert f"Client: {BLOCKED_IP}\nDirection: Incoming" in report.input_value()
    form.close()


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
    page.get_by_role("button", name="Copy Report").click()
    assert page.get_by_role("status").inner_text() == "Copied."
    page.evaluate("document.body.appendChild(Object.assign(document.createElement('textarea'), {id: 'paste'})).focus()")
    page.keyboard.press("Control+V")
    assert page.locator("#paste").input_value() == report.input_value() != ""


@pytest.mark.ui_browser
def test_form_controls_toggle_irrelevant_fields_and_clear_resets_result(
    browser_page: Page, webui: WebUI, names: Names
) -> None:
    page = browser_page
    _open(page, webui, PAGE)

    port = page.locator("#sim_port")
    qtype = page.locator("#sim_qtype")
    assert not port.is_disabled()
    assert not qtype.is_disabled()

    page.locator("#sim_proto").select_option("icmp")
    assert port.is_disabled()
    page.locator("#sim_proto").select_option("tcp")
    assert not port.is_disabled()

    page.locator("#sim_direction").select_option("in")
    assert qtype.is_disabled()
    page.locator("#sim_direction").select_option("out")
    assert not qtype.is_disabled()

    page.get_by_label("Target", exact=True).fill(f"https://{names.denied}/")
    page.get_by_label("Client", exact=True).fill(CLIENT_LAN_IP)
    page.get_by_role("button", name="Simulate").click()
    page.locator("#pfb-sim-result").wait_for(timeout=JS_TIMEOUT_MS * 6)
    page.get_by_role("link", name="Clear").click()
    page.locator("#sim_target").wait_for(timeout=JS_TIMEOUT_MS)
    assert page.locator("#pfb-sim-result").count() == 0
    assert page.locator("#sim_target").input_value() == ""


@pytest.mark.ui_browser
def test_each_row_has_a_label_and_the_result_can_be_read_in_both_themes(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, names: Names
) -> None:
    page = browser_page
    labels = "rows => rows.map(row => row.querySelector('label').innerText.trim())"
    _open(page, webui, f"{PAGE}?sim_target={names.denied}")
    assert page.locator("#pfb-sim-linked").is_visible()
    found = page.locator(".form-group").evaluate_all(labels)
    assert len(found) == 10 and all(found), found

    page.get_by_label("Client", exact=True).fill(CLIENT_LAN_IP)
    page.get_by_role("button", name="Simulate").click()
    page.locator("#pfb-sim-result").wait_for(timeout=JS_TIMEOUT_MS * 6)
    # The result says what happens and why; how to change it is in the box that the link opens
    assert page.locator("#pfb-sim-result h3").all_inner_texts() == ["Steps"]
    # A connection to the Internet leaves from an address of the firewall
    fields = page.locator(".pfb-sim-meta dt").all_text_contents()
    assert fields == ["Target", "Client", "Time (Group Policy Schedules)", "Query Type", "Connection", "Translated"]
    size = "element => parseFloat(getComputedStyle(element).fontSize)"
    panel, heading, phase = (
        page.locator(f"#pfb-sim-result {part}").first.evaluate(size) for part in (".panel-title", "h3", "h4")
    )
    assert panel > heading > phase, (panel, heading, phase)
    for theme in ("light", "dark"):
        if theme == "dark":
            page.evaluate(DARK_THEME)
        _shot(page, screenshot_dir, f"traffic_simulator_result_{theme}")
        for part, least in (("#sim_clear i", 3), ("#pfb-sim-report", 4.5), (".pfb-sim-meta dd", 4.5)):
            contrast = page.locator(part).first.evaluate(CONTRAST)
            assert contrast >= least, (theme, part, contrast)

    # A heading stands right above its cells
    lefts = page.locator("#pfb-sim-steps [open] .pfb-sim-table").first.evaluate(
        """table => ['th', 'td'].map(tag => {
            const range = document.createRange();
            range.selectNodeContents(table.querySelector(tag));
            return range.getBoundingClientRect().left;
        })"""
    )
    assert abs(lefts[0] - lefts[1]) < 1, lefts

    # On a phone each cell has its label, and nothing is cut off
    page.set_viewport_size({"width": 390, "height": 844})
    cell = page.locator("#pfb-sim-steps [open] .pfb-sim-table td", has_text="Kids").first
    assert "Policy" in cell.evaluate("cell => getComputedStyle(cell, '::before').content")
    assert not page.locator("#pfb-sim-steps [open] .pfb-sim-table thead").first.is_visible()
    assert page.evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth")
    # No line stands between "Details" and the first fact, and the one between two rows is as wide as the step
    table = page.locator("#pfb-sim-steps [open] .pfb-sim-table").first
    line, wide = table.evaluate(
        """table => [parseFloat(getComputedStyle(table.querySelector('tbody tr')).borderTopWidth),
            table.getBoundingClientRect().width / table.parentElement.clientWidth]"""
    )
    assert line == 0 and wide > 0.95, (line, wide)


def _ask(page: Page, webui: WebUI, target: str, client: str) -> None:
    _open(page, webui, PAGE)
    page.get_by_label("Target", exact=True).fill(target)
    page.get_by_label("Client", exact=True).fill(client)
    page.get_by_role("button", name="Simulate").click()
    page.locator("#pfb-sim-result").wait_for(timeout=JS_TIMEOUT_MS * 6)


def _changes(page: Page) -> list[str]:
    """The lines of the box, which the link opens."""
    page.get_by_role("button", name="Not what you expected? Click here.").click()
    box = page.locator("#pfb-sim-change")
    assert box.is_visible()
    lines = [line.strip() for line in box.locator("li").all_inner_texts()]
    print(lines, flush=True)
    return lines


@pytest.mark.ui_browser
def test_the_box_says_how_to_turn_the_result_around(
    browser_page: Page, webui: WebUI, deployed_vm: SmokeVM, screenshot_dir: Path, names: Names
) -> None:
    page, vm = browser_page, deployed_vm
    kids, everyone = "Clients of the policy Kids: ", "Every client: "
    lists = {
        "blocked": (names.listed, "Kids_Allowed", "Allowed"),
        "allowed": (names.free, "Kids_Blocked", "Blocked"),
    }
    for state, (target, first, second) in lists.items():
        for size, width, height in (("desktop", 1280, 900), ("phone", 390, 844)):
            page.set_viewport_size({"width": width, "height": height})
            _ask(page, webui, target, CLIENT_LAN_IP)
            how, box = page.locator(".pfb-sim-how"), page.locator("#pfb-sim-change")
            page.locator("#pfb-sim-result").evaluate("panel => panel.scrollIntoView()")
            assert not box.is_visible()
            page.screenshot(path=str(screenshot_dir / f"simulator_{state}_closed_{size}.png"))
            assert _changes(page) == [
                f"{kids}add it to the Custom List {first}.",
                f"{everyone}add it to the Custom List {second}.",
            ]
            page.screenshot(path=str(screenshot_dir / f"simulator_{state}_open_{size}.png"))
            # The box is on the screen as a whole, and next to the link, not over it
            at, link = box.bounding_box(), how.bounding_box()
            assert at and link
            assert at["x"] >= 0 and at["y"] >= 0, at
            assert at["x"] + at["width"] <= width - 8 and at["y"] + at["height"] <= height, at
            assert at["y"] >= link["y"] + link["height"] or at["y"] + at["height"] <= link["y"], (at, link)
            page.keyboard.press("Escape")
            assert not box.is_visible()

        _changes(page)
        for theme in ("light", "dark"):
            if theme == "dark":
                page.evaluate(DARK_THEME)
            for part in (".pfb-sim-how", "#pfb-sim-change > strong", "#pfb-sim-change li", "#pfb-sim-change li a"):
                contrast = page.locator(part).first.evaluate(CONTRAST)
                assert contrast >= 4.5, (state, theme, part, contrast)

        # The link opens the list; the domain in it turns the result around
        page.locator("#pfb-sim-change").get_by_role("link", name=first, exact=True).click()
        page.wait_for_url("**/pfblockerng_feed_edit.php?*")
        assert first in page.locator("input").evaluate_all("inputs => inputs.map(input => input.value)")
    page.set_viewport_size({"width": 1280, "height": 900})

    _ask(page, webui, BLOCKED_IP, OTHER_CLIENT)
    assert _changes(page) == [
        f"{everyone}add {BLOCKED_IP} to a Custom List in a new group with the action Exempt.",
    ]

    # The rule of the firewall that lets the connection in: the link opens a new rule right above it
    _ask(page, webui, FREE_IP, OTHER_CLIENT)
    (ruled, listed) = _changes(page)
    assert ruled.startswith(f"This client: add a Block rule for {OTHER_CLIENT} above "), ruled
    assert listed == f"{everyone}add {FREE_IP} to a Custom List in the group smoke4301.", listed
    page.locator("#pfb-sim-change").get_by_role("link").first.click()
    page.wait_for_url("**/firewall_rules_edit.php?*")
    assert page.locator("#interface").input_value() == "lan"

    helpers.set_source_text(vm, "dnsbl", "Kids_Allowed", [names.listed])
    helpers.set_source_text(vm, "dnsbl", "Kids_Blocked", [names.denied, names.free])
    helpers.reload(vm, "update")
    for target, reached in ((names.listed, True), (names.free, False)):
        report = _report(_simulate(webui, target, CLIENT_LAN_IP))
        assert ("The connection reaches the target" if reached else "- Blocked by Kids.\n") in report, report
        report = _report(_simulate(webui, target, OTHER_CLIENT))
        assert ("- Blocked by " if reached else "The connection reaches the target") in report, report
