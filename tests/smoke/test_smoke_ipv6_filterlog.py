"""Live-VM smoke (issue #3395): a real pf-logged IPv6 block reaches ip_block.log in the Alerts shape.

civm opens a TCP connection to a public IPv6 victim listed in a logged, floating
Deny_Outbound v6 list. pf blocks the SYN as it enters LAN and logs it, and the filterlog
daemon (``pfb_daemon_filterlog``) turns that line into an ip_block.log row matching
``ui/test_alerts.py``'s ``_ipv6_alert_seed_fields`` layout: the synthetic row
``test_ipv6_alert_external_host_attribution`` proves the Alerts page renders. This is the
IPv6 twin of ``test_syslog_export``'s IPv4 real-filterlog path.

The victim is public and never answered. pfSense has an IPv6 default route through SLIRP,
so a temporary blackhole host route keeps a SYN that a regression let through off the
Internet.

The list holds a network, not the victim itself, so every place that names the list of a blocked
address has to compare IPv6 networks (issue #6753): the filterlog daemon, the Alerts page, and an
Update that looks for the reason of a failed download. That comparison ended with
``Class "Net_IPv6" not found`` on pfSense 26.10 (#6741).

DESELECTED from the default ``python -m pytest`` (smoke-only). Run via::

    python -m pytest tests/smoke/test_smoke_ipv6_filterlog.py -m smoke --override-ini="addopts="

Needs the booted ``smoke_vm`` + ``client_vm`` (civm) fixtures and the branch ``.pkg``
(``SMOKE_PKG``); without these the cases skip cleanly. The Alerts case logs in and needs ``SMOKE_ADMIN_PASSWORD``.
"""

from __future__ import annotations

import csv
import ipaddress
import os
import subprocess
import time
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer
from .test_syslog_export import _enable_ip_floating_logged_rule, _filterlog_pid
from .ui.credgate import admin_password_decision
from .ui.test_alerts import _ipv6_alert_seed_fields
from .ui.webui import WebUI

pytestmark = pytest.mark.smoke

# Public (never ULA or an address of the fec0::/64 WAN on-link net, which the filterlog
# daemon's pfb_collect_localip() counts as local) and never answered.
VICTIM = "2606:4700:7777::1111"
VICTIM_PORT = 80
NET = "2606:4700:7777::/48"  # the listed network VICTIM is in
LATER_NET = "2606:4700:8888::/48"  # what the feed after the failed one lists
FILTER_LOG = "/var/log/filter.log"
ERROR_LOG = f"{h.PFB_LOGDIR}/error.log"
# Salvage cap only: the poll returns as soon as the row lands. It stays under run-smoke.sh's
# 30 s per-test timeout so the salvage diagnostic prints instead of a bare pytest-timeout.
ROW_WAIT_SECS = 15.0


@pytest.fixture(scope="module")
def v6_deny_list(smoke_vm: SmokeVM) -> h.IpCase:
    """Deploy, then list VICTIM's network in a logged, floating Deny_Outbound v6 list on LAN; full reload."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    feed = h.write_local_feed(smoke_vm, "pfb_v6filterlog.txt", f"{NET}\n")
    # The feed's name is not part of the alias, so a row that shows only the alias does not pass for naming the feed.
    case = h.IpCase(
        aliasname="pfb_v6filterlog", feed_url=feed, action="Deny_Outbound", family="v6", header="pfb_v6listednet"
    )
    h.inject(smoke_vm, case)
    _enable_ip_floating_logged_rule(smoke_vm)
    h.reload(smoke_vm, "update")
    h.apply_filter_sync(smoke_vm)
    members = h.pfctl_table_members(smoke_vm, case.alias)
    if members != [NET]:
        raise RuntimeError(f"precondition: expected [{NET!r}] in {case.alias}, got {members}")
    return case


@pytest.fixture(autouse=True)
def _empty_ip_block_log(v6_deny_list: h.IpCase, smoke_vm: SmokeVM) -> Iterator[None]:
    """Every test starts from an empty ip_block.log and leaves one, so no victim row reaches another test."""
    res = smoke_vm.ssh(f": > {h.IP_BLOCK_LOG}", timeout=30)
    assert res.returncode == 0, f"ip_block.log reset: expected rc 0, got rc={res.returncode} {res.stderr!r}"
    left = h.read_log_file(smoke_vm, h.IP_BLOCK_LOG)
    assert left == "", f"ip_block.log reset did not take: expected empty, got {left[-400:]!r}"
    yield
    smoke_vm.ssh(f": > {h.IP_BLOCK_LOG}", timeout=30)


def _victim_rows(vm: SmokeVM) -> list[list[str]]:
    """ip_block.log rows naming VICTIM in any column (by value), so a misplaced column still shows."""
    rows = csv.reader(h.read_log_file(vm, h.IP_BLOCK_LOG).splitlines())
    return [row for row in rows if h.ip_in(VICTIM, row)]


def _set_victim_blackhole(vm: SmokeVM, *, present: bool) -> None:
    """Add or delete pfSense's blackhole host route for VICTIM."""
    args = ("add", "-host", VICTIM, "::1", "-blackhole") if present else ("delete", "-host", VICTIM)
    res = vm.ssh("/sbin/route", "-6", *args, timeout=30)
    if res.returncode != 0:
        raise RuntimeError(f"route -6 {' '.join(args)} failed: rc={res.returncode} {res.stdout!r} {res.stderr!r}")


def _connect_victim(client_vm: SmokeVM) -> None:
    """civm opens a TCP connection to VICTIM; it never completes (blocked, and blackholed past pf)."""
    url = f"http://[{VICTIM}]:{VICTIM_PORT}/"
    client_vm.ssh("curl", "-g", "-o", "/dev/null", "--connect-timeout", "2", "--max-time", "4", url, timeout=30)


def _wait_victim_rows(vm: SmokeVM, case: h.IpCase, src: str) -> list[list[str]]:
    """Completion barrier: the victim's ip_block.log rows, once the daemon has written one."""
    rows: list[list[str]] = []

    def logged() -> bool:
        nonlocal rows
        rows = _victim_rows(vm)
        return bool(rows)

    try:
        h.wait_until(logged, timeout=ROW_WAIT_SECS, interval=1.0)
    except RuntimeError:
        pf_lines = [ln for ln in h.read_log_file(vm, FILTER_LOG).splitlines() if VICTIM in ln]
        raise AssertionError(
            f"salvage cap expired / stuck or environment: expected an ip_block.log row for {VICTIM} "
            f"from {src}, got none.\n  filter.log lines for the victim (last 5): {pf_lines[-5:]}\n"
            f"  {case.alias}: {h.pfctl_table_members(vm, case.alias)}"
        ) from None
    return rows


def _alerts_shape(row: list[str], seed: dict[str, str]) -> dict[str, object]:
    """Map the real row with the field order used by the Alerts test's synthetic seed."""

    def addr(text: str | None) -> object:
        try:
            return ipaddress.ip_address(text or "")
        except ValueError:
            return text

    named = dict(zip(seed, row))
    return {
        "fields": len(row),
        "action": named.get("action"),
        "ipv": named.get("ipv"),
        "src_ip": addr(named.get("src_ip")),
        "dst_ip": addr(named.get("dst_ip")),
        "dir": named.get("dir"),
        "alias": named.get("alias"),
        "ip_eval": named.get("ip_eval"),
        "feed": named.get("feed"),
    }


def test_real_ipv6_block_reaches_ip_block_log(smoke_vm: SmokeVM, client_vm: SmokeVM, v6_deny_list: h.IpCase) -> None:
    """Issue #3395 rows D1+D2: pf's logged IPv6 block becomes an ip_block.log row in the Alerts shape.

    Given a logged, floating Deny_Outbound v6 list holding VICTIM's network on LAN, the filterlog daemon
      running, and civm's route to VICTIM pinned via pfSense's LAN IPv6,
      And ip_block.log holding no row for VICTIM,
    When civm opens a TCP connection to VICTIM,
    Then a ``block`` row lands in the layout the Alerts IPv6 attribution test seeds:
      all 23 fields, family 6, direction ``out``, VICTIM in the ``dst_ip`` column the page
      reads an outbound external host from, civm's pinned IPv6 in ``src_ip`` (the local
      host), the list's alias, and the feed and network that hold VICTIM (issue #6753).
    """
    vm = smoke_vm
    lan6 = h.get_lan_ipv6(vm)
    _filterlog_pid(vm)
    _set_victim_blackhole(vm, present=True)
    try:
        src = h.pin_client_route6(client_vm, VICTIM, lan6)
        try:
            before = _victim_rows(vm)
            assert before == [], f"ip_block.log before the probe: expected no row for {VICTIM}, got {before}"
            _connect_victim(client_vm)
            row = _wait_victim_rows(vm, v6_deny_list, src)[0]
        finally:
            h.unpin_client_route6(client_vm, VICTIM)
    finally:
        _set_victim_blackhole(vm, present=False)

    seed = _ipv6_alert_seed_fields("", src, VICTIM, "out", VICTIM)
    want = {
        "fields": len(seed),
        "action": seed["action"],
        "ipv": seed["ipv"],
        "src_ip": ipaddress.ip_address(seed["src_ip"]),
        "dst_ip": ipaddress.ip_address(seed["dst_ip"]),
        "dir": seed["dir"],
        "alias": v6_deny_list.alias,
        "ip_eval": NET,
        "feed": f"{v6_deny_list.header}_v6",
    }
    got = _alerts_shape(row, seed)
    assert got == want, f"ip_block.log row for {VICTIM}: expected {want}, got {got}; row={row}"


@pytest.fixture
def gui(smoke_vm: SmokeVM) -> WebUI:
    """A logged-in webConfigurator session against the box."""
    action, password = admin_password_decision(os.environ)
    if action == "fail":
        pytest.fail(password)
    https = (h.config_get(smoke_vm, "system/webgui/protocol").strip().lower() or "http") == "https"
    client = WebUI(
        host=smoke_vm.host,
        port=smoke_vm.web_port,
        username=os.environ.get("SMOKE_ADMIN_USER") or "admin",
        password=password,
        scheme="https" if https else "http",
        verify=not https,
    )
    client.login()
    return client


@pytest.mark.timeout(120)
def test_alerts_page_names_the_list_of_an_address_in_a_listed_network(
    smoke_vm: SmokeVM, v6_deny_list: h.IpCase, gui: WebUI
) -> None:
    """Issue #6753: the Alerts page finds the list itself when the one in the log row is gone.

    Given an ip_block.log row for VICTIM whose feed and network no longer exist,
    When the Alerts page is opened,
    Then the row names the feed and the network that hold VICTIM now.
    """
    link = f"/pfblockerng/pfblockerng_threats.php?host={VICTIM}"
    before = gui.get("/pfblockerng/pfblockerng_alerts.php").text
    assert link not in before, f"the Alerts page shows {VICTIM} before the row is written"

    seed = _ipv6_alert_seed_fields(time.strftime("%b %e %H:%M:%S"), h.IPV6_LOCAL_HOST, VICTIM, "out", VICTIM)
    seed |= {"alias": v6_deny_list.alias, "ip_eval": "2606:4700:7000::/36", "feed": "pfb_gonelist_v6"}
    wrote = subprocess.run(
        smoke_vm.ssh_argv("tee", "-a", h.IP_BLOCK_LOG),
        input=",".join(seed.values()) + "\n",
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert wrote.returncode == 0, f"writing the row failed: rc={wrote.returncode} {wrote.stderr!r}"

    page = gui.get("/pfblockerng/pfblockerng_alerts.php").text
    rows = [row for row in page.split("<tr")[1:] if link in row]
    assert len(rows) == 1, f"expected one row for {VICTIM}, got {len(rows)}; the page ends with {page[-1500:]!r}"
    for want in (f"{v6_deny_list.header}_v6", NET):
        assert want in rows[0], f"the row for {VICTIM} does not name {want!r}: {rows[0]!r}"


@pytest.mark.timeout(300)
def test_update_goes_on_after_a_failed_feed_whose_host_is_in_a_listed_network(
    smoke_vm: SmokeVM, stub_dns: _StubDnsServer, v6_deny_list: h.IpCase
) -> None:
    """Issue #6753: an Update looks up why a download failed, and then processes the later feeds.

    Given a list with VICTIM's network, then a feed on a host whose only address is VICTIM, then a list
      with LATER_NET,
    When an Update runs and the download fails,
    Then the Update ends without a PHP error, error.log names the list that holds the host's address, and
      the later list is in its pf table.
    """
    vm = smoke_vm
    host = h.unique_domain("failedfeed")
    stub_dns.set_records(host, aaaa=(VICTIM,))
    h.use_system_dns_upstream(vm)
    failed = h.IpCase(
        aliasname="pfb_v6failed",
        feed_url=f"http://{host}/list.txt",
        action="Deny_Outbound",
        family="v6",
        header="pfb_v6failed",
    )
    later = h.IpCase(
        aliasname="pfb_v6later",
        feed_url=h.write_local_feed(vm, "pfb_v6later.txt", f"{LATER_NET}\n"),
        action="Deny_Outbound",
        family="v6",
        header="pfb_v6later",
    )
    assert later.alias not in h.pfctl_tables(vm), f"{later.alias} is loaded before the Update"
    h.inject_ip_lists(vm, [v6_deny_list, failed, later])
    _enable_ip_floating_logged_rule(vm)  # inject_ip_lists() moved the rules from LAN to WAN
    _set_victim_blackhole(vm, present=True)
    try:
        h.reload(vm, "update")  # raises, with the PHP error in its message, when the Update dies
    finally:
        _set_victim_blackhole(vm, present=False)

    log = h.read_log_file(vm, ERROR_LOG)
    found = f"[ {VICTIM} ] Firewall IP block found in: [ {v6_deny_list.header}_v6 | {NET} ] for HOST:{host}!"
    assert f"{failed.header}_v6 ] Download FAIL" in log, f"error.log has no failed download: {log[-1500:]!r}"
    assert found in log, f"error.log does not name the list that holds {VICTIM}: {log[-1500:]!r}"
    h.apply_filter_sync(vm)
    members = h.pfctl_table_members(vm, later.alias)
    assert members == [LATER_NET], f"{later.alias}: expected [{LATER_NET!r}], got {members}"
