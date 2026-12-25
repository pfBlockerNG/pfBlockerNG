"""ADR-04 Phase 5 — the first landed smoke matrix (a THIN vertical slice).

This is NOT the broad knob space (SafeSearch/TLD/GeoIP/full-AAAA are out of scope,
ADR §2). The one knob added beyond the original thin slice is the **HSTS VIP→null
override** (``test_dnsbl_hsts_*``): an HSTS-preload name on a VIP-mode list blocks
NULL, not the VIP — a load-bearing default branch (``pfb_hsts``) the rest of the
matrix deliberately avoids. It is the minimum that proves the Phase-4 harness asserts
REAL pfBlockerNG behaviour end-to-end on BOTH paths — the IP path (``pfctl``
alias table + rule) and the DNS path (``dig`` rcode/record shape) — hermetically
(mock feeds + baked Unbound ``local-data`` only) and guarded against false-green.

DESELECTED from the default ``python -m pytest`` (``--ignore=tests/smoke`` in
pyproject.toml). Run only by the smoke workflow::

    python -m pytest tests/smoke -m smoke --override-ini="addopts="

Every expected answer is pinned to the REAL matcher semantics in
``src/usr/local/pkg/pfblockerng/pfb_unbound.py`` + ``pfblockerng.inc`` (verified
against source, not guessed):

* DNSBL **python** mode (the ONLY mode on ``next``): the manifest build loads
  the feed into ``dataDB`` as EXACT entries (zone-file/TLD classification is the
  out-of-scope TLD feature). ``evaluate_domain``
  (``pfb_unbound.py:evaluate_domain``) looks the name up in ``dataDB`` EXACTLY.
  The response shape is:

  - ``logging='enabled'`` → ``logging_type='1'`` → ``null_blocking=False``
    → NOERROR + A = DNSBL VIP (``pfb_dnsvip4``). (**VIP** shape.)
  - ``logging='disabled'`` → ``logging_type='2'`` → ``null_blocking=True``
    → NOERROR + A = ``0.0.0.0`` / AAAA = ``::0``. (**NULL** shape.)
  - ``logging='nxdomain_log'`` → ``logging_type='3'`` → ``operate()`` returns a
    bare ``RCODE_NXDOMAIN`` (no records). (**NXDOMAIN** shape, issue #31.)

  A matched subdomain is NOT in ``dataDB`` and is NOT blocked (exact match only).
  Before issue #31 NXDOMAIN was reachable only via SafeSearch; it is now also a
  user-selectable DNSBL block response (the ``nxdomain``/``nxdomain_log`` modes).

  Probed ON-BOX (``drill @127.0.0.1`` over SSH): verified on a live box that
  python-mode DNSBL has NO localhost exemption — a blocked name returns its block
  shape even for a 127.0.0.1 query. (The QEMU SLIRP WAN-hostfwd path, unlike a real
  LAN client, is not answered in CI — so we don't use it.)

  Two domain constraints, both load-bearing (see ``helpers.unique_domain``):
  test names must NOT use RFC 6761 TLDs (``.test`` / ``.example`` / …) — Unbound's
  built-in ``local-zone``s shadow them (NXDOMAIN/NODATA) before DNSBL — and must
  NOT be HSTS-preload — with HSTS on (the default ``pfb_hsts``), a preload domain's
  VIP block is forced to NULL. A random ``uuid-*.com`` satisfies both.
* WHITELIST (``suppression``): ``whitelist_check_domain`` short-circuits before
  any block shape, so a suppressed name resolves via its control ``local-data``.
* DNSBL-IP dual-stack (``action != 'Disabled'``): IP literals in the DNSBL feed
  split by family into ``<header>_v4.ip``/``_v6.ip`` (``inc:8596-8617``,
  ``8688-8702``), merged into ``DNSBLIP_v4.txt``/``_v6.txt`` (``inc:8869-8931``),
  loaded into the per-family alias tables ``pfB_DNSBLIP_v4`` AND
  ``pfB_DNSBLIP_v6`` (``inc:9306``); each holds only its own family.

These need the booted ``smoke_vm`` fixture, the branch ``.pkg`` (``SMOKE_PKG``),
and the smoke deps; without them they skip cleanly.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import time
from collections.abc import Iterator
from typing import Any

import pytest

from tests.test_issue3222_soa_wire import rr_has_type

from . import helpers as h
from .conftest import PFSENSE_LAN_IP, STUB_DNS_A, STUB_DNS_AAAA, SmokeVM, _MockFeedServer, _StubDnsServer

pytestmark = pytest.mark.smoke


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM, client_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:
    """Deploy the branch .pkg once for the matrix; the per-case egress block is
    managed by ``CaseContext``, NOT here.

    Egress stays OPEN during a pfBlockerNG reload (the DNSBL update path needs a
    working resolver/network) and ``CaseContext`` blocks it only for the per-case
    DNS probe. The probe stays hermetic because every name the matrix asserts
    resolves LOCALLY — a blocked name is intercepted by the python module before
    the forwarder, and a control/whitelist name answers from its injected host
    override — so the probe never needs the real internet. A not-blocked,
    no-control name resolves via the runner-side mock (``use_system_dns_upstream``:
    pfSense forwards to the SLIRP host alias 192.168.89.2, which libslirp NATs to the mock) — a known
    answer, AND recorded, so "was it blocked?" is read off the upstream, not inferred
    from a SERVFAIL. deploy() needs no egress for dependencies either — the pre-baked
    image ships pfBlockerNG's RUN_DEPENDS, so ``pkg add`` resolves them from the local
    pkg db offline. unblock on teardown as a safety net.
    """
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    # Snapshot the DNSBL-OFF unbound.conf so dump_diagnostics can diff what the
    # DNSBL reload changes (incl. whether it drops custom access-control).
    h.snapshot_unbound_conf(smoke_vm)
    h.snap_state(smoke_vm, "deployed")
    # DNSBL force-disables itself without a VIP (pfb_validate_vips); by default
    # pfBlockerNG does NOT auto-create one (pfb_dnsvip_auto OFF; pfb_manage_dnsbl_vip
    # auto-creates it when ON — ADR-13). The image does NOT bake one, so inject the
    # lo0 sinkhole VIP once for the matrix. dns_probe queries on-box (drill
    # @127.0.0.1) — no localhost exemption — so no WAN/ACL plumbing is needed.
    h.ensure_dnsbl_vip(smoke_vm)
    # Point pfSense at the controlled mock via its System-DNS path BEFORE any per-test
    # unbound-config snapshot (test_dnsbl_unbound_config_immutable), so the forwarding
    # config is part of the baseline and the DNSBL reload still adds only python.
    h.use_system_dns_upstream(smoke_vm)
    h.snap_state(smoke_vm, "vip")
    h.assert_link_health(client_vm, smoke_vm, control_name=h.unique_domain())
    try:
        yield smoke_vm
    finally:
        h.unblock_egress()
        # ALWAYS collect a full guest snapshot (all /var/log, dmesg, pf, unbound,
        # scrubbed config.xml) for the workflow to upload — for this debug and for
        # after-the-fact analysis. Best-effort; never masks a test result.
        h.collect_host_diagnostics(smoke_vm)


# --------------------------------------------------------------------------- #
# 1) IP path — alias-table membership (positive + negative) + rule reference
# --------------------------------------------------------------------------- #


def test_ip_alias_table_and_rule(deployed_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """A fed IP is a table member, a non-fed IP is NOT, and a rule references it.

    Positive + negative member on the real ``pfctl`` path: the fed
    ``198.51.100.5`` must be in ``pfB_<alias>`` and the never-fed
    ``198.51.100.99`` must be absent (a table that swallowed everything, or a
    stale table, would fail the negative). A loaded pf rule must reference the
    alias (proves the table is actually wired into the ruleset, not orphaned).
    """
    fed_ip = "198.51.100.5"
    non_fed = "198.51.100.99"
    feed_url = h.write_local_feed(deployed_vm, "smoke_ip_matrix.txt", f"{fed_ip}\n")
    spec = h.IpCase(aliasname="smokeipmtx", feed_url=feed_url, header="smokeipmtx")
    with h.CaseContext(deployed_vm, spec):
        members = h.pfctl_table_members(deployed_vm, spec.alias)
        assert h.member_present(members, fed_ip), f"{fed_ip} not in {spec.alias}: {members}"
        assert not h.member_present(members, non_fed), f"{non_fed} unexpectedly in {spec.alias}: {members}"
        assert h.pfctl_rule_has_alias(deployed_vm, spec.alias), f"no loaded pf rule references {spec.alias}"


# --------------------------------------------------------------------------- #
# 2) DNSBL path — the response-shape matrix (pinned to pfb_unbound.py)
# --------------------------------------------------------------------------- #


def test_dnsbl_unbound_config_immutable(deployed_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """pfBlockerNG DNSBL reload only adds python-module config to unbound.conf.

    When DNSBL is enabled, pfBlockerNG is allowed to make exactly ONE class of
    change to Unbound's configuration: adding the python iterator module directives
    (``module-config``, ``python-script``, and pfBlockerNG managed ``include``
    lines, plus the DNSBL VIP ``interface:`` entry).  No other configuration —
    access-control, forward-zones, server tuning — may be removed or altered.

    This guards against pfBlockerNG silently clobbering custom Unbound config
    (e.g. the DNS-Resolver ACLs in access_lists.conf) during a reload.
    """
    # Baseline the EFFECTIVE unbound config (unbound.conf + all *.conf includes,
    # so access_lists.conf etc. are covered) AND the live ACLs, BEFORE DNSBL is
    # applied. The case carries no control records, so the only legitimate delta
    # is pfBlockerNG's python-module config.
    h.snapshot_unbound_effective(deployed_vm)
    acls_before = h.unbound_access_control(deployed_vm)
    domain = h.unique_domain("cfgimmut")
    feed_url = h.write_local_feed(deployed_vm, "smoke_cfgimmut.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokecfgimmut", feed_url=feed_url, header="smokecfgimmut")
    with h.CaseContext(deployed_vm, spec):
        h.assert_unbound_adds_only_python_config(deployed_vm)
        # Authoritative ACL check via the daemon itself (unbound-control), not a
        # file grep: the DNSBL reload must not drop/alter the resolver ACLs.
        acls_after = h.unbound_access_control(deployed_vm)
        assert acls_after == acls_before, (
            f"DNSBL reload changed Unbound ACLs: before={sorted(acls_before)} after={sorted(acls_after)}"
        )


def test_dnsbl_python_exact_vip(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """Python-mode exact block: NOERROR + VIP for the listed domain; subdomain passes.

    Verified on the live box: the manifest build loads the feed into ``dataDB``
    as EXACT entries.  ``evaluate_domain`` looks the name up in ``dataDB`` EXACTLY
    — ``logging='enabled'`` → ``null_blocking=False`` → NOERROR + A = DNSBL VIP.
    A subdomain is NOT in ``dataDB`` and resolves normally (exact, not wildcard).
    Probed on-box (``drill @127.0.0.1``); python-mode has no localhost exemption,
    so the block shows there. Domain is a unique non-RFC-6761 ``.com`` so no
    Unbound local-zone shadows it.
    """
    domain = h.unique_domain("blocked")
    sub = f"x.{domain}"
    sub_ip = "198.51.100.40"
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_exact.txt", f"{domain}\n")
    spec = h.DnsblCase(
        aliasname="smokeexact",
        feed_url=feed_url,
        header="smokeexact",
        mode=h.DnsblMode.VIP,
        control_local_data={sub: {"A": sub_ip}},
    )
    with h.CaseContext(deployed_vm, spec):
        blocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(blocked), f"{domain} expected VIP {h.DEFAULT_DNSBL_VIP4}, got {blocked}"
        # EXACT match: subdomain NOT in dataDB, resolves to its control answer.
        passed = h.dns_probe_client(client_vm, sub, "A")
        assert h.resolves_to(passed, sub_ip), f"{sub} should resolve to {sub_ip} (exact != wildcard), got {passed}"
        assert not h.is_vip(passed), f"{sub} wrongly VIP-blocked (exact match, not wildcard): {passed}"


def test_dnsbl_python_vip_aaaa(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """Issue #3388 gap 2: a VIP-mode block answers AAAA with the configured v6 sinkhole VIP.

    Given a v6 lo0 IP-Alias VIP selected as ``pfb_dnsvip6`` (ini ``dnsbl_ipv6``)
      And a VIP-mode list carrying the domain,
    When the client queries the domain for AAAA,
    Then the answer is exactly that v6 VIP, not the ``::`` fallback pfb_unbound.py
      uses when ``dnsbl_ipv6`` is empty (the same bytes as the NULL shape),
      And the A answer is still the v4 VIP.
    """
    domain = h.unique_domain("vipaaaa")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_vip_aaaa.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokevipaaaa", feed_url=feed_url, header="smokevipaaaa", mode=h.DnsblMode.VIP)
    try:
        h.set_dnsbl_vip6(deployed_vm, present=True)
        with h.CaseContext(deployed_vm, spec):
            aaaa = h.dns_probe_client(client_vm, domain, "AAAA")
            got = {ipaddress.ip_address(r) for r in aaaa.records}
            assert got == {ipaddress.ip_address(h.DNSBL_VIP6)}, (
                f"{domain} AAAA expected v6 VIP {h.DNSBL_VIP6}, got {aaaa}"
            )
            a = h.dns_probe_client(client_vm, domain, "A")
            assert h.is_vip(a), f"{domain} A expected VIP {h.DEFAULT_DNSBL_VIP4}, got {a}"
    finally:
        h.set_dnsbl_vip6(deployed_vm, present=False)
        h.reload(deployed_vm, "updatednsbl")


def test_dnsbl_python_vip_over_ipv6_transport(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Issue #3392 row A1: DNSBL answers a query that reaches pfSense over IPv6.

    Given the v6 sinkhole VIP selected as ``pfb_dnsvip6`` and a VIP-mode list carrying the domain,
      And civm's route to pfSense's LAN IPv6 (read from config) pinned to its LAN address,
    When civm queries that address for A and AAAA,
    Then A is the v4 VIP and AAAA is the v6 VIP,
      And an unlisted name resolves to the stub upstream's sentinels over the same transport,
      And dnsbl.log attributes both blocks to civm's pinned IPv6 source.
    """
    lan6 = h.get_lan_ipv6(deployed_vm)
    domain = h.unique_domain("vip6transport")
    unlisted = h.unique_domain("v6transportpass")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_v6_transport.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokev6transport", feed_url=feed_url, header="smokev6transport")
    expected = {
        (domain, "A"): h.DEFAULT_DNSBL_VIP4,
        (domain, "AAAA"): h.DNSBL_VIP6,
        (unlisted, "A"): STUB_DNS_A,
        (unlisted, "AAAA"): STUB_DNS_AAAA,
    }

    def blocked_rows() -> list[list[str]]:
        rows = (row.split(",") for row in h.read_log_file(deployed_vm, f"{h.PFB_LOGDIR}/dnsbl.log").splitlines())
        return [row for row in rows if row[2:3] == [domain]]

    src6 = h.pin_client_route6(client_vm, lan6, lan6)
    try:
        try:
            h.set_dnsbl_vip6(deployed_vm, present=True)
            with h.CaseContext(deployed_vm, spec):
                for (name, rtype), want in expected.items():
                    got = h.dns_probe_client(client_vm, name, rtype, server=lan6)
                    assert {ipaddress.ip_address(r) for r in got.records} == {ipaddress.ip_address(want)}, (
                        f"{rtype} {name} @{lan6}: expected {want}, got {got}"
                    )
                # dnsbl.log is written off the DNS path: wait for both rows, then check who they name.
                try:
                    h.wait_until(lambda: {row[10] for row in blocked_rows()} >= {"A", "AAAA"})
                except RuntimeError:
                    raise AssertionError(
                        f"dnsbl.log rows for {domain}: expected A and AAAA from {src6}, got {blocked_rows()}"
                    ) from None
                clients = {ipaddress.ip_address(row[3]) for row in blocked_rows()}
                assert clients == {ipaddress.ip_address(src6)}, (
                    f"dnsbl.log client for {domain}: expected {src6}, got {sorted(map(str, clients))}"
                )
        finally:
            h.set_dnsbl_vip6(deployed_vm, present=False)
            h.reload(deployed_vm, "updatednsbl")
    finally:
        h.unpin_client_route6(client_vm, lan6)


@pytest.mark.timeout(420)  # CaseContext enter + two full updates (each restarts lighttpd) + retried HTTP probes
def test_dnsbl_ipv6_vip_block_page(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Issue #3407: a non-lo0 DNSBL AAAA block reaches the page directly on the IPv6 VIP.

    Given DNSBL enabled on the LAN interface (non-lo0) with an IPv6 sinkhole VIP,
      And a VIP-mode list blocking one unique AAAA name,
    When civm resolves that name and fetches it over HTTP and HTTPS straight at the VIP6,
    Then the AAAA answer is the VIP6 by value,
      And pfBlockerNG emits NO managed IPv6 DNSBL NAT row (lighttpd already listens
      directly on [VIP6]:80/443 -- pfblockerng.inc:9194-9211, unconditional on the
      interface), only the two IPv4 rows unchanged,
      And both HTTP and HTTPS reach the real block page,
      And the IPv6 "packets that violated scope rules" counter does not move.

    Before the fix, pfb_create_dnsbl() ALSO emitted a managed inet6 NAT row
    redirecting VIP6:80/443 to ::1:{8081,8443}; FreeBSD rejects that rewritten LAN
    packet as a loopback-scope violation before it ever reaches a listener, so the
    client got neither a stable scope counter nor a block page.
    """
    vm = deployed_vm
    lan6 = h.get_lan_ipv6(vm)
    lan_if = h.config_get(vm, "interfaces/lan/if")
    domain = h.unique_domain("vip6block3407")
    feed_url = h.write_local_feed(vm, "smoke_dnsbl_vip6_block_3407.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokevip6block3407", feed_url=feed_url, header="smokevip6block3407")
    scope_re = re.compile(r"^\s*(\d+) packets? that violated scope rules\s*$", re.MULTILINE)

    def scope_violations() -> int:
        result = vm.ssh("/usr/bin/netstat", "-s", "-p", "ip6", timeout=30.0)
        match = scope_re.search(result.stdout)
        assert match is not None, f"scope counter missing from netstat rc={result.returncode}:\n{result.stdout}"
        return int(match.group(1))

    def curl_page(scheme: str) -> dict[str, Any]:
        port = 443 if scheme == "https" else 80
        argv = (
            "curl",
            "-6",
            "-g",
            "--noproxy",
            "*",
            "-k",
            "-sS",
            "--connect-timeout",
            "3",
            "--max-time",
            "8",
            "--resolve",
            f"{domain}:{port}:[{h.DNSBL_VIP6}]",
            f"{scheme}://{domain}/",
        )
        # lighttpd self-daemonizes after restart_service('pfb_dnsbl') forks it (issue
        # #1013); poll instead of one unbounded curl -- same shape as
        # ui/test_dnsbl_block_page.py and test_smoke_adr65.py's sinkhole probes. Data is
        # returned, never asserted here: every observation lands before any assertion.
        attempts, delay = 10, 1.5
        result = None
        for attempt in range(attempts):
            result = client_vm.ssh(*argv, timeout=15.0)
            if result.returncode == 0 and "Site blocked via DNSBL" in result.stdout:
                break
            if attempt < attempts - 1:
                time.sleep(delay)
        assert result is not None  # attempts >= 1, loop always assigns
        return {
            "rc": result.returncode,
            "marker": "Site blocked via DNSBL" in result.stdout,
            "stderr": result.stderr.strip(),
        }

    def managed_nat_rows() -> list[dict[str, str]]:
        prefix = h._php_str("pfB DNSBL")
        result = h.php_eval(
            vm,
            "$rows = array();\n"
            "foreach (config_get_path('nat/rule', array()) as $r) {\n"
            "  if (strpos(($r['descr'] ?? ''), " + prefix + ") === 0) {\n"
            "    $rows[] = array(\n"
            "      'ipprotocol' => $r['ipprotocol'] ?? 'inet',\n"
            "      'destination_address' => $r['destination']['address'] ?? '',\n"
            "      'destination_port' => $r['destination']['port'] ?? '',\n"
            "      'protocol' => $r['protocol'] ?? '',\n"
            "      'target' => $r['target'] ?? '',\n"
            "      'local_port' => $r['local-port'] ?? '',\n"
            "      'interface' => $r['interface'] ?? '',\n"
            "      'associated_rule_id' => $r['associated-rule-id'] ?? '',\n"
            "      'natreflection' => $r['natreflection'] ?? '',\n"
            "    );\n"
            "  }\n"
            "}\n"
            "echo 'PFB3407_NAT=' . json_encode($rows);",
            timeout=60.0,
        )
        match = re.search(r"PFB3407_NAT=(\[.*\])", result.stdout)
        assert match is not None, (
            f"managed NAT row dump failed: rc={result.returncode}\n{result.stdout}\n{result.stderr}"
        )
        return json.loads(match.group(1))

    def move_vips(iface: str, uniqids: tuple[str, ...]) -> None:
        """Move the live interface of the DNSBL VIPs named by ``uniqids`` (interfaces.inc dance)."""
        ids_php = ", ".join(h._php_str(u) for u in uniqids)
        result = h.php_eval(
            vm,
            f"""
require_once('interfaces.inc');
$vips = config_get_path('virtualip/vip', array());
$hits = 0;
foreach ($vips as &$vip) {{
    if (in_array(($vip['uniqid'] ?? ''), array({ids_php}), TRUE)) {{
        if (function_exists('interface_vip_bring_down')) {{
            interface_vip_bring_down($vip);
        }}
        $vip['interface'] = {h._php_str(iface)};
        if (function_exists('interface_vip_configure')) {{
            interface_vip_configure($vip);
        }}
        $hits++;
    }}
}}
unset($vip);
config_set_path('virtualip/vip', $vips);
write_config('pfBlockerNG smoke #3407: move DNSBL VIPs to {iface}');
echo 'PFB3407_MOVE_HITS=' . $hits;
""",
            timeout=120.0,
        )
        assert result.returncode == 0 and "PFB3407_MOVE_HITS=" in result.stdout, (
            f"could not move DNSBL VIPs {uniqids} to {iface!r}: rc={result.returncode}\n"
            f"{result.stdout}\n{result.stderr}"
        )

    primary_exc: BaseException | None = None
    try:
        try:
            h.set_dnsbl_vip6(vm, present=True)
            src6 = h.pin_client_route6(client_vm, h.DNSBL_VIP6, lan6)
            with h.CaseContext(vm, spec):
                move_vips("lan", (h.SMOKE_VIP_UNIQID, h.SMOKE_VIP6_UNIQID))
                h.set_dnsbl_interface(vm, "lan")
                # Belt-and-suspenders live-alias move (issue #1013's fallback dance, the
                # same shape ensure_dnsbl_vip/set_dnsbl_vip6 use): interface_vip_configure()
                # has been observed to update config.xml but leave the OS-level alias on
                # its old interface.
                vm.ssh(
                    f"/sbin/ifconfig lo0 -alias {shlex.quote(h.DEFAULT_DNSBL_VIP4)} >/dev/null 2>&1 || true; "
                    f"/sbin/ifconfig lo0 inet6 {shlex.quote(h.DNSBL_VIP6)} -alias >/dev/null 2>&1 || true; "
                    f"/sbin/ifconfig {shlex.quote(lan_if)} alias {shlex.quote(h.DEFAULT_DNSBL_VIP4 + '/32')} "
                    ">/dev/null 2>&1 || true; "
                    f"/sbin/ifconfig {shlex.quote(lan_if)} inet6 {shlex.quote(h.DNSBL_VIP6)} prefixlen 128 alias "
                    ">/dev/null 2>&1 || true",
                    timeout=30.0,
                )
                iface_snapshot = vm.ssh("/sbin/ifconfig", lan_if, timeout=30.0)
                assert h.DEFAULT_DNSBL_VIP4 in iface_snapshot.stdout and h.DNSBL_VIP6 in iface_snapshot.stdout, (
                    f"DNSBL VIP aliases not live on {lan_if}:\n{iface_snapshot.stdout}{iface_snapshot.stderr}"
                )
                h.unblock_egress()
                h.reload(vm, "update")
                h.apply_filter_sync(vm)
                iface_cfg = h.config_get(vm, f"{h.CFG_DNSBL_SETTINGS}/dnsbl_interface")
                assert iface_cfg == "lan", f"dnsbl_interface did not stick: {iface_cfg!r}"

                # Collect EVERY main observation before any desired-behaviour assertion, so
                # a RED artifact always carries the complete defect in one object.
                scope_before = scope_violations()
                answer = h.dns_probe_client(client_vm, domain, "AAAA", server=lan6)
                nat_rows = managed_nat_rows()
                http = curl_page("http")
                https = curl_page("https")
                scope_after = scope_violations()

                observation = {
                    "domain": domain,
                    "client_source": src6,
                    "dnsbl_interface": iface_cfg,
                    "dnsbl_vip6": h.DNSBL_VIP6,
                    "aaaa": answer.records,
                    "nat_rows": nat_rows,
                    "http": http,
                    "https": https,
                    "scope": {"before": scope_before, "after": scope_after},
                }
                print("PFB3407_OBSERVATION=" + json.dumps(observation, sort_keys=True))

                assert {ipaddress.ip_address(r) for r in answer.records} == {ipaddress.ip_address(h.DNSBL_VIP6)}, (
                    f"AAAA {domain} @{lan6}: expected {h.DNSBL_VIP6}, got {answer}"
                )

                v6_rows = [row for row in nat_rows if row["ipprotocol"] == "inet6"]
                assert v6_rows == [], f"managed IPv6 DNSBL NAT rows still emitted: {v6_rows}"

                v4_nat_rows = [row for row in nat_rows if row["ipprotocol"] != "inet6"]
                assert len(v4_nat_rows) == 2, f"managed IPv4 DNSBL NAT rows missing/extra: {nat_rows}"
                v4_rows = {row["destination_port"]: row for row in v4_nat_rows}
                assert set(v4_rows) == {"80", "443"}, f"managed IPv4 DNSBL NAT rows have unexpected ports: {nat_rows}"
                for port, local_port in (("80", h.DNSBL_PORT), ("443", h.DNSBL_PORT_SSL)):
                    row = v4_rows[port]
                    assert row == {
                        "ipprotocol": "inet",
                        "destination_address": h.DEFAULT_DNSBL_VIP4,
                        "destination_port": port,
                        "protocol": "tcp",
                        "target": "127.0.0.1",
                        "local_port": local_port,
                        "interface": "lan",
                        "associated_rule_id": "pass",
                        "natreflection": "purenat",
                    }, f"managed IPv4 DNSBL NAT row for port {port} changed shape: {row}"

                assert http["rc"] == 0 and http["marker"], (
                    f"VIP6:80 did not serve the DNSBL block page directly: {http}"
                )
                assert https["rc"] == 0 and https["marker"], (
                    f"VIP6:443 did not serve the DNSBL block page directly: {https}"
                )
                assert scope_after == scope_before, (
                    f"IPv6 scope violations moved: before={scope_before} after={scope_after}"
                )
        except BaseException as exc:
            primary_exc = exc
            raise
        finally:
            try:
                h.set_dnsbl_vip6(vm, present=False)
                move_vips("lo0", (h.SMOKE_VIP_UNIQID,))
                h.set_dnsbl_interface(vm, "lo0")
                vm.ssh(
                    f"/sbin/ifconfig {shlex.quote(lan_if)} -alias {shlex.quote(h.DEFAULT_DNSBL_VIP4)} "
                    ">/dev/null 2>&1 || true; "
                    f"/sbin/ifconfig lo0 alias {shlex.quote(h.DEFAULT_DNSBL_VIP4 + '/32')} >/dev/null 2>&1 || true",
                    timeout=30.0,
                )
                h.unblock_egress()
                h.reload(vm, "update")
                h.apply_filter_sync(vm)
            except Exception as cleanup_exc:
                if primary_exc is not None:
                    print(
                        f"[smoke] #3407 cleanup failed during teardown "
                        f"(suppressed; original error stands): {cleanup_exc!r}"
                    )
                else:
                    raise
    finally:
        h.unpin_client_route6(client_vm, h.DNSBL_VIP6)


_SECTION_COUNTS = re.compile(
    r"ANSWER:\s*(\d+).*AUTHORITY:\s*(\d+).*ADDITIONAL:\s*(\d+)",
    re.IGNORECASE | re.DOTALL,
)


def _header_counts(raw: str) -> tuple[int | None, int | None, int | None]:
    """Parse ANSWER/AUTHORITY/ADDITIONAL counts from a dig or drill header line."""
    m = _SECTION_COUNTS.search(raw)
    if m is None:
        return None, None, None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _raw_dig(client_vm: SmokeVM, name: str, rtype: str) -> str:
    result = client_vm.ssh(
        f"dig +tries=1 +time=5 {shlex.quote(rtype)} {shlex.quote(name)} @{shlex.quote(PFSENSE_LAN_IP)}",
        timeout=30.0,
    )
    return result.stdout


def _raw_drill(vm: SmokeVM, name: str, rtype: str) -> str:
    drill_type = "TYPE65" if rtype == "HTTPS" else rtype
    result = vm.ssh(f"{h.DRILL_BIN} {name} {drill_type} @127.0.0.1", timeout=30.0)
    return result.stdout


def test_dnsbl_https_svcb_vip_nodata_soa(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """Issue #3222: VIP-blocked HTTPS/SVCB is RFC 2308 Type-2 NODATA (SOA), not empty NOERROR.

    Control: the listed name's A query is the VIP sinkhole, so DNSBL python-mode
    is armed. Then the same name is queried as HTTPS, TYPE64, and MX
    from both the LAN client (``dig``, the iOS-like path) and on-box
    (``drill @127.0.0.1``).

    Non-address intercepts must return NOERROR with ANSWER 0 and AUTHORITY 1
    (a synthetic SOA). Empty AUTHORITY is the pre-fix defect. dnsbl.log hits
    must grow after the HTTPS/SVCB queries (the A control already logs one).
    """
    blocked = h.unique_domain("https3222")
    control = h.unique_domain("https3222ctl")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_https3222.txt", f"{blocked}\n")
    spec = h.DnsblCase(
        aliasname="smokehttps3222",
        feed_url=feed_url,
        header="smokehttps3222",
        mode=h.DnsblMode.VIP,
    )
    with h.CaseContext(deployed_vm, spec):
        a = h.dns_probe_client(client_vm, blocked, "A")
        assert h.is_vip(a), f"{blocked} A expected VIP {h.DEFAULT_DNSBL_VIP4}, got {a}"
        hits_after_a = _dnsbl_log_hits(deployed_vm, blocked)

        dumps: list[str] = []
        for rtype in ("HTTPS", "TYPE64", "MX"):
            lan = _raw_dig(client_vm, blocked, rtype)
            box = _raw_drill(deployed_vm, blocked, rtype)
            dumps.append(f"=== blocked {rtype} LAN dig ===\n{lan}\n=== blocked {rtype} on-box drill ===\n{box}")
            parsed = h.dns_probe_client(client_vm, blocked, rtype)
            lan_an, lan_ns, lan_ar = _header_counts(lan)
            box_an, box_ns, box_ar = _header_counts(box)
            dump = "\n".join(dumps)
            assert parsed.rcode == "NOERROR", (
                f"{blocked} {rtype} expected NOERROR, got {parsed.rcode} records={parsed.records!r}\n{dump}"
            )
            assert parsed.records == [], f"{blocked} {rtype} expected empty ANSWER, got {parsed.records!r}\n{dump}"
            assert lan_an == 0 and lan_ns == 1, (
                f"{blocked} {rtype} LAN expected ANSWER=0 AUTHORITY=1 (SOA), "
                f"got ANSWER={lan_an} AUTHORITY={lan_ns} ADDITIONAL={lan_ar}\n{dump}"
            )
            assert box_an == 0 and box_ns == 1, (
                f"{blocked} {rtype} on-box expected ANSWER=0 AUTHORITY=1 (SOA), "
                f"got ANSWER={box_an} AUTHORITY={box_ns} ADDITIONAL={box_ar}\n{dump}"
            )
            assert rr_has_type(lan, "SOA"), f"{blocked} {rtype} LAN expected an SOA in AUTHORITY\n{dump}"
            assert rr_has_type(box, "SOA"), f"{blocked} {rtype} on-box expected an SOA in AUTHORITY\n{dump}"

        ctl_a = h.dns_probe_client(client_vm, control, "A")
        assert not h.is_vip(ctl_a), f"{control} A must not be VIP (unlisted), got {ctl_a}"

        dump = "\n".join(dumps)
        h.wait_until(
            lambda: _dnsbl_log_hits(deployed_vm, blocked) > hits_after_a,
            timeout=20.0,
            interval=1.0,
        )
        assert _dnsbl_log_hits(deployed_vm, blocked) > hits_after_a, (
            f"dnsbl.log did not grow after HTTPS/SVCB queries (after A hits={hits_after_a}); dumps:\n{dump}"
        )


def test_dnsbl_listed_name_any_query_type_gets_module_nodata(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """Issue #4606: a listed name is answered by the module for every query type, and logged.

    Given a listed name whose A query is the VIP sinkhole (DNSBL armed),
    When a LAN client asks for it with SOA, CAA, NULL and a private type (outside the old 13-type list),
    Then each reply is NOERROR, ANSWER 0, and the module's own ``pfb.invalid.`` SOA in
      AUTHORITY (not an upstream answer), and dnsbl.log gains a row for each.
    """
    blocked = h.unique_domain("qtype27")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_qtype27.txt", f"{blocked}\n")
    spec = h.DnsblCase(aliasname="smokeqtype27", feed_url=feed_url, header="smokeqtype27", mode=h.DnsblMode.VIP)
    with h.CaseContext(deployed_vm, spec):
        a = h.dns_probe_client(client_vm, blocked, "A")
        assert h.is_vip(a), f"{blocked} A expected VIP {h.DEFAULT_DNSBL_VIP4}, got {a}"
        for rtype in ("SOA", "CAA", "NULL", "TYPE65399"):
            lan = _raw_dig(client_vm, blocked, rtype)
            an, ns, ar = _header_counts(lan)
            assert "NOERROR" in lan and (an, ns) == (0, 1), (
                f"{blocked} {rtype} expected NOERROR ANSWER=0 AUTHORITY=1, got ANSWER={an} AUTHORITY={ns} "
                f"ADDITIONAL={ar}\n{lan}"
            )
            assert "pfb.invalid." in lan, f"{blocked} {rtype} expected the module's pfb.invalid. SOA\n{lan}"
            # Each type is asked once, so a row for the name carries that type in field 10, never A.
            want = {"SOA": ("SOA", "TYPE6"), "CAA": ("CAA", "TYPE257"), "NULL": ("NULL", "TYPE10")}.get(rtype, (rtype,))
            h.wait_until(lambda: bool(_dnsbl_log_types(deployed_vm, blocked) & set(want)), timeout=20.0, interval=1.0)
            logged = _dnsbl_log_types(deployed_vm, blocked)
            assert logged & set(want), f"{rtype}: expected a dnsbl.log row of type {want}, got types {logged!r}\n{lan}"


def test_dnsbl_listed_in_addr_arpa_name_is_blocked_for_every_type_but_ptr(
    deployed_vm: SmokeVM, client_vm: SmokeVM, stub_dns: _StubDnsServer, mock_feeds: _MockFeedServer
) -> None:
    """Issue #5999: only a reverse lookup (PTR) of a listed in-addr.arpa name skips DNSBL.

    Given a feed that lists two names under 8.8.8.in-addr.arpa, for which the upstream has a PTR and a TXT record,
    When a LAN client asks for A and TXT, then for PTR,
    Then A is the VIP and TXT the module's NODATA, neither reaches the upstream, and the PTR answer is the upstream's.
    """
    names = [f"{h.unique_domain('arpa').split('.', 1)[0]}.8.8.8.in-addr.arpa" for _ in range(2)]
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_arpa.txt", "".join(f"{name}\n" for name in names))
    spec = h.DnsblCase(aliasname="smokearpa", feed_url=feed_url, header="smokearpa", mode=h.DnsblMode.VIP)
    try:
        stub_dns.register_rdata(names[0], "PTR", "reverse.pfbsmoke.com.")
        stub_dns.register_rdata(names[1], "TXT", '"upstream"')
        with h.CaseContext(deployed_vm, spec):
            h.unblock_egress()
            for name in names:
                a = h.dns_probe_client(client_vm, name, "A")
                assert h.is_vip(a), f"{name} A expected VIP {h.DEFAULT_DNSBL_VIP4}, got {a}"
                txt = _raw_dig(client_vm, name, "TXT")
                assert "pfb.invalid." in txt, f"{name} TXT expected the module's pfb.invalid. SOA\n{txt}"
                asked = [q for q in stub_dns.received(name) if q["type"] in ("A", "TXT")]
                assert asked == [], f"{name}: a blocked query reached the upstream: {asked!r}"
            ptr = _raw_dig(client_vm, names[0], "PTR")
            assert "NOERROR" in ptr and "reverse.pfbsmoke.com." in ptr, f"expected the upstream's PTR record\n{ptr}"
    finally:
        stub_dns.clear_cname()


@pytest.mark.timeout(120)
def test_dnsbl_exact_entry_lets_ds_and_dnskey_through(
    deployed_vm: SmokeVM, client_vm: SmokeVM, stub_dns: _StubDnsServer, mock_feeds: _MockFeedServer
) -> None:
    """Issue #4606: DS and DNSKEY pass for a name only an exact-match entry lists.

    Given names listed by a plain (exact) line, by a plain line plus ``||name^``, and by a regex,
    When a LAN client asks each for A, DS and DNSKEY, and for CAA last,
    Then A is the VIP for all three; DS and DNSKEY of the exact name are the upstream's answer and
      write no dnsbl.log row; the other two get the module's NODATA, never reach the upstream, and
      log DS and DNSKEY rows.
    """
    # The stub holds one record type per name, hence one exact name per type.
    exact = {"DS": h.unique_domain("exactds"), "DNSKEY": h.unique_domain("exactkey")}
    rdata = {"DS": f"12345 13 2 {'ab' * 32}", "DNSKEY": f"257 3 13 {'A' * 86}=="}
    covered = h.unique_domain("coverds")
    matched = h.unique_domain("regexds")
    plain = h.write_local_feed(
        deployed_vm, "smoke_dnsbl_exactds.txt", "".join(f"{name}\n" for name in (*exact.values(), covered))
    )
    abp = h.write_local_feed(deployed_vm, "smoke_dnsbl_exactds_abp.txt", f"||{covered}^\n")
    spec = h.DnsblCase(
        aliasname="smokeexactds",
        feed_url=plain,
        header="smokeexactds",
        mode=h.DnsblMode.VIP,
        extra_rows=[("smokeexactdsabp", abp)],
        user_regex=[f"^{matched.replace('.', '[.]')}$"],
    )
    try:
        for rtype, name in exact.items():
            stub_dns.register_rdata(name, rtype, rdata[rtype])
        with h.CaseContext(deployed_vm, spec):
            h.unblock_egress()
            for name in (*exact.values(), covered, matched):
                a = h.dns_probe_client(client_vm, name, "A")
                assert h.is_vip(a), f"{name} A expected VIP {h.DEFAULT_DNSBL_VIP4}, got {a}"
                for rtype in ("DS", "DNSKEY"):
                    lan = _raw_dig(client_vm, name, rtype)
                    asked = bool(stub_dns.received(name, rtype))
                    want = name in exact.values()
                    assert ("pfb.invalid." not in lan, asked) == (want, want), (
                        f"{name} {rtype} expected (upstream answer, upstream asked) = {(want, want)}, "
                        f"got {('pfb.invalid.' not in lan, asked)}\n{lan}"
                    )
                    if want:
                        an, _, _ = _header_counts(lan)
                        records = int(exact[rtype] == name)
                        assert "NOERROR" in lan and an == records, (
                            f"{name} {rtype} expected the upstream's NOERROR, ANSWER={records}, got ANSWER={an}\n{lan}"
                        )
                _raw_dig(client_vm, name, "CAA")
                h.wait_until(
                    lambda: bool(_dnsbl_log_types(deployed_vm, name) & {"CAA", "TYPE257"}),
                    timeout=20.0,
                    interval=1.0,
                )
                # CAA is asked last, so its row being there means any DS or DNSKEY row is there too.
                logged = _dnsbl_log_types(deployed_vm, name)
                expected = {"A", "CAA"} if want else {"A", "CAA", "DS", "DNSKEY"}
                assert {"CAA" if t == "TYPE257" else t for t in logged} == expected, (
                    f"{name}: expected dnsbl.log types {expected!r}, got {logged!r}"
                )
    finally:
        stub_dns.clear_cname()


def test_dnsbl_exact_null(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """Python-mode null sinkhole: NOERROR + 0.0.0.0/::0 for a logging='disabled' feed.

    ``logging='disabled'`` → ``logging_type='2'`` → ``null_blocking=True`` →
    pfb_unbound.py answers NOERROR + A 0.0.0.0 / AAAA ::0. The domain is a unique
    non-HSTS-preload ``.com`` so HSTS (on by default) does not also force NULL —
    NULL here is purely the per-list ``logging='disabled'`` path.
    """
    domain = h.unique_domain("null")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_null.txt", f"{domain}\n")
    spec = h.DnsblCase(
        aliasname="smokenull",
        feed_url=feed_url,
        header="smokenull",
        mode=h.DnsblMode.NULL,
    )
    with h.CaseContext(deployed_vm, spec):
        a = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_null_ip(a), f"{domain} A expected {h.NULL_IP4}, got {a}"
        aaaa = h.dns_probe_client(client_vm, domain, "AAAA")
        assert h.is_null_ip(aaaa, null_ip="::0"), f"{domain} AAAA expected ::0, got {aaaa}"


def test_dnsbl_exact_nxdomain(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """Python-mode NXDOMAIN block (issue #31): a bare NXDOMAIN, no records.

    ``logging='nxdomain_log'`` → ``logging_type='3'`` → ``operate()`` returns
    ``RCODE_NXDOMAIN`` with no DNSMessage (neither the VIP nor the 0.0.0.0 null
    shape). The rcode is name-level, so BOTH the A and AAAA queries answer
    NXDOMAIN. A unique non-HSTS-preload ``.com`` is used so the result is the
    NXDOMAIN block path itself, not an Unbound built-in ``local-zone`` shadowing
    an RFC-6761 TLD (which would also NXDOMAIN, ahead of DNSBL). Contrast the
    VIP/null cases above: same feed match, different per-list ``logging`` →
    different response shape, proving '3' is a distinct, live branch.
    """
    domain = h.unique_domain("nxdomain")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_nxdomain.txt", f"{domain}\n")
    spec = h.DnsblCase(
        aliasname="smokenxd",
        feed_url=feed_url,
        header="smokenxd",
        mode=h.DnsblMode.NXDOMAIN,
    )
    with h.CaseContext(deployed_vm, spec):
        a = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_nxdomain(a), f"{domain} A expected NXDOMAIN (no records), got {a}"
        assert not h.is_vip(a) and not h.is_null_ip(a), f"{domain} must be a bare NXDOMAIN, not a VIP/null record: {a}"
        aaaa = h.dns_probe_client(client_vm, domain, "AAAA")
        assert h.is_nxdomain(aaaa), f"{domain} AAAA expected NXDOMAIN (no records), got {aaaa}"


@pytest.mark.parametrize("mode", ["nodata_log", "nodata"])
def test_dnsbl_selected_nodata_soa(deployed_vm: SmokeVM, client_vm: SmokeVM, mode: str) -> None:
    """Selecting NODATA replaces address replies with NOERROR and an authority SOA."""
    domain = h.unique_domain("nodata3243")
    header = "smoke" + mode.replace("_", "") + "3243"
    feed_url = h.write_local_feed(deployed_vm, f"{header}.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname=header, feed_url=feed_url, header=header, mode=h.DnsblMode.NULL)
    with h.CaseContext(deployed_vm, spec):
        before = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_null_ip(before), f"{domain} expected initial null block, got {before}"
        h.config_set(deployed_vm, f"{h.CFG_DNSBL_SETTINGS}/global_log_mode", "override")
        h.config_set(deployed_vm, f"{h.CFG_DNSBL_SETTINGS}/global_log", mode)
        h.reload(deployed_vm, "updatednsbl")
        for rtype in ("A", "AAAA", "ANY", "HTTPS", "TYPE64", "MX"):
            for raw in (_raw_dig(client_vm, domain, rtype), _raw_drill(deployed_vm, domain, rtype)):
                assert "rcode: NOERROR" in raw or "status: NOERROR" in raw, f"{mode} {rtype}:\n{raw}"
                answers, authority, _ = _header_counts(raw)
                assert (answers, authority) == (0, 1), f"{mode} {rtype} expected ANSWER=0 AUTHORITY=1:\n{raw}"
                assert rr_has_type(raw, "SOA"), f"{mode} {rtype} expected an authority SOA:\n{raw}"


def test_dnsbl_hsts_override_forces_null(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """HSTS override: a VIP-mode block on an HSTS-preload name is forced to NULL.

    The load-bearing branch the rest of the matrix deliberately avoids. For a
    ``logging='enabled'`` (VIP, ``log_type == '1'``) list, ``evaluate_domain``
    sets ``null_blocking=False`` (→ VIP) ONLY when the name is NOT in HSTS; an
    HSTS-preload name keeps ``null_blocking=True`` → NULL (``0.0.0.0`` / ``::0``).
    HSTS is on by default (``pfb_hsts`` → ini ``python_hsts``); we set it
    explicitly. Rationale: a browser refuses the plaintext VIP sinkhole for an
    HSTS host, so NULL is the correct block.

    Self-contained: we pin a unique ``.com`` into the shipped HSTS source
    (``add_hsts_name`` → ``SHIPPED_HSTS_FILE``) rather than depend on the preload list.
    ``dnsbl_cache_stage()`` ``cp -f`` propagates it into the chroot on the reload, which
    the module re-reads hstsDB WITH our name. Paired with
    ``test_dnsbl_hsts_disabled_keeps_vip`` (same name, same VIP list, HSTS off →
    VIP) to prove this is the override, not an always-null path.
    """
    domain = h.unique_domain("hstsnull")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_hsts.txt", f"{domain}\n")
    spec = h.DnsblCase(
        aliasname="smokehsts",
        feed_url=feed_url,
        header="smokehsts",
        mode=h.DnsblMode.VIP,  # logging='enabled' → would be VIP UNLESS HSTS forces NULL
        hsts=True,  # pfb_hsts on — the override under test
    )
    with h.CaseContext(deployed_vm, spec):
        # hstsDB after enter = shipped list (no our name). Pin it, reload so the
        # module re-reads, and confirm it is in the effective set before probing.
        h.add_hsts_name(deployed_vm, domain)
        h.reload(deployed_vm, "updatednsbl")
        h.assert_hsts_loaded(deployed_vm, domain)
        a = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_null_ip(a), f"HSTS override should force A=0.0.0.0, got {a} (VIP leak?)"
        assert not h.is_vip(a), f"HSTS-preload VIP-list block must NOT be the VIP {h.DEFAULT_DNSBL_VIP4}: {a}"
        aaaa = h.dns_probe_client(client_vm, domain, "AAAA")
        assert h.is_null_ip(aaaa, null_ip="::0"), f"{domain} AAAA expected ::0, got {aaaa}"


def test_dnsbl_hsts_disabled_keeps_vip(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """Non-tautology guard: the SAME VIP-list HSTS-listed name, HSTS OFF → VIP.

    With ``pfb_hsts`` off → ini ``python_hsts=off``, pfb_unbound.py never loads
    hstsDB (``cfg["hstsDB"]`` False), so ``in_hsts`` stays False and the
    ``logging='enabled'`` (VIP) list yields the VIP even for a name we pinned into
    ``pfb_py_hsts.txt``. The name IS added to the HSTS file (then ignored) so the
    ONLY difference from ``test_dnsbl_hsts_override_forces_null`` is the toggle —
    proving that test exercises the HSTS branch, not an always-null path.
    """
    domain = h.unique_domain("hstsvip")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_hstsoff.txt", f"{domain}\n")
    spec = h.DnsblCase(
        aliasname="smokehstsoff",
        feed_url=feed_url,
        header="smokehstsoff",
        mode=h.DnsblMode.VIP,
        hsts=False,  # pfb_hsts off → HSTS branch disabled
    )
    with h.CaseContext(deployed_vm, spec):
        # Pin the name into the HSTS file too — with HSTS off it is IGNORED, so the
        # only delta vs the positive case is pfb_hsts.
        h.add_hsts_name(deployed_vm, domain)
        h.reload(deployed_vm, "updatednsbl")
        blocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(blocked), f"HSTS off: VIP-list block should be the VIP {h.DEFAULT_DNSBL_VIP4}, got {blocked}"
        assert not h.is_null_ip(blocked), f"HSTS off must NOT force NULL: {blocked}"


# IDN homoglyph protection — Confusable mode (ADR-08). The block comes from the
# matcher's TR39 mixed-script analyzer (pfb_unbound.py classify_idn), NOT a feed
# entry — the feed below is one innocuous filler so the DNSBL list/alias is real and
# python mode is active; ``idn_mode='confusable'`` is what arms the analyzer.


def test_dnsbl_idn_confusable_blocks_homoglyph_resolves_legit(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """Confusable mode blocks a cross-script homoglyph (VIP) but resolves a legit IDN.

    Scenario: ``pfb_idn='confusable'`` + ``block_malicious`` ON (default). The
    matcher decodes each ``xn--`` label, runs the TR39 analyzer per-label, and:
      * ``xn--pple-43d`` (аpple — Cyrillic U+0430 + Latin) is a confusable Latin+
        Cyrillic mix → MALICIOUS → blocked as feed ``Homoglyph`` (log_type '1',
        not HSTS) → NOERROR + the DNSBL VIP.
      * ``xn--mnchen-3ya`` (münchen — single-script Latin) is legit → NO IDN action,
        so it resolves via the controlled stub upstream (the before-state: green
        proves the analyzer is the cause of the block, not an always-block path).
    Probed on-box (``drill @127.0.0.1``); python-mode has no localhost exemption.
    NOTE: no ``control_local_data`` override on ``legit`` — a host override is served
    as local-data BEFORE the python module and would mask a broken analyzer as a
    pass (#582); egress is unblocked so the legit probe reaches the stub for real.
    """
    homoglyph = "xn--pple-43d.com"  # аpple — Latin+Cyrillic confusable → MALICIOUS
    legit = "xn--mnchen-3ya.com"  # münchen — single-script Latin → legit
    feed_url = h.write_local_feed(deployed_vm, "smoke_idn_confusable.txt", f"{h.unique_domain('idnfiller')}\n")
    spec = h.DnsblCase(
        aliasname="smokeidn",
        feed_url=feed_url,
        header="smokeidn",
        mode=h.DnsblMode.VIP,
        idn_mode="confusable",
        idn_block_malicious=True,
        idn_escalate_suspicious=False,
    )
    with h.CaseContext(deployed_vm, spec):
        # Before-state: the legit single-script IDN is NOT blocked — resolves via
        # the stub (egress unblocked so the un-blocked probe reaches it).
        h.unblock_egress()
        legit_ans = h.dns_probe_client(client_vm, legit, "A")
        assert h.resolves_to(legit_ans, STUB_DNS_A), f"legit IDN {legit} should resolve via stub, got {legit_ans}"
        assert not h.is_vip(legit_ans), f"legit IDN {legit} must NOT be homoglyph-blocked (FALSE POSITIVE): {legit_ans}"
        # The confusable homograph blocks with the DNSBL VIP.
        blocked = h.dns_probe_client(client_vm, homoglyph, "A")
        assert h.is_vip(blocked), (
            f"homoglyph {homoglyph} (Latin+Cyrillic) expected VIP {h.DEFAULT_DNSBL_VIP4}, got {blocked}"
        )


def test_dnsbl_idn_confusable_block_malicious_off_alerts_only(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """The ``block_malicious`` sub-toggle is a real branch: OFF → the SAME homograph
    only alerts (resolves), not blocks.

    Same confusable ``xn--pple-43d`` (аpple) as the positive case, but with
    ``block_malicious`` OFF: ``idn_confusable_action`` maps MALICIOUS → ALERT, so
    ``is_found`` stays False and the name resolves via the controlled stub upstream.
    Paired with the block-on case above (same input, toggle flipped) this proves it
    is the toggle, not an always-resolve path. NOTE: no ``control_local_data``
    override — it would be served as local-data BEFORE the python module and mask a
    broken toggle as a pass (#582); egress is unblocked so the probe reaches the
    stub for real.
    """
    homoglyph = "xn--pple-43d.com"  # аpple — MALICIOUS, but block_malicious is OFF
    feed_url = h.write_local_feed(deployed_vm, "smoke_idn_alert.txt", f"{h.unique_domain('idnfiller')}\n")
    spec = h.DnsblCase(
        aliasname="smokeidnalert",
        feed_url=feed_url,
        header="smokeidnalert",
        mode=h.DnsblMode.VIP,
        idn_mode="confusable",
        idn_block_malicious=False,  # malicious → ALERT only (no block)
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        ans = h.dns_probe_client(client_vm, homoglyph, "A")
        assert h.resolves_to(ans, STUB_DNS_A), f"block_malicious OFF: {homoglyph} should resolve via stub, got {ans}"
        assert not h.is_vip(ans), f"block_malicious OFF must NOT block the homograph (alert only): {ans}"


def test_dnsbl_whitelist_passthrough(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """WHITELIST: a domain on the whitelist AND in the block feed RESOLVES.

    ``suppression`` short-circuits before any block shape, so the name resolves via
    the controlled stub upstream (a true pass) — NOT NXDOMAIN/null/VIP. NOTE: no
    ``control_local_data`` override — it would be served as local-data BEFORE the
    python module and mask a broken suppression check as a pass (#582); egress is
    unblocked so the probe reaches the stub for real.
    """
    domain = h.unique_domain("allowed")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_white.txt", f"{domain}\n")
    spec = h.DnsblCase(
        aliasname="smokewhite",
        feed_url=feed_url,
        header="smokewhite",
        mode=h.DnsblMode.VIP,
        whitelist=[domain],
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        answer = h.dns_probe_client(client_vm, domain, "A")
        assert h.resolves_to(answer, STUB_DNS_A), f"whitelisted {domain} should resolve via stub, got {answer}"
        assert not h.is_vip(answer), f"whitelisted {domain} wrongly VIP-blocked: {answer}"
        assert not h.is_null_ip(answer), f"whitelisted {domain} wrongly null-IP: {answer}"


def test_dnsbl_whitelist_wildcard_not_demoted_by_www(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """WHITELIST: `.apex` plus later `www.apex` must still cover `sub.apex` (issue #3191).

    Last-wins normalisation used to demote the leading-dot wildcard to exact when a
    www-stripped line collided on the same key, so a feed block of ``sub.{apex}``
    leaked through as VIP/NULL. Exact-name passthrough would not have caught that.
    """
    apex = h.unique_domain("wlwild")
    blocked = f"sub.{apex}"
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_white_wild.txt", f"{blocked}\n")
    spec = h.DnsblCase(
        aliasname="smokewlwild",
        feed_url=feed_url,
        header="smokewlwild",
        mode=h.DnsblMode.VIP,
        whitelist=[f".{apex}", f"www.{apex}"],
    )
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()
        answer = h.dns_probe_client(client_vm, blocked, "A")
        assert h.resolves_to(answer, STUB_DNS_A), (
            f"wildcard-whitelisted {blocked} should resolve via stub, got {answer}"
        )
        assert not h.is_vip(answer), f"wildcard-whitelisted {blocked} wrongly VIP-blocked: {answer}"
        assert not h.is_null_ip(answer), f"wildcard-whitelisted {blocked} wrongly null-IP: {answer}"


# ADR-10: several bounded wait-for-apply round-trips per case (each swap blocks PHP
# until the watcher confirms the applied generation -- seconds, not the old async poll)
# plus per-case setup exceed the smoke harness's 30s per-test cap; override it.
@pytest.mark.timeout(120)
def test_dnsbl_resolve_block_unlock_relock_lifecycle(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """#51 FULL lifecycle, asserting the ACTUAL resolution at every transition:

      (a) BEFORE any list  -> the domain RESOLVES (forwarded to the stub sentinel);
      (b) added to a feed  -> BLOCKED (VIP), no longer resolves;
      (c) temporary Unlock -> RESOLVES again (forwarded to the stub sentinel);
      (d) re-Lock          -> BLOCKED again (VIP).

    Proving the domain resolves in (a) and again in (c) rules out a false-green: the
    VIP in (b)/(d) genuinely comes from the feed block, and the pass in (c) genuinely
    comes from the Unlock. The Unlock/Lock drives the real python-mode
    ``pfblockerng_alerts.php`` ``dnsbl_remove`` sequence (toggle the ``pfb_unlock`` store
    -> regenerate ``config.user_unlock`` -> reload Unbound).

    ZERO-DOWNTIME (ADR-10, #51): the reload takes the no-restart DATA FAST PATH — PHP
    patches the manifest, flips the generation sentinel, and the in-module watcher rebuilds
    + atomically swaps the snapshot (a Lock additionally targeted-flushes that one name from
    the C-cache; an Unlock needs none since #43 stopped C-caching blocks). Unbound is NOT
    restarted, so its **pid is captured before and asserted UNCHANGED after** the whole
    Unlock/Lock sequence — proving the #51 flips apply with no restart. (Before the #51 fix
    step (c) was a NO-OP — it wrote files the manifest build no longer reads — so the domain
    stayed VIP-blocked; here it must resolve again.) The helper returns only after the
    applied-generation handshake; its targeted cache flush is conditional on Lock, so each
    following DNS probe is authoritative without a restart.

    NOTE: NO ``control_local_data`` host override on the name. A host override is served
    by Unbound as ``local-data`` BEFORE the python module runs, so it would shadow the
    DNSBL block (the name would resolve to the override even in step (b)). An *allowed*
    name therefore resolves via the controlled stub upstream (``STUB_DNS_A``) — exactly
    how ``test_dns_probe_absent_resolves_via_stub`` proves a real pass. Egress is left
    OPEN in the body so the allowed probes reach the (SLIRP-local, controlled) stub;
    the block probes return the VIP locally, so there is no false-green from egress.
    """
    domain = h.unique_domain("unlock")

    # (a) BEFORE any blocklist: forwarded to the controlled stub -> resolves to the
    #     sentinel (a real, observable baseline — not yet on any feed, not blocked).
    before = h.dns_probe_client(client_vm, domain, "A")
    assert h.resolves_to(before, STUB_DNS_A), f"{domain} should resolve via stub BEFORE listing, got {before}"
    assert not h.is_vip(before) and not h.is_null_ip(before), f"{domain} unexpectedly blocked before any feed: {before}"

    # (b) Now put it on a DNSBL feed -> the SAME domain is now BLOCKED (VIP).
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_unlock.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokeunlock", feed_url=feed_url, header="smokeunlock", mode=h.DnsblMode.VIP)
    with h.CaseContext(deployed_vm, spec):
        h.unblock_egress()  # the allowed probes (a-shape) must reach the controlled stub
        # Listing the name is the feed/swap allow->block direction: the module already
        # mounted (a prior case), so first-enable applies via the no-restart swap. Flush
        # the pre-resolved answer before observing the new block.
        h.flush_unbound_name(deployed_vm, domain)
        blocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(blocked), f"{domain} still resolving after block: {blocked}"

        # NO-RESTART invariant: capture Unbound's pid before the #51 Unlock/Lock flips.
        # Each flip takes the ADR-10 zero-downtime fast path, so the pid must NOT change.
        pid_before = h.unbound_pid(deployed_vm)

        # (c) Temporary Unlock -> resolves again (forwarded to the stub sentinel).
        #     A VIP here would be the #51 no-op (unlock never reaching the build).
        #     The helper returns only after the applied-generation handshake.
        h.dnsbl_alert_lock_toggle(deployed_vm, domain, "unlock")
        unlocked = h.dns_probe_client(client_vm, domain, "A")
        assert not h.is_vip(unlocked) and not h.is_null_ip(unlocked), (
            f"unlocked {domain} still VIP-blocked (the #51 no-op): {unlocked}"
        )

        # (d) Re-Lock -> the temporary allow is removed: blocked again (VIP). allow->block
        #     here clears the prior resolved answer via the caller-owned targeted C-cache
        #     flush, so the VIP block is observable.
        h.dnsbl_alert_lock_toggle(deployed_vm, domain, "lock")
        relocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(relocked), f"re-locked {domain} still resolving: {relocked}"

        # The whole Unlock/Lock sequence applied with NO restart: pid unchanged.
        pid_after = h.unbound_pid(deployed_vm)
        assert pid_after == pid_before, (
            f"#51 Unlock/Lock must apply via the no-restart zero-downtime swap, but Unbound "
            f"restarted: pid {pid_before} -> {pid_after}"
        )


# The ADR-10 sentinel PHP flips to wake the reload-watcher (pfblockerng.inc:6001);
# fixed host path (dnsbldir='/var/unbound').
_ADR10_SENTINEL = "/var/unbound/pfb_py_reload"
# The daemon-suppression marker pfb_reload_unbound() touches at the top of the fast
# path -- $pfb['dnsbl_file'] . '.sync' (pfblockerng.inc:153 dnsbl_file + inc:~7466).
_ADR10_SYNC_MARKER = "/var/unbound/pfb_dnsbl.sync"


@pytest.mark.timeout(180)  # ADR-10: this forces the restart FALLBACK (a full Unbound restart).
def test_dnsbl_sentinel_flip_failure_clears_sync_marker(deployed_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """ADR-10 fallback: a failed sentinel flip must NOT leak the '.sync' daemon-suppression
    marker (issue #713 bug 3).

    ``pfb_reload_unbound()``'s zero-downtime fast path touches ``<dnsbl_file>.sync`` (to
    suppress the DNSBL Queries daemon's control-socket use during the swap) BEFORE
    attempting the sentinel flip. On a successful swap it clears that marker itself before
    returning -- the #51 alerts-page caller (``pfblockerng_alerts.php``) has NO later
    ``clear_work_files`` call (unlike the CLI ``update``/``updatednsbl`` verbs, whose
    ``pfb_update_unbound()`` always clears it at the end regardless of which branch ran),
    so the marker must be cleared on every exit from the fast path, not just the happy
    one. Before this fix, BOTH fallback branches ("sentinel flip failed" and "swap not
    confirmed in time") fell through to the restart WITHOUT clearing it, leaking a
    suppressed DNSBL Queries daemon until the next full update.

    This pins the "sentinel flip failed" branch specifically: it fails SYNCHRONOUSLY
    (no 30s wait) and never touches the DNSBL manifest, so it is safe to induce on the
    shared session VM. The ADR-10 sentinel (``/var/unbound/pfb_py_reload``) is replaced
    with a DIRECTORY, so ``pfb_unbound_py_atomic_write()``'s publishing ``rename()`` fails
    deterministically (EISDIR) -- the manifest itself is untouched, so the restart's
    cold-start rebuild that follows is unaffected. The #51 sequence is replayed via
    ``pfSsh.php`` exactly as ``pfblockerng_alerts.php``'s ``dnsbl_remove`` handler does
    (mirroring ``helpers.dnsbl_alert_lock_toggle``, minus its trailing swap-applied wait --
    no swap occurs on this branch).

    Given a DNSBL-listed domain already blocked (VIP) by the CaseContext setup,
    When the ADR-10 sentinel is corrupted and a #51 temporary Unlock fires -- taking the
      fast path, which fails to flip and falls back to a full Unbound restart --
    Then the "sentinel flip failed" fallback log line appears (proving the branch under
      test actually ran), Unbound genuinely restarted (pid changed), and the '.sync'
      marker is ABSENT afterward -- the regression this fix guards.

    Teardown restores the sentinel to its ORIGINAL content (captured before corruption --
    never a fresh '1': the in-module watcher tracks a monotonically non-decreasing
    generation in memory, so resetting to a lower/absent value would silently desync
    every LATER fast-path swap in this session VM) and PROVES the fast path still works
    by running one more ordinary #51 action and relying on
    ``dnsbl_alert_lock_toggle``'s own swap-applied wait (raises loudly on timeout) -- so a
    bad restore fails HERE, not as a mysterious later test failure.
    """
    domain = h.unique_domain("sentinelfail")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_sentinelfail.txt", f"{domain}\n")
    spec = h.DnsblCase(
        aliasname="smokesentinelfail", feed_url=feed_url, header="smokesentinelfail", mode=h.DnsblMode.VIP
    )
    with h.CaseContext(deployed_vm, spec):
        # Given: the domain is already VIP-blocked by CaseContext's own (healthy) reload.
        blocked_before = h.dns_probe(deployed_vm, domain, "A")
        assert h.is_vip(blocked_before), (
            f"{domain} expected VIP block before the sentinel corruption, got {blocked_before}"
        )

        pid_before = h.unbound_pid(deployed_vm)
        fail_log_before = h.count_log_marker(deployed_vm, h.PFB_LOG, "ADR-10: sentinel flip failed")
        # Pre-condition, not the regression under test: a marker already present here
        # would mean an EARLIER case/module leaked it, not this one.
        assert not h.hook_marker_exists(deployed_vm, _ADR10_SYNC_MARKER), (
            f"'.sync' marker unexpectedly present BEFORE this test runs: {_ADR10_SYNC_MARKER} "
            f"-- an earlier case/module leaked it (not this test's regression)"
        )

        # Capture the sentinel's PRIOR content (for restoration), then corrupt it.
        capture = h.php_eval(
            deployed_vm,
            f"$s = {h._php_str(_ADR10_SENTINEL)};\n"
            "$prior = @file_get_contents($s);\n"
            f"echo ($prior === FALSE) ? 'ABSENT' : "
            f"({h._php_str(h._CFG_VAL_OPEN)} . $prior . {h._php_str(h._CFG_VAL_CLOSE)});\n"
            "@unlink($s);\n"
            "@mkdir($s, 0755);\n"
            "@chown($s, 'unbound'); @chgrp($s, 'unbound');\n"
            "echo '|CORRUPTED';",
            timeout=30.0,
        )
        assert "CORRUPTED" in capture.stdout, (
            f"failed to corrupt the ADR-10 sentinel: rc={capture.returncode} {capture.stderr!r} {capture.stdout!r}"
        )
        prior_start = capture.stdout.find(h._CFG_VAL_OPEN)
        prior_end = capture.stdout.find(h._CFG_VAL_CLOSE)
        prior_sentinel_content = None
        if prior_start != -1 and prior_end != -1:
            prior_sentinel_content = capture.stdout[prior_start + len(h._CFG_VAL_OPEN) : prior_end]

        try:
            # When: replay the #51 alerts-page temporary-Unlock sequence. The corrupted
            # sentinel makes pfb_unbound_py_flip_sentinel() fail, so pfb_reload_unbound()
            # falls back to pfb_stop_start_unbound() -- a REAL restart with the
            # UNCORRUPTED, freshly-published manifest (only the sentinel was touched), so
            # the restart's cold-start rebuild is unaffected.
            snippet = (
                "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
                "pfb_global();\n"
                "$ua = pfb_dnsbl_unlock_action('unlock');\n"
                "$u = pfb_unlock('read', 'dnsbl', '', '', '');\n"
                f"pfb_unlock($ua['mode'], 'dnsbl', $u, {h._php_str(domain)}, 'python');\n"
                "pfb_unbound_python_sources_unlock();\n"
                "pfb_reload_unbound('enabled', FALSE, TRUE);\n"
                "echo 'OK';"
            )
            result = h.php_eval(deployed_vm, snippet, timeout=150.0)
            assert result.returncode == 0 and "OK" in result.stdout, (
                f"#51 unlock (sentinel-flip-failure replay) failed: rc={result.returncode} "
                f"{result.stderr!r} {result.stdout!r}"
            )

            # Then: Unbound is back up (the fallback restarted it) before any further check.
            h.wait_unbound_ready(deployed_vm)

            # Then: the fallback branch under test actually ran (not a false pass from a
            # differently-shaped failure) -- the "sentinel flip failed" line is NEW.
            fail_log_after = h.count_log_marker(deployed_vm, h.PFB_LOG, "ADR-10: sentinel flip failed")
            assert fail_log_after > fail_log_before, (
                f"expected a NEW 'ADR-10: sentinel flip failed' line in {h.PFB_LOG} "
                f"(before={fail_log_before}, after={fail_log_after}) -- the sentinel corruption "
                f"did not drive pfb_reload_unbound() into the branch under test"
            )

            # Then: it genuinely fell back to a RESTART (pid changed) -- the fallback this
            # fix's comment describes, not some other no-op path.
            pid_after = h.unbound_pid(deployed_vm)
            assert pid_after != pid_before, (
                f"expected the sentinel-flip-failure fallback to RESTART Unbound, but pid was "
                f"unchanged ({pid_before}) -- the restart fallback did not run"
            )

            # Then: the '.sync' daemon-suppression marker touched at the top of the fast
            # path must NOT be left behind -- this IS the regression (issue #713 bug 3).
            leaked = h.hook_marker_exists(deployed_vm, _ADR10_SYNC_MARKER)
            assert not leaked, (
                f"'.sync' marker leaked after the sentinel-flip-failure fallback: {_ADR10_SYNC_MARKER} "
                f"-- the DNSBL Queries daemon stays suppressed until the next full update"
            )
        finally:
            # Restore the sentinel to its ORIGINAL content -- never a fresh value (see
            # docstring: a lower/absent generation would desync the in-memory watcher).
            restore_snippet = f"$s = {h._php_str(_ADR10_SENTINEL)};\nif (is_dir($s)) {{ @rmdir($s); }}\n"
            if prior_sentinel_content is not None:
                restore_snippet += (
                    f"if (!file_exists($s)) {{ file_put_contents($s, {h._php_str(prior_sentinel_content)}); "
                    "@chown($s, 'unbound'); @chgrp($s, 'unbound'); }\n"
                )
            restore_snippet += "echo (is_dir($s) ? 'STILL_DIR' : 'RESTORED');"
            restore = h.php_eval(deployed_vm, restore_snippet, timeout=30.0)
            assert "RESTORED" in restore.stdout, (
                f"failed to restore the ADR-10 sentinel after corrupting it: "
                f"rc={restore.returncode} {restore.stderr!r} {restore.stdout!r} -- "
                f"the session VM's ADR-10 fast path is left broken for later tests"
            )

            # Prove the fast path genuinely still works post-restore: one more ordinary
            # #51 action (re-Lock; the domain is presently unlocked) must take the swap.
            # dnsbl_alert_lock_toggle raises loudly on a swap-applied timeout, so a bad
            # restore (a desynced generation counter) surfaces HERE, not as a later
            # test's unrelated-looking failure.
            h.dnsbl_alert_lock_toggle(deployed_vm, domain, "lock")


@pytest.mark.timeout(120)  # ADR-10: multiple wait-for-apply round-trips > the 30s smoke cap.
def test_dnsbl_temp_unlock_cleared_by_force_update(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """#51: a temporary Unlock is re-locked by a Cron/Force update — even with NO feed
    change (parity with main).

    A pending temporary-unlock store forces the reload path regardless of feed changes
    (``inc:8806`` ``|| file_exists($pfb['dnsbl_unlock'])``); that path drops the store
    and clears the manifest's ``config.user_unlock`` (``inc:3451`` ->
    ``pfb_unbound_python_sources_unlock``), so the re-read whiteDB no longer allows the
    domain and it is re-blocked. On ``main`` the equivalent re-lock is the ungated
    whitelist regeneration; before this fix devel only cleared ``user_unlock`` on a
    feed-change rebuild, so a no-change Force left the unlock live (the regression this
    run caught). A plain ``update`` over the UNCHANGED feed is therefore enough.

    ZERO-DOWNTIME (ADR-10): both the #51 Unlock AND the config-clean Force ``update`` are
    pure DNSBL-DATA updates in python mode, so each takes the no-restart fast path (flip
    the sentinel -> the watcher rebuilds + atomically swaps). Unbound's **pid is captured
    before and asserted UNCHANGED after** both operations — proving the re-lock applies with
    no restart. The Force update is driven with ``data_path=True`` so the helper waits on
    the swap-applied log line (not restart readiness), and the re-lock decision is observed
    via the first DNS probe after the helper's applied-generation return (the Force update's
    allow->block re-lock clears the prior resolved answer because the pending-unlock-store
    reload path re-applies the feed block).
    """
    domain = h.unique_domain("unlocktmp")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_unlocktmp.txt", f"{domain}\n")
    # No host override on the name — it would shadow the DNSBL block (served as
    # local-data before the python module); an allowed name resolves via the stub.
    spec = h.DnsblCase(aliasname="smokeunlocktmp", feed_url=feed_url, header="smokeunlocktmp", mode=h.DnsblMode.VIP)
    with h.CaseContext(deployed_vm, spec), h.DnsblCacheFlushEnabled(deployed_vm):
        # Egress OPEN: the update path deadlocks under a dark egress, and the allowed
        # (unlock) probe must reach the controlled stub. The block probes return the VIP
        # locally, so there is no false-green from leaving egress open.
        h.unblock_egress()
        # Blocked by the feed -> VIP (the "before" of the Unlock operation).
        blocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(blocked), f"{domain} expected VIP block, got {blocked}"

        # NO-RESTART invariant: capture pid before the Unlock + Force-update re-lock.
        pid_before = h.unbound_pid(deployed_vm)

        # Unlock -> resolves again through the stub sentinel. The helper waits for the
        # applied-generation handshake but flushes the native cache only for Lock.
        h.dnsbl_alert_lock_toggle(deployed_vm, domain, "unlock")
        unlocked = h.dns_probe_client(client_vm, domain, "A")
        assert not h.is_vip(unlocked) and not h.is_null_ip(unlocked), f"unlocked {domain} still VIP-blocked: {unlocked}"

        # A Cron/Force update over the UNCHANGED feed re-locks it: the pending unlock store
        # forces the reload + clears the manifest's user_unlock. It is a config-clean
        # DNSBL-data update -> the no-restart fast path (data_path=True waits on the swap).
        h.reload(deployed_vm, "update", data_path=True)
        # The enabled post-handshake full-cache flush clears the prior resolved answer
        # before the swapped re-block is observed.
        relocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(relocked), f"re-locked {domain} still resolving: {relocked}"

        # Both the Unlock and the Force-update re-lock applied with NO restart: pid unchanged.
        pid_after = h.unbound_pid(deployed_vm)
        assert pid_after == pid_before, (
            f"#51 Unlock + Cron/Force re-lock must apply via the no-restart swap, but Unbound "
            f"restarted: pid {pid_before} -> {pid_after}"
        )


# --------------------------------------------------------------------------- #
# 2b) ADR-10 zero-downtime DNSBL — no-restart data path, config-restart fork,
#     fail-closed. Automates the §7 maintainer smoke checklist. The hard proof is
#     Unbound's pid: UNCHANGED across a DATA update (the swap reuses the running
#     process), CHANGED across a CONFIG update (the restart fork). Each case asserts
#     the BEFORE-state and the pid invariant (CLAUDE.md test-coverage rules).
# --------------------------------------------------------------------------- #


@pytest.mark.timeout(120)  # ADR-10: setup restart + a wait-for-apply swap > the 30s smoke cap.
def test_dnsbl_feed_update_no_restart(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """A feed-content DNSBL update applies WITHOUT restarting Unbound (ADR-10 zero-downtime).

    Branch-coverage partner of ``test_dnsbl_config_change_restarts`` (data fork vs config
    fork). Full before/after with the pid invariant:

    * BEFORE: a name NOT in the feed RESOLVES (forwarded to the stub sentinel) — the
      list is live but does not yet contain it. (Asserted, so the later block is proven
      to come from the feed edit, not a pre-existing state.)
    * APPLY: add the name to the SAME local feed file and force a full ``update``. Feeds
      are cached and re-fetched only on a force (the ``reset``/force-update precedent —
      see ``test_dnsbl_temp_unlock_cleared_by_force_update``). A config-clean feed/cron
      update in python mode routes through the no-restart data fast path
      (``pfb_update_unbound`` -> ``pfb_reload_unbound($mode, $pfbpython, $datapath)``),
      so PHP flips the sentinel and the watcher swaps the snapshot. The bulk
      caller then clears the full resolver cache after the applied-generation handshake
      because this test explicitly enables the default-off cache-flush option.
    * AFTER: the name is BLOCKED (VIP), Unbound's pid is UNCHANGED (no restart), and the
      pfBlockerNG log gained a ``zero-downtime swap`` fast-path line.

    NO-FALLBACK NOTE: a config-clean feed-content re-fetch reliably takes the no-restart
    path. The enabled post-handshake full cache flush removes the name's prior resolved answer
    before the first post-reload probe observes the swapped block.
    """
    domain = h.unique_domain("feedupd")
    other = h.unique_domain("feedupd-filler")
    # Start with a feed that does NOT contain the target (only an unrelated filler line),
    # so the list is live but the target is not yet blocked.
    feed_name = "smoke_dnsbl_feedupd.txt"
    feed_url = h.write_local_feed(deployed_vm, feed_name, f"{other}\n")
    spec = h.DnsblCase(aliasname="smokefeedupd", feed_url=feed_url, header="smokefeedupd", mode=h.DnsblMode.VIP)
    with h.CaseContext(deployed_vm, spec), h.DnsblCacheFlushEnabled(deployed_vm):
        h.unblock_egress()  # the allowed (before-state) probe must reach the controlled stub

        # BEFORE: the target is not on the feed yet -> it RESOLVES via the stub sentinel.
        before = h.dns_probe_client(client_vm, domain, "A")
        assert h.resolves_to(before, STUB_DNS_A), f"{domain} should resolve via stub BEFORE the feed edit, got {before}"
        assert not h.is_vip(before), f"{domain} unexpectedly VIP-blocked before being listed: {before}"

        # NO-RESTART invariant + fast-path-log proof: capture pid and the swap-log baseline.
        pid_before = h.unbound_pid(deployed_vm)
        swap_before = h.count_log_marker(deployed_vm, h.PFB_LOG, h.SWAP_LOG_MARKER)

        # APPLY: add the target to the feed and force a full update (re-fetches the edited
        # local feed). data_path=True -> the no-restart fast path; the helper waits on the
        # swap-applied log line and RAISES if the restart fallback was taken instead.
        h.write_local_feed(deployed_vm, feed_name, f"{other}\n{domain}\n")
        # Invalidate the per-feed cache so the full update RE-READS the edited local feed
        # (pfBlockerNG reuses the cached '.txt' otherwise -> the edit never reaches the
        # manifest and no swap fires). This is the config-clean data update the swap targets.
        h.force_dnsbl_refetch(deployed_vm, spec.header)
        h.reload(deployed_vm, "update", data_path=True)

        # Reload returns only after the generation is applied. Probe FIRST so this
        # assertion cannot wait through a DNS TTL while unrelated probes run.
        blocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(blocked), f"{domain} still not VIP-blocked after feed update: {blocked}"
        assert not h.resolves_to(blocked, STUB_DNS_A), f"{domain} still resolving after the feed block: {blocked}"

        fsync_probe = h.php_eval(
            deployed_vm,
            "$dir = '/var/unbound/.pfb1357-fsync-' . getmypid(); $step = 'mkdir';\n"
            "$ok = @mkdir($dir, 0700);\n"
            "if ($ok) { $step = 'write'; $ok = file_put_contents($dir . '/before', 'x') === 1; }\n"
            "if ($ok) { $step = 'rename'; $ok = @rename($dir . '/before', $dir . '/after'); }\n"
            "$fh = FALSE;\n"
            "if ($ok) { $step = 'open-dir'; $fh = @fopen($dir, 'r'); $ok = $fh !== FALSE; }\n"
            "if ($ok) { $step = 'fsync-dir'; $ok = @fsync($fh); }\n"
            "$error = $ok ? NULL : error_get_last();\n"
            "if (is_resource($fh)) { fclose($fh); }\n"
            "@unlink($dir . '/before'); @unlink($dir . '/after'); @rmdir($dir);\n"
            "echo '<<PFB1357>>' . json_encode(array('ok' => $ok, 'step' => $step, 'error' => $error)) . '<<END1357>>';",
            timeout=30.0,
        )
        assert fsync_probe.returncode == 0, fsync_probe.stderr
        fsync_result = json.loads(fsync_probe.stdout.split("<<PFB1357>>", 1)[1].split("<<END1357>>", 1)[0])
        print(f"[smoke] #1357 FreeBSD directory fsync probe: {fsync_result}")
        assert fsync_result["ok"] is True, f"FreeBSD directory fsync failed: {fsync_result!r}"

        generation_probe = h.php_eval(
            deployed_vm,
            "$m = json_decode(file_get_contents('/var/unbound/pfb_py_sources.json'), TRUE);\n"
            "$dirs = array(); $missing = array(); $staged = array();\n"
            "foreach (($m['feeds'] ?? array()) as $row) {\n"
            "  $raw = $row['raw'] ?? ''; $dir = dirname($raw); $dirs[$dir] = TRUE;\n"
            "  if (strpos($raw, 'pfb_py_raw.stage.') !== FALSE) { $staged[] = $raw; }\n"
            "  if (!is_file('/var/unbound/' . $raw)) { $missing[] = $raw; }\n"
            "}\n"
            "echo '<<PFB1357>>' . json_encode(array(\n"
            "  'dirs' => array_keys($dirs), 'missing' => $missing, 'staged' => $staged\n"
            ")) . '<<END1357>>';",
            timeout=30.0,
        )
        assert generation_probe.returncode == 0, generation_probe.stderr
        generation = json.loads(generation_probe.stdout.split("<<PFB1357>>", 1)[1].split("<<END1357>>", 1)[0])
        assert len(generation["dirs"]) == 1, f"feed raws span generations: {generation!r}"
        assert re.fullmatch(r"pfb_py_raw\.[0-9a-f]{32}", generation["dirs"][0]), generation
        assert generation["missing"] == [], f"published manifest has missing raw refs: {generation!r}"
        assert generation["staged"] == [], f"published manifest references staging: {generation!r}"

        # AFTER: pid unchanged (no restart) AND a fresh fast-path swap line was logged.
        pid_after = h.unbound_pid(deployed_vm)
        assert pid_after == pid_before, (
            f"a feed DNSBL update must take the no-restart zero-downtime swap, but Unbound "
            f"restarted: pid {pid_before} -> {pid_after}"
        )
        swap_after = h.count_log_marker(deployed_vm, h.PFB_LOG, h.SWAP_LOG_MARKER)
        assert swap_after > swap_before, (
            f"no new '{h.SWAP_LOG_MARKER}' fast-path line logged for the feed update "
            f"(before={swap_before}, after={swap_after}) — the data fast path did not run"
        )


@pytest.mark.timeout(120)  # ADR-10: two full Unbound restarts (disable + enable) > the 30s cap.
def test_dnsbl_config_change_restarts(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """A CONFIG change DOES restart Unbound — the other fork of the data/config split.

    Branch-coverage partner of ``test_dnsbl_feed_update_no_restart``: ADR-10 keeps the
    restart for a config change (unbound.conf/ini/mode regenerated), only DNSBL DATA is
    zero-downtime. Disabling then re-enabling the DNSBL component toggles
    ``pfb_dnsbl``/the python integration, which regenerates Unbound's config and forces a
    restart (``$pfbpython`` TRUE -> ``$datapath`` FALSE -> ``pfb_stop_start_unbound``).
    The proof is the pid CHANGING.

    Before/after with the pid invariant:

    * BEFORE: DNSBL is live with the name blocked (VIP) — capture Unbound's pid.
    * CONFIG CHANGE: disable DNSBL (``pfb_dnsbl`` off) + ``updatednsbl`` (regenerates
      unbound.conf without the python module -> restart), then re-enable + ``updatednsbl``
      (regenerates WITH it -> restart). Both are config changes, so each restarts.
    * AFTER: Unbound's pid has CHANGED at least once (a genuine restart happened), proving
      the config fork does NOT take the no-restart data path. The name blocks again (the
      list is restored).

    Teardown (``CaseContext.__exit__`` -> ``reset``) restores ``pfb_dnsbl`` on via the
    normal config, so the rest of the matrix runs against its baseline.
    """
    domain = h.unique_domain("cfgrestart")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_cfgrestart.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokecfgrestart", feed_url=feed_url, header="smokecfgrestart", mode=h.DnsblMode.VIP)
    with h.CaseContext(deployed_vm, spec):
        # BEFORE: the name is blocked (VIP) and DNSBL is live. Capture the running pid.
        blocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(blocked), f"{domain} expected VIP block before the config change, got {blocked}"
        pid_before = h.unbound_pid(deployed_vm)

        # CONFIG CHANGE: disable DNSBL -> regenerates unbound.conf (drops the python
        # module) -> restart. These reloads are NOT data_path: a config change keeps the
        # restart, so wait on restart readiness (the default reload() path).
        h.set_dnsbl_enabled(deployed_vm, False)
        h.reload(deployed_vm, "updatednsbl")
        pid_mid = h.unbound_pid(deployed_vm)
        assert pid_mid != pid_before, (
            f"disabling DNSBL is a config change and MUST restart Unbound, but pid was "
            f"unchanged ({pid_before}) — the config fork wrongly took the no-restart path"
        )

        # Re-enable DNSBL -> regenerates unbound.conf WITH the python module -> restart.
        h.set_dnsbl_enabled(deployed_vm, True)
        h.reload(deployed_vm, "updatednsbl")
        pid_after = h.unbound_pid(deployed_vm)
        assert pid_after != pid_mid, (
            f"re-enabling DNSBL is a config change and MUST restart Unbound, but pid was unchanged ({pid_mid})"
        )
        # The list is restored: the name blocks again after the config round-trip.
        reblocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(reblocked), f"{domain} expected VIP block after re-enabling DNSBL, got {reblocked}"


@pytest.mark.timeout(120)  # ADR-10: setup + a watcher build-fail observation window > the 30s cap.
def test_dnsbl_fail_closed_broken_manifest(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """A broken manifest does NOT swap — the last-good lists keep serving (ADR-10 fail-closed).

    The ADR-10 safety contract: if a rebuild fails (bad/partial manifest), the watcher keeps
    the OLD snapshot live and never swaps to an empty/partial set ("never fail open to no
    blocking"). Before/after with the pid invariant:

    * BEFORE: the name is BLOCKED (VIP) — the last-good snapshot. Capture Unbound's pid and
      the py_error.log baseline.
    * CORRUPT + TRIGGER: overwrite ``/var/unbound/pfb_py_sources.json`` with invalid JSON
      (preserving unbound:unbound ownership so the chrooted module can still OPEN it — the
      failure must be a PARSE failure, not a permission one), then bump the generation
      sentinel (``/var/unbound/pfb_py_reload`` -> current+1) to trigger the watcher. The
      build fails (``dnsbl_build_from_manifest`` logs "Failed to load DNSBL manifest" and
      returns None -> ``rebuild_and_swap`` keeps the old snapshot).
    * AFTER: the name STILL BLOCKS (old snapshot kept), Unbound is still UP (``unbound-control
      status`` ok) with its pid UNCHANGED (no restart, no crash), and py_error.log gained a
      ``Failed to load DNSBL manifest`` (or ``keeping current snapshot``) line.

    Teardown restores a clean state: a real ``reset`` (clear* + forced ``update``) rewrites a
    valid manifest, so the next case starts from the baseline.
    """
    domain = h.unique_domain("failclosed")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_failclosed.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokefailclosed", feed_url=feed_url, header="smokefailclosed", mode=h.DnsblMode.VIP)
    with h.CaseContext(deployed_vm, spec):
        # BEFORE: the name is blocked (VIP) by the last-good snapshot.
        blocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(blocked), f"{domain} expected VIP block before corrupting the manifest, got {blocked}"
        pid_before = h.unbound_pid(deployed_vm)
        pyerr_before = h.count_log_marker(deployed_vm, h.PY_ERROR_LOG, "Failed to load DNSBL manifest")

        # CORRUPT the manifest + bump the sentinel via PHP (pfSsh.php) — NOT a raw SSH shell
        # string: pfSense's root login shell is tcsh, which lacks POSIX ``$(...)``/``case``/
        # ``$((…))``; PHP gives deterministic file ops and ownership. Write invalid JSON
        # (a PARSE error, not a permission one), keep unbound:unbound ownership so the
        # chrooted module can still OPEN it, then write generation current+1 into the
        # sentinel (the watcher swaps only on a STRICT advance) to trigger the failing build.
        snippet = (
            "$m = '/var/unbound/pfb_py_sources.json';\n"
            "file_put_contents($m, '{ this is not valid json');\n"
            "@chown($m, 'unbound'); @chgrp($m, 'unbound');\n"
            "$s = '/var/unbound/pfb_py_reload';\n"
            "$raw = @file_get_contents($s);\n"
            '$cur = ($raw !== FALSE) ? (int) strtok($raw, "\\n") : 0;\n'
            'file_put_contents($s, ($cur + 1) . "\\n");\n'
            "@chown($s, 'unbound'); @chgrp($s, 'unbound');\n"
            "echo 'OK';"
        )
        res = h.php_eval(deployed_vm, snippet, timeout=60)
        assert "OK" in res.stdout, f"failed to corrupt manifest / bump sentinel: rc={res.returncode} {res.stderr!r}"

        # Give the watcher a bounded window to wake, fail the build, and log it — then assert
        # the fail-closed outcome. py_error.log gaining the manifest-load failure line proves
        # the build was attempted AND failed (not silently skipped).
        def _pyerr_logged(_a: h.DnsAnswer) -> bool:
            now = h.count_log_marker(deployed_vm, h.PY_ERROR_LOG, "Failed to load DNSBL manifest")
            return now > pyerr_before

        # dns_probe_client_until polls the (still-blocked) name; the predicate also confirms
        # the py_error line appeared — both must hold within the window (raises otherwise).
        still = h.dns_probe_client_until(
            client_vm,
            domain,
            lambda a: h.is_vip(a) and _pyerr_logged(a),
            timeout=45.0,
        )
        assert h.is_vip(still), f"fail-closed: {domain} must STILL block on the old snapshot, got {still}"

        # Unbound is still UP and was NOT restarted by the failed build.
        h.wait_unbound_ready(deployed_vm)
        pid_after = h.unbound_pid(deployed_vm)
        assert pid_after == pid_before, (
            f"a failed (fail-closed) build must keep the running resolver: Unbound pid changed "
            f"{pid_before} -> {pid_after}"
        )
        pyerr_after = h.count_log_marker(deployed_vm, h.PY_ERROR_LOG, "Failed to load DNSBL manifest")
        assert pyerr_after > pyerr_before, (
            f"expected a 'Failed to load DNSBL manifest' line in {h.PY_ERROR_LOG} "
            f"(before={pyerr_before}, after={pyerr_after}) — the broken-manifest build was not logged"
        )


_RET_OPEN = "<<<RET>>>"
_RET_CLOSE = "<<<ENDRET>>>"
_SYNC_OPEN = "<<<SYNC>>>"
_SYNC_CLOSE = "<<<ENDSYNC>>>"
_INFLIGHT_LINE = "swap still in flight"


def _delimited(out: str, opening: str, closing: str) -> str:
    start = out.find(opening)
    end = out.find(closing)
    if start == -1 or end == -1:
        raise RuntimeError(f"no delimited value in pfSsh.php output ({opening!r}..{closing!r}): {out[-500:]!r}")
    return out[start + len(opening) : end]


def _open_apply_ledger_count(vm: SmokeVM) -> int:
    """Count open ADR-61 entries for the EXACT (dnsbl, dnsbl, apply) key.

    Filtered, not a bare group count: the dnsbl group also carries download-stage
    records, and an unrelated open download would let the apply assertion pass
    without the apply entry ever opening.
    """
    expr = (
        "count(array_filter(pfb_sync_status_list_open($GLOBALS['pfb']['dbdir'], 'dnsbl'), "
        "static fn($e) => ($e['item'] ?? '') === 'dnsbl' && ($e['stage'] ?? '') === 'apply'))"
    )
    return int(
        h._php_read_scalar(  # noqa: SLF001 -- suite-internal helper, used the same way elsewhere here
            vm,
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\npfb_global();",
            expr,
        )
    )


# The seam-shrunk budget (1 s) plus the watcher's fail-closed build window; the pfSsh.php
# reload round-trip itself is the long pole.
@pytest.mark.timeout(120)
def test_datapath_swap_budget_expiry_keeps_resolver_serving(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """#3200: a datapath swap that does not confirm in time must NOT restart Unbound.

    The reload-watcher applies the generation independently of PHP's wait, so an expired
    budget is a self-unlock, never a failure verdict: the previous snapshot keeps serving
    while the swap stays in flight, and the ADR-61 tick reconciliation re-publishes until
    it converges. Deterministic seat method: corrupt the manifest (parse failure with
    unbound:unbound ownership preserved — the same trick as
    ``test_dnsbl_fail_closed_broken_manifest``) so the applied marker can never advance,
    then drive the REAL ``pfb_reload_unbound('enabled', FALSE, TRUE)`` fast path
    under the test-only budget seam (``$GLOBALS['pfb_test_swap_wait_s'] = 1``) so the
    wait expires deterministically into the in-flight branch.

    * BEFORE: the name is BLOCKED (VIP). Capture the pid, the fast-path / in-flight /
      stop / fallback log baselines, and the open apply-ledger count.
    * TRIGGER: corrupt the manifest, then run the reload with the 1 s seam budget.
    * AFTER: the reload returned FALSE, ``.sync`` is cleared, the fast-path AND
      in-flight lines were logged, ``Stopping Unbound Resolver`` and
      ``falling back to Unbound restart`` were NOT, the ADR-61 apply-ledger entry is
      OPEN, the name STILL blocks on the old snapshot, and Unbound's pid is UNCHANGED.
    """
    domain = h.unique_domain("inflight")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_inflight.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokeinflight", feed_url=feed_url, header="smokeinflight", mode=h.DnsblMode.VIP)
    with h.CaseContext(deployed_vm, spec):
        # BEFORE: the name is blocked (VIP) by the live snapshot; capture every baseline.
        blocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(blocked), f"{domain} expected VIP block before the forced expiry, got {blocked}"
        pid_before = h.unbound_pid(deployed_vm)
        swap_before = h.count_log_marker(deployed_vm, h.PFB_LOG, h.SWAP_LOG_MARKER)
        inflight_before = h.count_log_marker(deployed_vm, h.PFB_LOG, _INFLIGHT_LINE)
        stop_before = h.count_log_marker(deployed_vm, h.PFB_LOG, "Stopping Unbound Resolver")
        fallback_before = h.count_log_marker(deployed_vm, h.PFB_LOG, "falling back to Unbound restart")
        ledger_before = _open_apply_ledger_count(deployed_vm)

        # CORRUPT the manifest: a PARSE failure (ownership preserved so the chrooted
        # module can still open it), so the watcher's rebuild fail-closes and the
        # applied marker freezes no matter how long anyone waits.
        corrupt = (
            "$m = '/var/unbound/pfb_py_sources.json';\n"
            "file_put_contents($m, '{ this is not valid json');\n"
            "@chown($m, 'unbound'); @chgrp($m, 'unbound');\n"
            "echo 'OK';"
        )
        res = h.php_eval(deployed_vm, corrupt, timeout=60)
        assert "OK" in res.stdout, f"failed to corrupt the manifest: rc={res.returncode} {res.stderr!r}"

        # TRIGGER: the real production fast path under the 1 s test-only budget seam.
        # pfb_reload_unbound() flips the sentinel itself; the watcher cannot apply, so
        # the wait deterministically expires into the in-flight branch.
        reload_snippet = (
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
            "pfb_global();\n"
            "$GLOBALS['pfb_test_swap_wait_s'] = 1;\n"
            "$ret = pfb_reload_unbound('enabled', FALSE, TRUE);\n"
            f"echo '{_RET_OPEN}' . var_export($ret, TRUE) . '{_RET_CLOSE}';\n"
            f"echo '{_SYNC_OPEN}' . var_export("
            "file_exists($GLOBALS['pfb']['dnsbl_file'] . '.sync'), TRUE) . "
            f"'{_SYNC_CLOSE}';\n"
        )
        res = h.php_eval(deployed_vm, reload_snippet, timeout=120)
        ret = _delimited(res.stdout, _RET_OPEN, _RET_CLOSE)
        sync_left = _delimited(res.stdout, _SYNC_OPEN, _SYNC_CLOSE)
        assert ret == "false", (
            f"an unconfirmed swap must return FALSE (callers skip flushes on not-live data), got {ret!r}"
        )
        assert sync_left == "false", (
            "the in-flight return must clear the .sync daemon-suppression marker (issue #713 bug 3)"
        )

        # The in-flight line is the row's core signal: wait for it while confirming the
        # old snapshot still serves (combined predicate, fail-closed-row idiom).
        def _inflight_and_blocked(_a: h.DnsAnswer) -> bool:
            return h.is_vip(_a) and h.count_log_marker(deployed_vm, h.PFB_LOG, _INFLIGHT_LINE) > inflight_before

        still = h.dns_probe_client_until(client_vm, domain, _inflight_and_blocked, timeout=45.0)
        assert h.is_vip(still), f"the previous snapshot must keep serving during the in-flight swap, got {still}"

        # THE #3200 INVARIANT: no restart, no fallback, exactly one fresh swap line.
        pid_after = h.unbound_pid(deployed_vm)
        assert pid_after == pid_before, (
            f"a budget-expired datapath swap must NEVER restart Unbound: pid {pid_before} -> {pid_after}"
        )
        assert h.count_log_marker(deployed_vm, h.PFB_LOG, "Stopping Unbound Resolver") == stop_before, (
            "'Stopping Unbound Resolver' logged for a datapath reload -- the #3200 regression"
        )
        assert h.count_log_marker(deployed_vm, h.PFB_LOG, "falling back to Unbound restart") == fallback_before, (
            "the restart fallback was chosen for a slow swap -- the #3200 regression"
        )
        assert h.count_log_marker(deployed_vm, h.PFB_LOG, h.SWAP_LOG_MARKER) == swap_before + 1, (
            "exactly one fresh fast-path swap line expected for the forced-expiry reload"
        )
        assert ledger_before == 0, (
            "baseline: the (dnsbl, dnsbl, apply) entry must start CLOSED, or the assertion below "
            f"proves nothing (got {ledger_before})"
        )
        assert _open_apply_ledger_count(deployed_vm) >= 1, (
            "the unconfirmed swap must OPEN the ADR-61 (dnsbl, dnsbl, apply) entry (visible pending state)"
        )


# --------------------------------------------------------------------------- #
# 3) DNSBL-IP dual-stack — two distinct pf tables, partitioned by family
# --------------------------------------------------------------------------- #


# The 30s default body cap cannot cover reload + two table reads + the on-failure dump.
# (issue #1239). The budget is a deadlock guard here, not a pacer.
@pytest.mark.timeout(180)
def test_dnsblip_dual_stack_partition(deployed_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """A DNSBL feed with BOTH families -> pfB_DNSBLIP_v4 AND pfB_DNSBLIP_v6.

    Scenario: a DNSBL-IP feed carrying BOTH families partitions onto two tables.
      Given a feed file with exactly one IPv4 literal and one IPv6 literal
        And a DNSBL list referencing it with the DNSBL-IP action 'Deny_Both' on
      When a Force Update builds the domain DB and the IP firewall tables
      Then pfBlockerNG populates TWO distinct alias tables, pfB_DNSBLIP_v4 and
           pfB_DNSBLIP_v6 (the hardcoded ``DNSBLIP`` base name suffixed per family,
           inc:9306) — each holding ONLY its own family, never merged onto one
        And the inet/inet6 rules each reference the matching per-family table.

    ADR §2 contract; on the maintainer's §7 manual checklist. The IP-firewall path
    itself is already proven synchronously by ``test_ip_alias_table_and_rule``; what
    this pins is specifically the dual-stack PARTITION (families never collide on one
    table).

    ``pfB_DNSBLIP_v4`` / ``pfB_DNSBLIP_v6`` are read after one blocking filter apply,
    making each single-shot table result authoritative.
    """
    # Given: a feed carrying exactly one literal per family.
    v4 = "203.0.113.7"  # RFC 5737 documentation range
    v6 = "2001:db8:5::7"  # RFC 3849 documentation range
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsblip_dual.txt", f"{v4}\n{v6}\n")
    # The feed is reached by a DNSBL list; the embedded IPs feed the DNSBLIP
    # tables once the DNSBL-IP feature (action) is enabled. update covers both
    # the domain DB and the IP tables.
    spec = h.DnsblCase(
        aliasname="smokedualip",
        feed_url=feed_url,
        header="smokedualip",
        mode=h.DnsblMode.NULL,
        dnsbl_ip_action="Deny_Both",
    )
    with h.CaseContext(deployed_vm, spec, scope="update"):
        h.apply_filter_sync(deployed_vm)
        # When: read each per-family table once after the sync boundary.
        # Then: both tables exist and are non-empty.
        v4_members = h.pfctl_table_members(deployed_vm, "pfB_DNSBLIP_v4")
        v6_members = h.pfctl_table_members(deployed_vm, "pfB_DNSBLIP_v6")
        assert v4_members, "pfB_DNSBLIP_v4 missing after filter sync"
        assert v6_members, "pfB_DNSBLIP_v6 missing after filter sync"

        # Then: each table holds ONLY its own family (the partition — no collision / merge).
        assert h.member_present(v4_members, v4), f"{v4} not in pfB_DNSBLIP_v4: {v4_members}"
        assert not any(":" in m for m in v4_members), f"IPv6 leaked into pfB_DNSBLIP_v4: {v4_members}"
        assert h.member_present(v6_members, v6), f"{v6} not in pfB_DNSBLIP_v6: {v6_members}"
        assert any(":" in m for m in v6_members), f"no IPv6 in pfB_DNSBLIP_v6: {v6_members}"
        assert not any(_is_v4_literal(m) for m in v6_members), f"IPv4 leaked into pfB_DNSBLIP_v6: {v6_members}"

        # Then: inet/inet6 rules reference the matching per-family table. On failure, dump
        # the three layers so the report says WHICH one lost the rule (issue #1239).
        assert h.pfctl_rule_has_alias(deployed_vm, "pfB_DNSBLIP_v4"), (
            "no rule references pfB_DNSBLIP_v4\n" + h.alias_rule_dump(deployed_vm, "pfB_DNSBLIP_v4")
        )
        assert h.pfctl_rule_has_alias(deployed_vm, "pfB_DNSBLIP_v6"), (
            "no rule references pfB_DNSBLIP_v6\n" + h.alias_rule_dump(deployed_vm, "pfB_DNSBLIP_v6")
        )


def _is_v4_literal(member: str) -> bool:
    """True iff a pfctl table member looks like an IPv4 address/CIDR."""
    head = member.split("/", 1)[0]
    parts = head.split(".")
    return len(parts) == 4 and all(p.isdigit() for p in parts)


# --------------------------------------------------------------------------- #
# 3b) DNSBL auto-VIP (ADR-13) — create on enable, remove on disable
# --------------------------------------------------------------------------- #


def test_dnsbl_autovip_lifecycle(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """ADR-13 'Create VIPs automatically': provision a marked sinkhole VIP on
    enable, sink a block to it, remove ONLY it on disable.

    Full before/after lifecycle (CLAUDE.md test-coverage rules — assert the
    before-state, then prove the transition caused the change):

    * BEFORE: no package-owned ``pfB_AUTO_VIP_v4`` exists, and the listed name is
      NOT blocked (it forwards to the stub upstream, so it resolves to a non-VIP
      address).
    * ENABLE (``pfb_dnsvip_auto`` on + DNSBL on): the package creates an IP-Alias
      VIP at ``172.16.53.1/32`` on ``lo0`` (live in ``ifconfig``), points
      ``pfb_dnsvip4`` at it, and the listed name now sinks to ``172.16.53.1`` —
      the AUTO address, NOT the harness's manual ``10.10.10.1`` VIP.
    * DISABLE: the marked VIP is removed from config AND ``lo0``.

    The matrix's manual VIP at ``10.10.10.1`` is present throughout and is never
    touched (only marker-owned VIPs are managed). Teardown restores the manual
    VIP + auto-off so the rest of the matrix runs against its own baseline.

    Auto-create picks ``172.16.53.1`` (issue #473's first Class-B candidate)
    because this topology uses no 172.16/12 — it is free and distinct from the
    manual ``10.10.10.1`` VIP, so the two coexist and this case needs no second
    VM. Uses ``scope='update'`` (a full Force Update) so ``pfb_create_dnsbl`` ->
    ``pfb_manage_dnsbl_vip`` actually runs.
    """
    vm = deployed_vm
    domain = h.unique_domain("autovip")
    feed_url = h.write_local_feed(vm, "smoke_autovip.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokeautovip", feed_url=feed_url, header="smokeautovip", mode=h.DnsblMode.VIP)
    try:
        # BEFORE: no auto VIP yet, and the name is not blocked to the auto address.
        assert h.marked_vip_subnet(vm, h.AUTO_VIP_DESCR_V4) == "", (
            "pfB_AUTO_VIP_v4 present before auto-create was ever enabled" + f"\n{h.fwobj_state_snapshot(vm)}"
        )
        pre = h.dns_probe_client(client_vm, domain, "A")
        assert pre.records, f"{domain} did not resolve before listing: {pre}"
        assert not h.is_vip(pre, vip=h.AUTO_VIP_IP4), f"{domain} already sinks to the auto VIP before enable: {pre}"

        # ENABLE auto-create; the CaseContext's Force Update lists the name and
        # runs pfb_create_dnsbl('enabled') -> the VIP is created + applied.
        h.set_dnsvip_auto(vm, True)
        with h.CaseContext(vm, spec, scope="update"):
            assert h.marked_vip_subnet(vm, h.AUTO_VIP_DESCR_V4) == h.AUTO_VIP_IP4, (
                f"auto VIP not created at {h.AUTO_VIP_IP4}: got {h.marked_vip_subnet(vm, h.AUTO_VIP_DESCR_V4)!r}"
                + f"\n{h.fwobj_state_snapshot(vm)}"
            )
            assert h.vip_alias_live(vm, h.AUTO_VIP_IP4), f"auto VIP {h.AUTO_VIP_IP4} not live on lo0 (ifconfig)"
            assert h.dnsvip4_address(vm) == h.AUTO_VIP_IP4, (
                f"pfb_dnsvip4 does not point at the auto VIP: {h.dnsvip4_address(vm)!r}"
            )
            blocked = h.dns_probe_client(client_vm, domain, "A")
            assert h.is_vip(blocked, vip=h.AUTO_VIP_IP4), f"{domain} expected auto VIP {h.AUTO_VIP_IP4}, got {blocked}"
            assert not h.is_vip(blocked, vip=h.DEFAULT_DNSBL_VIP4), (
                f"block leaked to the manual VIP {h.DEFAULT_DNSBL_VIP4} instead of the auto VIP: {blocked}"
            )

        # DISABLE DNSBL -> mode 'disabled' -> remove ONLY the marked + IP-matched VIP.
        h.set_dnsbl_enabled(vm, False)
        h.reload(vm, "update")
        assert h.marked_vip_subnet(vm, h.AUTO_VIP_DESCR_V4) == "", "auto VIP not removed from config on disable"
        assert not h.vip_alias_live(vm, h.AUTO_VIP_IP4), f"auto VIP {h.AUTO_VIP_IP4} still live on lo0 after disable"
    finally:
        # Restore the matrix baseline: auto off, DNSBL on, manual VIP repointed.
        h.set_dnsvip_auto(vm, False)
        h.set_dnsbl_enabled(vm, True)
        h.ensure_dnsbl_vip(vm)
        h.reset(vm)


# A user's IP-alias VIP, with a description, at auto-create's first candidate (issue #3565).
OCCUPIER_VIP = {
    "mode": "ipalias",
    "interface": h.SMOKE_VIP_IFACE,
    "type": "single",
    "subnet": h.AUTO_VIP_IP4,
    "subnet_bits": "32",
    "descr": "smoke 3565 web server",
    "uniqid": "pfbsmoke3565",
}
AUTO_VIP_SECOND_IP4 = "192.168.53.1"


def _set_occupier(vm: SmokeVM, present: bool) -> None:
    """Drop the occupier and every marked v4 VIP from config and lo0; then add the occupier back if ``present``.

    The interface_vip_* calls are guarded like ``h.set_dnsbl_vip6``'s; ifconfig then must show exactly the expected
    candidate aliases, with a direct-alias fallback either way (issue #1013).
    """
    add = f"$add = {h._php_kv_array(OCCUPIER_VIP)};\n$keep[] = $add;\n" if present else ""
    snippet = (
        "require_once('interfaces.inc');\n"
        "$keep = array();\n"
        "foreach (config_get_path('virtualip/vip', array()) as $v) {\n"
        f"  if (($v['uniqid'] ?? '') === {h._php_str(OCCUPIER_VIP['uniqid'])}"
        f" || ($v['descr'] ?? '') === {h._php_str(h.AUTO_VIP_DESCR_V4)}) {{\n"
        "    if (function_exists('interface_vip_bring_down')) { interface_vip_bring_down($v); }\n"
        "    continue;\n"
        "  }\n"
        "  $keep[] = $v;\n"
        "}\n"
        f"{add}"
        "config_set_path('virtualip/vip', $keep);\n"
        "write_config('pfBlockerNG smoke: issue #3565 occupier VIP');\n"
        + ("if (function_exists('interface_vip_configure')) { interface_vip_configure($add); }\n" if present else "")
        + "echo 'OK';"
    )
    result = h.php_eval(vm, snippet)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_set_occupier({present}): rc={result.returncode} {result.stderr!r} {result.stdout!r}")
    for address in (h.AUTO_VIP_IP4, AUTO_VIP_SECOND_IP4):
        if h.vip_alias_live(vm, address) and not (present and address == h.AUTO_VIP_IP4):
            vm.ssh(f"/sbin/ifconfig {h.SMOKE_VIP_IFACE} inet {address} -alias")
    if present and not h.vip_alias_live(vm, h.AUTO_VIP_IP4):
        vm.ssh(f"/sbin/ifconfig {h.SMOKE_VIP_IFACE} inet {h.AUTO_VIP_IP4}/32 alias")
    live = [a for a in (h.AUTO_VIP_IP4, AUTO_VIP_SECOND_IP4) if h.vip_alias_live(vm, a)]
    expected = [h.AUTO_VIP_IP4] if present else []
    assert live == expected, f"candidate aliases live on {h.SMOKE_VIP_IFACE}: expected {expected}, got {live}"


def test_dnsbl_autovip_skips_a_candidate_held_by_a_vip(deployed_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """issue #3565: a user's VIP at the first candidate makes auto-create use the second one.

    Given: the user's described IP-alias VIP at ``172.16.53.1/32`` on ``lo0`` (stored and live), and no auto VIP
    When:  "Create VIPs automatically" is on and a Force Update lists a name answered with the VIP
    Then:  the marked VIP is created at ``192.168.53.1``, is live, and ``pfb_dnsvip4`` points at it;
           the user's VIP is untouched
    """
    vm = deployed_vm
    domain = h.unique_domain("autovip3565")
    feed_url = h.write_local_feed(vm, "smoke_autovip3565.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokeautovip3565", feed_url=feed_url, header="smokeautovip3565", mode=h.DnsblMode.VIP)
    try:
        _set_occupier(vm, True)
        assert h.marked_vip_subnet(vm, h.AUTO_VIP_DESCR_V4) == "", (
            "before-state: a marked VIP exists already" + f"\n{h.fwobj_state_snapshot(vm)}"
        )
        assert h.marked_vip_subnet(vm, OCCUPIER_VIP["descr"]) == h.AUTO_VIP_IP4, (
            "before-state: the user's VIP is not stored at the first candidate" + f"\n{h.fwobj_state_snapshot(vm)}"
        )

        h.set_dnsvip_auto(vm, True)
        with h.CaseContext(vm, spec, scope="update"):
            marked = h.marked_vip_subnet(vm, h.AUTO_VIP_DESCR_V4)
            assert marked == AUTO_VIP_SECOND_IP4, (
                f"auto VIP: expected {AUTO_VIP_SECOND_IP4} (the user's VIP holds {h.AUTO_VIP_IP4}), got {marked!r}"
                + f"\n{h.fwobj_state_snapshot(vm)}"
            )
            assert h.vip_alias_live(vm, AUTO_VIP_SECOND_IP4), f"auto VIP {AUTO_VIP_SECOND_IP4} not live on lo0"
            assert h.dnsvip4_address(vm) == AUTO_VIP_SECOND_IP4, (
                f"pfb_dnsvip4: expected it to resolve to {AUTO_VIP_SECOND_IP4}, got {h.dnsvip4_address(vm)!r}"
            )
            occupier = h.marked_vip_subnet(vm, OCCUPIER_VIP["descr"])
            assert occupier == h.AUTO_VIP_IP4, f"user's VIP: expected it at {h.AUTO_VIP_IP4}, got {occupier!r}"
    finally:
        h.set_dnsvip_auto(vm, False)
        _set_occupier(vm, False)
        h.ensure_dnsbl_vip(vm)
        h.reset(vm)


# --------------------------------------------------------------------------- #
# 4) FALSE-GREEN GUARD — a deliberately-wrong expectation MUST go red
# --------------------------------------------------------------------------- #


@pytest.mark.xfail(strict=True, reason="deliberately-wrong expectation: a real VIP block is NOT a pass")
def test_false_green_guard_vm(deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer) -> None:
    """STRICT-xfail guard: assert a real block RESOLVES — it must NOT.

    Blocks a unique domain (VIP) then asserts it resolves to a pass IP.
    That assertion is FALSE on a working harness, so the test fails -> the
    ``strict=True`` xfail turns the failure into the expected outcome (green
    overall). If a broken/lenient harness silently let the block "pass", this
    test would PASS unexpectedly and ``strict=True`` would flip the suite RED —
    catching a false-green at the VM level (on top of the pure-Python guard in
    test_smoke_helpers.py::test_false_green_guard).
    """
    domain = h.unique_domain("guard")
    feed_url = h.write_local_feed(deployed_vm, "smoke_dnsbl_guard.txt", f"{domain}\n")
    spec = h.DnsblCase(
        aliasname="smokeguard",
        feed_url=feed_url,
        header="smokeguard",
        mode=h.DnsblMode.VIP,
    )
    with h.CaseContext(deployed_vm, spec):
        answer = h.dns_probe_client(client_vm, domain, "A")
        # WRONG on purpose: a VIP block does not resolve to a pass IP.
        assert h.resolves_to(answer, "198.51.100.250"), "expected (wrongly) to resolve — must fail"


# --------------------------------------------------------------------------- #
# ADR-03 — persistent log handle: a VIP block reaches dnsbl.log under real Unbound.
# The off-box golden harness pins byte-identical log CONTENT; this pins that the
# persistent WatchedFileHandler/QueueListener path actually WRITES the line live —
# the one thing the off-box harness cannot prove (the chrooted Python loader's file IO).
# --------------------------------------------------------------------------- #


def _dnsbl_log_hits(vm: SmokeVM, needle: str, *, timeout: float = 30.0) -> int:
    """Count ``dnsbl.log`` lines containing ``needle`` on the guest (host + chroot paths).

    ``pfb_unbound.py`` runs chrooted at ``/var/unbound``, so its
    ``/var/log/pfblockerng/dnsbl.log`` open resolves inside the chroot; grep BOTH the host
    and the chroot path so the assertion is independent of which one the line lands in.
    ``grep -hcF`` prints one integer per file (filename suppressed); a missing file is
    skipped (its error goes to stderr), so summing the integer tokens is robust.
    """
    res = vm.ssh(
        "grep",
        "-hcF",
        "--",
        needle,
        "/var/log/pfblockerng/dnsbl.log",
        "/var/unbound/var/log/pfblockerng/dnsbl.log",
        timeout=timeout,
    )
    return sum(int(tok) for tok in res.stdout.split() if tok.isdigit())


def _dnsbl_log_types(vm: SmokeVM, name: str) -> set[str]:
    """Query types (field 10) of the ``dnsbl.log`` rows for ``name`` (host + chroot paths)."""
    res = vm.ssh(
        "grep",
        "-hF",
        "--",
        f",{name},",
        "/var/log/pfblockerng/dnsbl.log",
        "/var/unbound/var/log/pfblockerng/dnsbl.log",
        timeout=30.0,
    )
    rows = [line.split(",") for line in res.stdout.splitlines()]
    return {row[10] for row in rows if len(row) > 10}


def test_dnsbl_block_writes_persistent_log_line(
    deployed_vm: SmokeVM, client_vm: SmokeVM, mock_feeds: _MockFeedServer
) -> None:
    """ADR-03: a VIP (``log_type='1'``) block is written to ``dnsbl.log`` via the persistent handle.

    Scenario: ADR-03 replaced per-call open/close with a persistent ``WatchedFileHandler``
    behind a ``QueueListener``. The off-box golden harness pins byte-identical log content;
    this pins that — under REAL Unbound (the chrooted python loader) — a block decision
    actually reaches ``dnsbl.log`` through that persistent path.

    Given a unique domain not yet listed, ``dnsbl.log`` names it zero times (before-state).
    When it is listed VIP (per-list logging enabled -> ``log_type='1'``) and queried once,
    Then a ``dnsbl.log`` line naming it appears (the persistent logging IO path wrote it). A
      NULL / non-logged block (``log_type`` ``'2'``/``'4'``) writes nothing, so the line is
      real evidence of the ``log_type='1'`` write path, not mere execution.
    """
    domain = h.unique_domain("adr03log")
    feed_url = h.write_local_feed(deployed_vm, "smoke_adr03_log.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokeadr03", feed_url=feed_url, header="smokeadr03", mode=h.DnsblMode.VIP)

    # BEFORE: the unique domain has never been blocked -> no dnsbl.log line names it.
    assert _dnsbl_log_hits(deployed_vm, domain) == 0, f"{domain} already in dnsbl.log before listing"

    with h.CaseContext(deployed_vm, spec):
        blocked = h.dns_probe_client(client_vm, domain, "A")
        assert h.is_vip(blocked), f"{domain} expected VIP block, got {blocked}"
        # The log write rides the async QueueListener -> poll briefly for the line.
        deadline = time.monotonic() + 20.0
        hits = 0
        while time.monotonic() < deadline:
            hits = _dnsbl_log_hits(deployed_vm, domain)
            if hits >= 1:
                break
            time.sleep(1.0)
        if hits < 1:
            observed = deployed_vm.ssh(
                "cat",
                "/var/log/pfblockerng/dnsbl.log",
                "/var/unbound/var/log/pfblockerng/dnsbl.log",
                timeout=15.0,
            )
            raise RuntimeError(
                "salvage cap expired / stuck or environment: "
                f"test_dnsbl_block_writes_persistent_log_line awaited dnsbl.log marker "
                f"containing domain {domain!r}; observed hits={hits}; "
                f"cat rc={observed.returncode} stdout={observed.stdout!r} stderr={observed.stderr!r}"
            )
        assert hits >= 1, f"no dnsbl.log line for {domain} after a VIP block (ADR-03 persistent log handle)"
