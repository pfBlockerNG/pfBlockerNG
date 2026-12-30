"""Issue #4448: pfB-DNS configured from the platform document, proven live in both pfB-DNS modes.

Core reads pfB-DNS's platform (interfaces, the Resolver and its ACL, overrides, DHCP) only through the platform
document the Outpost answers. These cases drive it on the box of ``test_smoke_dns_gateway.py`` (its module fixtures:
the package, a DNSBL feed, a LAN client VM with an IPv6 address in the LAN's /64, and Unbound forwarding to the
runner's stub upstream), in Unbound mode and in Standalone mode:

* the Resolver's ACL decisions (allow, refuse, deny) for an IPv4 and an IPv6 client, over UDP and TCP;
* a first platform read that fails (the Resolver's access lists cannot be read): Core takes nothing over and nothing
  answers port 53, also when a settings change arrives meanwhile, until the read recovers and the takeover
  serves that change;
* one Kea family that cannot be read: the other family's leases are still answered, also from Core's next start;
* a restart of the service: no answer at most, never an unfiltered one (#4986);
* Standalone only, as ``test_smoke_dns_proxy.py`` has them in Unbound mode (#4986): Core's crashes until safe mode, and
  DNSBL snapshots that do not load.

The first boot itself (a real reboot) is ``test_smoke_pfb_dns_platform_boot.py`` (marker ``reboot``).

DESELECTED from the default ``python -m pytest``. Run it on the pool::

    scripts/local-smoke.sh --filter test_smoke_pfb_dns_platform
"""

from __future__ import annotations

import contextlib
import json
from collections.abc import Callable, Iterator

import pytest

from . import helpers as h
from .conftest import CLIENT_LAN_IP, PFSENSE_LAN_IP, STUB_DNS_A, SmokeVM, _StubDnsServer
from .test_smoke_dns_gateway import (
    BYPASSED_ALIAS_IP,
    LAN_V6_CLIENT,
    UNBOUND_PLAIN_PORT,
    Gateway,
    _acl,
    _ask,
    _client_v6,
    _ddr_doh_port_shown,
    _ensure_ddr,
    _gateway_ddr_on,
    _no_answer,
    _refused,
    _resolver_acls,
    _say,
    _serves,
    _set_ddr,
)
from .test_smoke_dns_gateway import gateway_on as gateway_on
from .test_smoke_dns_gateway import go_toolchain as go_toolchain
from .test_smoke_dns_gateway import gw as gw
from .test_smoke_dns_gateway import probe_binary as probe_binary
from .test_smoke_dns_proxy import (
    DNSBL_SNAPSHOT,
    DNSBL_SNAPSHOT_NOTICE_ID,
    LAN_V6_ADDR,
    PHP_BIN,
    PROXY_LOG,
    PROXY_PID_FILE,
    PROXY_RC,
    STOPPED_NOTICE_ID,
    State,
    _assert_never_resolved,
    _client_alias,
    _dns_gap,
    _firewall_lookup,
    _listeners,
    _php_ok,
    _pid_file,
    _Probe,
    _proxy_log,
    _settled_pids,
    _sh,
    _startup_notices,
)
from .test_smoke_pfb_dns_forwarder import _answered_by_stub, _standalone, _unbound_running

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(900)]

ACL_NAME = "pfb4448 smoke"
# The Resolver's access lists, which its config includes: the ACL cannot be read while they are moved away. Not the
# config itself: Core's start has pfSense make a missing one again (#4672)
ACL_CONF = "/var/unbound/access_lists.conf"
ACL_CONF_AWAY = f"{ACL_CONF}.pfb4448"
WAITING = "pfB-DNS serves nothing until the platform's acls can be read"  # Core's log while only the ACL is unread
LEASE_V4 = "192.168.1.181"  # inside the LAN's /24, outside the client VM's addresses
LEASE_V6_RANGE = ("2001:db8:51:1::1000", "2001:db8:51:1::1fff")  # DHCPv6 on the LAN's /64 (helpers.IPV6_LOCAL_SUBNET)
KEA_PATHS = ("dhcpbackend", "unbound/regdhcp", "dhcpd/lan", "dhcpdv6/lan")
KEA_SNAPSHOT = "/var/tmp/pfb4448-kea.json"


# --------------------------------------------------------------------------- #
# The two pfB-DNS modes
# --------------------------------------------------------------------------- #


@pytest.fixture(params=["unbound", "standalone"])
def mode(request: pytest.FixtureRequest, gw: Gateway, gateway_on: State, stub_dns: _StubDnsServer) -> Iterator[str]:
    """pfB-DNS serving in the mode asked for: Unbound mode as `gateway_on` leaves it, or Standalone applied over it."""
    if request.param == "unbound":
        assert _unbound_running(gw.vm), "Unbound mode: Unbound runs behind pfB-DNS"
        yield "unbound"
        return
    with _standalone(gw, stub_dns):
        yield "standalone"


def _wait(predicate: Callable[[], bool], what: str, vm: SmokeVM, *, timeout: float = 120.0) -> None:
    try:
        h.wait_until(predicate, timeout=timeout, interval=2.0, what=what)
    except RuntimeError as exc:
        raise RuntimeError(f"{exc}\nCore's log:\n{_proxy_log(vm)}") from exc


def _log_size(vm: SmokeVM) -> int:
    out = vm.ssh(f"wc -c < {PROXY_LOG}").stdout.strip()
    return int(out) if out.isdigit() else 0


def _log_since(vm: SmokeVM, offset: int) -> str:
    """Core's log after byte `offset` (a size read earlier; nothing rotates or truncates core.log)."""
    return vm.ssh(f"tail -c +{offset + 1} {PROXY_LOG} 2>&1").stdout


def _vip_for_the_alias(gw: Gateway) -> bool:
    """pfB-DNS answers 192.168.1.12, which no added row names: a listed name gets the VIP, which only pfB-DNS gives."""
    return h.is_null_ip(_ask(gw.client, "udp", gw.names.ready, source=BYPASSED_ALIAS_IP)[0])


def _unbound_on_lan_53(vm: SmokeVM) -> bool:
    lan = {f"{PFSENSE_LAN_IP}:53", "*:53", "0.0.0.0:53"}  # pfSense's default binds every interface (*:53)
    return any(s.command == "unbound" and s.local in lan for s in _listeners(vm))


def _core_on_53(vm: SmokeVM) -> list[str]:
    return [f"{s.command} {s.proto} {s.local}" for s in _listeners(vm) if s.command == "pfb-core" and s.port == 53]


# --------------------------------------------------------------------------- #
# The Resolver's ACL
# --------------------------------------------------------------------------- #


def _decisions(gw: Gateway) -> dict[str, tuple[h.DnsAnswer, str]]:
    """A fresh unlisted name asked over UDP and TCP by the IPv4 client, its second address and the IPv6 client."""
    out: dict[str, tuple[h.DnsAnswer, str]] = {}
    for transport in ("udp", "tcp"):
        out[f"v4 {transport}"] = _ask(gw.client, transport, h.unique_domain(f"acl4{transport}"))
        out[f"v6 {transport}"] = _ask(
            gw.client, transport, h.unique_domain(f"acl6{transport}"), source=LAN_V6_CLIENT, server=LAN_V6_ADDR
        )
        out[f"v4 other {transport}"] = _ask(
            gw.client, transport, h.unique_domain(f"aclo{transport}"), source=BYPASSED_ALIAS_IP
        )
    for key, (answer, raw) in out.items():
        _say(f"{key}: {answer.rcode} {answer.records}" + ("" if answer.records else f" | {raw.splitlines()[-1:]}"))
    return out


def _answered(answer: h.DnsAnswer) -> bool:
    return h.resolves_to(answer, STUB_DNS_A)


def _expect(decisions: dict[str, tuple[h.DnsAnswer, str]], wanted: dict[str, Callable[[h.DnsAnswer], bool]]) -> None:
    wrong = {key: decisions[key] for key, ok in wanted.items() if not ok(decisions[key][0])}
    assert not wrong, "ACL decisions differ:\n" + "\n".join(
        f"{key}: expected {wanted[key].__name__}, got {answer}\n{raw}" for key, (answer, raw) in wrong.items()
    )


def _clients(prefix: str, ok: Callable[[h.DnsAnswer], bool]) -> dict[str, Callable[[h.DnsAnswer], bool]]:
    return {f"{prefix} {transport}": ok for transport in ("udp", "tcp")}


def _assert_pfb_dns_decides(gw: Gateway) -> None:
    """pfB-DNS, not an Unbound that took port 53 back, is what answers: it holds port 53 and gives the VIP."""
    assert _core_on_53(gw.vm), f"pfB-DNS (Core) should hold port 53: {_listeners(gw.vm)}"
    assert _vip_for_the_alias(gw), f"pfB-DNS should give 192.168.1.12 the VIP for a listed name\n{_proxy_log(gw.vm)}"


def test_the_resolvers_acl_decides_for_ipv4_and_ipv6_clients_over_udp_and_tcp(gw: Gateway, mode: str) -> None:
    """#4448 acceptance: the ACL the platform document carries decides, in both modes, for both families.

    Given pfB-DNS serving in `mode`, and the LAN client with 192.168.1.10, 192.168.1.12 and an IPv6 address in the
      LAN's /64, all granted by pfSense's own LAN rows,
    Then each of them gets an unlisted name answered (the upstream's address) over UDP and over TCP;
    When the Resolver's access lists refuse 192.168.1.10/32 and the IPv6 client's /128,
    Then those two get REFUSED over UDP and TCP, and 192.168.1.12 is still answered;
    When the lists deny them instead,
    Then those two get no answer over UDP and TCP, and 192.168.1.12 is still answered;
    And in each phase pfB-DNS holds port 53 and gives 192.168.1.12 the VIP for a listed name (it is the one deciding);
    When the lists are put back,
    Then all three are answered again.
    """
    vm = gw.vm
    v4, v6 = (CLIENT_LAN_IP, "32"), (LAN_V6_CLIENT, "128")
    with _client_alias(gw.client, BYPASSED_ALIAS_IP), _client_v6(gw.client):
        everyone = {**_clients("v4", _answered), **_clients("v6", _answered), **_clients("v4 other", _answered)}
        _expect(_decisions(gw), everyone)
        _assert_pfb_dns_decides(gw)
        for action, decided in (("refuse", _refused), ("deny", _no_answer)):
            rows = [_acl(f"{ACL_NAME} {action} v4", action, *v4), _acl(f"{ACL_NAME} {action} v6", action, *v6)]
            with _resolver_acls(vm, rows, wait_unbound=mode == "unbound"):
                wanted = {**_clients("v4", decided), **_clients("v6", decided), **_clients("v4 other", _answered)}

                def enforced(decided: Callable[[h.DnsAnswer], bool] = decided) -> bool:
                    return decided(_ask(gw.client, "udp", h.unique_domain("aclpoll"))[0])

                _wait(enforced, f"the gateway enforces the {action} rows", vm, timeout=60.0)
                _expect(_decisions(gw), wanted)
                _assert_pfb_dns_decides(gw)
        _wait(lambda: _answered(_ask(gw.client, "udp", h.unique_domain("aclback"))[0]), "the rows are gone", vm)
        _expect(_decisions(gw), everyone)
        _assert_pfb_dns_decides(gw)


# --------------------------------------------------------------------------- #
# A first platform read that fails, and recovers
# --------------------------------------------------------------------------- #


def _put_the_acl_config_back(vm: SmokeVM) -> None:
    """The Resolver's access lists back where the Outpost reads them; a copy pfSense regenerated meanwhile is kept."""
    put = _sh(vm, f"{{ [ -e {ACL_CONF} ] || mv {ACL_CONF_AWAY} {ACL_CONF}; }} && rm -f {ACL_CONF_AWAY}")
    assert put.returncode == 0, put.stderr


@contextlib.contextmanager
def _start_with_the_acl_unreadable(gw: Gateway, mode: str) -> Iterator[int]:
    """Core stopped, the Resolver's access lists moved away, and Core started: its first platform read fails the ACL.

    Yields the size Core's log had before the start. On the way out they are back, Core runs, and pfB-DNS serves
    again (Unbound stopped in Standalone, moved in Unbound mode).
    """
    vm = gw.vm
    try:
        stopped = _sh(vm, f"{PROXY_RC} stop")
        assert stopped.returncode == 0, f"{PROXY_RC} stop: rc={stopped.returncode} {stopped.stderr!r}"
        assert not _unbound_on_lan_53(vm), f"Core's stop gave Unbound port 53 (#4672): {_listeners(vm)}"
        moved = _sh(vm, f"mv {ACL_CONF} {ACL_CONF_AWAY}")
        assert moved.returncode == 0, moved.stderr
        offset = _log_size(vm)
        started = _sh(vm, f"{PROXY_RC} start")
        assert started.returncode == 0, f"{PROXY_RC} start: rc={started.returncode} {started.stderr!r}"
        yield offset
    finally:
        _put_the_acl_config_back(vm)
        _sh(vm, f"{PROXY_RC} start")  # keeps a running supervisor; starts Core if a step above left it stopped
        _wait(lambda: _serves(gw), "pfB-DNS serves again once the Resolver's access lists are back", vm, timeout=180.0)
        if mode == "standalone":
            _wait(lambda: not _unbound_running(vm), "Standalone stops Unbound again", vm)


def _assert_nothing_taken_over(gw: Gateway, offset: int) -> None:
    """For ~10 s: Core has not taken port 53, Unbound stays off it, and a query gets no answer (#4672)."""
    vm = gw.vm
    assert vm.ssh(f"test -e {ACL_CONF}").returncode != 0, "premise: the Resolver's access lists are still away"
    for _ in range(5):  # a takeover moves or stops Unbound within a second of a good read
        on53 = _core_on_53(vm)
        assert not on53, f"Core took port 53 with no good platform read: {on53}\n{_log_since(vm, offset)}"
        assert not _unbound_on_lan_53(vm), f"Unbound should stay off {PFSENSE_LAN_IP}:53: {_listeners(vm)}"
        answer, raw = _ask(gw.client, "udp", gw.names.ready)
        assert _no_answer(answer), f"nothing should answer on port 53: {answer}\n{raw}"
        _sh(vm, "sleep 2")


def _ddr(gw: Gateway, mode: str, *, on: bool) -> None:
    """DDR stored and applied as asked. Unbound mode is the gateway module's; Standalone applies without waiting for an
    Unbound that does not run there."""
    if mode == "unbound":
        _ensure_ddr(gw, on=on)
        return
    if _gateway_ddr_on(gw.vm) is on:
        return
    _set_ddr(gw.vm, on, False)
    h.reload(gw.vm, "updatednsbl", wait_unbound=False)
    _wait(lambda: _gateway_ddr_on(gw.vm) is on, f"the gateway runs DDR = {on}", gw.vm, timeout=90.0)


def test_a_failed_first_platform_read_takes_nothing_over_and_the_takeover_serves_a_change_made_meanwhile(
    gw: Gateway, mode: str
) -> None:
    """#4448 acceptance: a failed and recovered platform read, and a settings change during the takeover, in both modes.

    Given pfB-DNS serving in `mode` with DDR off,
    When Core is stopped, the Resolver's access lists are moved away, and Core is started,
    Then Core logs that it serves nothing until the platform's acls can be read, and while it waits nothing answers on
      the LAN's port 53 (#4672: no answer rather than an unfiltered one);
    When DDR is turned on and Core told (SettingsChanged, another configure) while it waits,
    Then it still takes nothing over;
    When they are put back,
    Then the Outpost's next walk recovers the ACL and pfB-DNS takes over serving DDR: a listed name gets the VIP, its
      applied status runs DDR and `_dns.resolver.arpa. SVCB` gets the DoH designation, Unbound is off the LAN's port 53
      (moved in Unbound mode, stopped in Standalone), and Core logged the wait line once.
    """
    vm = gw.vm
    _ddr(gw, mode, on=False)
    try:
        with _start_with_the_acl_unreadable(gw, mode) as offset:
            _wait(lambda: WAITING in _log_since(vm, offset), "Core logs that it waits for the platform's ACL", vm)
            _assert_nothing_taken_over(gw, offset)
            _set_ddr(vm, True, False)
            h.tell_core_the_settings_changed(vm)
            _assert_nothing_taken_over(gw, offset)
            _put_the_acl_config_back(vm)
            _wait(lambda: _serves(gw), "pfB-DNS takes over once the ACL can be read", vm, timeout=120.0)
            assert not _unbound_on_lan_53(vm), f"Unbound is on the LAN's port 53: {_listeners(vm)}"
            if mode == "standalone":
                _wait(lambda: not _unbound_running(vm), "Standalone stops Unbound", vm, timeout=60.0)
            else:
                assert _unbound_running(vm), "Unbound mode: Unbound runs, moved behind pfB-DNS"
            assert _core_on_53(vm), f"pfB-DNS (Core) holds port 53: {_listeners(vm)}"
            _wait(lambda: _gateway_ddr_on(vm) is True, "the takeover serves DDR", vm, timeout=60.0)
            shown = _ddr_doh_port_shown(gw.client)
            assert shown is not None, f"DDR's SVCB answer should carry exactly one DoH record\n{_proxy_log(vm, 30)}"
            logged = _log_since(vm, offset)
            assert logged.count(WAITING) == 1, f"Core should log the wait once:\n{logged}"
    finally:
        _ddr(gw, mode, on=False)


# --------------------------------------------------------------------------- #
# Kea: one family that cannot be read
# --------------------------------------------------------------------------- #


def _kea_paths(vm: SmokeVM, family: str) -> tuple[str, str]:
    """The control socket and the lease file Kea's config names for `family`."""
    conf = f"/usr/local/etc/kea/kea-dhcp{family}.conf"
    paths = h._php_read_scalar(
        vm,
        f"$c = json_decode((string) file_get_contents({h._php_str(conf)}), TRUE)['Dhcp{family}'] ?? array();",
        "json_encode(array($c['control-socket']['socket-name'] ?? '', $c['lease-database']['name'] ?? ''))",
    )
    socket, file = json.loads(paths)
    return socket, file


def _kea_command(vm: SmokeVM, command: str, arguments: dict[str, object]) -> dict[str, object]:
    """One command on Kea's DHCPv4 control socket (its lease_cmds hook), and Kea's reply."""
    socket, _ = _kea_paths(vm, "4")
    sent = json.dumps({"command": command, "service": ["dhcp4"], "arguments": arguments})
    reply = h._php_read_scalar(
        vm,
        f"$s = @stream_socket_client('unix://' . {h._php_str(socket)}, $no, $err, 5);\n"
        f"$r = $s ? (fwrite($s, {h._php_str(sent)}) ? stream_get_contents($s) : '') : '';",
        "json_encode((string) $r)",
    )
    text = json.loads(reply)
    assert text, f"Kea's control socket {socket} gave no reply to {command}"
    return json.loads(text)


def _add_v4_lease(vm: SmokeVM, host: str, address: str) -> None:
    """A DHCPv4 lease for `host` at `address`, as Kea holds it (an earlier case's lease there is deleted first)."""
    _kea_command(vm, "lease4-del", {"ip-address": address})
    hwaddr = "02:00:00:44:48:" + address.rsplit(".", 1)[1][-2:].zfill(2)
    added = _kea_command(
        vm, "lease4-add", {"ip-address": address, "hw-address": hwaddr, "hostname": host, "valid-lft": 3600}
    )
    _say(f"lease4-add {host} {address}: {added}")
    assert added.get("result") == 0, f"Kea did not add the lease for {host} at {address}: {added}"


def _kea_running(vm: SmokeVM, family: str) -> bool:
    return vm.ssh(f"pgrep -x kea-dhcp{family}").returncode == 0


@pytest.fixture
def kea(gw: Gateway) -> Iterator[str]:
    """Kea serving DHCPv4 and DHCPv6 on the LAN, its leases registered in the Resolver: yields the system domain.

    Everything it changes in config.xml is put back, its test leases deleted, and the DHCP servers configured again
    on the way out.
    """
    vm = gw.vm
    paths = ", ".join(h._php_str(p) for p in KEA_PATHS)
    _php_ok(
        vm,
        f"$snap = array();\nforeach (array({paths}) as $p) {{ $snap[$p] = config_get_path($p, NULL); }}\n"
        f"file_put_contents({h._php_str(KEA_SNAPSHOT)}, json_encode($snap));",
        "Kea snapshot",
    )
    try:
        _php_ok(
            vm,
            "config_set_path('dhcpbackend', 'kea');\n"
            "config_set_path('unbound/regdhcp', TRUE);\n"
            "config_set_path('dhcpd/lan/enable', TRUE);\n"
            "if (!config_get_path('dhcpd/lan/range/from')) {\n"
            "  config_set_path('dhcpd/lan/range', array('from' => '192.168.1.100', 'to' => '192.168.1.199')); }\n"
            "config_set_path('dhcpdv6/lan/enable', TRUE);\n"
            f"config_set_path('dhcpdv6/lan/range', array('from' => {h._php_str(LEASE_V6_RANGE[0])}, "
            f"'to' => {h._php_str(LEASE_V6_RANGE[1])}));\n"
            "write_config('pfBlockerNG smoke: Kea DHCPv4 and DHCPv6 on the LAN for the #4448 platform smoke');\n"
            "services_dhcpd_configure();",
            "Kea on the LAN",
        )
        h.wait_until(lambda: _kea_running(vm, "4") and _kea_running(vm, "6"), timeout=60.0, what="Kea runs")
        h.tell_core_the_settings_changed(vm)  # the Outpost reads the facts, Kea's paths among them, again
        domain = h.config_get(vm, "system/domain")
        assert domain, "premise: the system has a domain for the leases' names"
        yield domain
    finally:
        with contextlib.suppress(Exception):  # a lease left behind must not keep the DHCP settings from coming back
            _kea_command(vm, "lease4-del", {"ip-address": LEASE_V4})
        _php_ok(
            vm,
            f"$snap = json_decode(file_get_contents({h._php_str(KEA_SNAPSHOT)}), true);\n"
            "foreach ($snap as $p => $v) {\n"
            "  if ($v === NULL) { config_del_path($p); } else { config_set_path($p, $v); }\n"
            "}\n"
            "write_config('pfBlockerNG smoke: Kea as it was before the #4448 platform smoke');\n"
            "services_dhcpd_configure();",
            "Kea back as it was",
        )
        _sh(vm, f"rm -f {KEA_SNAPSHOT}")
        h.tell_core_the_settings_changed(vm)


def _answer(gw: Gateway, name: str) -> h.DnsAnswer:
    answer, _ = _ask(gw.client, "udp", name)
    _say(f"{name}: {answer.rcode} {answer.records}")
    return answer


def _assert_lease_answered(gw: Gateway, mode: str, name: str, address: str) -> None:
    """pfB-DNS answers `name` with the lease's address, and in Unbound mode Unbound itself does not know it."""
    answer = _answer(gw, name)
    assert h.resolves_to(answer, address), f"{name} should resolve to {address}: {answer}"
    if mode == "unbound":
        own = gw.vm.ssh(f"drill -p {UNBOUND_PLAIN_PORT} {name} A @127.0.0.1 2>&1").stdout
        assert "->>HEADER<<-" in own, f"Unbound gave no DNS answer at its own port, so it proves nothing:\n{own}"
        assert address not in own, f"Unbound answers {name} itself, so pfB-DNS's lease record is not proven:\n{own}"


@contextlib.contextmanager
def _kea6_down(vm: SmokeVM) -> Iterator[None]:
    """kea-dhcp6 stopped and its lease file moved away: its socket refuses, and no lease file stands in for it."""
    _, file = _kea_paths(vm, "6")
    assert file, "premise: Kea's DHCPv6 config names a lease file"
    _sh(vm, "pkill -x kea-dhcp6")
    h.wait_until(lambda: not _kea_running(vm, "6"), timeout=30.0, what="kea-dhcp6 stops")
    _sh(vm, f'for f in {file}*; do [ -e "$f" ] && mv "$f" "$f.pfb4448"; done; ls -l {file}* 2>&1')
    try:
        yield
    finally:
        _sh(vm, f'for f in {file}*.pfb4448; do [ -e "$f" ] && mv "$f" "${{f%.pfb4448}}"; done')


def test_one_kea_family_that_cannot_be_read_keeps_the_others_leases_answered(gw: Gateway, mode: str, kea: str) -> None:
    """#4448 acceptance: one failed Kea family, in both modes.

    Given pfB-DNS serving in `mode` and Kea serving DHCPv4 and DHCPv6 on the LAN,
    When kea-dhcp6 stops and its lease file is gone (the v6 family cannot be read),
    And a DHCPv4 lease names a host,
    Then Core logs that the platform cannot give dhcp.leases.v6 (and not dhcp.leases.v4), and pfB-DNS answers
      `<host>.<system domain>` with the lease's address (in Unbound mode, Unbound itself does not);
    When Core restarts with the v6 family still failing,
    Then pfB-DNS takes over all the same and answers the v4 lease.
    """
    vm = gw.vm
    name = f"{h.unique_domain('lease4').split('.')[0]}.{kea}"
    offset = _log_size(vm)
    with _kea6_down(vm):
        h.tell_core_the_settings_changed(vm)
        _add_v4_lease(vm, name.split(".")[0], LEASE_V4)
        _wait(lambda: h.resolves_to(_answer(gw, name), LEASE_V4), "the v4 lease", vm, timeout=150.0)
        _wait(lambda: "dhcp.leases.v6" in _log_since(vm, offset), "Core logs v6's failure", vm, timeout=90.0)
        failed = [line for line in _log_since(vm, offset).splitlines() if "cannot give" in line]
        _say(f"Core: {failed}")
        assert failed and all("dhcp.leases.v4" not in line for line in failed), f"only v6 fails: {failed}"
        _assert_lease_answered(gw, mode, name, LEASE_V4)
        before = h.pfb_core_pid(vm)
        assert before, "premise: one Core runs before the restart"
        restarted = _sh(vm, f"{PROXY_RC} restart")
        assert restarted.returncode == 0, f"{PROXY_RC} restart: rc={restarted.returncode} {restarted.stderr!r}"
        _wait(lambda: h.pfb_core_pid(vm) not in ("", before), "a new Core runs", vm, timeout=60.0)
        _wait(lambda: _serves(gw), "pfB-DNS takes over with the v6 family failing", vm, timeout=180.0)
        assert not _kea_running(vm, "6"), "premise: kea-dhcp6 is still stopped"
        if mode == "standalone":
            _wait(lambda: not _unbound_running(vm), "the new Core keeps Standalone: Unbound stopped", vm, timeout=60.0)
        _wait(lambda: h.resolves_to(_answer(gw, name), LEASE_V4), "the v4 lease after the restart", vm)
        _assert_lease_answered(gw, mode, name, LEASE_V4)


# --------------------------------------------------------------------------- #
# A restart of the service
# --------------------------------------------------------------------------- #


def test_a_restart_of_the_service_resolves_no_listed_name(gw: Gateway, mode: str) -> None:
    """The service is restarted from Status > Services: silence at most, never an unfiltered answer (#4986).

    Given pfB-DNS serving in `mode`, and an on-box probe asking for a listed name all the time,
    When the pfb_core service is restarted from Status > Services,
    Then the probe got the VIP or no address each time, and gets the VIP again; Core and its supervisor are other
      processes, the mode is kept, and no notice says that pfB-DNS is stopped.
    """
    vm = gw.vm
    before = _settled_pids(vm)
    probe = _Probe(vm, gw.names.ready)
    try:
        probe.start()
        _php_ok(
            vm,
            "require_once('service-utils.inc'); require_once('services.inc'); service_control_restart('pfb_core', []);",
            "restart pfb_core",
        )
        _wait(lambda: _serves(gw), "pfB-DNS serves after the restart", vm)
        after = _settled_pids(vm)
        assert after.gateway != before.gateway and after.supervisor != before.supervisor, (
            f"premise: the service did not restart: {before} -> {after}"
        )
        rows = probe.stop()
    finally:
        probe.abort()
    _assert_never_resolved(vm, rows)
    _say(f"{mode}: pfB-DNS silent for {_dns_gap(rows, h.NULL_IP4)} s over the restart, {len(rows)} probes")
    _wait(lambda: _unbound_running(vm) == (mode == "unbound"), f"{mode} mode kept", vm, timeout=60.0)
    assert _startup_notices(vm, STOPPED_NOTICE_ID) == [], "the notice about the stop outlived the restart"


# --------------------------------------------------------------------------- #
# Standalone: Core's crashes, and a DNSBL that does not load
# --------------------------------------------------------------------------- #


def test_standalone_filters_through_core_crashes_and_in_safe_mode(
    gw: Gateway, gateway_on: State, stub_dns: _StubDnsServer
) -> None:
    """Core crashes until safe mode in Standalone: silence at most, never an unfiltered answer (#4986).

    Given pfB-DNS serving in Standalone mode, and an on-box probe asking for a listed name all the time,
    When Core is killed until its crash budget is spent,
    Then the Outpost runs Core for pfB-DNS alone, the listed name is blocked and an allowed one resolves; the probe got
      the VIP or no address each time, and Unbound is stopped after each exit and in safe mode.
    """
    vm = gw.vm
    reset = f"{PHP_BIN} -f /usr/local/pkg/pfblockerng/pfblockerng.inc core_reset"
    with _standalone(gw, stub_dns):
        assert _sh(vm, reset, timeout=180.0).returncode == 0  # the exits of earlier tests are not this one's
        h.wait_core_api(vm)
        _wait(lambda: _serves(gw), "pfB-DNS serves after the reset", vm)
        probe = _Probe(vm, gw.names.ready)
        try:
            probe.start()
            for exits in range(1, 6):
                killed = _pid_file(vm, PROXY_PID_FILE)
                assert killed is not None and _sh(vm, f"kill -KILL {killed}").returncode == 0, f"exit {exits}: {killed}"

                # serving, not only started: two kills during the load of a snapshot make Core skip it
                def another_core_serves(before: int = killed) -> bool:
                    return _pid_file(vm, PROXY_PID_FILE) not in (None, before) and _serves(gw)

                _wait(another_core_serves, f"another Core serves after exit {exits}", vm)
                assert not _unbound_running(vm), f"exit {exits} started Unbound: {_listeners(vm)}"
            command = _sh(vm, f"ps -o command= -p $(cat {PROXY_PID_FILE})").stdout
            assert " --dns-only" in command, f"Core does not run for DNS alone: {command!r}"
            assert _answered_by_stub(gw, stub_dns), "an allowed name in safe mode is not resolved"
            _assert_never_resolved(vm, probe.stop())
            assert not _unbound_running(vm), f"safe mode started Unbound: {_listeners(vm)}"
        finally:
            ended = _sh(vm, reset, timeout=180.0)  # first: no failure of the probe may leave the box in safe mode
            probe.abort()
            assert ended.returncode == 0, f"core_reset failed: {ended.stdout!r} {ended.stderr!r}"
            h.wait_core_api(vm)
            _wait(lambda: _serves(gw), "pfB-DNS serves after safe mode", vm)


def test_standalone_with_a_damaged_dnsbl_blocks_with_the_previous_one_and_then_answers_servfail(
    gw: Gateway, gateway_on: State, stub_dns: _StubDnsServer
) -> None:
    """A DNSBL that does not load is never an unfiltered answer in Standalone either (#4986).

    Given pfB-DNS serving in Standalone mode, and a second Update, which keeps the DNSBL snapshot before its own,
    When the current snapshot is damaged and Core starts again,
    Then the listed name is still blocked and an allowed one resolves;
    When the previous one is damaged too and Core starts again,
    Then a client gets SERVFAIL for both, the firewall itself still resolves, and Unbound is stopped;
    When an Update runs,
    Then pfB-DNS serves and filters again.
    """
    vm = gw.vm

    def restart_with_damaged(path: str, says: str) -> None:
        restarted = _sh(vm, f"{PROXY_RC} stop && echo damaged > {path} && {PROXY_RC} start", timeout=240.0)
        assert restarted.returncode == 0, f"restart: {restarted.stdout!r} {restarted.stderr!r}"
        h.wait_core_api(vm)
        _wait(
            lambda: any(says in text for text in _startup_notices(vm, DNSBL_SNAPSHOT_NOTICE_ID)),
            f"a notice that says {says!r}",
            vm,
        )

    with _standalone(gw, stub_dns):
        h.apply_update(vm)
        _wait(lambda: _serves(gw), "pfB-DNS serves after the second Update", vm)
        kept = _sh(vm, f"ls {DNSBL_SNAPSHOT} {DNSBL_SNAPSHOT}.previous")
        assert kept.returncode == 0, f"before: no snapshot, or none before it: {kept.stderr}"
        assert _startup_notices(vm, DNSBL_SNAPSHOT_NOTICE_ID) == [], "before: a notice about the snapshot"
        try:
            restart_with_damaged(DNSBL_SNAPSHOT, "previous DNSBL snapshot")
            answer, raw = _ask(gw.client, "udp", gw.names.ready)  # once: the notice comes when pfB-DNS serves
            assert h.is_null_ip(answer), f"the listed name with the previous snapshot: {answer}\n{raw}"
            assert _answered_by_stub(gw, stub_dns), "an allowed name with the previous snapshot is not resolved"

            restart_with_damaged(f"{DNSBL_SNAPSHOT}.previous", "SERVFAIL")
            for name in (gw.names.ready, h.unique_domain("refused")):
                answer, raw = _ask(gw.client, "udp", name)
                assert answer.rcode == "SERVFAIL", f"{name} with no snapshot that loads: {answer}\n{raw}"
            own = _firewall_lookup(vm, h.unique_domain("firewall-refused"))
            assert own == STUB_DNS_A, f"the firewall's own lookup with no snapshot that loads: {own}"
            assert not _unbound_running(vm), f"Unbound runs: {_listeners(vm)}"
        finally:
            h.apply_update(vm)
            _wait(lambda: _serves(gw), "pfB-DNS filters again after the Update", vm)
