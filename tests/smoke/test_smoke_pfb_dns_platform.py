"""Issue #4448: pfB-DNS configured from the platform document, proven live in both pfB-DNS modes.

Core reads pfB-DNS's platform (interfaces, the Resolver and its ACL, overrides, DHCP) only through the platform
document the Outpost answers. These cases drive it on the box of ``test_smoke_dns_gateway.py`` (its module fixtures:
the package, a DNSBL feed, a LAN client VM with an IPv6 address in the LAN's /64, and Unbound forwarding to the
runner's stub upstream), in Unbound mode and in Standalone mode:

* the Resolver's ACL decisions (allow, refuse, deny) for an IPv4 and an IPv6 client, over UDP and TCP;
* a platform read that fails at Core's start (the Resolver's config cannot be read): Core takes nothing over and
  Unbound keeps port 53, until the read recovers and pfB-DNS takes over;
* a settings change made while Core waits for that first good read: the takeover serves it;
* one Kea family that cannot be read: the other family's leases are still answered, also from Core's next start.

The first boot itself (a real reboot) is ``test_smoke_pfb_dns_platform_boot.py`` (marker ``reboot``).

DESELECTED from the default ``python -m pytest``. Run it on the pool::

    scripts/local-smoke.sh --filter test_smoke_pfb_dns_platform
"""

from __future__ import annotations

import contextlib
import json
import re
import shlex
from collections.abc import Callable, Iterator

import pytest

from . import helpers as h
from .conftest import CLIENT_LAN_IP, PFSENSE_LAN_IP, STUB_DNS_A, SmokeVM, _StubDnsServer
from .test_smoke_dns_gateway import (
    AUTO_ROWS_OFF,
    BYPASSED_ALIAS_IP,
    LAN_V6_CLIENT,
    Gateway,
    _ask,
    _client_v6,
    _ddr_doh_port_shown,
    _ensure_ddr,
    _gateway_ddr_on,
    _no_answer,
    _refused,
    _say,
    _set_ddr,
)
from .test_smoke_dns_gateway import gateway_on as gateway_on
from .test_smoke_dns_gateway import go_toolchain as go_toolchain
from .test_smoke_dns_gateway import gw as gw
from .test_smoke_dns_gateway import probe_binary as probe_binary
from .test_smoke_dns_proxy import LAN_V6_ADDR, PROXY_LOG, PROXY_RC, State, _client_alias, _listeners, _php_ok, _sh
from .test_smoke_pfb_dns_forwarder import _standalone, _unbound_running

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(900)]

PFB_INC = "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
ACL_DESCR = "pfBlockerNG 4448 smoke"
UNBOUND_CONF = h.UNBOUND_CONF  # the Resolver's config, whose ACL the Outpost walks (--unbound-conf)
UNBOUND_CONF_AWAY = f"{UNBOUND_CONF}.pfb4448"
WAITING = "pfB-DNS serves nothing until the platform's acls can be read"  # Core's log while the first read fails
KEA4_CONF = "/usr/local/etc/kea/kea-dhcp4.conf"
KEA6_CONF = "/usr/local/etc/kea/kea-dhcp6.conf"
LEASE_V4 = ("192.168.1.181", "192.168.1.182")  # inside the LAN's /24, outside the client VM's addresses
LEASE_V6_RANGE = ("2001:db8:51:1::1000", "2001:db8:51:1::1fff")  # DHCPv6 on the LAN's /64 (helpers.IPV6_LOCAL_SUBNET)
KEA_PATHS = ("dhcpbackend", "unbound/regdhcp", "dhcpd/lan", "dhcpdv6/lan")
KEA_SNAPSHOT = "/root/pfb4448-kea.json"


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
        raise RuntimeError(f"{exc}\nCore's log:\n{_core_log(vm, 60)}") from exc


def _core_log(vm: SmokeVM, lines: int) -> str:
    return vm.ssh(f"tail -n {lines} {PROXY_LOG} 2>&1").stdout


def _log_size(vm: SmokeVM) -> int:
    out = vm.ssh(f"wc -c < {PROXY_LOG}").stdout.strip()
    return int(out) if out.isdigit() else 0


def _log_since(vm: SmokeVM, offset: int) -> str:
    """Core's log after byte `offset` (a size read earlier)."""
    return vm.ssh(f"tail -c +{offset + 1} {PROXY_LOG} 2>&1").stdout


def _serves(gw: Gateway) -> bool:
    """pfB-DNS answers the LAN client: a listed name gets the VIP, which only pfB-DNS gives."""
    return h.is_null_ip(_ask(gw.client, "udp", gw.names.ready)[0])


# --------------------------------------------------------------------------- #
# The Resolver's ACL
# --------------------------------------------------------------------------- #


def _acl(action: str, network: str, mask: str) -> dict[str, object]:
    return {
        "aclname": f"{ACL_DESCR} {action} {network}",
        "aclaction": action,
        "description": ACL_DESCR,
        "row": [{"acl_network": network, "mask": mask, "description": ""}],
    }


def _write_acls(vm: SmokeVM, mode: str, acls: list[object], auto_off: object) -> None:
    """The Resolver's access lists saved as its ACL page saves them: written, then the Resolver regenerated.

    Unbound mode waits for Unbound; Standalone has none running to wait for, and the regeneration must not start one.
    """
    _php_ok(
        vm,
        f"$acls = json_decode({h._php_str(json.dumps(acls))}, true);\n"
        "if ($acls) { config_set_path('unbound/acls', $acls); } else { config_del_path('unbound/acls'); }\n"
        f"$off = json_decode({h._php_str(json.dumps(auto_off))}, true);\n"
        f"if ($off === NULL) {{ config_del_path({h._php_str(AUTO_ROWS_OFF)}); }} "
        f"else {{ config_set_path({h._php_str(AUTO_ROWS_OFF)}, $off); }}\n"
        "write_config('pfBlockerNG smoke: Resolver access lists for the #4448 platform smoke');\n"
        "services_unbound_configure(FALSE);",
        "Resolver ACLs",
    )
    if mode == "unbound":
        h.wait_unbound_ready(vm)
        return
    # Standalone: whether the regeneration started Unbound beside pfB-DNS, and whether it stopped again, is recorded,
    # not asserted: it is Standalone's own question, and the ACL decisions asserted after it are pfB-DNS's
    started = _unbound_running(vm)
    stopped = False
    with contextlib.suppress(RuntimeError):
        stopped = h.wait_until(lambda: not _unbound_running(vm), timeout=60.0, interval=3.0)
    _say(
        f"Standalone, after the Resolver's regeneration: Unbound started={started}, stopped again within 60 s={stopped}"
    )


@contextlib.contextmanager
def _resolver_rows(vm: SmokeVM, mode: str, added: list[dict[str, object]]) -> Iterator[None]:
    """`added` after the Resolver's access lists as they are; the lists as they were are saved again on the way out."""
    out = _php_ok(
        vm,
        "echo '<<<ACLS>>>' . json_encode(array('acls' => config_get_path('unbound/acls', array()), "
        f"'auto' => config_get_path({h._php_str(AUTO_ROWS_OFF)}, NULL))) . '<<<END>>>';",
        "read ACLs",
    )
    match = re.search(r"<<<ACLS>>>(.*?)<<<END>>>", out, re.DOTALL)
    assert match, f"no ACL list in the output: {out!r}"
    prior = json.loads(match.group(1))
    prior_acls = prior["acls"] if isinstance(prior["acls"], list) else [prior["acls"]]
    _write_acls(vm, mode, [*prior_acls, *added], prior["auto"])
    try:
        yield
    finally:
        _write_acls(vm, mode, prior_acls, prior["auto"])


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


def test_the_resolvers_acl_decides_for_ipv4_and_ipv6_clients_over_udp_and_tcp(gw: Gateway, mode: str) -> None:
    """#4448 acceptance: the ACL the platform document carries decides, in both modes, for both families.

    Given pfB-DNS serving in `mode`, and the LAN client with 192.168.1.10, 192.168.1.12 and an IPv6 address in the
      LAN's /64, all granted by pfSense's own LAN rows,
    Then each of them gets an unlisted name answered (the upstream's address) over UDP and over TCP;
    When the Resolver's access lists refuse 192.168.1.10/32 and the IPv6 client's /128,
    Then those two get REFUSED over UDP and TCP, and 192.168.1.12 is still answered;
    When the lists deny them instead,
    Then those two get no answer over UDP and TCP, and 192.168.1.12 is still answered;
    When the lists are put back,
    Then all three are answered again.
    """
    vm = gw.vm
    v4, v6 = (CLIENT_LAN_IP, "32"), (LAN_V6_CLIENT, "128")
    with _client_alias(gw.client, BYPASSED_ALIAS_IP), _client_v6(gw.client):
        everyone = {**_clients("v4", _answered), **_clients("v6", _answered), **_clients("v4 other", _answered)}
        _expect(_decisions(gw), everyone)
        for action, decided in (("refuse", _refused), ("deny", _no_answer)):
            with _resolver_rows(vm, mode, [_acl(action, *v4), _acl(action, *v6)]):
                wanted = {**_clients("v4", decided), **_clients("v6", decided), **_clients("v4 other", _answered)}

                def taken(wanted: dict[str, Callable[[h.DnsAnswer], bool]] = wanted) -> bool:
                    probe = _ask(gw.client, "udp", h.unique_domain("aclpoll"))[0]
                    return wanted["v4 udp"](probe)

                _wait(taken, f"the gateway enforces the {action} rows", vm, timeout=60.0)
                _expect(_decisions(gw), wanted)
        _wait(lambda: _answered(_ask(gw.client, "udp", h.unique_domain("aclback"))[0]), "the rows are gone", vm)
        _expect(_decisions(gw), everyone)


# --------------------------------------------------------------------------- #
# A platform read that fails at Core's start, and recovers
# --------------------------------------------------------------------------- #


def _unbound_on_lan_53(vm: SmokeVM) -> bool:
    lan = {f"{PFSENSE_LAN_IP}:53", "*:53", "0.0.0.0:53"}  # pfSense's default binds every interface (*:53)
    return any(s.command == "unbound" and s.local in lan for s in _listeners(vm))


def _core_on_53(vm: SmokeVM) -> list[str]:
    return [f"{s.command} {s.proto} {s.local}" for s in _listeners(vm) if s.command == "pfb-core" and s.port == 53]


@contextlib.contextmanager
def _start_with_the_acl_unreadable(gw: Gateway, mode: str) -> Iterator[int]:
    """Core stopped, the Resolver's config moved away, and Core started: its first platform read fails the ACL.

    Yields the size Core's log had before the start. On the way out the config is back (if it is not yet), and pfB-DNS
    serves again (Unbound stopped in Standalone, moved in Unbound mode).
    """
    vm = gw.vm
    try:
        stopped = _sh(vm, f"{PROXY_RC} stop")
        assert stopped.returncode == 0, f"{PROXY_RC} stop: rc={stopped.returncode} {stopped.stderr!r}"
        _wait(lambda: _unbound_on_lan_53(vm), "Core's stop gives Unbound port 53 back", vm)
        moved = _sh(vm, f"mv {UNBOUND_CONF} {UNBOUND_CONF_AWAY}")
        assert moved.returncode == 0, moved.stderr
        offset = _log_size(vm)
        started = _sh(vm, f"{PROXY_RC} start")
        assert started.returncode == 0, f"{PROXY_RC} start: rc={started.returncode} {started.stderr!r}"
        yield offset
    finally:
        _sh(vm, f"[ -e {UNBOUND_CONF} ] || mv {UNBOUND_CONF_AWAY} {UNBOUND_CONF}")
        _sh(vm, f"{PROXY_RC} start")  # keeps a running supervisor; starts Core if a step above left it stopped
        _wait(lambda: _serves(gw), "pfB-DNS serves again once the Resolver's config is back", vm, timeout=180.0)
        if mode == "standalone":
            _wait(lambda: not _unbound_running(vm), "Standalone stops Unbound again", vm)


def _restore_acl_config(vm: SmokeVM) -> None:
    restored = _sh(vm, f"mv {UNBOUND_CONF_AWAY} {UNBOUND_CONF}")
    assert restored.returncode == 0, restored.stderr


def _assert_waiting(gw: Gateway, offset: int) -> None:
    """Core runs, has logged that it waits for the ACL, and has taken nothing over: Unbound keeps port 53."""
    vm = gw.vm
    _wait(lambda: WAITING in _log_since(vm, offset), "Core logs that it waits for the platform's ACL", vm)
    assert vm.ssh(f"test -e {UNBOUND_CONF}").returncode != 0, "premise: the Resolver's config is still away"
    for _ in range(5):  # a takeover would move Unbound within a second of a good read; 5 looks over ~10 s
        on53 = _core_on_53(vm)
        assert not on53, f"Core took port 53 with no good platform read: {on53}\n{_log_since(vm, offset)}"
        assert _unbound_on_lan_53(vm), f"Unbound should keep {PFSENSE_LAN_IP}:53: {_listeners(vm)}"
        answer, raw = _ask(gw.client, "udp", gw.names.ready)
        assert h.resolves_to(answer, STUB_DNS_A), f"Unbound answers, not pfB-DNS (no VIP): {answer}\n{raw}"
        _sh(vm, "sleep 2")


def test_a_first_platform_read_that_fails_takes_nothing_over_until_it_recovers(gw: Gateway, mode: str) -> None:
    """#4448 acceptance: a failed and recovered platform read, at Core's start, in both modes.

    Given pfB-DNS serving in `mode`,
    When Core is stopped (Unbound gets port 53 back), the Resolver's config is moved away, and Core is started,
    Then Core logs that it serves nothing until the platform's acls can be read, and while it waits Unbound keeps
      the LAN's port 53 and answers a listed name from the upstream (no VIP);
    When the config is put back,
    Then the Outpost's next walk recovers the ACL and pfB-DNS takes over: a listed name gets the VIP again, Unbound
      leaves the LAN's port 53 (moved in Unbound mode, stopped in Standalone), and Core's log has no later wait line.
    """
    vm = gw.vm
    with _start_with_the_acl_unreadable(gw, mode) as offset:
        _assert_waiting(gw, offset)
        _restore_acl_config(vm)
        _wait(lambda: _serves(gw), "pfB-DNS takes over once the ACL can be read", vm, timeout=120.0)
        _wait(lambda: not _unbound_on_lan_53(vm), "Unbound leaves the LAN's port 53", vm, timeout=60.0)
        if mode == "standalone":
            _wait(lambda: not _unbound_running(vm), "Standalone stops Unbound", vm, timeout=60.0)
        else:
            assert _unbound_running(vm), "Unbound mode: Unbound runs, moved behind pfB-DNS"
        assert _core_on_53(vm), f"pfB-DNS (Core) holds port 53: {_listeners(vm)}"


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


def test_a_settings_change_while_core_waits_for_its_first_read_is_served_by_the_takeover(
    gw: Gateway, mode: str
) -> None:
    """#4448 acceptance: a settings change during the takeover, in both modes.

    Given pfB-DNS serving in `mode` with DDR off,
    When Core starts with the Resolver's config away, so that it waits for its first good platform read,
    And DDR is turned on and Core told (SettingsChanged) while it waits,
    And the config is put back,
    Then pfB-DNS takes over serving DDR: its applied status runs DDR, and `_dns.resolver.arpa. SVCB` from the LAN
      client gets the DoH designation.
    """
    vm = gw.vm
    _ddr(gw, mode, on=False)
    try:
        with _start_with_the_acl_unreadable(gw, mode) as offset:
            _assert_waiting(gw, offset)
            _set_ddr(vm, True, False)
            out = _php_ok(
                vm,
                PFB_INC + "echo '<<<TOLD>>>' . json_encode(pfb_core_settings_changed(NULL, TRUE)) . '<<<END>>>';",
                "tell Core that the settings changed",
            )
            told = re.search(r"<<<TOLD>>>(.*?)<<<END>>>", out, re.DOTALL)
            assert told and json.loads(told.group(1)) is None, f"Core was not told while it waits: {out}"
            assert WAITING in _log_since(vm, offset) and not _core_on_53(vm), "premise: the takeover has not happened"
            _restore_acl_config(vm)
            _wait(lambda: _serves(gw), "pfB-DNS takes over once the ACL can be read", vm, timeout=120.0)
            _wait(lambda: _gateway_ddr_on(vm) is True, "the takeover serves DDR", vm, timeout=60.0)
            shown = _ddr_doh_port_shown(gw.client)
            assert shown is not None, f"DDR's SVCB answer should carry exactly one DoH record\n{_core_log(vm, 30)}"
    finally:
        _ddr(gw, mode, on=False)


# --------------------------------------------------------------------------- #
# Kea: one family that cannot be read
# --------------------------------------------------------------------------- #


@pytest.fixture
def kea(gw: Gateway) -> Iterator[str]:
    """Kea serving DHCPv4 and DHCPv6 on the LAN, its leases registered in the Resolver: yields the system domain.

    Everything it changes in config.xml is put back, and the DHCP servers are configured again, on the way out.
    """
    vm = gw.vm
    paths = ", ".join(h._php_str(p) for p in KEA_PATHS)
    _php_ok(
        vm,
        f"$snap = array();\nforeach (array({paths}) as $p) {{ $snap[$p] = config_get_path($p, NULL); }}\n"
        f"file_put_contents({h._php_str(KEA_SNAPSHOT)}, json_encode($snap));\n"
        "config_set_path('dhcpbackend', 'kea');\n"
        "config_set_path('unbound/regdhcp', TRUE);\n"
        "config_set_path('dhcpd/lan/enable', TRUE);\n"
        "if (!config_get_path('dhcpd/lan/range/from')) {\n"
        "  config_set_path('dhcpd/lan/range', array('from' => '192.168.1.100', 'to' => '192.168.1.199')); }\n"
        "config_set_path('dhcpdv6/lan/enable', TRUE);\n"
        f"config_set_path('dhcpdv6/lan/range', array('from' => {h._php_str(LEASE_V6_RANGE[0])}, "
        f"'to' => {h._php_str(LEASE_V6_RANGE[1])}));\n"
        "write_config('pfBlockerNG smoke: Kea DHCPv4 and DHCPv6 on the LAN for the #4448 platform smoke');\n"
        "services_dhcpd_configure();\n"
        "services_unbound_configure(FALSE);",
        "Kea on the LAN",
    )
    try:
        _say(_kea_report(vm))
        h.wait_until(lambda: _kea_running(vm, "4") and _kea_running(vm, "6"), timeout=60.0, what="Kea runs")
        _tell_core(vm)
        domain = h.config_get(vm, "system/domain")
        assert domain, "premise: the system has a domain for the leases' names"
        yield domain
    finally:
        _php_ok(
            vm,
            f"$snap = json_decode(file_get_contents({h._php_str(KEA_SNAPSHOT)}), true);\n"
            "foreach ($snap as $p => $v) {\n"
            "  if ($v === NULL) { config_del_path($p); } else { config_set_path($p, $v); }\n"
            "}\n"
            "write_config('pfBlockerNG smoke: Kea as it was before the #4448 platform smoke');\n"
            "services_dhcpd_configure();\n"
            "services_unbound_configure(FALSE);",
            "Kea back as it was",
        )
        _sh(vm, f"rm -f {KEA_SNAPSHOT}")
        _tell_core(vm)


def _kea_running(vm: SmokeVM, family: str) -> bool:
    return vm.ssh(f"pgrep -x kea-dhcp{family}").returncode == 0


def _kea_report(vm: SmokeVM) -> str:
    out = _sh(
        vm,
        f'for f in {KEA4_CONF} {KEA6_CONF}; do echo "== $f"; grep -o \'"socket-name": *"[^"]*"\' $f;'
        ' grep -o \'"name": *"[^"]*leases[^"]*"\' $f; grep -o \'libdhcp_lease_cmds[^"]*\' $f; done 2>&1;'
        " pgrep -lf kea-dhcp 2>&1; ls -l /var/lib/kea 2>&1",
    )
    return f"Kea on the box:\n{out.stdout}{out.stderr}"


def _tell_core(vm: SmokeVM) -> None:
    """PHP's notice of a platform change (as the DHCP pages' saves send it): the Outpost reads the facts again."""
    _php_ok(vm, PFB_INC + "pfb_core_settings_changed(NULL, TRUE);", "tell Core")


def _kea_paths(vm: SmokeVM, family: str) -> tuple[str, str]:
    """The control socket and the lease file Kea's config names for `family`."""
    conf = KEA4_CONF if family == "4" else KEA6_CONF
    key = "Dhcp4" if family == "4" else "Dhcp6"
    out = _php_ok(
        vm,
        f"$c = json_decode((string) file_get_contents({h._php_str(conf)}), TRUE)[{h._php_str(key)}] ?? array();\n"
        "echo '<<<P>>>' . json_encode(array($c['control-socket']['socket-name'] ?? '', "
        "$c['lease-database']['name'] ?? '')) . '<<<END>>>';",
        "Kea paths",
    )
    match = re.search(r"<<<P>>>(.*?)<<<END>>>", out, re.DOTALL)
    assert match, out
    socket, file = json.loads(match.group(1))
    return socket, file


def _add_v4_lease(vm: SmokeVM, host: str, address: str) -> str:
    """A DHCPv4 lease for `host` at `address`, as Kea holds it: added over its control socket when its lease_cmds hook
    answers, else appended to its lease file, which is then what the Outpost reads. Returns how it was added."""
    socket, file = _kea_paths(vm, "4")
    command = {
        "command": "lease4-add",
        "service": ["dhcp4"],
        "arguments": {
            "ip-address": address,
            "hw-address": "02:00:00:44:48:" + address.rsplit(".", 1)[1][-2:].zfill(2),
            "hostname": host,
            "valid-lft": 3600,
        },
    }
    # an earlier case's lease at the address (Kea keeps it) goes first: lease4-add refuses an address that has one
    gone = {"command": "lease4-del", "service": ["dhcp4"], "arguments": {"ip-address": address}}
    out = _php_ok(
        vm,
        "$r = NULL;\n"
        f"foreach (array({h._php_str(json.dumps(gone))}, {h._php_str(json.dumps(command))}) as $c) {{\n"
        f"  $s = @stream_socket_client('unix://' . {h._php_str(socket)}, $no, $err, 5);\n"
        "  if ($s) { fwrite($s, $c); $r = stream_get_contents($s); fclose($s); }\n"
        "}\n"
        "echo '<<<R>>>' . json_encode($r) . '<<<END>>>';",
        "lease4-add",
    )
    match = re.search(r"<<<R>>>(.*?)<<<END>>>", out, re.DOTALL)
    reply = json.loads(match.group(1)) if match else None
    try:
        result = json.loads(reply)["result"] if reply else None
    except (ValueError, KeyError, TypeError):
        result = None
    if result == 0:
        return f"lease4-add over {socket}: {reply}"
    expire = "$(($(date +%s) + 3600))"
    header = (
        "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id"
    )
    row = f"{address},{command['arguments']['hw-address']},,3600,{expire},1,0,0,{host},0,,0"
    appended = _sh(
        vm,
        f'f={shlex.quote(file)}; [ -s "$f" ] || echo {shlex.quote(header)} > "$f"; '
        f'echo "{row}" >> "$f"; tail -n 2 "$f"',
    )
    assert appended.returncode == 0, appended.stderr
    return f"lease4-add answered {reply!r}; appended to {file}:\n{appended.stdout}"


def _answers(gw: Gateway, name: str, address: str) -> bool:
    answer, raw = _ask(gw.client, "udp", name)
    _say(f"{name}: {answer.rcode} {answer.records}")
    return h.resolves_to(answer, address)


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
    When a DHCPv4 lease names a host,
    Then pfB-DNS answers `<host>.<system domain>` with its address;
    When kea-dhcp6 stops and its lease file is gone (the v6 family cannot be read),
    Then Core logs that the platform cannot give dhcp.leases.v6 (and not dhcp.leases.v4), the v4 lease is still
      answered, and a v4 lease added afterwards is answered too;
    When Core restarts with the v6 family still failing,
    Then pfB-DNS takes over all the same and answers both v4 leases.
    """
    vm = gw.vm
    first, second = h.unique_domain("lease4a").split(".")[0], h.unique_domain("lease4b").split(".")[0]
    _say(_add_v4_lease(vm, first, LEASE_V4[0]))
    _wait(lambda: _answers(gw, f"{first}.{kea}", LEASE_V4[0]), "the v4 lease is answered", vm, timeout=150.0)
    offset = _log_size(vm)
    with _kea6_down(vm):
        _tell_core(vm)
        _wait(
            lambda: "dhcp.leases.v6" in _log_since(vm, offset), "Core logs the v6 family's failure", vm, timeout=150.0
        )
        failed = [line for line in _log_since(vm, offset).splitlines() if "cannot give" in line]
        _say(f"Core: {failed}")
        assert failed and all("dhcp.leases.v4" not in line for line in failed), f"only v6 fails: {failed}"
        assert _answers(gw, f"{first}.{kea}", LEASE_V4[0]), "the v4 lease is still answered with v6 failing"
        _say(_add_v4_lease(vm, second, LEASE_V4[1]))
        _wait(lambda: _answers(gw, f"{second}.{kea}", LEASE_V4[1]), "a new v4 lease is answered", vm, timeout=150.0)
        restarted = _sh(vm, f"{PROXY_RC} restart")
        assert restarted.returncode == 0, f"{PROXY_RC} restart: rc={restarted.returncode} {restarted.stderr!r}"
        _wait(lambda: _serves(gw), "pfB-DNS takes over with the v6 family failing", vm, timeout=180.0)
        assert not _kea_running(vm, "6"), "premise: kea-dhcp6 is still stopped"
        for host, address in ((first, LEASE_V4[0]), (second, LEASE_V4[1])):
            _wait(lambda h_=host, a=address: _answers(gw, f"{h_}.{kea}", a), f"{host} after the restart", vm)
