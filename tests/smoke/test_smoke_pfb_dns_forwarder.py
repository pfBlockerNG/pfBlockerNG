"""Issues #4298, #4303: pfB-DNS's own forwarder, reply cache and local records, proven live.

Core configures pfB-DNS from its settings (the ``pfbdns`` projection) and the platform data the settings adapter
reads. These cases drive the real settings and the real apply on the box of ``test_smoke_dns_gateway.py`` (its
module fixtures: the package, a LAN client VM, and Unbound forwarding to the runner's stub upstream through
System > General Setup's ``192.168.89.2``), and ask the LAN client's questions of the firewall:

* Unbound mode with Unbound stopped: pfB-DNS forwards itself to the System > General Setup server (the stub sees the
  query) and files its own notice (``pfBlockerNG pfB-DNS``);
* Standalone mode: Core stops Unbound and pfB-DNS answers through the stub; turning pfB-DNS off starts Unbound again;
* the reply cache: a second question is answered without the upstream, and Clear cache (``ClearDNSCache``) empties it;
* local records: a host override and a static DHCP mapping are answered by pfB-DNS itself with Unbound stopped.

DESELECTED from the default ``python -m pytest``. Run it on the pool::

    scripts/local-smoke.sh --filter test_smoke_pfb_dns_forwarder
"""

from __future__ import annotations

import contextlib
import json
import uuid
from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest

from . import helpers as h
from .conftest import STUB_DNS_A
from .test_smoke_dns_gateway import _ask, _say
from .test_smoke_dns_gateway import gateway_on as gateway_on
from .test_smoke_dns_gateway import go_toolchain as go_toolchain
from .test_smoke_dns_gateway import gw as gw
from .test_smoke_dns_gateway import probe_binary as probe_binary
from .test_smoke_dns_proxy import _capture, _php_ok, _serve_saved_dns, _set_proxy_toggle, _sh

if TYPE_CHECKING:
    from .conftest import _StubDnsServer
    from .test_smoke_dns_gateway import Gateway
    from .test_smoke_dns_proxy import State

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(900)]

NOTICE_ID = "pfBlockerNG pfB-DNS"
LOCAL_DESCR = "pfB-DNS forwarder smoke"
OVERRIDE_IP = "192.0.2.77"  # RFC 5737: a host override's address, never an upstream's
MAP_IP = "192.168.1.77"  # a static mapping on the LAN subnet
MAP_MAC = "02:00:00:00:42:77"


def _unbound_running(vm: h.SmokeVM) -> bool:
    return vm.ssh("pgrep -x unbound").returncode == 0


def _notices(vm: h.SmokeVM) -> list[str]:
    """The ids of the notices pfSense holds."""
    ids = h._php_read_scalar(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');",
        "json_encode(array_values(array_map(static fn ($n) => html_entity_decode((string) ($n['id'] ?? '')),"
        " get_notices() ?: [])))",
    )
    return list(json.loads(ids))


def _set_mode(vm: h.SmokeVM, mode: str) -> None:
    h.config_set(vm, h.dns_config_path("pfb_dns_mode"), mode)


def _answered_by_stub(gw: Gateway, stub: _StubDnsServer) -> bool:
    """A fresh name the client asks the firewall: answered with the stub's address, and the stub saw it."""
    name = h.unique_domain("pfbfwd")
    answer, raw = _ask(gw.client, "udp", name)
    _say(f"{name}: {answer}\n{raw}")
    return h.resolves_to(answer, STUB_DNS_A) and bool(stub.received(name))


@contextlib.contextmanager
def _standalone(gw: Gateway, stub: _StubDnsServer) -> Iterator[None]:
    """pfB-DNS on in Standalone mode, applied: Core has stopped Unbound and pfB-DNS answers through the stub."""
    vm = gw.vm
    _set_mode(vm, "standalone")
    try:
        _serve_saved_dns(vm)
        h.reload(vm, "updatednsbl", wait_unbound=False)
        h.wait_until(lambda: not _unbound_running(vm), timeout=90.0, interval=2.0, what="Core stops Unbound")
        h.wait_until(lambda: _answered_by_stub(gw, stub), timeout=90.0, interval=3.0, what="pfB-DNS forwards itself")
        yield
    finally:
        _set_mode(vm, "unbound")
        _set_proxy_toggle(vm, True)
        _serve_saved_dns(vm)
        h.reload(vm, "updatednsbl", wait_unbound=False)
        h.wait_until(lambda: _unbound_running(vm), timeout=120.0, interval=2.0, what="Unbound back in Unbound mode")
        h.wait_unbound_ready(vm)


def test_unbound_mode_forwards_itself_while_unbound_is_stopped_and_says_so(
    gw: Gateway, gateway_on: State, stub_dns: _StubDnsServer
) -> None:
    """#4298: in Unbound mode a stopped Unbound costs no answer: pfB-DNS forwards to the System servers and says so."""
    vm = gw.vm
    assert _unbound_running(vm), "before: Unbound runs behind pfB-DNS"
    assert NOTICE_ID not in _notices(vm), "before: no fallback notice"
    try:
        stopped = _sh(vm, "/usr/local/sbin/pfSsh.php playback svc stop unbound")
        assert stopped.returncode == 0, stopped.stderr
        h.wait_until(lambda: not _unbound_running(vm), timeout=30.0, interval=1.0, what="Unbound stops")

        # The fallback is the System > General Setup server: the stub answers a name it is asked for
        h.wait_until(lambda: _answered_by_stub(gw, stub_dns), timeout=90.0, interval=3.0, what="the fallback answers")
        # pfB-DNS falls back (and says so) after 3 queries in a row that Unbound did not answer: each poll asks one more

        def noticed() -> bool:
            _answered_by_stub(gw, stub_dns)
            return NOTICE_ID in _notices(vm)

        h.wait_until(noticed, timeout=60.0, interval=3.0, what="the fallback notice")
    finally:
        _php_ok(vm, "services_unbound_configure();", "start Unbound again")
        h.wait_unbound_ready(vm)
    # Unbound answering again ends the fallback, and its notice
    h.wait_until(lambda: NOTICE_ID not in _notices(vm), timeout=90.0, interval=3.0, what="the notice closes")


def test_standalone_answers_with_unbound_stopped_and_turning_pfb_dns_off_brings_unbound_back(
    gw: Gateway, gateway_on: State, stub_dns: _StubDnsServer
) -> None:
    """#4298: Standalone stops Unbound and forwards itself; pfB-DNS off starts Unbound as config.xml has it."""
    vm = gw.vm
    assert _unbound_running(vm), "before: Unbound runs"
    with _standalone(gw, stub_dns):
        assert not _unbound_running(vm), "Core stopped Unbound"
        assert _answered_by_stub(gw, stub_dns), "pfB-DNS answers through the System server"

        _set_proxy_toggle(vm, False)
        _serve_saved_dns(vm)
        h.reload(vm, "updatednsbl", wait_unbound=False)
        h.wait_until(lambda: _unbound_running(vm), timeout=120.0, interval=2.0, what="Unbound comes back")
        h.wait_unbound_ready(vm)
        name = h.unique_domain("pfbfwdoff")
        answer = h.dns_probe(vm, name)
        assert h.resolves_to(answer, STUB_DNS_A), f"Unbound answers on the box again: {answer}"


def test_standalone_with_no_usable_server_filters_in_front_of_unbound_until_it_has_one(
    gw: Gateway, gateway_on: State, stub_dns: _StubDnsServer
) -> None:
    """#4672: Standalone with nothing to forward to runs as Unbound mode, and as Standalone once a server is set."""
    vm = gw.vm
    servers, rows = h.dns_config_path("pfb_dns_servers"), h.dns_config_path("pfb_dns_custom_servers")
    kept = {path: h.config_get_state(vm, path) for path in (servers, rows)}
    with _standalone(gw, stub_dns):
        try:
            h.config_set(vm, servers, "custom")
            h.config_set(vm, rows, "")
            _serve_saved_dns(vm)
            h.wait_until(lambda: _unbound_running(vm), timeout=120.0, interval=2.0, what="Unbound resolves for pfB-DNS")
            h.wait_unbound_ready(vm)
            state = _capture(vm)
            assert state.moved and state.service == "running", f"Unbound behind pfB-DNS: {state.service}\n{state.conf}"
            h.wait_until(lambda: _answered_by_stub(gw, stub_dns), timeout=90.0, interval=3.0, what="an allowed name")
            blocked, raw = _ask(gw.client, "udp", gw.names.ready)
            assert h.is_null_ip(blocked), f"a listed name with no server to forward to: {blocked}\n{raw}"
        finally:
            for path, value in kept.items():
                h.config_restore_state(vm, path, value)
            _serve_saved_dns(vm)
        h.wait_until(
            lambda: not _unbound_running(vm), timeout=90.0, interval=2.0, what="Standalone stops Unbound again"
        )
        h.wait_until(
            lambda: _answered_by_stub(gw, stub_dns), timeout=90.0, interval=3.0, what="pfB-DNS forwards itself"
        )


def test_a_cached_reply_is_answered_without_the_upstream_until_clear_cache(
    gw: Gateway, gateway_on: State, stub_dns: _StubDnsServer
) -> None:
    """#4298: the second question is the cache's; Clear cache sends the third to the upstream again."""
    vm = gw.vm
    with _standalone(gw, stub_dns):
        name = h.unique_domain("pfbcache")
        for ask in ("first", "second"):
            answer, raw = _ask(gw.client, "udp", name)
            assert h.resolves_to(answer, STUB_DNS_A), f"{ask}: {raw}"
        assert len(stub_dns.received(name, "A")) == 1, (
            f"the second answer came from the cache: {stub_dns.received(name)}"
        )

        reply = h.core_call(vm, "ClearDNSCache", {"requestId": uuid.uuid4().hex})
        assert reply["status"] == 200 and reply["body"] == {"cleared": True}, reply

        answer, raw = _ask(gw.client, "udp", name)
        assert h.resolves_to(answer, STUB_DNS_A), raw
        assert len(stub_dns.received(name, "A")) == 2, (
            f"the cleared cache sent it upstream again: {stub_dns.received(name)}"
        )


def test_a_host_override_and_a_static_mapping_are_answered_by_pfb_dns(
    gw: Gateway, gateway_on: State, stub_dns: _StubDnsServer
) -> None:
    """#4298 section 2: with Unbound stopped, pfB-DNS answers host overrides and DHCP static mappings itself."""
    vm = gw.vm
    zone = h.unique_domain("pfblocal")
    override, mapped = f"pfbhost.{zone}", f"pfbmap.{zone}"
    descr = h._php_str(LOCAL_DESCR)
    # The Resolver's "Register DHCP static mappings" says whether static mappings are answered (#4303): on for this case
    out = _php_ok(
        vm, "echo 'REG=' . json_encode(config_get_path('unbound/regdhcpstatic', NULL)) . PHP_EOL;", "read regdhcpstatic"
    )
    prior = next(line[4:] for line in out.splitlines() if line.startswith("REG="))
    _php_ok(
        vm,
        "config_set_path('unbound/regdhcpstatic', TRUE);"
        "$hosts = config_get_path('unbound/hosts', array());"
        f"$hosts[] = array('host' => 'pfbhost', 'domain' => {h._php_str(zone)}, 'ip' => {h._php_str(OVERRIDE_IP)},"
        f" 'descr' => {descr}, 'aliases' => '');"
        "config_set_path('unbound/hosts', $hosts);"
        "$maps = config_get_path('dhcpd/lan/staticmap', array());"
        f"$maps[] = array('mac' => {h._php_str(MAP_MAC)}, 'ipaddr' => {h._php_str(MAP_IP)}, 'hostname' => 'pfbmap',"
        f" 'domain' => {h._php_str(zone)}, 'descr' => {descr});"
        "config_set_path('dhcpd/lan/staticmap', $maps);"
        "write_config('pfBlockerNG smoke: a host override and a static mapping');",
        "add a host override and a static mapping",
    )
    # Kea's leases are a local record too (#4298): what this box runs (its lease_cmds hook, else the lease CSV)
    kea = _sh(
        vm,
        "grep -o 'libdhcp_lease_cmds[^\\\"]*' /usr/local/etc/kea/kea-dhcp4.conf 2>&1;"
        ' grep -o \'"socket-name": *"[^"]*"\' /usr/local/etc/kea/kea-dhcp4.conf 2>&1;'
        " ls -l /var/lib/kea/ 2>&1",
    )
    _say(f"Kea on the box (backend {h.config_get(vm, 'dhcpbackend') or 'isc'}):\n{kea.stdout}{kea.stderr}")
    try:
        with _standalone(gw, stub_dns):
            assert not _unbound_running(vm), "Unbound is stopped: only pfB-DNS can answer"
            for name, address in ((override, OVERRIDE_IP), (mapped, MAP_IP)):
                answer, raw = _ask(gw.client, "udp", name)
                assert h.resolves_to(answer, address), f"{name}: {raw}"
                assert not stub_dns.received(name), f"{name} was answered locally, never forwarded"
    finally:
        _php_ok(
            vm,
            f"$keep = static fn ($row): bool => ($row['descr'] ?? '') !== {descr};"
            "foreach (array('unbound/hosts', 'dhcpd/lan/staticmap') as $path) {"
            " config_set_path($path, array_values(array_filter(config_get_path($path, array()), $keep))); }"
            f"$prior = json_decode({h._php_str(prior)}, TRUE);"
            "if ($prior === NULL) { config_del_path('unbound/regdhcpstatic'); }"
            " else { config_set_path('unbound/regdhcpstatic', $prior); }"
            "write_config('pfBlockerNG smoke: remove the host override and the static mapping');",
            "remove the host override and the static mapping",
        )
