"""Issue #4448: pfB-DNS's first boot in both pfB-DNS modes, configured from the platform document.

The box of ``test_smoke_dns_gateway.py`` (its module fixtures), with pfB-DNS serving in Unbound mode or in Standalone
mode and the Resolver's access list refusing the LAN client, is rebooted. Core's first platform read at boot must
install the ACL before pfB-DNS serves, and pfB-DNS must take port 53 over as the mode says.

REBOOTS the shared session VM: marker ``reboot``, deselected from ``-m smoke``. Run it on the pool::

    scripts/local-smoke.sh --marker reboot --filter test_smoke_pfb_dns_platform_boot
"""

from __future__ import annotations

import pytest

from . import helpers as h
from .conftest import CLIENT_LAN_IP, PFSENSE_LAN_IP
from .test_smoke_dns_gateway import BYPASSED_ALIAS_IP, Gateway, _ask, _refused, _say
from .test_smoke_dns_gateway import gateway_on as gateway_on
from .test_smoke_dns_gateway import go_toolchain as go_toolchain
from .test_smoke_dns_gateway import gw as gw
from .test_smoke_dns_gateway import probe_binary as probe_binary
from .test_smoke_dns_proxy import _client_alias, _listeners
from .test_smoke_pfb_dns_forwarder import _unbound_running
from .test_smoke_pfb_dns_platform import _acl, _core_log, _resolver_rows, _wait
from .test_smoke_pfb_dns_platform import mode as mode

pytestmark = [pytest.mark.reboot, pytest.mark.timeout(1500)]


def test_first_boot_serves_the_resolvers_acl_in_the_mode_set(gw: Gateway, mode: str) -> None:
    """#4448 acceptance: first boot, in both modes.

    Given pfB-DNS serving in `mode`, and the Resolver's access list refusing 192.168.1.10/32,
    When the firewall reboots,
    Then pfB-DNS takes port 53 over (Core holds the LAN's port 53; Unbound runs moved behind it in Unbound mode and is
      stopped in Standalone), a second LAN address of the client gets the VIP for a listed name, and 192.168.1.10
      gets REFUSED over UDP and TCP.
    """
    vm = gw.vm
    with _client_alias(gw.client, BYPASSED_ALIAS_IP), _resolver_rows(vm, mode, [_acl("refuse", CLIENT_LAN_IP, "32")]):
        h.reboot_vm(vm)

        def serves() -> bool:
            return h.is_null_ip(_ask(gw.client, "udp", gw.names.ready, source=BYPASSED_ALIAS_IP)[0])

        _wait(serves, "pfB-DNS serves after the boot", vm, timeout=300.0)
        listeners = _listeners(vm)
        # the Outpost (sockstat: pfb-outpos) binds the sockets and keeps a copy of each (#4303); pfb-core serves them
        on53 = {
            s.command for s in listeners if s.local == f"{PFSENSE_LAN_IP}:53" and not s.command.startswith("pfb-outpos")
        }
        _say(f"after the boot, {PFSENSE_LAN_IP}:53 is held by {sorted(on53)}")
        assert on53 == {"pfb-core"}, f"pfB-DNS alone should hold {PFSENSE_LAN_IP}:53: {listeners}"
        if mode == "standalone":
            assert not _unbound_running(vm), "Standalone: Unbound is stopped after the boot"
        else:
            assert _unbound_running(vm), "Unbound mode: Unbound runs, moved behind pfB-DNS"
        for transport in ("udp", "tcp"):
            answer, raw = _ask(gw.client, transport, h.unique_domain(f"bootref{transport}"))
            assert _refused(answer), f"{CLIENT_LAN_IP} over {transport} after the boot: {answer}\n{raw}"
        _say(f"Core's log after the boot:\n{_core_log(vm, 40)}")
