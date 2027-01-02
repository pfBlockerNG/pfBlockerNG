"""Tier-B save flow: the IP page stores only the interfaces its selects offer.

The Inbound and Outbound interface lists end up in the interface field of every pfB_ rule. A
Save posted with a name the select does not list (a hand-built request, not something a browser
offers) must store only the offered names. The oracle is ``config.xml`` read over SSH, never
the response body. The hermetic leg is ``tests/php/SuppressionCidrLimitIpPageTest.php``.
"""

from __future__ import annotations

import pytest

from .. import helpers
from .webui import WebUI, looks_like_login_page

pytestmark = pytest.mark.ui_e2e

IP_PAGE = "/pfblockerng/pfblockerng_ip.php"
CFG_IP = "installedpackages/pfblockerngipsettings/config/0"
CFG_INBOUND = f"{CFG_IP}/inbound_interface"
CFG_OUTBOUND = f"{CFG_IP}/outbound_interface"
CFG_AGG_TYPES = "installedpackages/pfblockerng/config/0/pfb_agg_types"
UNOFFERED = "pfb_smoke_bogus0"


def test_ip_save_keeps_only_offered_interfaces(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given the IP page offers the box's interfaces,
    When a Save posts an offered interface plus a name the selects do not offer, for both lists,
    Then config.xml holds only the offered interface in each list.
    """
    vm = smoke_vm
    iface = helpers.SMOKE_IP_IFACE
    before = {path: helpers.config_get_state(vm, path) for path in (CFG_INBOUND, CFG_OUTBOUND, CFG_AGG_TYPES)}
    try:
        for path in (CFG_INBOUND, CFG_OUTBOUND):
            helpers.config_set(vm, path, "")
            assert helpers.config_get(vm, path) == "", f"could not clear {path} before the Save"

        form = webui.get(IP_PAGE).text
        assert f'value="{iface}"' in form, f"precondition: the IP page does not offer {iface!r}"
        assert UNOFFERED not in form, f"precondition: the IP page offers {UNOFFERED!r}"

        response = webui.post(
            IP_PAGE,
            {
                "inbound_interface[]": [iface, UNOFFERED],
                "outbound_interface[]": [UNOFFERED, iface],
                "pfb_agg_types[]": [],
            },
            submit=("save", "Save"),
            timeout=120.0,
        )
        assert response.status_code == 200 and not looks_like_login_page(response.text)
        inbound = helpers.config_get(vm, CFG_INBOUND)
        outbound = helpers.config_get(vm, CFG_OUTBOUND)
        assert (inbound, outbound) == (iface, iface), (
            f"expected only {iface!r} stored in each list; actual inbound={inbound!r} outbound={outbound!r}"
        )
    finally:
        for path, state in before.items():
            helpers.config_restore_state(vm, path, state)
