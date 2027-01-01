"""Tier-B save flow: the IP page stores only the interfaces its selects offer.

The Inbound and Outbound interface lists end up in the interface field of every pfB_ rule. A
Save posted with a name the select does not list (a hand-built request, not something a browser
offers) must store only the offered names. The oracle is ``config.xml`` read over SSH, never
the response body. The hermetic leg is ``tests/php/IpInterfaceSaveOptionsTest.php``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .webui import WebUI, extract_csrf_token, looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from collections.abc import Mapping

pytestmark = pytest.mark.ui_e2e

IP_PAGE = "/pfblockerng/pfblockerng_ip.php"
CFG_IP = "installedpackages/pfblockerngipsettings/config/0"
CFG_INBOUND = f"{CFG_IP}/inbound_interface"
CFG_OUTBOUND = f"{CFG_IP}/outbound_interface"
CFG_AGG_TYPES = "installedpackages/pfblockerng/config/0/pfb_agg_types"
UNOFFERED = "pfb_smoke_bogus0"


def _post_ip(webui: WebUI, overrides: Mapping[str, str | list[str]]) -> str:
    """GET the IP page, keep its current scalar fields and token, apply ``overrides``, POST Save."""
    form = webui.get(IP_PAGE)
    assert not looks_like_login_page(form.text), "GET of the IP page returned the login form (session lost)"
    data: dict[str, str | list[str]] = dict(scrape_form_fields(form.text))
    data["__csrf_magic"] = extract_csrf_token(form.text)
    data.update(overrides)
    data["save"] = "Save"
    resp = webui.session.post(
        webui.url(IP_PAGE),
        data=data,
        verify=not webui.base_url.startswith("https://"),
        timeout=120.0,
        allow_redirects=True,
    )
    assert not looks_like_login_page(resp.text), "IP page POST returned the login form (session lost)"
    return resp.text


def test_ip_save_keeps_only_offered_interfaces(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given the IP page offers the box's interfaces,
    When a Save posts an offered interface plus a name the selects do not offer, for both lists,
    Then config.xml holds only the offered interface in each list.
    """
    vm = smoke_vm
    iface = helpers.SMOKE_IP_IFACE
    before = {path: helpers.config_get_state(vm, path) for path in (CFG_INBOUND, CFG_OUTBOUND, CFG_AGG_TYPES)}
    try:
        form = webui.get(IP_PAGE).text
        assert f'value="{iface}"' in form, f"precondition: the IP page does not offer {iface!r}"
        assert UNOFFERED not in form, f"precondition: the IP page offers {UNOFFERED!r}"

        body = _post_ip(
            webui,
            {
                "inbound_interface[]": [iface, UNOFFERED],
                "outbound_interface[]": [UNOFFERED, iface],
                "pfb_agg_types[]": [],
            },
        )

        assert "Invalid value submitted" not in body, "the Save was refused instead of keeping the offered names"
        inbound = helpers.config_get(vm, CFG_INBOUND)
        outbound = helpers.config_get(vm, CFG_OUTBOUND)
        assert (inbound, outbound) == (iface, iface), (
            f"expected only {iface!r} stored in each list; actual inbound={inbound!r} outbound={outbound!r}"
        )
    finally:
        for path, state in before.items():
            helpers.config_restore_state(vm, path, state)
