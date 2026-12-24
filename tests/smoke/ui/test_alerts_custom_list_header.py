"""Reports > Alerts: the first entry of a Custom List is refused when a source already has the Custom List's name.

A group's Custom List is stored and parsed under the name ``<group>_custom``; a source with that Header in a group of
the same type would use the same files (#5518). The Alerts page writes a Custom List itself (issue #5519).

* Tier B (``ui_e2e``): "Add to the DNSBL Custom List" (``dnsbl_add``) and "Add to a Permit alias" (``ip_white``) into a
  group with no Custom List, beside a source whose Header is that Custom List's name, leave the Custom List empty in
  ``config.xml``, and the page names the Header. With another Header the DNSBL entry is added.

Both actions are pinned hermetically by ``tests/php/AlertsCustomListHeaderTest.php`` and
``tests/php/AlertsPfctlCheckedSitesTest.php``.
"""

from __future__ import annotations

import html
import json
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_alerts import _post_action, _suppression_entries
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI


def _seed_groups(vm: helpers.SmokeVM, cfg_root: str, groups: list[dict[str, object]]) -> list[int]:
    """Append ``groups`` under ``cfg_root`` at free row ids, with one write_config; return their row ids."""
    snippet = (
        f"$root = {helpers._php_str(cfg_root)};\n"
        f"$groups = json_decode({helpers._php_str(json.dumps(groups))}, TRUE);\n"
        "$c = config_get_path($root, array());\n"
        "$next = 0;\n"
        "foreach (array_keys($c) as $k) { if (is_numeric($k) && (int)$k >= $next) { $next = (int)$k + 1; } }\n"
        "$ids = array();\n"
        'foreach ($groups as $g) { config_set_path("{$root}/{$next}", $g); $ids[] = $next; $next++; }\n'
        "write_config('pfBlockerNG smoke: seed groups for the Custom List Header check');\n"
        "echo 'IDS=' . implode(',', $ids);"
    )
    result = helpers.php_eval(vm, snippet)
    assert result.returncode == 0 and "IDS=" in result.stdout, f"seeding the groups failed: {result.stdout!r}"
    return [int(i) for i in result.stdout.split("IDS=", 1)[1].strip().split(",")]


def _drop_groups(vm: helpers.SmokeVM, cfg_root: str, rowids: list[int]) -> None:
    dels = "".join(f"config_del_path({helpers._php_str(f'{cfg_root}/{i}')});\n" for i in rowids)
    result = helpers.php_eval(
        vm, dels + "write_config('pfBlockerNG smoke: drop the Custom List Header groups');\necho 'OK';"
    )
    assert result.returncode == 0 and "OK" in result.stdout, f"dropping the groups failed: {result.stdout!r}"


def _group(name: str, action: str, headers: list[str]) -> dict[str, object]:
    return {
        "aliasname": name,
        "action": action,
        "custom": "",
        "row": [{"header": h, "url": "https://feeds.invalid/list.txt", "state": "Disabled"} for h in headers],
    }


@pytest.mark.ui_e2e
@pytest.mark.parametrize("header", ["Uiclh_custom", "Uiclh_other"])
def test_block_into_a_new_custom_list_names_the_header_in_the_way(
    webui: WebUI, smoke_vm: helpers.SmokeVM, header: str
) -> None:
    """Given a DNSBL Group "Uiclh" with no Custom List, and another group with a source whose Header is ``header``,

    When  a name is blocked from a DNS Reply report row into the Custom List of "Uiclh",
    Then  with the Header ``Uiclh_custom`` the Custom List stays empty and the page names that Header;
          with another Header the name is added. Either way the browser stays on the DNS Reply view.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiclh")
    rowids = _seed_groups(
        vm,
        helpers.CFG_DNSBL_LISTS,
        [_group("Uiclh", "unbound", []), _group("Uiclhsrc", "unbound", [header])],
    )
    try:
        resp = _post_action(
            webui,
            {
                "dnsbl_add": "true",
                "domain": domain,
                "dnsbl_customlist": "DNSBL_Uiclh",
                "dnsbl_wildcard": "false",
                "alert_view": "reply",
            },
        )
        assert not looks_like_login_page(resp.text), "dnsbl_add POST returned the login form (session lost)"
        assert "view=reply" in resp.url, f"a Block from the DNS Reply view returned elsewhere: {resp.url}"

        custom = _suppression_entries(vm, f"{helpers.CFG_DNSBL_LISTS}/{rowids[0]}/custom")
        page = html.unescape(resp.text)
        if header == "Uiclh_custom":
            assert custom == set(), f"the Custom List must stay empty beside the Header {header!r}; it has {custom!r}"
            assert f"The Header '{header}' of the group 'Uiclhsrc'" in page, "the page does not name the Header"
        else:
            assert custom == {domain}, f"expected {domain!r} in the Custom List; it has {custom!r}"
    finally:
        _drop_groups(vm, helpers.CFG_DNSBL_LISTS, rowids)


@pytest.mark.ui_e2e
def test_permit_into_a_new_custom_list_names_the_header_in_the_way(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a Permit group "Uiclh" with no Custom List, and another IPv4 group with the source Header ``Uiclh_custom``,

    When  an address is added to the Permit alias ``pfB_Uiclh_v4`` from a report row,
    Then  its Custom List stays empty and the page names that Header.
    """
    vm = smoke_vm
    rowids = _seed_groups(
        vm,
        helpers.CFG_IP_V4_LISTS,
        [_group("Uiclh", "Permit_Outbound", []), _group("Uiclhsrc", "Deny_Inbound", ["Uiclh_custom"])],
    )
    try:
        resp = _post_action(webui, {"ip_white": "true", "ip": "198.51.100.57", "table": "pfB_Uiclh_v4"})
        assert not looks_like_login_page(resp.text), "ip_white POST returned the login form (session lost)"

        custom = _suppression_entries(vm, f"{helpers.CFG_IP_V4_LISTS}/{rowids[0]}/custom")
        assert custom == set(), f"the Custom List must stay empty beside the Header 'Uiclh_custom'; it has {custom!r}"
        page = html.unescape(resp.text)
        assert "The Header 'Uiclh_custom' of the group 'Uiclhsrc'" in page, "the page does not name the Header"
    finally:
        _drop_groups(vm, helpers.CFG_IP_V4_LISTS, rowids)
