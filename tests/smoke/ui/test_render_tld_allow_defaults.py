"""The DNSBL page shows the stored default suffixes in the lists that have them as options (issue #6533).

Tier A (``ui_render``): the defaults are stored in the generic list, and CA, CO and IO are options of the country code
list alone. The page must show them selected there, or a save of the untouched page would lose them. The rule is pinned
by ``tests/php/DnsblTldAllowDefaultsTest.php``.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest

from .. import helpers

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

_PAGE = "/pfblockerng/pfblockerng_dnsbl.php"
_SETTINGS = "installedpackages/pfblockerngdnsblsettings/config/0"
_LISTS = ("tld_allow_gtld", "tld_allow_cctld", "tld_allow_itld", "tld_allow_bgtld")


def _selected(html: str, name: str) -> set[str]:
    select = re.search(rf'<select[^>]*name="{name}\[\]"[^>]*>(.*?)</select>', html, re.DOTALL)
    assert select, f"the page has no list {name}"
    return set(re.findall(r'<option value="([^"]+)"[^>]*\bselected', select.group(1)))


def test_the_stored_defaults_are_shown_in_the_generic_and_the_country_list(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    prior = {name: helpers.config_get(smoke_vm, f"{_SETTINGS}/{name}") for name in _LISTS}
    try:
        for name in _LISTS:
            stored = "arpa,lan,com,net,org,edu,ca,co,io" if name == "tld_allow_gtld" else ""
            helpers.config_set(smoke_vm, f"{_SETTINGS}/{name}", stored)

        html = webui.get(_PAGE).text

        assert _selected(html, "tld_allow_gtld") == {"arpa", "com", "net", "org", "edu"}
        assert _selected(html, "tld_allow_cctld") == {"ca", "co", "io"}
    finally:
        for name, value in prior.items():
            helpers.config_set(smoke_vm, f"{_SETTINGS}/{name}", value)
