"""The DNSBL page shows the stored default suffixes in the lists that have them as options (issue #6533).

Tier A (``ui_render``): the defaults are stored in the generic list, and CA, CO and IO are options of the country code
list alone. The page must show them selected there, or a save of the untouched page would lose them. The rule is pinned
by ``tests/php/DnsblTldAllowDefaultsTest.php``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .webui import selected_options

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

_PAGE = "/pfblockerng/pfblockerng_dnsbl.php"
_SETTINGS = "installedpackages/pfblockerngdnsblsettings/config/0"
_LISTS = ("tld_allow_gtld", "tld_allow_cctld", "tld_allow_itld", "tld_allow_bgtld")


def test_the_stored_defaults_are_shown_in_the_generic_and_the_country_list(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    prior = {name: helpers.config_get_state(smoke_vm, f"{_SETTINGS}/{name}") for name in _LISTS}
    try:
        for name in _LISTS:
            stored = "arpa,lan,com,net,org,edu,ca,co,io" if name == "tld_allow_gtld" else ""
            helpers.config_set(smoke_vm, f"{_SETTINGS}/{name}", stored)

        html = webui.get(_PAGE).text

        assert sorted(selected_options(html, "tld_allow_gtld[]")) == ["arpa", "com", "edu", "net", "org"]
        assert sorted(selected_options(html, "tld_allow_cctld[]")) == ["ca", "co", "io"]
    finally:
        failed = []
        for name, state in prior.items():
            try:
                helpers.config_restore_state(smoke_vm, f"{_SETTINGS}/{name}", state)
            except RuntimeError as exc:  # restore the other lists before the failure is reported
                failed.append(exc)
        if failed:
            raise failed[0]
