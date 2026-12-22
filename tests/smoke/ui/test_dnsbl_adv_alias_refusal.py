"""Tier B: the DNSBL page refuses an Advanced In/Outbound name that is no usable alias.

The page is posted with a name of no alias in Custom Destination and one other changed setting: it reports an error,
keeps the name in the form, printed HTML-encoded, and stores nothing. The other refused names are listed in
``tests/php/DnsblAdvAliasRefusalTest.php``; the group editor and the GeoIP pages have their own tests.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import NO_INPUT_ERRORS, input_errors_block
from .webui import looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

PAGE = "/pfblockerng/pfblockerng_dnsbl.php"
CFG = "installedpackages/pfblockerngdnsblsettings/config/0"


@pytest.mark.parametrize("typed", ["smkdnsblnone", 'smkdnsbl"<b>&none'], ids=["name", "markup"])
def test_unknown_alias_refuses_the_dnsbl_save(webui: WebUI, smoke_vm: helpers.SmokeVM, typed: str) -> None:
    """Given the stored DNSBL settings,

    When  the page is saved with an Advanced Inbound address that names no alias, and another decision cache size,
    Then  the page reports it, the form keeps it, printed HTML-encoded, and neither setting is stored.
    """
    vm = smoke_vm
    keys = ("aliasaddr_in", "autoaddr_in", "autoproto_in", "pfb_py_cache_max")
    before = {key: helpers.config_get_state(vm, f"{CFG}/{key}") for key in keys}
    assert before["autoaddr_in"][1] != "on", "precondition: DNSBL already uses a Custom Destination"
    assert before["pfb_py_cache_max"][1] != "4321", "precondition: the decision cache already has the posted size"

    posted = {"aliasaddr_in": typed, "autoaddr_in": "on", "autoproto_in": "tcp", "pfb_py_cache_max": "4321"}
    try:
        resp = webui.post(PAGE, posted, timeout=300.0)
        assert not looks_like_login_page(resp.text), "DNSBL POST returned the login form (session lost)"

        after = {key: helpers.config_get_state(vm, f"{CFG}/{key}") for key in keys}
        assert after == before, f"a refused save changed the stored settings: {before!r} -> {after!r}"
        errors = input_errors_block(resp.text) or NO_INPUT_ERRORS
        assert "Must use an existing Alias" in errors, (
            f"the page does not report {typed!r}; input-errors block: {errors}"
        )
        assert '"<b>&none' not in resp.text, "the refused name is printed as markup"
        assert scrape_form_fields(resp.text).get("aliasaddr_in") == typed, f"the form does not show {typed!r} any more"
    finally:
        for key, (present, value) in before.items():
            if helpers.config_get_state(vm, f"{CFG}/{key}") != (present, value):
                helpers.config_set(vm, f"{CFG}/{key}", value if present else "")
