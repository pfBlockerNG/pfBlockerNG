"""Tier B: the DNSBL page refuses an Advanced In/Outbound name that is no usable alias.

The page is posted with a name of no alias in Custom Destination and one other changed setting: it reports an error,
keeps the name in the form, printed HTML-encoded, and stores nothing. With List Action "Disabled" the page hides the
field, so a stored name of a deleted alias does not stop the save. The other refused names are listed in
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
    keys = ("action", "aliasaddr_in", "autoaddr_in", "autoproto_in", "pfb_py_cache_max")
    before = {key: helpers.config_get_state(vm, f"{CFG}/{key}") for key in keys}
    assert before["autoaddr_in"][1] != "on", "precondition: DNSBL already uses a Custom Destination"
    assert before["pfb_py_cache_max"][1] != "4321", "precondition: the decision cache already has the posted size"

    posted = {"action": "Deny_Inbound", "aliasaddr_in": typed, "autoaddr_in": "on", "autoproto_in": "tcp"}
    posted["pfb_py_cache_max"] = "4321"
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


def test_deleted_alias_in_a_hidden_field_does_not_stop_the_save(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given List Action "Disabled" and a stored Custom Destination alias that does not exist any more,

    When  the page is saved with another decision cache size and the rest of the form as it is,
    Then  the size is stored and the alias name stays.
    """
    vm = smoke_vm
    seeded = {"action": "Disabled", "aliasaddr_in": "smkdnsblgone", "autoaddr_in": "on", "autoproto_in": "tcp"}
    before = {key: helpers.config_get_state(vm, f"{CFG}/{key}") for key in (*seeded, "pfb_py_cache_max")}
    try:
        for key, value in seeded.items():
            helpers.config_set(vm, f"{CFG}/{key}", value)

        resp = webui.post(PAGE, {"pfb_py_cache_max": "4322"}, timeout=300.0)
        assert not looks_like_login_page(resp.text), "DNSBL POST returned the login form (session lost)"

        size = helpers.config_get(vm, f"{CFG}/pfb_py_cache_max")
        errors = input_errors_block(resp.text) or NO_INPUT_ERRORS
        assert size == "4322", f"the save was stopped (stored size {size!r}); input-errors block: {errors}"
        alias = helpers.config_get(vm, f"{CFG}/aliasaddr_in")
        assert alias == seeded["aliasaddr_in"], f"the stored alias name changed to {alias!r}"
    finally:
        for key, (present, value) in before.items():
            helpers.config_set(vm, f"{CFG}/{key}", value if present else "")
