"""Tier B: a GeoIP page refuses an Advanced In/Outbound name that is no usable alias (issue #5381).

The generated Africa page is posted with a name of no alias in Custom Destination: the page reports it, keeps it in the
form, and ``config.xml`` stays as it was. Clearing the field instead would save the page without the address, and the
next Update would build its rule for any. The other refused names are listed in
``tests/php/IpSettingsAdvAliasValidationTest.php``.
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

PAGE = "/pfblockerng/pfblockerng_Africa.php"
CFG = "installedpackages/pfblockerngafrica/config/0"


@pytest.mark.parametrize("typed", ["smkgeonone", 'smkgeo"<b>&none'], ids=["name", "markup"])
def test_unknown_alias_refuses_the_geoip_save(webui: WebUI, smoke_vm: helpers.SmokeVM, typed: str) -> None:
    """Given the stored Africa settings,

    When  the page is saved with an Advanced Inbound address that names no alias,
    Then  the page reports it, the form keeps it, printed HTML-encoded, and neither the address nor the protocol posted
      with it is stored.
    """
    vm = smoke_vm
    keys = ("aliasaddr_in", "autoaddr_in", "autoproto_in")
    before = {key: helpers.config_get_state(vm, f"{CFG}/{key}") for key in keys}
    assert before["autoaddr_in"][1] != "on", "precondition: Africa already uses a Custom Destination"

    resp = webui.post(
        PAGE, {"aliasaddr_in": typed, "autoaddr_in": "on", "autoproto_in": "tcp"}, submit=("save", "Save")
    )
    assert not looks_like_login_page(resp.text), "GeoIP POST returned the login form (session lost)"

    after = {key: helpers.config_get_state(vm, f"{CFG}/{key}") for key in keys}
    assert after == before, f"a refused save changed the stored settings: {before!r} -> {after!r}"
    errors = input_errors_block(resp.text) or NO_INPUT_ERRORS
    assert "Must use an existing Alias" in errors, f"the page does not report {typed!r}; input-errors block: {errors}"
    assert '"<b>&none' not in resp.text, "the refused name is printed as markup"
    assert scrape_form_fields(resp.text).get("aliasaddr_in") == typed, f"the form does not show {typed!r} any more"
