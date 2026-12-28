"""Tier-A ``ui_render`` coverage for #291: the choice of the source of the country data on the IP page."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

PAGE = "/pfblockerng/pfblockerng_ip.php"
GEOIP_PAGE = "/pfblockerng/pfblockerng_category.php?type=geoip"
SECTION = "installedpackages/pfblockerngipsettings/config/0"
MISSING = "The credentials for the chosen source of the country data are missing."


def _save(webui: WebUI, provider: str) -> str:
    response = webui.post(PAGE, {"geoip_provider": provider}, timeout=120.0)
    assert response.status_code == 200, f"IP save answered HTTP {response.status_code}"
    assert not looks_like_login_page(response.text), "IP save returned the login form"
    return response.text


@pytest.mark.ui_render
def test_the_provider_is_stored_and_the_pages_follow_it(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given MaxMind and no IPinfo token, when IPinfo is chosen, then the save says that the token is missing, and the
    GeoIP page credits IPinfo and asks for its token; a value that is no choice is stored as MaxMind."""
    originals = {key: helpers.config_get_state(smoke_vm, f"{SECTION}/{key}") for key in ("geoip_provider", "asn_token")}
    try:
        helpers.config_set(smoke_vm, f"{SECTION}/asn_token", "")
        _save(webui, "maxmind")
        before = webui.get(GEOIP_PAGE).text
        assert "GeoLite2" in before, "the GeoIP page does not credit MaxMind"
        assert "IPinfo requires a token!" not in before, "MaxMind needs no IPinfo token"

        saved = _save(webui, "ipinfo")
        assert helpers.config_get(smoke_vm, f"{SECTION}/geoip_provider") == "ipinfo", "the choice was not stored"
        assert MISSING in saved, "the save does not say that the token is missing"
        assert "limit is" in saved, "the page does not show the entries of the firewall's tables"
        after = webui.get(GEOIP_PAGE).text
        assert "IPinfo Lite" in after, "the GeoIP page does not credit IPinfo"
        assert "IPinfo requires a token!" in after, "the GeoIP page does not ask for the token"

        _save(webui, "bogus")
        assert helpers.config_get(smoke_vm, f"{SECTION}/geoip_provider") == "maxmind", "an unknown choice was stored"
    finally:
        for key, state in originals.items():
            helpers.config_restore_state(smoke_vm, f"{SECTION}/{key}", state)
