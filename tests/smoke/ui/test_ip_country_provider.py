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


def _save(webui: WebUI, provider: str, **more: str) -> str:
    response = webui.post(PAGE, {"geoip_provider": provider, **more}, timeout=120.0)
    assert response.status_code == 200, f"IP save answered HTTP {response.status_code}"
    assert not looks_like_login_page(response.text), "IP save returned the login form"
    return response.text


@pytest.mark.ui_render
def test_the_provider_is_stored_and_the_pages_follow_it(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given MaxMind and no IPinfo token, when IPinfo is chosen, then the save says that the token is missing, and the
    GeoIP page asks for it; a value that is no choice is stored as MaxMind."""
    originals = {key: helpers.config_get_state(smoke_vm, f"{SECTION}/{key}") for key in ("geoip_provider", "asn_token")}
    try:
        helpers.config_set(smoke_vm, f"{SECTION}/asn_token", "")
        _save(webui, "maxmind")
        before = webui.get(GEOIP_PAGE).text
        assert "GeoLite2" in before, "the GeoIP page does not credit MaxMind"
        assert "IPinfo Lite" in before, "the GeoIP page does not credit IPinfo"
        assert "IPinfo requires a token!" not in before, "MaxMind needs no IPinfo token"

        saved = _save(webui, "ipinfo")
        assert helpers.config_get(smoke_vm, f"{SECTION}/geoip_provider") == "ipinfo", "the choice was not stored"
        assert MISSING in saved, "the save does not say that the token is missing"
        assert "limit is" in saved, "the page does not show the entries of the firewall's tables"
        after = webui.get(GEOIP_PAGE).text
        assert "IPinfo requires a token!" in after, "the GeoIP page does not ask for the token"

        _save(webui, "bogus")
        assert helpers.config_get(smoke_vm, f"{SECTION}/geoip_provider") == "maxmind", "an unknown choice was stored"
    finally:
        for key, state in originals.items():
            helpers.config_restore_state(smoke_vm, f"{SECTION}/{key}", state)


@pytest.mark.ui_render
def test_ip2location_serves_either_kind_of_data_with_its_own_token(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given MaxMind and IPinfo, when IP2Location is chosen for the ASN data, then its token is asked for and kept, the
    country data stays with MaxMind, and a value that is no choice is stored as IPinfo."""
    keys = ("geoip_provider", "asn_provider", "ip2location_token", "maxmind_account", "maxmind_key")
    originals = {key: helpers.config_get_state(smoke_vm, f"{SECTION}/{key}") for key in keys}
    token = "PFBIP2LTESTTOKEN0002"
    try:
        helpers.config_set(smoke_vm, f"{SECTION}/ip2location_token", "")
        helpers.config_set(smoke_vm, f"{SECTION}/asn_provider", "ipinfo")
        page = webui.get(PAGE).text
        assert "IP2Location LITE database" in page, "the IP page does not credit IP2Location"
        assert "IP2Location LITE ASN database" in page, "the IP page does not credit IP2Location for the ASN data"

        saved = _save(webui, "maxmind", asn_provider="ip2location")
        assert helpers.config_get(smoke_vm, f"{SECTION}/asn_provider") == "ip2location", "the choice was not stored"
        assert helpers.config_get(smoke_vm, f"{SECTION}/geoip_provider") == "maxmind", "the other choice changed"
        assert "The token for the chosen source of the ASN data is missing." in saved, "the save does not say so"

        _save(webui, "maxmind", asn_provider="ip2location", ip2location_token=token)
        assert helpers.config_get(smoke_vm, f"{SECTION}/ip2location_token") == token, "the token was not stored"
        kept = _save(webui, "ip2location", asn_provider="ip2location", ip2location_token="")
        assert helpers.config_get(smoke_vm, f"{SECTION}/ip2location_token") == token, "a blank token cleared it"
        assert helpers.config_get(smoke_vm, f"{SECTION}/geoip_provider") == "ip2location", "the choice was not stored"
        assert token not in kept, "the stored token is shown"
        geoip = webui.get(GEOIP_PAGE).text
        assert "IP2Location LITE database" in geoip, "the GeoIP page did not render its credit"
        assert "IP2Location requires a token!" not in geoip, "the stored token is not seen"

        _save(webui, "maxmind", asn_provider="maxmind")
        assert helpers.config_get(smoke_vm, f"{SECTION}/asn_provider") == "ipinfo", "an unknown choice was stored"
    finally:
        for key, state in originals.items():
            helpers.config_restore_state(smoke_vm, f"{SECTION}/{key}", state)
