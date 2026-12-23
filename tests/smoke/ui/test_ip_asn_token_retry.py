"""Tier-B save flow: saving an IPinfo token on the IP page removes the ASN download marker.

With no ASN database, ``iptoasn()`` tries the IPinfo download at most once an hour and records the try in
``/var/db/pfblockerng/asn.retry``. A Save that posts a token removes that marker, so the next lookup tries at
once; a Save with the token field blank keeps it. The oracle is the marker file read over SSH, never the
response body. The hermetic leg is ``tests/php/IpPageAsnTokenRetryTest.php``.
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
CFG_TOKEN = "installedpackages/pfblockerngipsettings/config/0/asn_token"
MARKER = "/var/db/pfblockerng/asn.retry"
TOKEN = "pfbsmoketoken0123456789"


def _post_ip(webui: WebUI, overrides: Mapping[str, str]) -> str:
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


def _marker_exists(vm: helpers.SmokeVM) -> bool:
    return vm.ssh("test", "-e", MARKER, timeout=15).returncode == 0


def test_ip_save_with_a_token_removes_the_asn_download_marker(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given an ASN download marker from an earlier try,
    When a Save leaves the token field blank, Then the marker stays,
    When a Save posts a token, Then the marker is gone.
    """
    vm = smoke_vm
    before = helpers.config_get_state(vm, CFG_TOKEN)
    try:
        assert vm.ssh("touch", MARKER, timeout=15).returncode == 0, "precondition: could not write the marker"

        body = _post_ip(webui, {"asn_token": ""})
        assert "Invalid value submitted" not in body, "the blank-token Save was refused"
        assert _marker_exists(vm), "a Save with no new token removed the marker"

        body = _post_ip(webui, {"asn_token": TOKEN})
        assert "Invalid value submitted" not in body, "the token Save was refused"
        assert not _marker_exists(vm), f"a Save with a token left {MARKER} in place"
    finally:
        helpers.config_restore_state(vm, CFG_TOKEN, before)
        vm.ssh("rm", "-f", MARKER, timeout=15)
