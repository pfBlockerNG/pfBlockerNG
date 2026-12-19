"""Tier-B proof that a TOP1M token save leaves Core's TOP1M files alone."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_dnsbl_top1m_retention import (
    DNSBL_PAGE,
    TOP1M_PROVIDER_CFG,
    _detector_fixture,
    _restore_guest_files,
    _snapshot_guest_files,
    _write_guest_file,
)
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

TOP1M_TOKEN_CFG = "installedpackages/pfblockerngdnsblsettings/config/0/top1m_token"


def test_dnsbl_top1m_token_save_leaves_cores_top1m_files_alone(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Replacing the Cloudflare token leaves every TOP1M file in Core's folder as it was (issue #4450)."""
    vm = smoke_vm
    original = _snapshot_guest_files(vm)
    old_token = "issue1542OldTokenA"
    new_token = "issue1542NewTokenB"

    try:
        response = webui.post(
            DNSBL_PAGE,
            {"top1m_source": "cloudflare", "top1m_token": old_token},
            timeout=300.0,
        )
        assert not looks_like_login_page(response.text), "TOP1M auth setup POST returned the login form"
        assert helpers.config_get(vm, TOP1M_PROVIDER_CFG) == "cloudflare"
        assert helpers.config_get(vm, TOP1M_TOKEN_CFG) == old_token

        seeded = _detector_fixture("cloudflare")
        for path, content in seeded.items():
            _write_guest_file(vm, path, content)

        response = webui.post(DNSBL_PAGE, {"top1m_token": new_token}, timeout=300.0)
        assert not looks_like_login_page(response.text), "TOP1M auth-change POST returned the login form"
        assert helpers.config_get(vm, TOP1M_TOKEN_CFG) == new_token
        assert new_token not in response.text, "TOP1M token was echoed into the rendered page"

        for path, content in seeded.items():
            assert helpers.read_log_file(vm, path) == content, f"{path} changed by a token save"
    finally:
        _restore_guest_files(vm, original)


def test_dnsbl_top1m_same_nonblank_token_keeps_detector_baseline(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Re-submitting the same token is not an auth identity transition."""
    vm = smoke_vm
    original = _snapshot_guest_files(vm)
    token = "issue3137SameToken"
    seeded = _detector_fixture("cloudflare")

    try:
        response = webui.post(
            DNSBL_PAGE,
            {"top1m_source": "cloudflare", "top1m_token": token},
            timeout=300.0,
        )
        assert not looks_like_login_page(response.text), "TOP1M auth setup POST returned the login form"
        for path, content in seeded.items():
            _write_guest_file(vm, path, content)

        response = webui.post(DNSBL_PAGE, {"top1m_token": token}, timeout=300.0)
        assert not looks_like_login_page(response.text), "same-token TOP1M POST returned the login form"
        assert helpers.config_get(vm, TOP1M_TOKEN_CFG) == token
        for path, content in seeded.items():
            assert helpers.read_log_file(vm, path) == content, (
                f"{path} changed although the submitted TOP1M auth token was unchanged"
            )
    finally:
        _restore_guest_files(vm, original)
