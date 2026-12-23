"""DNSBL block-page picker offers only pages the settings save accepts.

A page that opens with ``<?php`` is ``text/x-php`` to file(1): the save refuses
it, so the picker must not list it, and a POST naming a page that is no longer offered must
fall back to the default page instead of aborting the whole settings save.
"""

from __future__ import annotations

import re
import subprocess
import uuid
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

DNSBL_PAGE = "/pfblockerng/pfblockerng_dnsbl.php"
WEBPAGE_CFG = "installedpackages/pfblockerngdnsblsettings/config/0/dnsbl_webpage"
GLOBAL_LOG_MODE_CFG = "installedpackages/pfblockerngdnsblsettings/config/0/global_log_mode"
WWW_DIR = "/usr/local/www/pfblockerng/www"
POST_TIMEOUT = 120.0


@pytest.mark.ui_e2e
def test_picker_hides_non_html_page_and_save_falls_back(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    vm = smoke_vm
    # A unique fixture name: the cleanup removes only this file, never one an admin already has.
    stray = f"pfbtest_picker_{uuid.uuid4().hex[:12]}.php"
    stray_path = f"{WWW_DIR}/{stray}"
    page_state = helpers.config_get_state(vm, WEBPAGE_CFG)
    mode_state = helpers.config_get_state(vm, GLOBAL_LOG_MODE_CFG)
    assert not page_state[0] or page_state[1] == "dnsbl_default.php", (
        f"precondition: stored dnsbl_webpage must be unset or the default, got {page_state!r}"
    )
    guard = PhpErrorLogGuard(vm)
    guard.snapshot()
    try:
        wrote = subprocess.run(
            vm.ssh_argv("tee", stray_path),
            input="<?php echo 'x';",
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert wrote.returncode == 0, f"could not write {stray_path}: {wrote.stderr!r}"

        get = webui.get(DNSBL_PAGE)
        assert not re.search(rf'<option\b[^>]*\bvalue=["\']{re.escape(stray)}["\']', get.text), (
            f"{stray} (text/x-php) must not be offered by the picker"
        )
        assert re.search(r'<option\b[^>]*\bvalue=["\']dnsbl_default\.php["\']', get.text), (
            "control: dnsbl_default.php must still be offered"
        )

        flipped = "default" if mode_state == (True, "override") else "override"
        resp = webui.post(
            DNSBL_PAGE,
            {"dnsbl_webpage": stray, "global_log_mode": flipped},
            timeout=POST_TIMEOUT,
        )
        assert not looks_like_login_page(resp.text), "POST returned the login form"
        assert "DNSBL Web Server page is invalid!" not in resp.text, "save aborted on the non-html page"
        assert helpers.config_get(vm, GLOBAL_LOG_MODE_CFG) == flipped, "the rest of the settings save did not persist"
        assert helpers.config_get(vm, WEBPAGE_CFG) == "dnsbl_default.php", "non-html page must fall back to the default"
        guard.assert_no_growth()
    finally:
        vm.ssh("rm", "-f", stray_path, timeout=30)
        helpers.config_restore_state(vm, WEBPAGE_CFG, page_state)
        helpers.config_restore_state(vm, GLOBAL_LOG_MODE_CFG, mode_state)


@pytest.mark.ui_e2e
def test_picker_hides_a_page_whose_name_the_save_replaces(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """An HTML page with a second dot in its name is stored as the default page, so the picker leaves it out."""
    vm = smoke_vm
    stem = f"pfbtest_picker_{uuid.uuid4().hex[:12]}"
    listed, hidden = f"{stem}.html", f"{stem}.second.html"
    guard = PhpErrorLogGuard(vm)
    guard.snapshot()
    try:
        for name in (listed, hidden):
            wrote = subprocess.run(
                vm.ssh_argv("tee", f"{WWW_DIR}/{name}"),
                input="<!DOCTYPE html><html><body>x</body></html>",
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert wrote.returncode == 0, f"could not write {name}: {wrote.stderr!r}"

        page = webui.get(DNSBL_PAGE).text
        offered = re.findall(rf'<option\b[^>]*\bvalue=["\']({re.escape(stem)}[^"\']*)["\']', page)
        assert offered == [listed], f"expected only {listed!r} to be offered, got {offered!r}"
        assert "A page name holds only letters, digits" in page, "the help text must say which names are offered"
        guard.assert_no_growth()
    finally:
        for name in (listed, hidden):
            vm.ssh("rm", "-f", f"{WWW_DIR}/{name}", timeout=30)
