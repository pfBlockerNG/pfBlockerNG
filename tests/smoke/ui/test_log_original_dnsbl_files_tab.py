"""Tier-A ``ui_render`` coverage for #3977: the Log browser's Original DNSBL Files tab lists the DNSBL feed folder.

The Core Updater keeps each feed's download, ``<feed>.orig``, beside its build in ``<db>/dnsbl``; the first Update
after the cutover moves PHP's older downloads there out of ``<db>/dnsblorig``.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

PAGE = "/pfblockerng/pfblockerng_log.php"
FEED_DIR = "/var/db/pfblockerng/core/dnsbl"
OLD_DIR = "/var/db/pfblockerng/core/dnsblorig"


def _tab_options(webui: WebUI) -> set[str]:
    response = webui.post(PAGE, {"logtype": "origdnslogs"}, timeout=60.0)
    assert response.status_code == 200, f"Log page answered HTTP {response.status_code}"
    assert not looks_like_login_page(response.text), "Log page returned the login form"
    select = re.search(r'<select[^>]*name="logFile".*?</select>', response.text, re.S)
    assert select, "the Log/File selection is missing from the Original DNSBL Files tab"
    return set(re.findall(r'<option[^>]*value="([^"]*)"', select.group(0)))


@pytest.mark.ui_render
def test_the_original_dnsbl_files_tab_lists_a_download_kept_in_the_dnsbl_feed_folder(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    name = f"{helpers.unique_domain('uiorig')}.orig"
    path = f"{FEED_DIR}/{name}"
    try:
        assert smoke_vm.ssh("/usr/bin/touch", path).returncode == 0, f"could not create {path}"
        options = _tab_options(webui)
        assert path in options, f"{path} is not listed on the Original DNSBL Files tab: {sorted(options)}"
        assert not any(option.startswith(f"{OLD_DIR}/") for option in options), "the tab still lists the old folder"
    finally:
        smoke_vm.ssh("/bin/rm", "-f", path)
