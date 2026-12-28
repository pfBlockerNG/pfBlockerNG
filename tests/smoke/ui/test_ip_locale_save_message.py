"""Tier-A ``ui_render`` coverage for #3977: saving a changed MaxMind locale names the Update that converts the lists.

An IP page save only stores the locale; the Core Updater converts the GeoIP lists on the next scheduled or manual
Update, never at the save. The save's page message says so when MaxMind's credentials are stored: without them no Update
converts anything (#291).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .webui import looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from .webui import WebUI

PAGE = "/pfblockerng/pfblockerng_ip.php"
SECTION = "installedpackages/pfblockerngipsettings/config/0"
LOCALE = f"{SECTION}/maxmind_locale"
CREDENTIALS = {f"{SECTION}/maxmind_account": "123456", f"{SECTION}/maxmind_key": "smokekey"}
CONVERTS = "The next scheduled or manual Update converts the MaxMind GeoIP lists to the new language locale."


def _save_locale(webui: WebUI, locale: str) -> str:
    response = webui.post(PAGE, {"maxmind_locale": locale}, timeout=120.0)
    assert response.status_code == 200, f"IP save answered HTTP {response.status_code}"
    assert not looks_like_login_page(response.text), "IP save returned the login form"
    return response.text


@pytest.mark.ui_render
def test_a_changed_locale_save_says_the_next_scheduled_or_manual_update_converts_the_lists(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    originals = {path: helpers.config_get_state(smoke_vm, path) for path in (LOCALE, *CREDENTIALS)}
    current = str(scrape_form_fields(webui.get(PAGE).text)["maxmind_locale"])
    changed = "fr" if current != "fr" else "de"
    try:
        for path, value in CREDENTIALS.items():
            helpers.config_set(smoke_vm, path, value)
        html = _save_locale(webui, changed)
        assert CONVERTS in html, "the page does not say which Update converts the lists"
        assert helpers.config_get(smoke_vm, LOCALE) == changed, "the locale was not stored"
        assert CONVERTS not in _save_locale(webui, changed), "an unchanged locale must not announce a conversion"
    finally:
        for path, state in originals.items():
            helpers.config_restore_state(smoke_vm, path, state)
