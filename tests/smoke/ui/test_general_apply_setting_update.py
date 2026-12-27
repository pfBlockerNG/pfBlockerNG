"""Tier-A ``ui_render`` coverage for issues #4800 and #6100: a General save starts an Update only for the switch.

A save of the switch starts an apply Update, which applies the other waiting changes too. A setting that the Update's
Outpost apply reads (Keep Settings, the metrics export) waits for the next Update, and the page says which pages have
changes that wait. A save of any other field neither starts an Update nor waits
for one, unless a manual XMLRPC sync sends it to the peers.

The oracle is Core's own record of its Updates (``GetUpdate``), read on the box, never the HTTP body.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_dns_general_forms import SAVE_TIMEOUT

if TYPE_CHECKING:
    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

GENERAL_PAGE = "/pfblockerng/pfblockerng_general.php"
ENABLE_CFG = "installedpackages/pfblockerng/config/0/enable_cb"
WAITING = "These changes are from: <strong>General</strong>"
KEEP_CFG = "installedpackages/pfblockerng/config/0/pfb_keep"
TRIM_MARGIN_CFG = "installedpackages/pfblockerng/config/0/pfb_log_trim_margin_pct"


def _last_update(vm: SmokeVM) -> dict[str, object] | None:
    """The last Update Core ran, once none runs (one started before the test is let end)."""
    view = helpers.core_update_view(vm)
    return helpers.await_core_update_end(vm, before=None)["update"] if view["running"] else view["update"]


def _save(webui: WebUI, overrides: dict[str, str]) -> None:
    saved = webui.post(GENERAL_PAGE, overrides, allow_redirects=False, timeout=SAVE_TIMEOUT)
    assert saved.status_code == 302, f"the save did not succeed (no redirect): {saved.status_code}"


def test_a_general_save_of_the_switch_starts_an_apply_update_with_what_waits(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """Given pfBlockerNG on, no Update running, and Keep Settings, which the Update's apply reads, on
    When General is saved with Keep Settings off, Then Core starts no Update, and the page says that General waits
    When pfBlockerNG is turned off, Then Core runs an apply Update, and nothing waits any more"""
    vm = smoke_vm
    states = {path: helpers.config_get_state(vm, path) for path in (ENABLE_CFG, KEEP_CFG)}
    try:
        helpers.config_set(vm, ENABLE_CFG, "on")
        helpers.config_set(vm, KEEP_CFG, "on")
        helpers.apply_update(vm)
        before = _last_update(vm)

        _save(webui, {"pfb_keep": ""})

        assert helpers.config_get(vm, KEEP_CFG) == "", "before-state: the save was written"
        after = helpers.core_update_view(vm)["update"]
        assert after == before, f"a save of a setting that waits started an Update: {after}"
        assert WAITING in webui.get(GENERAL_PAGE).text, "the page does not say which page's changes wait"

        _save(webui, {"enable_cb": ""})

        view = helpers.core_update_view(vm)
        assert view["update"] != before, f"the save started no Update: {view['update']} (before: {before})"
        assert view["update"]["trigger"] == "apply", f"the Update the save started: {view['update']}"
        ended = helpers.await_core_update_end(vm, before=before)["update"]
        assert ended["result"] == "success", f"the Update failed: {ended}"
        assert WAITING not in webui.get(GENERAL_PAGE).text, "the Update left the changes waiting"
    finally:
        _last_update(vm)
        for path, state in states.items():
            helpers.config_restore_state(vm, path, state)
        helpers.apply_update(vm)  # the box has applied what config.xml holds again


def test_a_general_save_of_any_other_field_starts_no_update(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """Given no Update running
    When General is saved with only the log-trim margin changed
    Then Core starts none"""
    vm = smoke_vm
    state = helpers.config_get_state(vm, TRIM_MARGIN_CFG)
    try:
        assert state[1] != "37", "before-state: the posted margin must be a change"
        before = _last_update(vm)

        _save(webui, {"pfb_log_trim_margin_pct": "37"})

        assert helpers.config_get(vm, TRIM_MARGIN_CFG) == "37", "before-state: the save was written"
        after = helpers.core_update_view(vm)["update"]
        assert after == before, f"a save of another field started an Update: {after}"
    finally:
        _last_update(vm)
        helpers.config_restore_state(vm, TRIM_MARGIN_CFG, state)
        helpers.tell_core_the_settings_changed(vm)
