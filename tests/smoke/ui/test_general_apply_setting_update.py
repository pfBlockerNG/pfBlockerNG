"""Tier-A ``ui_render`` coverage for issue #4800: a General save starts an apply Update only for a field it reads.

The Update's Outpost apply reads the master enable, Keep Settings and the metrics export from the General page. A save
that changes one of them starts an apply Update, so the change is applied without waiting for the next scheduled one. A
save of any other General field starts none: Core takes it from the settings notice, a schedule or maintenance run
reads it when it runs, or only the page uses it. A save of a policy-synced field starts one too
while the apply sends the General settings to the HA peers (manual mode, scope policy or all).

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
KEEP_CFG = "installedpackages/pfblockerng/config/0/pfb_keep"
SKIPFEED_CFG = "installedpackages/pfblockerng/config/0/skipfeed"
SYNC_MODE_CFG = "installedpackages/pfblockerngsync/config/0/varsynconchanges"
SYNC_SCOPE_CFG = "installedpackages/pfblockerngsync/config/0/syncscope"
SYNC_PEERS_CFG = "installedpackages/pfblockerngsync/config/0/row"
TRIM_MARGIN_CFG = "installedpackages/pfblockerng/config/0/pfb_log_trim_margin_pct"


def _last_update(vm: SmokeVM) -> dict[str, object] | None:
    """The last Update Core ran, once none runs (one started before the test is let end)."""
    view = helpers.core_update_view(vm)
    return helpers.await_core_update_end(vm, before=None)["update"] if view["running"] else view["update"]


def _save(webui: WebUI, overrides: dict[str, str]) -> None:
    saved = webui.post(GENERAL_PAGE, overrides, allow_redirects=False, timeout=SAVE_TIMEOUT)
    assert saved.status_code == 302, f"the save did not succeed (no redirect): {saved.status_code}"


def test_a_general_save_of_a_field_the_apply_reads_starts_an_apply_update(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """Given Keep Settings on and no Update running
    When General is saved with it off
    Then Core runs an apply Update"""
    vm = smoke_vm
    state = helpers.config_get_state(vm, KEEP_CFG)
    try:
        helpers.config_set(vm, KEEP_CFG, "on")
        before = _last_update(vm)

        _save(webui, {"pfb_keep": ""})

        assert helpers.config_get(vm, KEEP_CFG) == "", "before-state: the save was written"
        view = helpers.core_update_view(vm)
        assert view["update"] != before, f"the save started no Update: {view['update']} (before: {before})"
        assert view["update"]["trigger"] == "apply", f"the Update the save started: {view['update']}"
        helpers.await_core_update_end(vm, before=before)
    finally:
        helpers.config_restore_state(vm, KEEP_CFG, state)
        _last_update(vm)
        helpers.apply_update(vm)  # the box has applied what config.xml holds again


def test_with_manual_ha_sync_a_save_of_a_synced_field_starts_an_apply_update(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """Given manual HA sync of scope policy (no peer listed) and no Update running
    When General is saved with only the download-failure threshold, a policy-synced field, changed
    Then Core runs an apply Update"""
    vm = smoke_vm
    peers = helpers._php_read_scalar(vm, "", f"count((array) config_get_path('{SYNC_PEERS_CFG}', []))")
    if peers != "0":
        pytest.skip(f"the Sync page lists {peers} HA peer(s): the Update this test starts would sync to them")
    states = {path: helpers.config_get_state(vm, path) for path in (SYNC_MODE_CFG, SYNC_SCOPE_CFG, SKIPFEED_CFG)}
    try:
        helpers.config_set(vm, SYNC_MODE_CFG, "manual")
        helpers.config_set(vm, SYNC_SCOPE_CFG, "policy")
        helpers.config_set(vm, SKIPFEED_CFG, "3")
        before = _last_update(vm)

        _save(webui, {"skipfeed": "5"})

        assert helpers.config_get(vm, SKIPFEED_CFG) == "5", "before-state: the save was written"
        view = helpers.core_update_view(vm)
        assert view["update"] != before, f"the save started no Update: {view['update']} (before: {before})"
        assert view["update"]["trigger"] == "apply", f"the Update the save started: {view['update']}"
        helpers.await_core_update_end(vm, before=before)
    finally:
        _last_update(vm)
        for path, state in states.items():
            helpers.config_restore_state(vm, path, state)
        helpers.tell_core_the_settings_changed(vm)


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
        # Core may start a scheduled Update meanwhile; with nothing pending, only the save asks for an apply
        assert after == before or after["trigger"] != "apply", f"a save of another field started an Update: {after}"
    finally:
        _last_update(vm)
        helpers.config_restore_state(vm, TRIM_MARGIN_CFG, state)
        helpers.tell_core_the_settings_changed(vm)
