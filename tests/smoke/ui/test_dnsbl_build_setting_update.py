"""Tier-A ``ui_render`` coverage for issue #4706 (owner, 2026-12-17): a DNS > DNSBL save starts no Update.

The save stores the settings, marks them pending and tells Core; the next Update applies them, as on 3.3 and 4.0. That
holds for a setting the DNSBL snapshot is built with (Regex List, the PSL policies, TLD Wildcard, TLD Allow, the regex
cap), for which issue #4303 had the page start an apply Update, and for any other setting.

The oracles are Core's own record of its Updates (``GetUpdate``) and the pending-changes marker, read on the box,
never the HTTP body.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_alerts import PENDING_MARKER, _clear_pending, _pending
from .test_dns_general_forms import SAVE_TIMEOUT

if TYPE_CHECKING:
    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

DNSBL_PAGE = "/pfblockerng/pfblockerng_dnsbl.php"
REGEX_CAP_CFG = f"{helpers.CFG_DNSBL_SETTINGS}/pfb_regex_cap"
CACHE_MAX_CFG = f"{helpers.CFG_DNSBL_SETTINGS}/pfb_py_cache_max"


def _last_update(vm: SmokeVM) -> dict[str, object] | None:
    """The last Update Core ran, once none runs (one started before the test is let end)."""
    view = helpers.core_update_view(vm)
    return helpers.await_core_update_end(vm, before=None)["update"] if view["running"] else view["update"]


def _save(webui: WebUI, overrides: dict[str, str]) -> None:
    saved = webui.post(DNSBL_PAGE, overrides, allow_redirects=False, timeout=SAVE_TIMEOUT)
    assert saved.status_code == 302, f"the save did not succeed (no redirect): {saved.status_code}"


def test_a_save_of_a_setting_the_snapshot_is_built_with_waits_for_the_next_update(
    smoke_vm: SmokeVM, webui: WebUI
) -> None:
    """Given the regex cap off and no Update running
    When DNS > DNSBL is saved with it on
    Then the change is pending and Core starts no Update"""
    vm = smoke_vm
    state = helpers.config_get_state(vm, REGEX_CAP_CFG)
    try:
        helpers.config_set(vm, REGEX_CAP_CFG, "")
        before = _last_update(vm)
        _clear_pending(vm)

        _save(webui, {"pfb_regex_cap": "on"})

        assert helpers.config_get(vm, REGEX_CAP_CFG) == "on", "before-state: the save was written"
        assert _pending(vm), f"the save did not mark the change pending ({PENDING_MARKER} absent)"
        after = helpers.core_update_view(vm)  # a scheduled Update may start meanwhile; only the page asks for an apply
        assert after["update"] == before or after["update"]["trigger"] == "scheduled", (
            f"the save started an Update, which only the next one may apply: {after['update']}"
        )
    finally:
        helpers.config_restore_state(vm, REGEX_CAP_CFG, state)
        vm.ssh("/bin/rm", "-f", PENDING_MARKER)


def test_a_save_of_any_other_dnsbl_setting_starts_no_update(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """Given no Update running
    When DNS > DNSBL is saved with only the decision cache cap changed
    Then Core starts none"""
    vm = smoke_vm
    state = helpers.config_get_state(vm, CACHE_MAX_CFG)
    try:
        assert state[1] != "4303", "before-state: the posted cap must be a change"
        before = _last_update(vm)

        _save(webui, {"pfb_py_cache_max": "4303"})

        assert helpers.config_get(vm, CACHE_MAX_CFG) == "4303", "before-state: the save was written"
        after = helpers.core_update_view(vm)  # a scheduled Update may start meanwhile; only the page asks for an apply
        assert after["update"] == before or after["update"]["trigger"] == "scheduled", (
            f"a save of a setting Core swaps in started an Update: {after['update']}"
        )
    finally:
        helpers.config_restore_state(vm, CACHE_MAX_CFG, state)
        vm.ssh("/bin/rm", "-f", PENDING_MARKER)
