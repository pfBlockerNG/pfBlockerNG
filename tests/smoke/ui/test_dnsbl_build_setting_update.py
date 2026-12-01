"""Tier-A ``ui_render`` coverage for issue #4303: a DNS > DNSBL save of a snapshot build setting starts an Update.

Core's pfB-DNS serves the snapshot the Update worker builds; Regex List, the PSL policies, TLD Wildcard, TLD Allow and
the regex cap are read only by that build. A save that changes one of them starts an apply Update, so the new snapshot
is built and served without waiting for the next scheduled one. A save of any other setting starts none: Core takes it
from the settings notice.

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


def test_a_save_of_a_setting_the_snapshot_is_built_with_starts_an_apply_update(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """Given the regex cap off and no Update running
    When DNS > DNSBL is saved with it on
    Then Core runs an apply Update"""
    vm = smoke_vm
    state = helpers.config_get_state(vm, REGEX_CAP_CFG)
    try:
        helpers.config_set(vm, REGEX_CAP_CFG, "")
        before = _last_update(vm)

        _save(webui, {"pfb_regex_cap": "on"})

        view = helpers.core_update_view(vm)
        assert view["update"] != before, f"the save started no Update: {view['update']} (before: {before})"
        assert view["update"]["trigger"] == "apply", f"the Update the save started: {view['update']}"
        helpers.await_core_update_end(vm, before=before)
    finally:
        helpers.config_restore_state(vm, REGEX_CAP_CFG, state)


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
        after = helpers.core_update_view(vm)
        assert after["update"] == before, f"a save of a setting Core swaps in started an Update: {after['update']}"
    finally:
        helpers.config_restore_state(vm, CACHE_MAX_CFG, state)
