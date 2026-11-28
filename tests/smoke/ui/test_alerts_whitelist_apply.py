"""Tier-A ``ui_render`` coverage for #3977: the Alerts page's whitelist and TLD Exclusion adds and their apply Update.

* A TLD Exclusion add starts the same ``apply`` Update a whitelist add does, and its message says when it takes effect.
* The durable entry replaces the domain's temporary unlock only once Core admitted that Update. While another Update
  runs (Core answers ``conflict``), the unlock stays and the message says so.

The oracle is Core's own view of its last Update and the page message that the redirect carries back whole.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from ..test_smoke_core_api import await_core_up
from .test_alerts import CFG_TLD_WILDCARD_EXCLUSION, CFG_WHITELIST, _post_action, _suppression_entries
from .test_alerts_unlock_drop_notice import NOT_REMOVED
from .test_update_core_progress import HELD_SALVAGE_S, _wait_no_update_running, held_update, package_enabled
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

__all__ = ["held_update", "package_enabled"]  # fixtures this module uses, imported so pytest finds them

TAKES_EFFECT = "It takes effect within about 10 seconds, when pfB-DNS next reads it from pfBlockerNG Core."
UPDATE_RUNNING = "An Update is running: the change is applied by an Update"


def _add(webui: WebUI, domain: str, *, exclude: bool) -> str:
    response = _post_action(
        webui,
        {
            "addwhitelistdom": "Add",
            "domain": domain,
            "table": "DNSBL",
            "dnsbl_wildcard": "false",
            "dnsbl_exclude": "true" if exclude else "false",
        },
    )
    assert not looks_like_login_page(response.text), "the add returned the login form"
    return response.text


def test_a_tld_exclusion_add_starts_an_apply_update_and_says_when_it_takes_effect(
    smoke_vm: SmokeVM, webui: WebUI
) -> None:
    vm = smoke_vm
    domain = helpers.unique_domain("uitldapply")
    original = helpers.config_get(vm, CFG_TLD_WILDCARD_EXCLUSION)
    try:
        await_core_up(vm)
        _wait_no_update_running(webui)
        before = helpers.core_update_view(vm)["update"]

        html = _add(webui, domain, exclude=True)

        assert domain in _suppression_entries(vm, CFG_TLD_WILDCARD_EXCLUSION), "the TLD Exclusion entry must be written"
        update = helpers.core_update_view(vm)["update"]
        assert update != before and (update or {}).get("trigger") == "apply", (
            f"the add must start an apply Update\n  before: {before!r}\n  after: {update!r}"
        )
        expected = f"to the TLD Exclusion customlist. {TAKES_EFFECT}"
        assert expected in html, f"the page message must arrive whole\n  expected to contain: {expected!r}"
    finally:
        _wait_no_update_running(webui)
        helpers.config_set(vm, CFG_TLD_WILDCARD_EXCLUSION, original)
        helpers.apply_update(vm)


def test_a_whitelist_add_while_an_update_runs_keeps_the_temporary_unlock_and_says_so(
    smoke_vm: SmokeVM, webui: WebUI, held_update: tuple[str, str]
) -> None:
    vm = smoke_vm
    entered, _release = held_update
    domain = helpers.unique_domain("uiunlockheld")
    original = helpers.config_get(vm, CFG_WHITELIST)
    try:
        await_core_up(vm)
        start = helpers.core_call(vm, "StartUpdate", {"trigger": "manual", "scope": "dnsbl", "force": "none"})
        assert start["status"] == 200, f"the held Update was not started: {start}"
        helpers.wait_until(lambda: helpers.hook_marker_exists(vm, entered), timeout=HELD_SALVAGE_S, interval=1.0)

        html = _add(webui, domain, exclude=False)

        assert domain in _suppression_entries(vm, CFG_WHITELIST), "the whitelist entry must be written"
        assert UPDATE_RUNNING in html, f"the page must say an Update runs\n  expected to contain: {UPDATE_RUNNING!r}"
        assert NOT_REMOVED in html, "Core did not admit the apply Update: the page must say the unlock was not removed"
    finally:
        helpers.config_set(vm, CFG_WHITELIST, original)
