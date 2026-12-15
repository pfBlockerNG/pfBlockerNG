"""Tier-A ``ui_render`` coverage for #3977: the Alerts page's whitelist and TLD Exclusion adds and their apply Update.

* A TLD Exclusion add starts the same ``apply`` Update a whitelist add does, and its message says when it takes effect.
* A whitelist add leaves the domain's temporary unlock to that Update: the Update publishes the entry and ends the
  unlock the entry covers in one DNSBL build (issue #1508). While another Update runs (Core answers ``conflict``), the
  message says that an Update applies the change; the running Update's build keeps the unexpired unlock, and the
  pending apply ends it with the entry.

The oracle is Core's own view of its last Update and the page message that the redirect carries back whole.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from ..test_smoke_core_api import await_core_up
from .test_alerts import (
    CFG_TLD_WILDCARD_EXCLUSION,
    CFG_WHITELIST,
    _build_a_dnsbl_manifest,
    _post_action,
    _suppression_entries,
)
from .test_update_core_progress import HELD_SALVAGE_S, _wait_no_update_running, held_update, package_enabled
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from collections.abc import Iterator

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


def test_a_whitelist_add_while_an_update_runs_says_an_update_applies_it(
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
    finally:
        helpers.config_set(vm, CFG_WHITELIST, original)


@pytest.fixture
def unlockable(smoke_vm: SmokeVM) -> Iterator[dict[str, str]]:
    """A built DNSBL manifest, which holds Core's temporary unlocks; yields the unlocks Core held, restored after."""
    _build_a_dnsbl_manifest(smoke_vm, "uiunlockkept")
    before = helpers.dnsbl_unlocks(smoke_vm)
    yield before
    helpers.set_dnsbl_unlocks(smoke_vm, before)


def test_a_whitelist_add_leaves_the_temporary_unlock_to_its_apply_update(
    smoke_vm: SmokeVM, webui: WebUI, unlockable: dict[str, str], held_update: tuple[str, str]
) -> None:
    """Scenario: whitelisting a temporarily unlocked domain.

    Given: Core holds a temporary unlock of the domain.
    When: the Alerts page whitelists it, and its apply Update is held before its build.
    Then: the page says when the entry takes effect and the unlock is still held; once the Update ends, it is gone.
    """
    vm = smoke_vm
    entered, release = held_update
    domain = helpers.unique_domain("uiunlockkept")
    original = helpers.config_get(vm, CFG_WHITELIST)
    try:
        await_core_up(vm)
        helpers.set_dnsbl_unlocks(vm, {**unlockable, domain: "python"})

        html = _add(webui, domain, exclude=False)
        helpers.wait_until(lambda: helpers.hook_marker_exists(vm, entered), timeout=HELD_SALVAGE_S, interval=1.0)

        assert domain in _suppression_entries(vm, CFG_WHITELIST), "the whitelist entry must be written"
        assert TAKES_EFFECT in html, (
            f"the page must say when the entry takes effect\n  expected to contain: {TAKES_EFFECT!r}"
        )
        assert "temporary unlock was not removed" not in html, (
            "the page must not try to drop the unlock itself: its apply Update ends it with the entry"
        )
        held = helpers.dnsbl_unlocks(vm)
        assert domain in held, f"the page must leave the unlock to the apply Update\n  Core holds: {held!r}"

        vm.ssh("/usr/bin/touch", release)
        _wait_no_update_running(webui)
        after = helpers.dnsbl_unlocks(vm)
        assert domain not in after, f"the apply Update must end the unlock with the entry\n  Core holds: {after!r}"
    finally:
        vm.ssh("/usr/bin/touch", release)
        _wait_no_update_running(webui)
        helpers.config_set(vm, CFG_WHITELIST, original)
        helpers.apply_update(vm)


def test_deleting_a_whitelist_entry_leaves_the_temporary_unlock_to_its_expiry(
    smoke_vm: SmokeVM, webui: WebUI, unlockable: dict[str, str]
) -> None:
    """Scenario: deleting the whitelist entry of a temporarily unlocked domain (issue #1508, owner 2026-12-14).

    Given: the domain is in the DNSBL whitelist, its apply Update has ended, and Core then holds a temporary unlock
        of it.
    When: the Alerts page deletes the whitelist entry, and the apply Update it starts ends.
    Then: Core still holds the unlock: it runs to its expiry.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiwldelkept")
    original = helpers.config_get(vm, CFG_WHITELIST)
    try:
        await_core_up(vm)
        _wait_no_update_running(webui)
        _add(webui, domain, exclude=False)
        _wait_no_update_running(webui)  # its build ends any unlock the entry covers; the unlock below comes after it
        assert domain in _suppression_entries(vm, CFG_WHITELIST), "the whitelist entry must be written"
        helpers.set_dnsbl_unlocks(vm, {**unlockable, domain: "DNSBL"})
        assert domain in helpers.dnsbl_unlocks(vm), "precondition: Core must hold the unlock"

        response = _post_action(webui, {"entry_delete": "delete_domain", "domain": domain, "table": "DNSBL"})

        assert not looks_like_login_page(response.text), "the delete returned the login form"
        assert domain not in _suppression_entries(vm, CFG_WHITELIST), "the whitelist entry must be deleted"
        _wait_no_update_running(webui)  # the delete's apply Update must keep the unlock too
        held = helpers.dnsbl_unlocks(vm)
        assert domain in held, (
            f"deleting the whitelist entry must leave the unlock to its expiry\n  Core holds: {held!r}"
        )
    finally:
        _wait_no_update_running(webui)
        helpers.config_set(vm, CFG_WHITELIST, original)
        helpers.apply_update(vm)
