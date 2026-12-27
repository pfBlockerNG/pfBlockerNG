"""Tier-A ``ui_render`` coverage for the Alerts page's DNSBL settings edits (issue #4706, owner 2026-12-17).

An Alerts action that adds a domain to, or removes one from, the DNSBL Whitelist, the TLD Exclusion or a DNSBL group's
Custom Source does what saving that field on its own page does: it stores the change, marks it pending and tells Core,
and the next Update applies it. None of those fields is a DNSBL build setting, so no save of them starts an Update.

* The page message says the change takes effect at the next Update, and no Update starts.
* A whitelist add leaves the domain's temporary unlock held until that Update, whose DNSBL build ends the unlock the
  entry covers (issue #1508); deleting the entry leaves the unlock to its expiry.

The oracles are config.xml, the pending-changes marker, Core's own view of its last Update, Core's temporary unlocks
and the page message that the redirect carries back whole.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from ..test_smoke_core_api import await_core_up
from .test_alerts import (
    CFG_TLD_WILDCARD_EXCLUSION,
    CFG_WHITELIST,
    NEXT_UPDATE,
    PENDING_MARKER,
    _build_a_dnsbl_manifest,
    _clear_pending,
    _pending,
    _post_action,
    _source_entries,
    _suppression_entries,
)
from .test_update_core_progress import _wait_no_update_running
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render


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


def _delete(webui: WebUI, action: str, domain: str) -> str:
    response = _post_action(webui, {"entry_delete": action, "domain": domain, "table": "DNSBL"})
    assert not looks_like_login_page(response.text), "the delete returned the login form"
    return response.text


def _assert_stored_for_the_next_update(vm: SmokeVM, html: str, before: object, what: str) -> None:
    """The change waits for the next Update: it is pending, the page says so, and no Update started."""
    assert _pending(vm), f"{what} did not mark the change pending ({PENDING_MARKER} absent)"
    assert NEXT_UPDATE in html, f"the page did not say {NEXT_UPDATE!r} after {what}"
    after = helpers.core_update_view(vm)["update"]
    assert after == before, (
        f"{what} started an Update, which only the next one may apply\n  before: {before!r}\n  after: {after!r}"
    )


def test_a_tld_exclusion_add_and_delete_store_the_change_for_the_next_update(smoke_vm: SmokeVM, webui: WebUI) -> None:
    vm = smoke_vm
    domain = helpers.unique_domain("uitldnext")
    original = helpers.config_get_state(vm, CFG_TLD_WILDCARD_EXCLUSION)
    try:
        await_core_up(vm)
        _wait_no_update_running(webui)
        before = helpers.core_update_view(vm)["update"]
        _clear_pending(vm)

        html = _add(webui, domain, exclude=True)

        assert domain in _suppression_entries(vm, CFG_TLD_WILDCARD_EXCLUSION), "the TLD Exclusion entry must be written"
        expected = f"to the TLD Exclusion customlist. {NEXT_UPDATE}"
        assert expected in html, f"the page message must arrive whole\n  expected to contain: {expected!r}"
        _assert_stored_for_the_next_update(vm, html, before, "a TLD Exclusion add")

        _clear_pending(vm)
        html = _delete(webui, "delete_exclusion", domain)

        assert domain not in _suppression_entries(vm, CFG_TLD_WILDCARD_EXCLUSION), (
            "the TLD Exclusion entry must be deleted"
        )
        _assert_stored_for_the_next_update(vm, html, before, "a TLD Exclusion delete")
    finally:
        helpers.config_restore_state(vm, CFG_TLD_WILDCARD_EXCLUSION, original)
        vm.ssh("/bin/rm", "-f", PENDING_MARKER)


@pytest.mark.parametrize("wildcard", [False, True])
def test_a_custom_source_add_stores_the_domain_for_the_next_update(
    smoke_vm: SmokeVM, webui: WebUI, wildcard: bool
) -> None:
    """The entry is the domain, with a leading dot when the user chose to block its subdomains too (issue #6119)."""
    vm = smoke_vm
    token = "uiclnextw" if wildcard else "uiclnext"
    _build_a_dnsbl_manifest(vm, token)  # one DNSBL group that is on, without a Custom Source: the add makes it one
    domain = helpers.unique_domain(token)
    try:
        await_core_up(vm)
        _wait_no_update_running(webui)
        before = helpers.core_update_view(vm)["update"]
        _clear_pending(vm)

        response = _post_action(
            webui,
            {
                "dnsbl_add": "Add",
                "domain": domain,
                "dnsbl_customlist": f"DNSBL_{token}m",
                "dnsbl_wildcard": "true" if wildcard else "false",
                "alert_view": "alert",
            },
        )

        assert not looks_like_login_page(response.text), "the add returned the login form"
        entry = f".{domain}" if wildcard else domain
        assert _source_entries(vm, "dnsbl", f"{token}m_custom") == {entry}, "the entry must be stored"
        _assert_stored_for_the_next_update(vm, response.text, before, "a Custom Source add")
    finally:
        vm.ssh("/bin/rm", "-f", PENDING_MARKER)


@pytest.fixture
def unlockable(smoke_vm: SmokeVM) -> Iterator[dict[str, str]]:
    """A built DNSBL manifest, which holds Core's temporary unlocks; yields the unlocks Core held, restored after."""
    _build_a_dnsbl_manifest(smoke_vm, "uiunlockkept")
    before = helpers.dnsbl_unlocks(smoke_vm)
    yield before
    helpers.set_dnsbl_unlocks(smoke_vm, before)


def test_a_whitelist_add_leaves_the_temporary_unlock_to_the_next_update(
    smoke_vm: SmokeVM, webui: WebUI, unlockable: dict[str, str]
) -> None:
    """Scenario: whitelisting a temporarily unlocked domain.

    Given: Core holds a temporary unlock of the domain.
    When: the Alerts page whitelists it.
    Then: the change waits for the next Update and the unlock is still held; that Update's build ends it.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiunlockkept")
    original = helpers.config_get_state(vm, CFG_WHITELIST)
    try:
        await_core_up(vm)
        _wait_no_update_running(webui)
        helpers.set_dnsbl_unlocks(vm, {**unlockable, domain: "python"})
        before = helpers.core_update_view(vm)["update"]
        _clear_pending(vm)

        html = _add(webui, domain, exclude=False)

        assert domain in _suppression_entries(vm, CFG_WHITELIST), "the whitelist entry must be written"
        _assert_stored_for_the_next_update(vm, html, before, "a whitelist add")
        held = helpers.dnsbl_unlocks(vm)
        assert domain in held, f"the page must leave the unlock to the next Update\n  Core holds: {held!r}"

        helpers.apply_update(vm)

        after = helpers.dnsbl_unlocks(vm)
        assert domain not in after, f"the next Update must end the unlock with the entry\n  Core holds: {after!r}"
    finally:
        helpers.config_restore_state(vm, CFG_WHITELIST, original)
        helpers.apply_update(vm)


def test_deleting_a_whitelist_entry_leaves_the_temporary_unlock_to_its_expiry(
    smoke_vm: SmokeVM, webui: WebUI, unlockable: dict[str, str]
) -> None:
    """Scenario: deleting the whitelist entry of a temporarily unlocked domain (issue #1508, owner 2026-12-14).

    Given: the domain is in the DNSBL whitelist, an Update has applied it, and Core then holds a temporary unlock of it.
    When: the Alerts page deletes the whitelist entry, and the next Update runs.
    Then: the delete waited for that Update, and Core still holds the unlock: it runs to its expiry.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiwldelkept")
    original = helpers.config_get_state(vm, CFG_WHITELIST)
    try:
        await_core_up(vm)
        _wait_no_update_running(webui)
        _add(webui, domain, exclude=False)
        assert domain in _suppression_entries(vm, CFG_WHITELIST), "the whitelist entry must be written"
        _wait_no_update_running(webui)
        helpers.apply_update(vm)  # its build ends any unlock the entry covers; the unlock below comes after it
        helpers.set_dnsbl_unlocks(vm, {**unlockable, domain: "DNSBL"})
        assert domain in helpers.dnsbl_unlocks(vm), "precondition: Core must hold the unlock"
        before = helpers.core_update_view(vm)["update"]
        _clear_pending(vm)

        html = _delete(webui, "delete_domain", domain)

        assert domain not in _suppression_entries(vm, CFG_WHITELIST), "the whitelist entry must be deleted"
        _assert_stored_for_the_next_update(vm, html, before, "a whitelist delete")
        helpers.apply_update(vm)
        held = helpers.dnsbl_unlocks(vm)
        assert domain in held, (
            f"deleting the whitelist entry must leave the unlock to its expiry\n  Core holds: {held!r}"
        )
    finally:
        _wait_no_update_running(webui)
        helpers.config_restore_state(vm, CFG_WHITELIST, original)
        helpers.apply_update(vm)
