"""Reports > Alerts: a TLD Exclusion added or deleted on the page is marked as a pending change.

Tier B (``ui_e2e``): "2. Exclude" of a name, then the trash can of its TLD Exclusion row, each posted through the page.
Each post changes ``config.xml`` and leaves the saved-changes marker pending, as a Save of the field on the DNSBL page
does, so the schedule check applies it. The handlers are pinned hermetically by
``tests/php/AlertsTldExclusionPendingTest.php``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_alerts import CFG_TLD_WILDCARD_EXCLUSION, _post_action, _restore_guest_files, _suppression_entries
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

PENDING_MARKER = "/usr/local/etc/pfb_pending_changes"
APPLIED_RECORD = f"{PENDING_MARKER}.applied"
SETTLED = "pfbsmokesettled"


def _read_guest(vm: helpers.SmokeVM, path: str) -> str | None:
    result = vm.ssh("cat", path)
    if result.returncode == 0:
        return result.stdout
    assert vm.ssh("test", "!", "-e", path).returncode == 0, f"failed to read existing {path}: {result.stderr!r}"
    return None


def _settle(vm: helpers.SmokeVM) -> None:
    """Record the saved-changes marker as applied, as an Update does."""
    _restore_guest_files(vm, {PENDING_MARKER: SETTLED, APPLIED_RECORD: SETTLED})
    assert _read_guest(vm, PENDING_MARKER) == _read_guest(vm, APPLIED_RECORD) == SETTLED, "the marker was not settled"


def _pending(vm: helpers.SmokeVM) -> bool:
    marker = _read_guest(vm, PENDING_MARKER)
    return marker is not None and (marker == "" or marker != _read_guest(vm, APPLIED_RECORD))


@pytest.mark.ui_e2e
def test_alerts_tld_exclusion_add_and_delete_mark_the_change_pending(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given no saved change is pending and a name not in the TLD Exclusion list,

    When  "2. Exclude" adds it, and later its row's trash can deletes it,
    Then  each post changes the stored list and leaves the change pending.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uitldpend")
    exclusion_before = helpers.config_get_state(vm, CFG_TLD_WILDCARD_EXCLUSION)
    markers_before = {path: _read_guest(vm, path) for path in (PENDING_MARKER, APPLIED_RECORD)}
    try:
        assert domain not in _suppression_entries(vm, CFG_TLD_WILDCARD_EXCLUSION), "precondition: name not listed"
        _settle(vm)
        assert not _pending(vm), "precondition: nothing is pending"

        resp = _post_action(
            webui,
            {
                "addwhitelistdom": "Add",
                "domain": domain,
                "table": "DNSBL",
                "dnsbl_wildcard": "false",
                "dnsbl_exclude": "true",
            },
        )
        assert not looks_like_login_page(resp.text), "addwhitelistdom (exclude) POST returned the login form"
        assert domain in _suppression_entries(vm, CFG_TLD_WILDCARD_EXCLUSION), "the name was not added to the list"
        assert _pending(vm), (
            f"the added exclusion is not pending: marker={_read_guest(vm, PENDING_MARKER)!r} "
            f"applied={_read_guest(vm, APPLIED_RECORD)!r}"
        )

        _settle(vm)
        resp = _post_action(webui, {"entry_delete": "delete_exclusion", "domain": domain, "table": "DNSBL"})
        assert not looks_like_login_page(resp.text), "entry_delete (exclusion) POST returned the login form"
        assert domain not in _suppression_entries(vm, CFG_TLD_WILDCARD_EXCLUSION), "the name is still in the list"
        assert _pending(vm), (
            f"the deleted exclusion is not pending: marker={_read_guest(vm, PENDING_MARKER)!r} "
            f"applied={_read_guest(vm, APPLIED_RECORD)!r}"
        )
    finally:
        try:
            helpers.config_restore_state(vm, CFG_TLD_WILDCARD_EXCLUSION, exclusion_before)
        finally:
            _restore_guest_files(vm, markers_before)
