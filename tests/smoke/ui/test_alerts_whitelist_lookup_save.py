"""Tier B: a save made while the Alerts whitelist action waits for its CNAME lookup is kept.

The external DNS server is set to an address that never answers, so the page waits on ``drill``. While it waits, another
process on the box saves a setting with pfSense's own ``write_config()``. The page must read ``config.xml`` after the
lookup, and pfSense's cached read must then return that save, not the configuration the request started with. The order
of the two, and the requests that make no lookup, are pinned by
``tests/php/AlertsWhitelistLookupBeforeConfigReadTest.php``.
"""

from __future__ import annotations

import threading
import time
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_alerts import CFG_WHITELIST, _post_action, _suppression_entries
from .webui import looks_like_login_page

if TYPE_CHECKING:
    import requests

    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

CFG_EXTDNS = "installedpackages/pfblockerngglobal/pfbextdns"
CFG_OTHER = "installedpackages/pfblockerngglobal/widget-maxheight"
SILENT_DNS = "192.0.2.1"  # TEST-NET-1: nothing answers there
LOOKUP_START_S = 60


def _lookup_runs(vm: helpers.SmokeVM) -> bool:
    return vm.ssh("pgrep", "-x", "drill", timeout=15).returncode == 0


def test_a_save_made_during_the_cname_lookup_is_kept(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a stored setting and an external DNS server that does not answer,

    When  a domain is whitelisted and, while the page waits for the lookup, another process saves the setting,
    Then  the domain is whitelisted and the setting keeps the value saved during the lookup.
    """
    vm = smoke_vm
    domain = helpers.unique_domain("uiwlsave")
    whitelist_before = helpers.config_get(vm, CFG_WHITELIST)
    extdns_before = helpers.config_get_state(vm, CFG_EXTDNS)
    other_before = helpers.config_get_state(vm, CFG_OTHER)
    done: list[requests.Response | Exception] = []

    def whitelist() -> None:
        data = {"addwhitelistdom": "Add", "domain": domain, "table": "DNSBL"}
        try:
            done.append(_post_action(webui, {**data, "dnsbl_wildcard": "false", "dnsbl_exclude": "false"}))
        except Exception as exc:
            done.append(exc)

    request = threading.Thread(target=whitelist, daemon=True)
    try:
        helpers.config_set(vm, CFG_EXTDNS, SILENT_DNS)
        helpers.config_set(vm, CFG_OTHER, "1111")
        assert not _lookup_runs(vm), "precondition: a drill process already runs on the box"
        request.start()
        deadline = time.monotonic() + LOOKUP_START_S
        while not _lookup_runs(vm):
            assert not done, f"the whitelist request ended before a lookup was seen: {done!r}"
            assert time.monotonic() < deadline, "STUCK/ENVIRONMENT: the whitelist request started no lookup"

        helpers.config_set(vm, CFG_OTHER, "2222")
        assert _lookup_runs(vm), "STUCK/ENVIRONMENT: the lookup ended before the other save was made"

        request.join(timeout=300)
        assert not request.is_alive(), "STUCK/ENVIRONMENT: the whitelist request did not end"
        assert len(done) == 1 and not isinstance(done[0], Exception), f"the whitelist request failed: {done!r}"
        assert not looks_like_login_page(done[0].text), "whitelist POST returned the login form (session lost)"

        entries = _suppression_entries(vm, CFG_WHITELIST)
        assert domain in entries, f"{domain!r} was not whitelisted; whitelist has {sorted(entries)!r}"
        other = helpers.config_get(vm, CFG_OTHER)
        assert other == "2222", f"the save made during the lookup was lost: expected '2222', config.xml has {other!r}"
    finally:
        if request.ident is not None:
            request.join(timeout=60)
        try:
            helpers.config_set(vm, CFG_WHITELIST, whitelist_before)
        finally:
            try:
                helpers.config_set(vm, CFG_EXTDNS, extdns_before[1] if extdns_before[0] else "8.8.8.8")
            finally:
                helpers.config_set(vm, CFG_OTHER, other_before[1] if other_before[0] else "")
