"""Tier-A ``ui_render`` coverage for #3977: a whitelist add says when Core did not drop the domain's temporary unlock.

The whitelist add replaces the domain's temporary unlock by a durable entry and asks Core to drop the unlock. The entry
is written either way; with Core unreachable the page message says the unlock was not removed and why.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from ..test_smoke_core_api import CORE_RC, await_core_up, core_dns
from .test_alerts import CFG_WHITELIST, _post_action, _suppression_entries
from .test_dns_general_core_push import _core_in_step
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

NOT_REMOVED = "Its temporary unlock was not removed:"


def _whitelist(webui: WebUI, domain: str) -> str:
    response = _post_action(
        webui,
        {
            "addwhitelistdom": "Add",
            "domain": domain,
            "table": "DNSBL",
            "dnsbl_wildcard": "false",
            "dnsbl_exclude": "false",
        },
    )
    assert not looks_like_login_page(response.text), "the whitelist add returned the login form"
    return response.text


def test_a_whitelist_add_with_core_stopped_is_written_and_says_the_unlock_was_not_removed(
    smoke_vm: SmokeVM, webui: WebUI
) -> None:
    vm = smoke_vm
    domain = helpers.unique_domain("uiunlock")
    original = helpers.config_get(vm, CFG_WHITELIST)
    try:
        with _core_in_step(vm):
            await_core_up(vm)
            stop = vm.ssh(f"{CORE_RC} stop", timeout=60)
            assert stop.returncode == 0, f"{CORE_RC} stop failed: {stop.stdout}{stop.stderr}"
            assert core_dns(vm) is None, "before-state: Core must be unreachable"

            html = _whitelist(webui, domain)

            assert domain in _suppression_entries(vm, CFG_WHITELIST), "the whitelist entry must be written"
            assert NOT_REMOVED in html, "the page does not say that the temporary unlock was not removed"
    finally:
        helpers.config_set(vm, CFG_WHITELIST, original)
        helpers.apply_update(vm)


def test_a_whitelist_add_with_core_serving_does_not_say_the_unlock_was_not_removed(
    smoke_vm: SmokeVM, webui: WebUI
) -> None:
    vm = smoke_vm
    domain = helpers.unique_domain("uiunlock")
    original = helpers.config_get(vm, CFG_WHITELIST)
    try:
        await_core_up(vm)
        html = _whitelist(webui, domain)
        assert domain in _suppression_entries(vm, CFG_WHITELIST), "the whitelist entry must be written"
        assert NOT_REMOVED not in html, "Core took the drop: the page must not report a failure"
    finally:
        helpers.config_set(vm, CFG_WHITELIST, original)
        helpers.apply_update(vm)
