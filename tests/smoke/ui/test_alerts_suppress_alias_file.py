"""Alerts Suppress and what loads the table afterwards, on a live pfSense.

Given one IPv4 Deny group whose feed lists a /30 and one more host, published by an Update,
when a host inside the /30 is suppressed on Reports > Alerts,
then it stays out of the pf table, and the rest of the /30 and the other host stay in it,
through a filter reload, an Update with the feed unchanged, another filter reload, and a reboot.
A filter reload and a reboot load the table from its alias file; an Update builds the alias file from the member list.
"""

from __future__ import annotations

import time
from collections.abc import Iterator

import pytest

from .. import helpers
from .test_alerts import _post_action
from .webui import WebUI, looks_like_login_page

pytestmark = pytest.mark.ui_e2e

SUPP_IP = "172.104.90.145"
KEEP_IPS = ("172.104.90.144", "172.104.90.146", "172.104.90.147", "172.104.90.150")
CFG_V4SUPPRESSION = "installedpackages/pfblockerngipsettings/config/0/v4suppression"
CFG_SUPPRESSION = "installedpackages/pfblockerngipsettings/config/0/suppression"


@pytest.fixture
def ip_group(smoke_vm: helpers.SmokeVM) -> Iterator[helpers.IpCase]:
    vm = smoke_vm
    case = helpers.IpCase(
        aliasname="uisuppfile",
        header="uisuppfile",
        feed_url=helpers.write_local_feed(vm, "ui_supp_file.txt", "172.104.90.144/30\n172.104.90.150\n"),
    )
    original = helpers.config_get(vm, CFG_V4SUPPRESSION)
    original_on = helpers.config_get(vm, CFG_SUPPRESSION)
    # Suppression on: with it off, an Update leaves every list as its feed gives it.
    # The feed holds public addresses: Suppression drops the documentation ranges (issue #760).
    enable = f"config_set_path('{CFG_SUPPRESSION}', 'on');\nwrite_config('pfBlockerNG smoke: Suppression on');\n"
    result = helpers.php_eval(vm, f"{enable}echo 'OK';")
    assert result.returncode == 0 and "OK" in result.stdout, result.stderr or result.stdout
    helpers.inject(vm, case)
    helpers.reload(vm, "updateip")
    helpers.apply_filter_sync(vm)
    for ip in (SUPP_IP, *KEEP_IPS):
        assert helpers.pfctl_table_test(vm, case.alias, ip), f"precondition: the feed is published: {ip}"
    try:
        yield case
    finally:
        restore = (
            f"config_set_path('{CFG_V4SUPPRESSION}', '{original}');\n"
            f"config_set_path('{CFG_SUPPRESSION}', '{original_on}');\n"
            "write_config('pfBlockerNG smoke: restore');"
        )
        result = helpers.php_eval(vm, f"{restore}\necho 'OK';")
        assert result.returncode == 0 and "OK" in result.stdout, result.stderr or result.stdout


def _log_in_again(webui: WebUI) -> None:
    """pfSense Plus drops the web session at a reboot, and the tests after this one share it."""
    import requests

    deadline = time.monotonic() + 120
    while True:
        try:
            if looks_like_login_page(webui.get("/index.php").text):
                webui.login()
            return
        except requests.RequestException:
            if time.monotonic() > deadline:
                raise
            time.sleep(3)


def _assert_table(vm: helpers.SmokeVM, alias: str, after: str) -> None:
    matched, raw = helpers.pfctl_table_test_raw(vm, alias, SUPP_IP)
    assert not matched, f"after {after}, the table blocks the suppressed host again: {raw}"
    for ip in KEEP_IPS:
        matched, raw = helpers.pfctl_table_test_raw(vm, alias, ip)
        assert matched, f"after {after}, the table no longer blocks {ip}: {raw}"


def test_a_suppressed_host_stays_out_through_filter_reloads_an_update_and_a_reboot(
    webui: WebUI, smoke_vm: helpers.SmokeVM, ip_group: helpers.IpCase
) -> None:
    vm = smoke_vm
    resp = _post_action(webui, {"addsuppress": "true", "ip": SUPP_IP, "table": ip_group.alias})
    assert not looks_like_login_page(resp.text), "the Suppress POST returned the login form"
    _assert_table(vm, ip_group.alias, "the Suppress")

    helpers.apply_filter_sync(vm)
    _assert_table(vm, ip_group.alias, "a filter reload")

    helpers.reload(vm, "update")
    _assert_table(vm, ip_group.alias, "an Update with the feed unchanged")

    helpers.apply_filter_sync(vm)
    _assert_table(vm, ip_group.alias, "a filter reload after that Update")

    helpers.reboot_vm(vm)
    _log_in_again(webui)
    _assert_table(vm, ip_group.alias, "a reboot")
