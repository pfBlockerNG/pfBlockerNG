"""Tier-A (ui_render) and Tier-B (ui_e2e) UI coverage for pfb-core HAProxy SPOA controls on pfblockerng_ip.php (#4309).

* Tier-A asserts the rendered SPOA checkbox, listen address input, aliases input, and generated HAProxy SPOE snippet.
* Tier-B drives the real webConfigurator form (CSRF round trip) on the smoke VM to verify enabling, changing,
  disabling, and rejecting invalid SPOA settings: whether Core answers from the lists (#4454) and the listener it serves
  (#4303), each applied by the running Core without a restart.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .webui import looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from .webui import WebUI

PAGE = "/pfblockerng/pfblockerng_ip.php"
IP_SECTION = "installedpackages/pfblockerngipsettings/config/0"


@pytest.fixture
def ip_spoa_state(smoke_vm: helpers.SmokeVM) -> Iterator[helpers.SmokeVM]:
    """Enable pfBlockerNG for SPOA list checks and restore the saved config after the test."""
    vm = smoke_vm
    master = f"{helpers.CFG_GLOBAL}/enable_cb"
    keys = ("spoa_enable", "spoa_listen", "spoa_aliases")
    paths = (master, *(f"{IP_SECTION}/{key}" for key in keys))
    saved = {path: helpers.config_get_state(vm, path) for path in paths}
    try:
        helpers.config_set(vm, master, "on")
        yield vm
    finally:
        for path, state in saved.items():
            helpers.config_restore_state(vm, path, state)
        helpers.php_eval(
            vm,
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
            "pfb_global();\n"
            "pfb_core_service();\n"
            "if (function_exists('restart_service')) { restart_service('pfb_core'); }\n",
        )


def _spoa_lists(vm: helpers.SmokeVM) -> bool:
    """Whether the running Core's SPOA listener answers from pfBlockerNG's lists (GetSPOAStatus)."""
    reply = helpers.core_calls(vm, [("GetSPOAStatus", None)])[0]
    assert reply["status"] == 200, f"GetSPOAStatus answered {reply}"
    return bool(reply["body"]["enabled"])


def _save_ip(webui: WebUI, overrides: dict[str, str | list[str]]) -> str:
    response = webui.post(PAGE, overrides, timeout=120.0)  # type: ignore[arg-type]
    assert response.status_code == 200, f"save answered HTTP {response.status_code}"
    assert not looks_like_login_page(response.text), "the save returned the login form"
    return response.text


@pytest.mark.ui_render
def test_ip_spoa_controls_and_snippet_render(webui: WebUI) -> None:
    html = webui.get(PAGE).text
    assert not looks_like_login_page(html), "GET pfblockerng_ip.php returned login page"
    fields = scrape_form_fields(html)
    for name in ("spoa_listen", "spoa_aliases"):
        assert name in fields, f"missing {name!r} field in {sorted(fields)}"
    assert re.search(
        r'<input[^>]*name="spoa_enable"[^>]*type="checkbox"|type="checkbox"[^>]*name="spoa_enable"',
        html,
    ), "missing spoa_enable checkbox"
    # #4303 slice D: one agent answers pfBlockerNG's lists and CrowdSec, CrowdSec's variables under txn.pfb
    assert html.count("spoe-agent ") == 1 and "spoe-agent pfb-agent" in html, "missing the one SPOE agent"
    # #4767: the frontend serves the one remediation, txn.pfb.remediation, as CrowdSec's own HAProxy bouncer does
    assert "var(txn.pfb.remediation) -m str ban" in html, "missing the ban in the frontend snippet"
    # #4387: one field per destination, and no path in the directory the HAProxy package deletes
    assert html.count('class="form-control pfb-spoa-snippet"') == 3, "expected three separate HAProxy snippet fields"
    assert "/usr/local/etc/spoe-pfb.conf" in html, "missing the SPOE file's path"
    assert "/var/etc/haproxy" not in html, "the SPOE file is in the directory the HAProxy package deletes"
    # #4776: HAProxy runs in a chroot, so the page offers loopback TCP alone, never a Unix socket
    assert "unix:" not in html and "unix@" not in html, "the page still offers a Unix socket listen address"
    # #4391: the filter selects Deny lists, and the page says so
    assert "Names of Deny IP aliases or feeds to check" in html, (
        "the aliases help does not say that it takes Deny lists"
    )
    assert "Permit, Match and Native lists are never checked" in html, "the aliases help does not name what it ignores"
    assert "limited to some ports or to one direction block here completely" in html, (
        "the aliases help does not say what a limited Deny group does (#6786)"
    )
    assert "A Permit group does not lift a block in HAProxy." in html, (
        "the aliases help does not say that a Permit group lifts nothing (#6786)"
    )


@pytest.mark.ui_e2e
def test_ip_spoa_save_applies_the_lists_without_a_restart(webui: WebUI, ip_spoa_state: helpers.SmokeVM) -> None:
    vm = ip_spoa_state
    pid = helpers.pfb_core_pid(vm)
    assert pid, "one pfb-core runs"
    # 1. Enable SPOA with a custom loopback port and alias filter: the same Core answers from the lists, on that port.
    html = _save_ip(
        webui,
        {
            "spoa_enable": "on",
            "spoa_listen": "127.0.0.1:10095",
            "spoa_aliases": "pfB_Test_v4",
        },
    )
    assert "input-errors" not in html, "valid SPOA save returned input errors"
    helpers.wait_until(lambda: _spoa_lists(vm), timeout=30.0, what="Core's SPOA answers from the lists")
    helpers.wait_until(
        lambda: helpers.pfb_core_listening(vm, "127.0.0.1:10095"),
        timeout=30.0,
        what="pfb-core listens on 127.0.0.1:10095",
    )

    # 2. Re-render confirms persisted values and updated HAProxy snippet.
    reloaded = webui.get(PAGE).text
    assert "server pfb-core 127.0.0.1:10095 check" in reloaded, "snippet did not reflect updated spoa_listen"

    assert helpers.pfb_core_pid(vm) == pid, "Core restarted to answer from the lists"

    # 3. #4303: a new address alone is served by the same Core, the old one no longer.
    html_moved = _save_ip(
        webui,
        {
            "spoa_enable": "on",
            "spoa_listen": "127.0.0.1:10096",
            "spoa_aliases": "pfB_Test_v4",
        },
    )
    assert "input-errors" not in html_moved, "moving the SPOA address returned input errors"
    helpers.wait_until(
        lambda: helpers.pfb_core_listening(vm, "127.0.0.1:10096"),
        timeout=30.0,
        what="pfb-core listens on 127.0.0.1:10096",
    )
    assert not helpers.pfb_core_listening(vm, "127.0.0.1:10095"), "the old SPOA address is still served"
    assert helpers.pfb_core_pid(vm) == pid, "Core restarted for a new SPOA address"

    # 4. Disable SPOA: the same Core answers from no list, and nothing listens.
    html_off = _save_ip(
        webui,
        {
            "spoa_enable": "",
            "spoa_listen": "127.0.0.1:10090",
            "spoa_aliases": "",
        },
    )
    assert "input-errors" not in html_off, "disabling SPOA returned input errors"
    helpers.wait_until(lambda: not _spoa_lists(vm), timeout=30.0, what="Core's SPOA answers from no list")
    helpers.wait_until(
        lambda: (
            not helpers.pfb_core_listening(vm, "127.0.0.1:10096")
            and not helpers.pfb_core_listening(vm, "127.0.0.1:10090")
        ),
        timeout=30.0,
        what="nothing listens for SPOA",
    )
    assert helpers.pfb_core_pid(vm) == pid, "Core restarted to stop answering from the lists"


@pytest.mark.ui_e2e
def test_ip_spoa_invalid_listen_and_aliases_refused(webui: WebUI, ip_spoa_state: helpers.SmokeVM) -> None:
    html = _save_ip(
        webui,
        {
            "spoa_enable": "on",
            "spoa_listen": "0.0.0.0:10090",
            "spoa_aliases": "bad;alias",
        },
    )
    assert "HAProxy SPOA Listen Address" in html, "non-loopback spoa_listen was not rejected"
    assert "HAProxy SPOA Aliases" in html, "invalid spoa_aliases was not rejected"


@pytest.mark.ui_e2e
def test_ip_spoa_unix_listen_refused(webui: WebUI, ip_spoa_state: helpers.SmokeVM) -> None:
    """#4776: a Unix socket, even one inside HAProxy's chroot, is refused, and the saved address stays."""
    vm = ip_spoa_state
    saved = helpers.config_get_state(vm, f"{IP_SECTION}/spoa_listen")
    html = _save_ip(
        webui,
        {
            "spoa_enable": "on",
            "spoa_listen": "unix:/tmp/haproxy_chroot/spoa.sock",
            "spoa_aliases": "",
        },
    )
    assert "HAProxy SPOA Listen Address" in html, "a unix: spoa_listen was not rejected"
    assert helpers.config_get_state(vm, f"{IP_SECTION}/spoa_listen") == saved, "a refused spoa_listen was saved"
