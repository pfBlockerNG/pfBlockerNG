"""Tier-B proof of the CrowdSec tab's Settings subtab (issue #4071; docs/specs/crowdsec-integration.md, D2-D4).

Marker ``ui_e2e``: a new page, driven through the real webConfigurator form (CSRF round trip) on the smoke VM.

* The form offers every D2 field; the stored bouncer key is never rendered back, not even masked.
* Each D2 validation rule answers with its own message, and a refused save stores nothing.
* The save applies the "should run" decision at once: it tells pfBlockerNG Core (#4303), which holds the saved
  settings when the save returns (never the key) and runs the bouncer with pfBlockerNG on, the CrowdSec enable on and a
  key; turning it off has Core stop it, and an empty key field keeps the stored key. pfBlockerNG's master enable off
  keeps it off.
* Issue #4139: the save marks no pending changes (it syncs at once, as the General save does), and the General save of
  pfBlockerNG's master enable has Core stop the bouncer, without an Update.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import pytest

from .. import helpers
from .webui import looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

PAGE = "/pfblockerng/pfblockerng_crowdsec.php"
SECTION = "installedpackages/pfblockerngcrowdsec/config/0"
MASTER = f"{helpers.CFG_GLOBAL}/enable_cb"
GENERAL = "/pfblockerng/pfblockerng_general.php"
PENDING = "/usr/local/etc/pfb_pending_changes"
CORE_RC = "/usr/local/etc/rc.d/pfb_core.sh"
IP_SPOA_LISTEN = "installedpackages/pfblockerngipsettings/config/0/spoa_listen"
IP_SPOA_ENABLE = "installedpackages/pfblockerngipsettings/config/0/spoa_enable"
# An address nothing answers on (RFC 5737): the bouncer runs and retries its first pull, which is all this test needs.
LAPI = "http://192.0.2.10:8080"


def _apply_php() -> str:
    return "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\npfb_global();\npfb_crowdsec_apply();\n"


@pytest.fixture
def crowdsec(smoke_vm: helpers.SmokeVM) -> Iterator[helpers.SmokeVM]:
    """The CrowdSec section starts absent and is removed again; the bouncer is stopped, the master enable restored."""
    vm = smoke_vm
    master = helpers.config_get_state(vm, MASTER)
    remove = (
        f"config_del_path({helpers._php_str(SECTION)});\n"
        "write_config('pfBlockerNG smoke: remove the CrowdSec settings');\n" + _apply_php() + "echo 'OK';"
    )
    result = helpers.php_eval(vm, remove)
    assert result.returncode == 0 and "OK" in result.stdout, result.stderr
    try:
        yield vm
    finally:
        helpers.php_eval(vm, remove)
        helpers.config_restore_state(vm, MASTER, master)


def _running(vm: helpers.SmokeVM) -> bool:
    """Core runs the bouncer (its CrowdSecStatus)."""
    reply = helpers.core_call(vm, "CrowdSecStatus", {})
    assert reply["status"] == 200 and isinstance(reply["body"], dict), f"CrowdSecStatus answered {reply}"
    return bool(reply["body"]["running"])


def _held(vm: helpers.SmokeVM) -> dict[str, Any]:
    """The crowdsec settings Core holds (GetSettings), as it answers them."""
    reply = helpers.core_call(vm, "GetSettings", {"projectionIds": ["crowdsec"]})
    assert reply["status"] == 200, f"GetSettings answered {reply}"
    projections = (reply["body"] or {}).get("projections") or []
    held = next((p["value"] for p in projections if p["resourceId"] == "settings/crowdsec"), None)
    assert isinstance(held, dict), f"Core holds no crowdsec settings: {reply}"
    return held


def _plain(held: dict[str, Any]) -> dict[str, Any]:
    """The settings Core holds that are no secret."""
    return {name: held.get(name) for name in ("enabled", "lapiUrl", "logLevel")}


def _spoa_listen(vm: helpers.SmokeVM) -> str:
    """Core's one SPOA listen address (ip/spoa_listen; absent reads the default)."""
    return helpers.config_get(vm, IP_SPOA_LISTEN) or "127.0.0.1:10090"


def _save(webui: WebUI, overrides: dict[str, str | list[str]]) -> str:
    response = webui.post(PAGE, overrides, timeout=120.0)  # type: ignore[arg-type]
    assert response.status_code == 200, f"save answered HTTP {response.status_code}"
    assert not looks_like_login_page(response.text), "the save returned the login form"
    return response.text


def test_the_form_offers_every_setting_and_never_renders_the_stored_key(
    webui: WebUI, crowdsec: helpers.SmokeVM
) -> None:
    key = f"smoke4071-{uuid.uuid4().hex}"
    helpers.config_set(crowdsec, f"{SECTION}/api_key", key)

    html = webui.get(PAGE).text

    fields = scrape_form_fields(html)
    for name in (
        "lapi_url",
        "api_key",
        "log_level",
        "rules_tag",
        "appsec_url",
        "appsec_timeout",
        "appsec_failure_action",
    ):
        assert name in fields, f"the form has no {name!r} field: {sorted(fields)}"
    for name in ("enable", "rules_all_interfaces", "rules_log", "rule_v4", "rule_v6", "spoa_enable"):
        assert re.search(rf'<input[^>]*name="{name}"[^>]*type="checkbox"|type="checkbox"[^>]*name="{name}"', html), (
            f"no {name!r} checkbox"
        )
    assert fields["appsec_timeout"] == "500ms", f"appsec_timeout default: {fields['appsec_timeout']!r}"
    assert fields["appsec_failure_action"] == "passthrough", (
        f"appsec_failure_action default: {fields['appsec_failure_action']!r}"
    )
    # #4303 slice D: one agent answers both checks, on the IP page's listen address, CrowdSec's variables under txn.pfb
    assert html.count("spoe-agent ") == 1 and "spoe-agent pfb-agent" in html, "the page renders the one SPOE agent"
    assert f"server pfb-core {_spoa_listen(crowdsec)} check" in html, "the snippet names the IP page's listen address"
    assert "var(txn.pfb.crowdsec.remediation) -m str ban" in html, "CrowdSec's variables are txn.pfb.crowdsec.*"
    # #4387: one field per destination, and no path in the directory the HAProxy package deletes
    assert html.count('class="form-control pfb-spoa-snippet"') == 3, "expected three separate HAProxy snippet fields"
    assert "/var/etc/haproxy" not in html, "the SPOE file is in the directory the HAProxy package deletes"
    assert re.search(r'<select[^>]*name="rules_interfaces\[\]"[^>]*multiple', html), "no interface multi-select"
    assert fields["log_level"] == "info", f"the log level defaults to info, got {fields['log_level']!r}"
    # A browser submits a checkbox only when it is checked: the D2 defaults
    checked = {name for name in ("enable", "rules_all_interfaces", "rules_log", "rule_v4", "rule_v6") if name in fields}
    assert checked == {"rules_all_interfaces", "rule_v4", "rule_v6"}, f"checked by default: {sorted(checked)}"
    assert re.search(r'<input[^>]*name="api_key"[^>]*type="password"|type="password"[^>]*name="api_key"', html)
    assert fields["api_key"] == "", f"the key field must be empty, got {fields['api_key']!r}"
    assert key not in html, "the stored bouncer key was rendered into the page"
    assert "cscli bouncers add" in html, "the page tells the operator how to get a key"
    assert "Remote Logging" in html, "the page says where pfSense's own logs go"
    # #4158: each line at its level's severity, and pfSense keeps only what its own System Logs level lets through
    assert "its own syslog severity" in html, "the log level help says each line has its level's severity"
    assert "System Logs &gt; Settings</strong>' log level" in html, "the log level help points at pfSense's level"
    assert "A key is stored" in html, "the page says that a key is stored, without showing it"


def test_each_rule_answers_with_its_message_and_a_refused_save_stores_nothing(
    webui: WebUI, crowdsec: helpers.SmokeVM
) -> None:
    key = f"smoke4071-{uuid.uuid4().hex}"
    helpers.config_set(crowdsec, f"{SECTION}/api_key", key)

    html = _save(
        webui,
        {
            "enable": "on",
            "lapi_url": "ftp://lapi.example/",
            "api_key": "has a space",
            "rules_tag": "bad tag",
            "rules_all_interfaces": "",
            "rules_interfaces[]": [],
        },
    )

    # Only the error alert's own text: the form below it names every field too
    alert = re.search(r'<div[^>]*class="[^"]*alert-danger[^"]*"[^>]*>(.*?)</div>', html, re.S)
    assert alert, "the refused save shows no input-error alert"
    errors = [re.sub(r"<[^>]+>", "", item).strip() for item in re.findall(r"<li>(.*?)</li>", alert.group(1), re.S)]
    expected = {
        "LAPI URL": "The Remote LAPI URL must be",
        "API key": "The Bouncer API key must be",
        "Tag": "The Tag must be",
        "interface": "Select at least one interface",
    }
    for field, start in expected.items():
        assert any(error.startswith(start) for error in errors), f"no input error about {field!r}: {errors}"
    assert len(errors) == len(expected), f"exactly one error per refused field, got {errors}"
    assert helpers.config_get(crowdsec, f"{SECTION}/enable") == "", "a refused save stores nothing"
    assert helpers.config_get(crowdsec, f"{SECTION}/api_key") == key, "the stored key is untouched"
    assert key not in html and "has a space" not in html, "no key is echoed, stored or refused"
    assert 'value="ftp://lapi.example/"' in html, "the refused URL is shown again for correction"


def test_the_save_starts_and_stops_the_bouncer_and_an_empty_key_field_keeps_the_key(
    webui: WebUI, crowdsec: helpers.SmokeVM
) -> None:
    vm = crowdsec
    key = f"smoke4071-{uuid.uuid4().hex}"
    helpers.set_package_enabled(vm, True)
    assert not _running(vm), "before-state: never configured, Core runs no bouncer"

    _save(webui, {"enable": "on", "lapi_url": LAPI, "api_key": key, "log_level": "debug"})

    held = _held(vm)
    want = {"enabled": True, "lapiUrl": LAPI, "logLevel": "debug"}
    assert _plain(held) == want, f"Core holds the saved settings when the save returns: {held}"
    assert key not in json.dumps(held), "Core answers the key back"
    # Core starts it on its own worker; its status is published within an update interval
    helpers.wait_until(lambda: _running(vm), timeout=30.0, what="Core runs the bouncer after the save")

    html = _save(webui, {"enable": "", "api_key": ""})

    assert key not in html
    assert _plain(_held(vm))["enabled"] is False, f"Core holds the bouncer off when the save returns: {_held(vm)}"
    helpers.wait_until(lambda: not _running(vm), timeout=30.0, what="Core stops the bouncer after the save")
    assert helpers.config_get(vm, f"{SECTION}/api_key") == key, "an empty key field keeps the stored key"


def test_with_pfblockerng_off_the_save_stores_the_settings_but_starts_nothing(
    webui: WebUI, crowdsec: helpers.SmokeVM
) -> None:
    vm = crowdsec
    helpers.set_package_enabled(vm, False)

    _save(webui, {"enable": "on", "lapi_url": LAPI, "api_key": f"smoke4071-{uuid.uuid4().hex}"})

    assert helpers.config_get(vm, f"{SECTION}/enable") == "on", "vacuity guard: the settings were stored"
    assert _plain(_held(vm))["enabled"] is True, f"vacuity guard: Core holds the CrowdSec enable on: {_held(vm)}"
    assert not _running(vm), "pfBlockerNG off: Core runs no bouncer"


def test_a_policy_save_leaves_nothing_pending(webui: WebUI, crowdsec: helpers.SmokeVM) -> None:
    vm = crowdsec
    helpers.set_package_enabled(vm, True)
    vm.ssh("/bin/rm", "-f", PENDING)
    assert vm.ssh("/bin/sh", "-c", f"test -e {PENDING}").returncode != 0, "before-state: nothing is pending"

    _save(webui, {"enable": "on", "lapi_url": LAPI, "api_key": f"smoke4139-{uuid.uuid4().hex}"})

    assert helpers.config_get(vm, f"{SECTION}/enable") == "on", "vacuity guard: a policy setting changed"
    pending = vm.ssh("/bin/sh", "-c", f"test -e {PENDING}").returncode == 0
    assert not pending, "the save syncs at once: nothing waits for an Update"


def test_turning_pfblockerng_off_on_the_general_page_stops_the_bouncer_at_once(
    webui: WebUI, crowdsec: helpers.SmokeVM
) -> None:
    vm = crowdsec
    helpers.set_package_enabled(vm, True)
    _save(webui, {"enable": "on", "lapi_url": LAPI, "api_key": f"smoke4139-{uuid.uuid4().hex}"})
    helpers.wait_until(lambda: _running(vm), timeout=30.0, what="before-state: Core runs the bouncer")

    response = webui.post(GENERAL, {"enable_cb": ""}, timeout=300.0)  # type: ignore[arg-type]

    assert response.status_code == 200, f"the General save answered HTTP {response.status_code}"
    assert helpers.config_get(vm, MASTER) == "", "vacuity guard: pfBlockerNG is off"
    helpers.wait_until(lambda: not _running(vm), timeout=30.0, what="Core stops the bouncer after the General save")


def test_crowdsec_spoa_alone_has_core_run_its_one_listener(webui: WebUI, crowdsec: helpers.SmokeVM) -> None:
    """#4303: CrowdSec's SPOA has Core serve its one listener (ip/spoa_listen) without pfBlockerNG's lists.

    The Outpost binds the listener and hands it to the running Core: turning it on or off never restarts Core.
    """
    vm = crowdsec
    helpers.set_package_enabled(vm, True)
    assert helpers.config_get(vm, IP_SPOA_ENABLE) in ("", None), "vacuity guard: pfBlockerNG's own SPOA is off"
    listen = _spoa_listen(vm)
    key = f"smoke4303-{uuid.uuid4().hex}"
    try:
        assert not helpers.pfb_core_listening(vm, listen), f"before-state: nothing listens on {listen}"
        pid = helpers.pfb_core_pid(vm)
        assert pid, "before-state: one pfb-core runs"

        _save(webui, {"enable": "on", "lapi_url": LAPI, "api_key": key, "spoa_enable": "on"})

        assert "--spoa-lists" not in vm.ssh("/bin/cat", CORE_RC).stdout, "CrowdSec alone: no lists"
        helpers.wait_until(
            lambda: helpers.pfb_core_listening(vm, listen), timeout=30.0, what=f"pfb-core listens on {listen}"
        )
        assert helpers.pfb_core_pid(vm) == pid, "Core restarted to serve its SPOA listener"

        _save(webui, {"enable": "on", "lapi_url": LAPI, "api_key": "", "spoa_enable": ""})

        helpers.wait_until(
            lambda: not helpers.pfb_core_listening(vm, listen), timeout=30.0, what=f"nothing listens on {listen}"
        )
        assert helpers.pfb_core_pid(vm) == pid, "Core restarted to close its SPOA listener"
    finally:
        helpers.php_eval(
            vm,
            f"config_del_path({helpers._php_str(SECTION)});\n"
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\npfb_global();\npfb_core_service();\n"
            "restart_service('pfb_core');\n",
        )


def test_a_save_that_turns_the_spoa_listener_on_still_starts_the_apply_update(
    webui: WebUI, crowdsec: helpers.SmokeVM
) -> None:
    """#4303: a CrowdSec save that turns the SPOA listener on still starts the apply Update it asks for.

    No "did not start the Update" warning.
    """
    vm = crowdsec
    helpers.set_package_enabled(vm, True)
    listen = _spoa_listen(vm)
    assert not helpers.pfb_core_listening(vm, listen), "before-state: Core runs no SPOA listener"
    try:
        html = _save(
            webui, {"enable": "on", "lapi_url": LAPI, "api_key": f"smoke4303-{uuid.uuid4().hex}", "spoa_enable": "on"}
        )

        helpers.wait_until(
            lambda: helpers.pfb_core_listening(vm, listen),
            timeout=30.0,
            what="vacuity guard: the save turned the listener on",
        )
        assert "did not start the Update" not in html, "the save did not start the apply Update"
    finally:
        helpers.php_eval(
            vm,
            f"config_del_path({helpers._php_str(SECTION)});\n"
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\npfb_global();\npfb_core_service();\n"
            "restart_service('pfb_core');\n",
        )
