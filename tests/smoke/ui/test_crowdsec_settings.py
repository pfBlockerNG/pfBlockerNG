"""Tier-B proof of CrowdSec's Settings page (issue #4071; docs/specs/crowdsec-integration.md, D2-D4).

Marker ``ui_e2e``: a new page, driven through the real webConfigurator form (CSRF round trip) on the smoke VM.

* The form offers every D2 field; the stored bouncer key is never rendered back, not even masked.
* Each D2 validation rule answers with its own message, and a refused save stores nothing.
* The save applies the "should run" decision at once: it tells pfBlockerNG Core (#4303), which holds the saved
  settings when the save returns (never the key) and runs the bouncer with pfBlockerNG on, the CrowdSec enable on and a
  key; turning it off has Core stop it, and an empty key field keeps the stored key. pfBlockerNG's master enable off
  keeps it off.
* Issues #4139, #3977: the save starts the Update that applies it, which leaves nothing pending, and the General save of
  pfBlockerNG's master enable has Core stop the bouncer at once, not through the Update it starts.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import pytest

from .. import helpers
from ..ha_policy import emit, php_json
from ..test_smoke_core_api import await_core_up
from .render_oracle import input_errors_block
from .test_dns_readonly_save import _grant_readonly, _operator_ui, _write_state
from .test_general_scoped_operator import _create_scoped_user, _delete_scoped_user
from .test_update_core_progress import HELD_SALVAGE_S, _wait_no_update_running, held_update, package_enabled
from .webui import looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

__all__ = ["held_update", "package_enabled"]  # fixtures this module uses, imported so pytest finds them

PAGE = "/pfblockerng/pfblockerng_crowdsec.php"
SECTION = "installedpackages/pfblockerngcrowdsec/config/0"
MASTER = f"{helpers.CFG_GLOBAL}/enable_cb"
GENERAL = "/pfblockerng/pfblockerng_general.php"
IP_PAGE = "/pfblockerng/pfblockerng_ip.php"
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
    for name in ("enable", "rules_all_interfaces", "rules_log", "rule_v4", "rule_v6"):
        assert re.search(rf'<input[^>]*name="{name}"[^>]*type="checkbox"|type="checkbox"[^>]*name="{name}"', html), (
            f"no {name!r} checkbox"
        )
    assert fields["appsec_timeout"] == "500ms", f"appsec_timeout default: {fields['appsec_timeout']!r}"
    assert fields["appsec_failure_action"] == "passthrough", (
        f"appsec_failure_action default: {fields['appsec_failure_action']!r}"
    )
    # #4749: the SPOA switch and the HAProxy snippets are on the IP page alone
    assert 'name="spoa_enable"' not in html, "the CrowdSec page still has an SPOA switch"
    assert "spoe-agent" not in html, "the CrowdSec page still has the HAProxy snippets"
    assert '<a href="/pfblockerng/pfblockerng_ip.php#ip_spoa">IP &gt; General</a>' in html, (
        "AppSec's help does not link the IP page's SPOA section"
    )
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
    # #4158: pfSense keeps only what its own System Logs level lets through
    assert "at or above the log level in <strong>Status &gt; System Logs &gt; Settings</strong>" in html, (
        "the log level help points at pfSense's level"
    )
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
    """The save starts an ``apply`` Update (#3977), and once that has ended no change waits for another one."""
    vm = crowdsec
    helpers.set_package_enabled(vm, True)
    _wait_no_update_running(webui)  # the save of the test before this one starts an Update too
    before = helpers.core_update_view(vm)["update"]

    _save(webui, {"enable": "on", "lapi_url": LAPI, "api_key": f"smoke4139-{uuid.uuid4().hex}"})

    assert helpers.config_get(vm, f"{SECTION}/enable") == "on", "vacuity guard: a policy setting changed"
    update = helpers.await_core_update_end(vm, before=before)["update"]
    assert (update["trigger"], update["result"]) == ("apply", "success"), f"the save's Update is {update}"
    # The marker file stays after an apply (#3481): only the package's own check says whether a change waits
    assert php_json(vm, emit("pfb_pending_changes()")) is False, (
        "the save's own Update applied it: nothing waits for another"
    )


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


def _wait_for_spoa(vm: helpers.SmokeVM, on: bool) -> None:
    """Core holds SPOA as ``on`` for the bouncer, and its listener is open or closed likewise."""
    helpers.wait_until(lambda: _held(vm).get("spoa") is on, timeout=30.0, what=f"Core holds spoa {on}")
    listen = _spoa_listen(vm)
    helpers.wait_until(
        lambda: helpers.pfb_core_listening(vm, listen) is on, timeout=30.0, what=f"{listen} is served: {on}"
    )


def test_a_crowdsec_save_leaves_the_spoa_listener_to_the_ip_page(webui: WebUI, crowdsec: helpers.SmokeVM) -> None:
    """#4749: CrowdSec answers the listener that ip/spoa_enable turns on; enabling CrowdSec alone opens none."""
    vm = crowdsec
    helpers.set_package_enabled(vm, True)
    state = helpers.config_get_state(vm, IP_SPOA_ENABLE)
    try:
        # On first: the listener must then be seen to close while CrowdSec stays enabled
        for switch in ("on", ""):
            helpers.config_set(vm, IP_SPOA_ENABLE, switch)
            _save(webui, {"enable": "on", "lapi_url": LAPI, "api_key": f"smoke4749-{uuid.uuid4().hex}"})
            helpers.wait_until(lambda: _running(vm), timeout=30.0, what="Core runs the bouncer")
            _wait_for_spoa(vm, switch == "on")
    finally:
        helpers.config_restore_state(vm, IP_SPOA_ENABLE, state)


def test_the_ip_page_snippet_has_the_request_arguments_only_while_crowdsec_asks_appsec_or_a_captcha(
    webui: WebUI, crowdsec: helpers.SmokeVM
) -> None:
    """#4767: the request's headers (and body) go to Core while AppSec or a captcha needs them.

    The captcha page is served only with a captcha provider and its keys."""
    vm = crowdsec
    url = "http://192.0.2.10:7422"
    helpers.config_set(vm, f"{SECTION}/captcha_site_key", "0x4AAAAAAAsmoke")
    helpers.config_set(vm, f"{SECTION}/captcha_secret", f"smoke4767-{uuid.uuid4().hex}")
    for switch, appsec_url, provider, sent, captcha in (
        ("on", url, "", True, False),
        ("", url, "turnstile", False, False),
        ("on", "", "", False, False),
        ("on", "", "turnstile", True, True),
    ):
        helpers.config_set(vm, f"{SECTION}/enable", switch)
        helpers.config_set(vm, f"{SECTION}/appsec_url", appsec_url)
        helpers.config_set(vm, f"{SECTION}/captcha_provider", provider)
        html = webui.get(IP_PAGE).text
        assert "spoe-agent pfb-agent" in html, "vacuity guard: the IP page has no snippet"
        case = f"CrowdSec {switch!r}, AppSec {appsec_url!r}, captcha {provider!r}"
        assert ("headers=req.hdrs" in html) is sent, f"the request's arguments with {case}"
        assert ("captcha.html" in html) is captcha, f"the captcha page with {case}"


def test_the_captcha_settings_reach_core_and_the_secret_is_never_rendered(
    webui: WebUI, crowdsec: helpers.SmokeVM
) -> None:
    """#4767: the HAProxy Captcha section stores the provider, the site key and the secret; Core holds them.

    The page and Core's answer never carry the secret, an empty secret field keeps it, and a provider outside the
    three is refused."""
    vm = crowdsec
    secret = f"smoke4767-{uuid.uuid4().hex}"

    html = _save(
        webui, {"captcha_provider": "turnstile", "captcha_site_key": "0x4AAAAAAAsmoke", "captcha_secret": secret}
    )

    assert secret not in html
    held = _held(vm)
    assert (held.get("captchaProvider"), held.get("captchaSiteKey")) == ("turnstile", "0x4AAAAAAAsmoke"), (
        f"Core holds {held}"
    )
    assert secret not in json.dumps(held), "Core answers the captcha secret back"
    page = webui.get(PAGE).text
    assert secret not in page, "the page renders the stored secret"
    assert "A secret is stored" in page

    _save(webui, {"captcha_secret": ""})
    assert helpers.config_get(vm, f"{SECTION}/captcha_secret") == secret, (
        "an empty secret field keeps the stored secret"
    )

    html = _save(webui, {"captcha_provider": "geetest"})
    assert "The captcha provider must be" in html
    assert helpers.config_get(vm, f"{SECTION}/captcha_provider") == "turnstile", "a refused save stores nothing"

    # #4813: the page says a change of provider clears the secret, and it does
    assert "changing the provider, here or by HA sync, clears it" in page
    _save(webui, {"captcha_provider": "", "captcha_site_key": "", "captcha_secret": ""})
    assert helpers.config_get(vm, f"{SECTION}/captcha_secret") == "", "another provider never gets the old one's secret"
    assert "No secret is stored" in webui.get(PAGE).text


def test_a_save_whose_apply_update_waits_shows_the_new_key_and_secret_as_stored(
    webui: WebUI, crowdsec: helpers.SmokeVM, held_update: tuple[str, str]
) -> None:
    """#4788: a save that does not redirect (an Update runs, so its apply Update waits) renders what it stored."""
    vm = crowdsec
    entered, release = held_update
    key = f"smoke4788-{uuid.uuid4().hex}"
    secret = f"smoke4788-{uuid.uuid4().hex}"
    await_core_up(vm)
    before = helpers.core_update_view(vm)["update"]
    start = helpers.core_call(vm, "StartUpdate", {"trigger": "manual", "scope": "dnsbl"})
    assert start["status"] == 200, f"the held Update was not started: {start}"
    helpers.wait_until(lambda: helpers.hook_marker_exists(vm, entered), timeout=HELD_SALVAGE_S, interval=1.0)

    html = _save(
        webui,
        {
            "api_key": key,
            "captcha_provider": "turnstile",
            "captcha_site_key": "0x4AAAAAAAsmoke",
            "captcha_secret": secret,
        },
    )

    assert "An Update is already running" in html, "vacuity guard: the save did not redirect"
    assert helpers.config_get(vm, f"{SECTION}/api_key") == key, "vacuity guard: the key was stored"
    assert helpers.config_get(vm, f"{SECTION}/captcha_secret") == secret, "vacuity guard: the secret was stored"
    assert key not in html and secret not in html, "the page renders the key or the secret"
    assert "A key is stored" in html and "No key is stored" not in html, "the page says no key is stored"
    assert "A secret is stored" in html and "No secret is stored" not in html, "the page says no secret is stored"

    # #5868: Core starts the refused apply seconds after the held Update's end. Unwaited, it runs in the next test.
    vm.ssh("/usr/bin/touch", release)
    held = helpers.await_core_update_end(vm, before=before)["update"]
    assert held["trigger"] == "manual", f"vacuity guard: the held Update ended: {held}"
    applied = helpers.await_core_update_end(vm, before=held, watchdog=120.0)["update"]
    assert (applied["trigger"], applied["result"]) == ("apply", "success"), f"the refused apply is {applied}"


def test_a_read_only_users_save_is_refused_and_shows_the_stored_settings(
    webui: WebUI, crowdsec: helpers.SmokeVM, deployed_vm: helpers.SmokeVM, webgui_protocol: str
) -> None:
    """#4812: pfSense refuses the write of a user with "Deny Config Write": an error, the stored settings, no Update."""
    vm = crowdsec
    key = f"smoke4812-{uuid.uuid4().hex}"
    username, password = f"pfbro{uuid.uuid4().hex[:10]}", uuid.uuid4().hex
    original_nextuid = helpers.config_get(vm, "system/nextuid")
    created = False
    try:
        helpers.set_package_enabled(vm, True)  # so that a stored enable and key would start the bouncer
        helpers.config_set(vm, f"{SECTION}/rules_tag", "stored4812")
        await_core_up(vm)
        _create_scoped_user(vm, username, password)
        created = True
        _grant_readonly(vm, username)
        scoped = _operator_ui(deployed_vm, webgui_protocol, username, password)
        before, held = _write_state(vm), _held(vm)
        update = helpers.core_update_view(vm)

        response = scoped.post(
            PAGE,
            {"enable": "on", "lapi_url": LAPI, "api_key": key, "rules_tag": "posted4812"},
            allow_redirects=False,
            timeout=120.0,
        )

        assert response.status_code == 200, f"a refused save must render, not redirect: {response.status_code}"
        errors = input_errors_block(response.text)
        assert errors and "the configuration could not be written" in errors, f"the page shows {errors!r}"
        fields = scrape_form_fields(response.text)
        assert (fields["rules_tag"], fields["lapi_url"]) == ("stored4812", ""), "the form shows the stored settings"
        assert "No key is stored" in response.text and "A key is stored" not in response.text
        assert _write_state(vm) == before, "the refused save changed config.xml or a pending/apply marker"
        assert _held(vm) == held, "Core took settings that were never stored"
        assert helpers.core_update_view(vm) == update, "the refused save started an Update"
        assert not _running(vm), "the refused save started the bouncer"
    finally:
        if created:
            _delete_scoped_user(vm, username, original_nextuid)
