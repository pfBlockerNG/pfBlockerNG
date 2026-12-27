"""Tier B: real pfSense read-only users cannot save a settings page, a DNSBL group or the widget, and are told so.

Reuse the scoped-operator account lifecycle: real auth.inc password/OS provisioning,
real CSRF login, and user-config-readonly enforced by config.lib.inc::write_config().
"""

from __future__ import annotations

import json
import uuid
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render, input_errors_block
from .test_category_edit import (
    CFG_DNSBL,
    _del_rowid,
    _dnsbl_payload,
    _drop_feeds,
    _free_rowid,
    _post_form,
    _stored,
    new_source,
)
from .test_dnsbl_follows_pfb_dns import _plain_text
from .test_general_scoped_operator import _create_scoped_user, _delete_scoped_user
from .webui import WebUI, looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from ..conftest import SmokeVM

pytestmark = pytest.mark.ui_e2e

_REPLY = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_py_reply"
_CACHE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_py_cache_max"
_PFB_INC_PATH = "/usr/local/pkg/pfblockerng/pfblockerng.inc"


def _dnsbl_folder(vm: SmokeVM) -> str:
    """The DNSBL feed folder (``$pfb['dnsdir']``) the box resolves at runtime.

    Mirrors ``pfb_determine_list_detail('unbound', ...)``'s folder mapping
    (pfblockerng.inc ~5257) -- read live rather than hardcoded so this test
    stays correct across ``$g['vardb_path']`` layouts.
    """
    pre = f"require_once({helpers._php_str(_PFB_INC_PATH)});\nglobal $pfb; pfb_global();\n$e = $pfb['dnsdir'];"
    return helpers._php_read_scalar(vm, pre, "$e", timeout=120.0)


def _marker_absent(vm: SmokeVM, path: str) -> bool:
    """True iff ``path`` is absent on the guest; an SSH failure fails the test instead of reading as absent."""
    rc = vm.ssh("test", "-e", path, timeout=30.0).returncode
    assert rc in (0, 1), f"marker probe for {path} failed (rc={rc})"
    return rc == 1


def _write_state(vm: SmokeVM) -> dict[str, str | None]:
    """Disk config and pending/apply marker bytes: no save may change any of them."""
    result = helpers.php_eval(
        vm,
        "$state = ['config' => hash_file('sha256', '/conf/config.xml')];\n"
        "foreach (['/usr/local/etc/pfb_pending_changes', '/usr/local/etc/pfb_pending_changes.applied'] as $path) {\n"
        "    $state[$path] = is_file($path) ? base64_encode(file_get_contents($path)) : NULL;\n"
        "}\n"
        "echo 'PFB_READONLY_STATE:' . json_encode($state);",
    )
    for line in result.stdout.splitlines():
        if line.startswith("PFB_READONLY_STATE:"):
            return json.loads(line.split(":", 1)[1])
    raise AssertionError(f"state probe did not finish: {result.stdout!r} {result.stderr!r}")


def _grant_readonly(vm: SmokeVM, username: str) -> None:
    """Give the scoped operator ``user-config-readonly``: pfSense's write_config() then refuses every save it makes."""
    result = helpers.php_eval(
        vm,
        "require_once('auth.inc');\n"
        "$found = FALSE;\n"
        "foreach (config_get_path('system/user', []) as $i => $user) {\n"
        f"    if ($user['name'] === {helpers._php_str(username)}) {{\n"
        "        $user['priv'][] = 'user-config-readonly';\n"
        "        config_set_path('system/user/' . $i, $user);\n"
        "        local_user_set($user);\n"
        "        $found = TRUE;\n"
        "        break;\n"
        "    }\n"
        "}\n"
        "if (!$found) { throw new RuntimeException('read-only user not found'); }\n"
        "write_config('pfBlockerNG smoke: read-only DNS operator');\n"
        "echo 'PFB_READONLY_USER:OK';",
    )
    assert "PFB_READONLY_USER:OK" in result.stdout, f"read-only privilege setup failed: {result.stdout!r}"


def _operator_ui(deployed_vm: SmokeVM, webgui_protocol: str, username: str, password: str) -> WebUI:
    """The operator's own logged-in webConfigurator session."""
    scoped = WebUI(
        host=deployed_vm.host,
        port=deployed_vm.web_port,
        username=username,
        password=password,
        scheme=webgui_protocol,
        verify=webgui_protocol != "https",
    )
    scoped.login()
    return scoped


def test_readonly_dns_forms_refuse_save_and_redisplay_submitted_values(
    smoke_vm: SmokeVM, deployed_vm: SmokeVM, webgui_protocol: str, webui: WebUI
) -> None:
    """All POSTs reach write_config's refusal, retain submitted fields, and change no disk/marker bytes."""
    vm = smoke_vm
    username = f"pfbro{uuid.uuid4().hex[:10]}"
    password = uuid.uuid4().hex
    seeded = {
        _REPLY: "on",
        _CACHE: "10000",
        **{
            "installedpackages/pfblockerng/config/0/" + key: value
            for key, value in {
                "pfb_dns_listen_vip": "",
                "pfb_dns_listen_vip_only": "",
                "pfb_dns_listen_vip4": "",
                "pfb_dns_listen_vip6": "",
                "pfb_dns_listen_interface": "lo0",
            }.items()
        },
        **{
            helpers.dns_config_path(key): value
            for key, value in {
                "pfb_dns": "on",
                "pfb_dns_name": "",
                "pfb_dns_dot": "",
                "pfb_dns_doh": "",
                "pfb_dns_doq": "",
                "pfb_dns_ddr": "",
                "pfb_dns_sslcertref": "",
                "pfb_dns_doh_trusted": "",
                "pfb_dns_ddr_doh_443_interfaces": "",
                "pfb_dns_interface": "lo0",
                "pfb_dns_dot_interface": "lo0",
                "pfb_dns_doh_interface": "lo0",
                "pfb_dns_doq_interface": "lo0",
                "pfb_dns_dot_port": "853",
                "pfb_dns_doh_port": "443",
                "pfb_dns_doq_port": "853",
                "pfb_dns_dot_port6": "",
                "pfb_dns_doh_port6": "",
                "pfb_dns_doq_port6": "",
            }.items()
        },
    }
    originals = {path: helpers.config_get_state(vm, path) for path in seeded}
    original_nextuid = helpers.config_get(vm, "system/nextuid")
    created = False
    try:
        _create_scoped_user(vm, username, password)
        created = True
        _grant_readonly(vm, username)
        for path, value in seeded.items():
            helpers.config_set(vm, path, value)
        assert {path: helpers.config_get(vm, path) for path in seeded} == seeded, (
            "read-only fixture must start with valid DNS General and transport siblings"
        )
        scoped = _operator_ui(deployed_vm, webgui_protocol, username, password)
        guard = PhpErrorLogGuard(vm)
        guard.snapshot()
        general = "/pfblockerng/pfblockerng_dns_general.php"
        for page, markers, field, original, submitted, submit in (
            (general, ("DNS Reply Logging",), "pfb_py_reply", "on", "", ("save", "save")),
            (general, ("pfB-DNS Settings",), "pfb_dns", "on", "", ("save", "save")),
            (
                "/pfblockerng/pfblockerng_dnsbl.php",
                ("Clients That Bypass DNSBL",),
                "pfb_py_cache_max",
                "10000",
                "2000",
                ("save", "save"),
            ),
        ):
            where = f"{page} [{field}]"
            before_page = scoped.get(page)
            rendered = evaluate_render(page, before_page.status_code, before_page.text, markers)
            assert rendered.ok, f"read-only GET {where}: {rendered.detail}"
            assert scrape_form_fields(before_page.text).get(field, "") == original, (
                f"before {where}: {field} must render stored {original!r}"
            )
            before = _write_state(vm)
            response = scoped.post(page, {field: submitted}, submit=submit, allow_redirects=False, timeout=300.0)
            assert response.status_code == 200, (
                f"{where} refused POST must render, not redirect: {response.status_code}"
            )
            assert not looks_like_login_page(response.text), f"{where}: operator session lost"
            errors = input_errors_block(response.text)
            assert errors and "the configuration could not be written" in errors, (
                f"{where}: POST must reach the real write_config refusal, not an unrelated validation error: "
                f"{response.text[-8000:]}"
            )
            assert scrape_form_fields(response.text).get(field, "") == submitted, (
                f"{where}: form must re-display submitted {field}={submitted!r}, not stored {original!r}"
            )
            assert _write_state(vm) == before, f"{where}: refused save changed config.xml or a pending/apply marker"
        guard.assert_no_growth()
    finally:
        for path, state in originals.items():
            helpers.config_restore_state(vm, path, state)
        if created:
            _delete_scoped_user(vm, username, original_nextuid)


def test_readonly_group_save_of_a_custom_source_writes_no_marker(
    smoke_vm: SmokeVM, deployed_vm: SmokeVM, webgui_protocol: str, webui: WebUI
) -> None:
    """Issue #3999: a refused save stores nothing. Issue #4450: no save writes a rebuild marker in Core's list folder.

    Given: a stored DNSBL group without a source, and an operator whose saves pfSense's write_config() refuses
    When:  the operator saves the group with a new Custom Source, then an administrator saves the same
    Then:  the refused save stores nothing; the written save stores the source; neither leaves a rebuild marker
           (Core rebuilds the source from the settings on the next Update)
    """
    vm = smoke_vm
    username = f"pfbro{uuid.uuid4().hex[:10]}"
    password = uuid.uuid4().hex
    name = f"ro{uuid.uuid4().hex[:8]}"
    marker = f"{_dnsbl_folder(vm)}/{name}_custom.update"
    source = new_source("example.com", f"{name}_custom")
    rowid = _free_rowid(vm, CFG_DNSBL)
    original_nextuid = helpers.config_get(vm, "system/nextuid")
    created = False
    try:
        _post_form(webui, _dnsbl_payload(rowid, name))
        assert helpers.config_get(vm, f"{CFG_DNSBL}/{rowid}/aliasname") == name, "before-state: the group is stored"
        assert _marker_absent(vm, marker), "before-state: no rebuild is requested"
        _create_scoped_user(vm, username, password)
        created = True
        _grant_readonly(vm, username)
        scoped = _operator_ui(deployed_vm, webgui_protocol, username, password)

        _post_form(
            scoped,
            _dnsbl_payload(rowid, name) | source,
            expect_rejection="The configuration could not be written, so nothing was saved.",
        )
        assert not _stored(vm, f"{CFG_DNSBL}/{rowid}/item"), "the refused save stores no Custom Source"
        assert _marker_absent(vm, marker), "a source that was never stored must not be rebuilt"

        _post_form(webui, _dnsbl_payload(rowid, name) | source)
        assert helpers.stored_feed(vm, "dnsbl", f"{name}_custom")["text"], "the administrator's save stores the source"
        assert _marker_absent(vm, marker), "and writes no marker in Core's list folder"
    finally:
        vm.ssh("/bin/rm", "-f", marker)
        _del_rowid(vm, CFG_DNSBL, rowid)
        _drop_feeds(vm, "dnsbl", f"{name}_custom")
        if created:
            _delete_scoped_user(vm, username, original_nextuid)


def test_readonly_settings_pages_and_widget_say_the_save_was_refused(
    smoke_vm: SmokeVM, deployed_vm: SmokeVM, webgui_protocol: str, webui: WebUI
) -> None:
    """Issue #5294: five settings pages and the widget no longer pass a refused save off as a good one.

    Given: an operator whose saves pfSense's write_config() refuses
    When:  the operator changes one field on each page and saves, then saves the dashboard widget
    Then:  each page comes back with the error and the submitted value, never the last save's message; the widget goes
           back to the dashboard, which shows the error; no byte of config.xml or a pending/apply marker changes
    """
    vm = smoke_vm
    username = f"pfbro{uuid.uuid4().hex[:10]}"
    password = uuid.uuid4().hex
    script = f"hook_post_ro{uuid.uuid4().hex[:8]}.sh"
    refused = "the configuration could not be written"
    widget = "/widgets/widgets/pfblockerng.widget.php"
    original_nextuid = helpers.config_get(vm, "system/nextuid")
    created = False
    try:
        helpers.install_hook_script(vm, script, "#!/bin/sh\nexit 0\n")
        created = True  # the box may hold the user even when the call below fails
        _create_scoped_user(vm, username, password, privs=("page-firewall-pfblockerng", "page-system-login-logout"))
        _grant_readonly(vm, username)
        scoped = _operator_ui(deployed_vm, webgui_protocol, username, password)
        guard = PhpErrorLogGuard(vm)
        guard.snapshot()
        before = _write_state(vm)
        dashboard = scoped.get("/index.php").text
        assert 'id="pfBNG-table"' in dashboard, "before-state: the operator's dashboard shows the pfBlockerNG widget"
        assert refused not in dashboard
        hook = {"hook_when-0": "post", "hook_script-0": script, "hook_description-0": "refused"}
        for page, field, overrides in (
            ("safesearch.php?savemsg=LastSaveMessage", "safesearch_youtube", {"safesearch_youtube": "Strict"}),
            ("ip.php", "pass_order", {"pass_order": "order_3"}),
            ("Africa.php", "aliaslog", {"action": "Disabled", "aliaslog": "disabled"}),
            ("reputation.php", "et_header", {"et_header": "refused"}),
            ("hooks.php", "hook_description-0", hook),
        ):
            path = f"/pfblockerng/pfblockerng_{page}"
            loaded = scoped.get(path).text
            stored = scrape_form_fields(loaded).get(field, "")
            # The text alone: pfSense repeats the request address in the breadcrumb link.
            assert ("LastSaveMessage" in _plain_text(loaded)) == ("savemsg" in page), f"before-state: {page}"
            assert stored != overrides[field], f"before-state: {page} already holds the {field} this test submits"
            response = scoped.post(path, overrides, allow_redirects=False, timeout=300.0)
            assert response.status_code == 200, f"{page}: a refused save must render, not redirect"
            errors = input_errors_block(response.text)
            assert errors and refused in errors, f"{page}: no refusal shown: {response.text[-8000:]}"
            shown = _plain_text(response.text)
            assert "LastSaveMessage" not in shown, f"{page}: the last save's message is shown beside the error"
            assert scrape_form_fields(response.text).get(field, "") == overrides[field], f"{page}: {field} was lost"
            assert _write_state(vm) == before, f"{page}: the refused save changed config.xml or a pending/apply marker"

        response = scoped.session.post(
            scoped.url(widget),
            data={"pfb_submit": "save", "pfb_maxfails": "7"},
            headers={"Sec-Fetch-Site": "same-origin"},
            allow_redirects=False,
            timeout=60.0,
            verify=webgui_protocol != "https",
        )
        location = response.headers.get("Location")
        assert location == "/index.php?pfb_widget_not_saved=1", "the widget must report its refused save"
        assert _write_state(vm) == before, "the refused widget save changed config.xml or a pending/apply marker"
        assert refused in scoped.get(location).text, "the operator's own dashboard must say so"
        guard.assert_no_growth()
    finally:
        try:
            if created:
                _delete_scoped_user(vm, username, original_nextuid)
        finally:
            removed = vm.ssh("/bin/rm", "-f", f"{helpers.HOOK_SCRIPT_DIR}/{script}")
            assert removed.returncode == 0, f"the hook script {script} is still on the box: {removed.stderr!r}"
