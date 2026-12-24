"""Tier B: a save that config.xml does not take says so on the page and changes nothing else.

config.xml is made immutable for the length of one POST, so pfSense's own write_config() fails.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, input_errors_block
from .webui import extract_csrf_token, scrape_form_fields

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

_NOT_SAVED = "the configuration could not be written, so these settings were not saved"
_WIDGET = "/widgets/widgets/pfblockerng.widget.php"
_STATE_PHP = """
$state = [];
$pending = '/usr/local/etc/pfb_pending_changes';
foreach (['/conf/config.xml', $pending, '/var/db/pfblockerng/pfb_sync_receive.json'] as $path) {
    $state[$path] = is_file($path) ? hash_file('sha256', $path) : NULL;
}
$cron = (string) @file_get_contents('/etc/crontab');
foreach (glob('/etc/cron.d/*') ?: [] as $file) { $cron .= (string) file_get_contents($file); }
$state['cron'] = array_values(preg_grep('/pfblockerng[.]php/', explode("\\n", $cron)));
echo 'PFB_NOT_WRITTEN:' . json_encode($state);
"""


def _state(vm: helpers.SmokeVM) -> dict[str, Any]:
    """config.xml, the pending marker and the Sync receive state by hash, and pfBlockerNG's cron jobs."""
    result = helpers.php_eval(vm, _STATE_PHP)
    for line in result.stdout.splitlines():
        if "PFB_NOT_WRITTEN:" in line:
            state: dict[str, Any] = json.loads(line.split("PFB_NOT_WRITTEN:", 1)[1])
            return state
    raise AssertionError(f"state probe did not finish: {result.stdout!r} {result.stderr!r}")


@contextmanager
def _config_not_writable(vm: helpers.SmokeVM) -> Iterator[None]:
    try:
        locked = vm.ssh("/bin/chflags schg /cf/conf/config.xml /cf/conf")
        assert locked.returncode == 0, f"could not make config.xml immutable: {locked.stderr!r}"
        yield
    finally:
        unlocked = vm.ssh("/bin/chflags noschg /cf/conf /cf/conf/config.xml")
        assert unlocked.returncode == 0, f"config.xml is still immutable: {unlocked.stderr!r}"


_PAGES = [
    ("ip", "IP", {"suppression_cidr": "12"}),
    ("safesearch", "SafeSearch", {"safesearch_youtube": "Strict"}),
    (
        "sync",
        "Sync",
        {
            "varsynctimeout": "222",
            "varsyncprotocol-0": "https",
            "varsyncipaddress-0": "192.0.2.50",
            "varsyncport-0": "443",
            "varsyncusername-0": "admin",
            "varsyncpassword-0": "smoke",
        },
    ),
]


@pytest.mark.parametrize(("page", "name", "change"), _PAGES, ids=[page for page, _name, _change in _PAGES])
def test_a_page_save_that_is_not_written_says_so_and_changes_nothing(
    webui: WebUI, smoke_vm: helpers.SmokeVM, page: str, name: str, change: dict[str, str]
) -> None:
    """The form comes back with the message and what was typed; config, pending marker, sync state and cron stay."""
    vm = smoke_vm
    path = f"/pfblockerng/pfblockerng_{page}.php"
    field, typed = next(iter(change.items()))
    stored = scrape_form_fields(webui.get(path).text)[field]
    assert stored != typed, f"before: {field} already holds {typed!r}"
    seeded = helpers.php_eval(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); pfb_global();\n"
        "@unlink('/usr/local/etc/pfb_pending_changes');\n"
        "pfb_sync_receive_state_update('/var/db/pfblockerng', static function (array $state): array {\n"
        "    $state['accepted_digest'] = 'smoke'; return $state; });\n"
        "echo 'PFB_SEEDED';",
    )
    assert "PFB_SEEDED" in seeded.stdout, f"seed failed: {seeded.stdout!r} {seeded.stderr!r}"
    try:
        guard = PhpErrorLogGuard(vm)
        guard.snapshot()
        before = _state(vm)
        with _config_not_writable(vm):
            response = webui.post(path, change, timeout=300.0)
        assert response.status_code == 200, f"{path}: HTTP {response.status_code}"
        errors = input_errors_block(response.text) or ""
        assert f"{name}: {_NOT_SAVED}" in errors, f"{path} did not say that nothing was saved: {errors!r}"
        shown = scrape_form_fields(response.text).get(field)
        assert shown == typed, f"{path}: {field} shows {shown!r}, not the typed {typed!r}"
        after = _state(vm)
        assert after == before, f"{path}: a save that was not written changed {before!r} to {after!r}"
        assert scrape_form_fields(webui.get(path).text)[field] == stored, f"{path}: the stored value changed"
        guard.assert_no_growth()
    finally:
        helpers.php_eval(vm, "@unlink('/var/db/pfblockerng/pfb_sync_receive.json'); echo 'OK';")


def test_a_widget_save_that_is_not_written_leaves_the_cron_jobs(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The widget's clear-counter jobs follow the stored settings, and the widget says that nothing was saved."""
    vm = smoke_vm
    before = _state(vm)
    assert not [job for job in before["cron"] if "clearip" in job], f"before: the job is already there: {before!r}"
    with _config_not_writable(vm):
        response = webui.session.post(
            webui.url(_WIDGET),
            data={"pfb_submit": "save", "pfb_clearip": "daily", "pfb_cleardnsbl": "weekly"},
            headers={"Sec-Fetch-Site": "same-origin"},
            verify=webui._verify,
            timeout=120.0,
            allow_redirects=False,
        )
    try:
        after = _state(vm)
        assert after == before, f"a widget save that was not written changed {before!r} to {after!r}"
        assert response.headers.get("Location") == "/?pfb_widget_save=failed", f"redirected to {response.headers!r}"
        shown = webui.get(f"{_WIDGET}?pfb_widget_save=failed").text
        assert f"Widget settings: {_NOT_SAVED}" in shown, "the widget does not say that nothing was saved"
        assert _NOT_SAVED not in webui.get(_WIDGET).text, "the message shows without a failed save"
    finally:
        # The next cron change writes the table from the stored configuration again.
        helpers.php_eval(vm, "require_once('services.inc'); configure_cron(); echo 'OK';")


def _save(webui: WebUI, path: str, change: dict[str, str]) -> str:
    """POST the page's own form with ``change`` while config.xml cannot be written; returns the page that answers."""
    response = webui.post(path, change, timeout=300.0)
    assert response.status_code == 200, f"{path}: HTTP {response.status_code}"
    return response.text


def _clear_pending(vm: helpers.SmokeVM) -> None:
    result = helpers.php_eval(vm, "@unlink('/usr/local/etc/pfb_pending_changes'); echo 'PFB_CLEARED';")
    assert "PFB_CLEARED" in result.stdout, f"could not clear the pending marker: {result.stdout!r}"


_MORE_PAGES = [
    ("general.php", "General", {"skipfeed": "4"}),
    ("blacklist.php", "DNSBL Category", {"blacklist_lang": "DE"}),
    ("feeds.php?type=ipv4", "Feeds", {"feed_pri1": "smoketyped"}),
    (
        "hooks.php",
        "Hooks",
        {"hook_description-0": "smoketyped", "hook_when-0": "pre", "hook_script-0": "hook_pre_smoke.sh"},
    ),
]


@pytest.mark.parametrize(("page", "name", "change"), _MORE_PAGES, ids=["general", "dnsbl-category", "feeds", "hooks"])
def test_another_page_save_that_is_not_written_says_so(
    webui: WebUI, smoke_vm: helpers.SmokeVM, page: str, name: str, change: dict[str, str]
) -> None:
    """The form comes back with the message and what was typed; config.xml and the pending marker stay."""
    vm = smoke_vm
    path = f"/pfblockerng/pfblockerng_{page}"
    field, typed = next(iter(change.items()))
    script = "/usr/local/pkg/pfblockerng/hooks/hook_pre_smoke.sh"
    vm.ssh(f"/bin/mkdir -p /usr/local/pkg/pfblockerng/hooks; echo '#!/bin/sh' > {script}; /bin/chmod 755 {script}")
    try:
        _clear_pending(vm)
        stored = scrape_form_fields(webui.get(path).text).get(field)
        assert stored != typed, f"before: {field} already holds {typed!r}"
        before = _state(vm)
        with _config_not_writable(vm):
            html = _save(webui, path, change)
        errors = input_errors_block(html) or ""
        assert f"{name}: {_NOT_SAVED}" in errors, f"{path} did not say that nothing was saved: {errors!r}"
        shown = scrape_form_fields(html).get(field)
        assert shown == typed, f"{path}: {field} shows {shown!r}, not the typed {typed!r}"
        after = _state(vm)
        assert after == before, f"{path}: a save that was not written changed {before!r} to {after!r}"
    finally:
        vm.ssh(f"/bin/rm -f {script}")


_GROUPS = "installedpackages/pfblockerngdnsbl/config"
_GROUP_NAME = "smokenotsaved"
_ADD_GROUP_PHP = f"""
$rows = config_get_path('{_GROUPS}', []);
$rows[] = ['aliasname' => '{_GROUP_NAME}', 'description' => 'stored', 'action' => 'unbound',
    'cron' => 'Never', 'sort' => 'sort', 'logging' => 'default', 'order' => 'default', 'custom' => '',
    'row' => [['format' => 'auto', 'state' => 'Disabled', 'url' => 'http://192.0.2.1/feed',
        'header' => 'smokenotsaved_feed']]];
config_set_path('{_GROUPS}', $rows);
write_config('pfBlockerNG smoke: add a group');
echo 'PFB_GROUP:' . array_key_last($rows) . ':';
"""
_FLAGS_PHP = "echo 'PFB_FLAGS:' . json_encode(glob('/var/db/pfblockerng/*/*_custom.update') ?: []) . ':';"


def _echoed(vm: helpers.SmokeVM, php: str, marker: str) -> str:
    result = helpers.php_eval(vm, php)
    assert marker in result.stdout, f"{marker} not printed: {result.stdout!r} {result.stderr!r}"
    return result.stdout.split(marker, 1)[1].split(":", 1)[0]


def test_a_group_save_or_delete_that_is_not_written_says_so(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The group editor keeps what was typed and leaves no update flag; the group list says the group is not deleted."""
    vm = smoke_vm
    rowid = _echoed(vm, _ADD_GROUP_PHP, "PFB_GROUP:")
    editor = f"/pfblockerng/pfblockerng_category_edit.php?type=dnsbl&rowid={rowid}"
    listing = "/pfblockerng/pfblockerng_category.php?type=dnsbl"
    try:
        _clear_pending(vm)
        before, flags = _state(vm), _echoed(vm, _FLAGS_PHP, "PFB_FLAGS:")
        typed = {"type": "dnsbl", "rowid": rowid, "description": "smoketyped", "custom": "typed.example.com"}
        with _config_not_writable(vm):
            html = _save(webui, editor, typed)
            errors = input_errors_block(html) or ""
            assert f"Group: {_NOT_SAVED}" in errors, f"the group editor did not say that nothing was saved: {errors!r}"
            shown = scrape_form_fields(html)
            assert shown.get("description") == "smoketyped", f"the typed description is gone: {shown!r}"
            assert "typed.example.com" in shown.get("custom", ""), f"the typed Custom List is gone: {shown!r}"
            token = extract_csrf_token(webui.get(listing).text)
            deleted = webui.session.post(
                webui.url(listing),
                data={"act": "del", "type": "dnsbl", "rowid": rowid, "__csrf_magic": token},
                verify=webui._verify,
                timeout=120.0,
            )
            settings = webui.session.post(
                webui.url(listing),
                data={"act": "update", "type": "dnsbl", "postdata": f"cron-{rowid}=Weekly", "__csrf_magic": token},
                verify=webui._verify,
                timeout=120.0,
            )
        assert f"Group list: {_NOT_SAVED}" in settings.text, (
            f"the group list settings save answered {settings.text[:300]!r}"
        )
        assert "the configuration could not be written, so nothing was changed" in deleted.text, (
            "the group list said nothing"
        )
        assert "Removed [" not in deleted.text, "the group list says that the group was removed"
        assert _GROUP_NAME in webui.get(listing).text, "the group is not listed any more"
        after = _state(vm)
        assert after == before, f"group saves that were not written changed {before!r} to {after!r}"
        assert _echoed(vm, _FLAGS_PHP, "PFB_FLAGS:") == flags, (
            "an update flag was left for a Custom List that was not saved"
        )
    finally:
        _echoed(
            vm,
            f"config_del_path('{_GROUPS}/{rowid}');\n"
            "write_config('pfBlockerNG smoke: drop the group'); echo 'PFB_GONE:';",
            "PFB_GONE:",
        )
