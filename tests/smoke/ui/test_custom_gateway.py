"""Live proof that the Custom Gateway pickers select only the stored gateway, also when it is gone (#5908, #5939).

The last two tests prove that a save with a gone alias is refused, and that a gone cURL Interface is kept (#5979).

Markers ``ui_render`` and ``ui_e2e``: the tests store settings, read the pages, and save them after the gateways are
deleted. The pages use pfSense's own form classes. pfSense's ``Form_Select`` takes the names ``1e1`` and ``10e0`` as one
value, and a browser submits the last selected option.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import input_errors_block
from .test_category_edit import CATEGORY_PAGE, CFG_FEEDS, CFG_IPV4, FEED_PAGE, _drop_feeds, _free_rowid, _save_feed
from .webui import scrape_form_fields, selected_options

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = [pytest.mark.ui_render, pytest.mark.ui_e2e]

GATEWAY_GROUPS = "gateways/gateway_group"
DNSBL = "installedpackages/pfblockerngdnsblsettings/config/0"
AFRICA = "installedpackages/pfblockerngafrica"


def _php(vm: helpers.SmokeVM, code: str) -> None:
    write = "$ok = write_config('pfBlockerNG smoke: issue 5908');"
    result = helpers.php_eval(vm, f"{code}\n{write}\necho $ok === FALSE || $ok === -1 ? 'REFUSED' : 'DONE';")
    assert result.returncode == 0 and "DONE" in result.stdout, f"{result.stdout}\n{result.stderr}"


@pytest.fixture
def pages(smoke_vm: helpers.SmokeVM) -> Iterator[dict[str, str]]:
    """The three pages and their settings, which store the gateway groups ``1e1`` (inbound) and ``10e0`` (outbound)."""
    rowid = _free_rowid(smoke_vm, CFG_IPV4)
    group = f"{CFG_IPV4}/{rowid}"
    paths = (GATEWAY_GROUPS, DNSBL, AFRICA, group)
    pages = {
        f"{CATEGORY_PAGE}?type=ipv4&rowid={rowid}": group,
        "/pfblockerng/pfblockerng_dnsbl.php": DNSBL,
        "/pfblockerng/pfblockerng_Africa.php": f"{AFRICA}/config/0",
    }
    before = {
        path: helpers._php_read_scalar(
            smoke_vm, "", f"base64_encode(json_encode(config_get_path({helpers._php_str(path)}), JSON_THROW_ON_ERROR))"
        )
        for path in paths
    }
    stored = "".join(
        f"config_set_path('{path}/agateway_in', '1e1');\nconfig_set_path('{path}/agateway_out', '10e0');\n"
        for path in pages.values()
    )
    try:
        _php(
            smoke_vm,
            f"config_set_path('{GATEWAY_GROUPS}', "
            "[['name' => '1e1', 'item' => []], ['name' => '10e0', 'item' => []]]);\n"
            f"config_set_path('{group}', ['aliasname' => 'smoke5908', 'action' => 'Disabled']);\n{stored}",
        )
        yield pages
    finally:
        _php(
            smoke_vm,
            "".join(
                f"$was = json_decode(base64_decode('{value}'), TRUE);\n"
                f"$was === NULL ? config_del_path('{path}') : config_set_path('{path}', $was);\n"
                for path, value in before.items()
            ),
        )


def test_the_custom_gateway_pickers_select_the_stored_gateway_alone(webui: WebUI, pages: dict[str, str]) -> None:
    selected = {
        page: [selected_options(html, field) for field in ("agateway_in", "agateway_out")]
        for page in pages
        for html in [webui.get(page).text]
    }
    assert selected == {page: [["1e1"], ["10e0"]] for page in pages}


def test_a_save_keeps_a_custom_gateway_that_is_gone(
    webui: WebUI, smoke_vm: helpers.SmokeVM, pages: dict[str, str]
) -> None:
    _php(smoke_vm, f"config_del_path('{GATEWAY_GROUPS}');")
    for page, path in pages.items():
        html = webui.get(page).text
        assert [selected_options(html, field) for field in ("agateway_in", "agateway_out")] == [["1e1"], ["10e0"]], page
        assert "1e1 (not configured)" in html, page
        response = webui.post(page, {"aliaslog": "disabled"}, timeout=120.0)
        assert input_errors_block(response.text) is None, page
        stored = [helpers.config_get(smoke_vm, f"{path}/{key}") for key in ("aliaslog", "agateway_in", "agateway_out")]
        assert stored == ["disabled", "1e1", "10e0"], page


def test_a_save_with_an_alias_that_is_gone_is_refused(
    webui: WebUI, smoke_vm: helpers.SmokeVM, pages: dict[str, str]
) -> None:
    stored = {"autoports_in": "on", "aliasports_in": "smoke_gone", "autoproto_in": "tcp", "aliaslog": "enabled"}
    _php(
        smoke_vm,
        "".join(
            f"config_set_path('{path}/{key}', '{value}');\n" for path in pages.values() for key, value in stored.items()
        ),
    )
    for page, path in pages.items():
        response = webui.post(page, {"aliaslog": "disabled", "action": "Deny_Both"}, timeout=120.0)
        errors = input_errors_block(response.text) or ""
        assert "Advanced Inbound Firewall Rule Settings, Custom Port: pfSense has no alias with this name." in errors, (
            page
        )
        assert scrape_form_fields(response.text)["aliasports_in"] == "smoke_gone", page
        assert {key: helpers.config_get(smoke_vm, f"{path}/{key}") for key in stored} == stored, page
    # With List Action 'Disabled' the DNSBL page hides these fields: it saves, and keeps the alias.
    response = webui.post(
        "/pfblockerng/pfblockerng_dnsbl.php", {"aliaslog": "disabled", "action": "Disabled"}, timeout=120.0
    )
    assert input_errors_block(response.text) is None
    assert [helpers.config_get(smoke_vm, f"{DNSBL}/{key}") for key in ("aliaslog", "aliasports_in")] == [
        "disabled",
        "smoke_gone",
    ]


def test_a_save_keeps_a_curl_interface_that_is_gone(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The interface is the feed's: its editor shows the one that is gone, and a save of another change keeps it."""
    vm = smoke_vm
    try:
        _save_feed(webui, "ipv4", name="smoke5979", url="https://192.0.2.1/list.txt")
        feed = helpers.stored_feed(vm, "v4", "smoke5979")["id"]
        path = helpers._php_str(CFG_FEEDS["ipv4"])
        _php(
            vm,
            f"config_set_path({path}, array_map(fn($f) => ($f['id'] ?? '') === '{feed}' ? ['srcint' => 'smoke9'] + $f "
            f": $f, config_get_path({path})));",
        )
        html = webui.get(FEED_PAGE, params={"type": "ipv4", "id": feed}).text
        assert selected_options(html, "srcint") == ["smoke9"]
        assert "smoke9 (not available)" in html
        _save_feed(webui, "ipv4", feed, cron="Weekly")
        stored = helpers.stored_feed(vm, "v4", "smoke5979")
        assert (stored["cron"], stored["srcint"]) == ("Weekly", "smoke9")
    finally:
        _drop_feeds(vm, "ipv4", "smoke5979")
