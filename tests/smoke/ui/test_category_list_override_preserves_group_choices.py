"""The DNSBL groups page shows each group's own **Block Response** and **Log blocks** (issues #3288, #6583).

The page is one form for all rows, so what a row shows as selected is what a save of the page stores for its group. With
Override, or with a ``default`` in the group, the global setting counts, but the row must still show the group's own
choice: else a save without any change would overwrite the choice of every group.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from urllib.parse import urlencode

import pytest

from .. import helpers
from .test_category import DNSBL_GROUPS, _ajax_post, _page_url, _restore_node, _snapshot_node
from .test_category_edit_new_group_logging_default import (
    _SETTINGS,
    GLOBAL_LOG_MODE_CFG,
    _legacy_no_override_system,
    block_fields,
    dnsbl_policy,
    stored_block,
)
from .test_dnsbl_blocking_modes import _option_values, _select_block, _selected_value
from .webui import looks_like_login_page, row_containing

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

DNSBL_CATEGORY_PAGE = _page_url("dnsbl")

AJAX_TIMEOUT = 120.0

# Row 0: an EXPLICIT concrete choice. Row 1: the new 'default' (live-inheritance)
# token. Together these are the two categories acceptance calls out: "retains
# explicit and inherited group choices".
_EXPLICIT_ROW = ("nxdomain", "on")
_DEFAULT_ROW = ("default", "default")


def _row_block(body: str, at: int) -> tuple[str | None, str | None]:
    """The answer and the logging that row ``at`` of the page shows as chosen."""
    row = row_containing(body, f"block_response-{at}")
    response, log = (_selected_value(_select_block(row, f"{field}-{at}")) for field in ("block_response", "block_log"))
    return response, log


def _save_as_shown(webui: WebUI, names: tuple[str, str], shown: list[tuple[str | None, str | None]]) -> None:
    """Save the page without a change: both rows in one form, with the values that they show."""
    posted: dict[str, str] = {}
    for at, (name, (response, log)) in enumerate(zip(names, shown, strict=True)):
        posted |= {f"aliasname-{at}": name, f"block_response-{at}": response or "", f"block_log-{at}": log or ""}
    _ajax_post(
        webui,
        {"act": "update", "type": "dnsbl", "rowid": "0", "postdata": urlencode(posted)},
        page=DNSBL_CATEGORY_PAGE,
    )


def _seed_two_dnsbl_rows(vm: helpers.SmokeVM) -> None:
    """Replace the DNSBL groups node with exactly TWO known rows at indices 0, 1."""
    rows = [
        {
            "aliasname": "pfb3288explicit",
            "action": "unbound",
            **block_fields(*_EXPLICIT_ROW),
            "description": "pfBlockerNG smoke #3288 explicit choice",
        },
        {
            "aliasname": "pfb3288default",
            "action": "unbound",
            **block_fields(*_DEFAULT_ROW),
            "description": "pfBlockerNG smoke #3288 default token",
        },
    ]
    entries = []
    for row in rows:
        entries.append(helpers._php_kv_array(row))
    snippet = (
        f"config_set_path({helpers._php_str(DNSBL_GROUPS)}, array(" + ", ".join(entries) + "));\n"
        "write_config('pfBlockerNG smoke: seed #3288 category list rows');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=AJAX_TIMEOUT)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_seed_two_dnsbl_rows failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


_LEGACY_ROW_ALIAS = "pfb3288legacybulk"
_EXPLICIT_ROW_ALIAS = "pfb3288explicitbulk"


def _seed_legacy_and_explicit_dnsbl_rows(vm: helpers.SmokeVM) -> None:
    """Replace the DNSBL groups node with TWO rows: index 0 a raw legacy
    VIP-equivalent (NO 'logging' key -- the absent-key spelling), index 1 an
    explicit choice in the former cell, which the conversion only splits."""
    legacy_row = {
        "aliasname": _LEGACY_ROW_ALIAS,
        "action": "unbound",
        "description": "pfBlockerNG smoke #3288 legacy bulk-save row",
    }
    explicit_row = {
        "aliasname": _EXPLICIT_ROW_ALIAS,
        "action": "unbound",
        "logging": "nxdomain_log",
        "description": "pfBlockerNG smoke #3288 explicit bulk-save row",
    }
    entries = []
    for row in (legacy_row, explicit_row):
        entries.append(helpers._php_kv_array(row))
    snippet = (
        f"config_set_path({helpers._php_str(DNSBL_GROUPS)}, array(" + ", ".join(entries) + "));\n"
        "write_config('pfBlockerNG smoke: seed #3288 legacy bulk-save rows');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=AJAX_TIMEOUT)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(
            f"_seed_legacy_and_explicit_dnsbl_rows failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}"
        )


def test_category_list_legacy_bulk_save_migrates_and_preserves_non_vip_choice(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """A save of the groups page on a box from before #3288 converts the settings and every group.

    The group without a choice shows ``default`` and keeps it. The other one shows its own choice and keeps that.
    """
    vm = smoke_vm
    dnsbl_snap = _snapshot_node(vm, DNSBL_GROUPS)
    with _legacy_no_override_system(vm):
        try:
            _seed_legacy_and_explicit_dnsbl_rows(vm)

            resp = webui.get(DNSBL_CATEGORY_PAGE)
            assert not looks_like_login_page(resp.text), "category GET returned the login form (session lost)"
            shown = [_row_block(resp.text, 0), _row_block(resp.text, 1)]
            assert shown == [_DEFAULT_ROW, _EXPLICIT_ROW]

            _save_as_shown(webui, (_LEGACY_ROW_ALIAS, _EXPLICIT_ROW_ALIAS), shown)

            assert helpers.config_get(vm, GLOBAL_LOG_MODE_CFG) == "default"
            assert stored_block(vm, _SETTINGS) == ("null", "on"), "the null address replaced the block page (#4053)"
            assert [stored_block(vm, f"{DNSBL_GROUPS}/{at}") for at in (0, 1)] == [_DEFAULT_ROW, _EXPLICIT_ROW]
            assert not helpers.config_get_state(vm, f"{DNSBL_GROUPS}/1/logging")[0], "the former cell must go"
        finally:
            _restore_node(vm, DNSBL_GROUPS, dnsbl_snap)


@pytest.mark.parametrize("mode", ["override", "default"])
def test_category_list_shows_and_keeps_each_groups_own_choice(
    webui: WebUI, smoke_vm: helpers.SmokeVM, mode: str
) -> None:
    """In both modes a row shows its group's own choice, and a save without a change keeps it.

    The global setting differs from both rows, so one that leaks into a row is seen.
    """
    vm = smoke_vm
    dnsbl_snap = _snapshot_node(vm, DNSBL_GROUPS)
    try:
        with dnsbl_policy(vm, mode=mode, block=("nodata", "off")):
            _seed_two_dnsbl_rows(vm)
            resp = webui.get(DNSBL_CATEGORY_PAGE)
            assert not looks_like_login_page(resp.text), "category GET returned the login form (session lost)"
            shown = [_row_block(resp.text, 0), _row_block(resp.text, 1)]
            assert shown == [_EXPLICIT_ROW, _DEFAULT_ROW]
            for field in ("block_response", "block_log"):
                first, second = (_option_values(_select_block(resp.text, f"{field}-{at}")) for at in (0, 1))
                assert first == second, f"both rows must offer the same choices of {field}"

            _save_as_shown(webui, ("pfb3288explicit", "pfb3288default"), shown)
            assert [stored_block(vm, f"{DNSBL_GROUPS}/{at}") for at in (0, 1)] == [_EXPLICIT_ROW, _DEFAULT_ROW]
    finally:
        _restore_node(vm, DNSBL_GROUPS, dnsbl_snap)
