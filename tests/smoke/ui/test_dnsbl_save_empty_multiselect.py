"""Issues #3916, #3936 and #3947: DNSBL saves of an empty or crafted multi-select log no PHP diagnostic.

A browser sends nothing for a ``multiple`` select with no selection, so ``safesearch_doh_list`` is absent from
the POST. PHP 8.5 deprecates the null key its validator then passed to ``array_key_exists()`` (#3916), and
reading the absent key logged ``Undefined array key`` (#3936), a class ``PhpErrorLogGuard`` reports but
does not gate, so it is counted here. A crafted POST nesting an array in it threw ``TypeError`` (#3947).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PHP_ERROR_LOG_CANDIDATES, PhpErrorLogGuard, input_errors_block
from .webui import scrape_form_fields

if TYPE_CHECKING:
    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

DNSBL_PAGE = "/pfblockerng/pfblockerng_dnsbl.php"
_DOH_LIST = helpers.CFG_SAFESEARCH_DOH_LIST


def _doh_list_undefined_key_count(vm: SmokeVM) -> int:
    """``Undefined array key "safesearch_doh_list"`` lines raised in the DNSBL page, over every candidate php_error.log.

    Scoped to the key: the page's re-render logs other, unrelated keys of the same class.
    """
    logs = " ".join(PHP_ERROR_LOG_CANDIDATES)
    result = vm.ssh(
        f"cat {logs} 2>/dev/null | grep -F 'Undefined array key \"safesearch_doh_list\"'"
        " | grep -c 'pfblockerng_dnsbl.php'"
    )
    return int(result.stdout.strip() or 0)


def test_dnsbl_save_without_doh_list_logs_no_php_diagnostic(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """The POST omits safesearch_doh_list and stops at a validation error, so the save writes nothing."""
    original = helpers.config_get_state(smoke_vm, _DOH_LIST)
    try:
        helpers.config_set(smoke_vm, _DOH_LIST, "")
        assert "safesearch_doh_list[]" not in scrape_form_fields(webui.get(DNSBL_PAGE).text), (
            "fixture: no DoH server selected, so the form must submit no safesearch_doh_list"
        )
        guard = PhpErrorLogGuard(smoke_vm)
        guard.snapshot()
        undefined_keys = _doh_list_undefined_key_count(smoke_vm)
        response = webui.post(DNSBL_PAGE, {"pfb_py_cache_max": "not-a-number"}, allow_redirects=False)
        assert response.status_code == 200, f"invalid POST must re-render, not redirect: {response.status_code}"
        errors = input_errors_block(response.text)
        assert errors and "Decision Cache Max Entries" in errors, (
            f"POST must reach the save validator: {response.text[-4000:]}"
        )
        guard.assert_no_growth()
        assert _doh_list_undefined_key_count(smoke_vm) == undefined_keys, (
            'the save logged Undefined array key "safesearch_doh_list" in pfblockerng_dnsbl.php'
        )
    finally:
        helpers.config_restore_state(smoke_vm, _DOH_LIST, original)


def test_dnsbl_save_nested_multiselect_values_are_input_errors(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """Crafted nested values past a valid one get the page's input errors, log no PHP error, and write nothing.

    ``safesearch_doh_list`` is seeded with ``dns.google``, so a save that got through would empty it.
    """
    original = helpers.config_get_state(smoke_vm, _DOH_LIST)
    try:
        helpers.config_set(smoke_vm, _DOH_LIST, "dns.google")
        assert scrape_form_fields(webui.get(DNSBL_PAGE).text).get("safesearch_doh_list[]") == ["dns.google"], (
            "fixture: dns.google selected, so the form submits it as [0], ahead of the crafted [1]"
        )
        guard = PhpErrorLogGuard(smoke_vm)
        guard.snapshot()
        response = webui.post(
            DNSBL_PAGE,
            {"safesearch_doh_list[1][]": "x", "tld_allow_gtld[1][]": "x"},
            allow_redirects=False,
        )
        assert response.status_code == 200, f"invalid POST must re-render, not redirect: {response.status_code}"
        errors = input_errors_block(response.text) or ""
        for field in ("DoH/DoT/DoQ Blocking List", "List of Generic Top-Level-Domains (gTLD)"):
            assert f"the {field} selection is invalid" in errors, (
                f"nested {field} must be refused with an input error: {response.text[-4000:]}"
            )
        guard.assert_no_growth()
        assert helpers.config_get_state(smoke_vm, _DOH_LIST) == (True, "dns.google"), (
            "the refused save wrote the config"
        )
    finally:
        helpers.config_restore_state(smoke_vm, _DOH_LIST, original)
