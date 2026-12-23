"""Reports: a filter on one group's field alone renders the Alert Filter form without logging PHP diagnostics.

Tier A and Tier B (``ui_render``, ``ui_e2e``): the filter POST of the Alerts report (issue #5398). The form's reads of
every view and group combination are pinned hermetically by ``tests/php/AlertsFilterFormEmptyGroupTest.php``.
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_alerts import ALERTS_PAGE

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = [pytest.mark.ui_render, pytest.mark.ui_e2e]

CFG_DNSBL_ENABLE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"


def test_dnsbl_domain_filter_alone_logs_no_diagnostic_from_the_filter_form(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """Given DNSBL is enabled and the Alerts report lists the IP and DNSBL filter fields,

    When  the report is filtered on the DNSBL domain alone (the filter keeps no IP field),
    Then  the filtered page renders, shows the domain in its field, and php_error.log gains no diagnostic.
    """
    vm = smoke_vm
    domain = f"{uuid.uuid4().hex[:12]}.example.net"
    dnsbl_before = helpers.config_get(vm, CFG_DNSBL_ENABLE)
    try:
        helpers.ensure_dnsbl_vip(vm)
        helpers.set_dnsbl_enabled(vm, True)
        page = f"{ALERTS_PAGE}?view=alert"
        plain = webui.get(page)
        assert 'name="filterlogentries_ipint"' in plain.text, "precondition: the report has no IP filter fields"
        assert 'name="filterlogentries_dnsbldomain"' in plain.text, "precondition: the report has no DNSBL filter"

        guard = PhpErrorLogGuard(vm)
        guard.snapshot()
        resp = webui.post(
            page, {"filterlogentries_dnsbldomain": domain}, submit=("filterlogentries_submit", "Apply Filter")
        )
        result = evaluate_render(page, resp.status_code, resp.text, ("Alert Settings",))
        assert result.ok, f"Tier-A render oracle failed for the filtered report: {result.detail}"
        assert f'value="{domain}"' in resp.text, f"the filtered form does not show the domain {domain!r}"
        guard.assert_no_growth()
    finally:
        helpers.config_set(vm, CFG_DNSBL_ENABLE, dnsbl_before)
