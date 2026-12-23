"""A soft hyphen (U+00AD) in a logged value does not reach the rendered Reports page (issue #5249).

Reports shows U+00AD as nothing, so ``NX<U+00AD>DOMAIN`` would look like ``NXDOMAIN``. ``pfb_hsc()`` takes it out of
every cell. Tier-A companion to ``tests/php/AlertsSoftHyphenStripTest.php``: that pins ``pfb_hsc()`` itself, this pins
that no path between a ``dnsbl.log`` row written before the log writer escaped U+00AD and the rendered cell keeps it.
"""

from __future__ import annotations

import subprocess
import uuid
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_dns_stats_review import _stats_data

if TYPE_CHECKING:
    from ..helpers import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

DNSBL_LOG = "/var/log/pfblockerng/dnsbl.log"
STATS_PAGE = "/pfblockerng/pfblockerng_alerts.php?view=dnsbl_stat"
CFG_DNSBL_ENABLE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"
SOFT_HYPHEN = "\u00ad"


def test_soft_hyphen_in_a_logged_domain_does_not_reach_the_rendered_cell(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """Given a dnsbl.log row whose domain holds U+00AD,

    When  the DNSBL Block Stats view renders it,
    Then  the domain is listed without the soft hyphen, and php_error.log gains nothing.
    """
    vm = smoke_vm
    tag = uuid.uuid4().hex[:10]
    left, right = f"sh{tag}", "x.example.net"
    domain = f"{left}{SOFT_HYPHEN}{right}"
    line = f"DNSBL-python,2030-01-15 09:00:05,{domain},127.0.0.1,Python,DNSBL,ShGroup,{domain},ShFeed,+,A\n"

    prior_dnsbl = helpers.config_get(vm, CFG_DNSBL_ENABLE)
    ensure = vm.ssh(f"mkdir -p /var/log/pfblockerng && touch {DNSBL_LOG}", timeout=15)
    assert ensure.returncode == 0, f"failed to ensure {DNSBL_LOG} exists: {ensure.stderr!r}"
    size = vm.ssh("stat", "-f", "%z", DNSBL_LOG, timeout=15)
    assert size.returncode == 0, f"failed to stat {DNSBL_LOG}: {size.stderr!r}"
    original_size = size.stdout.strip()
    try:
        helpers.ensure_dnsbl_vip(vm)
        helpers.set_dnsbl_enabled(vm, True)
        append = subprocess.run(
            vm.ssh_argv("tee", "-a", DNSBL_LOG), input=line, capture_output=True, text=True, timeout=30, check=False
        )
        assert append.returncode == 0, f"failed to append the fixture row to {DNSBL_LOG}: {append.stderr!r}"
        guard = PhpErrorLogGuard(vm)
        guard.snapshot()

        resp = webui.get(STATS_PAGE)
        result = evaluate_render(STATS_PAGE, resp.status_code, resp.text, ("Alert Settings",))
        assert result.ok, f"Tier-A render oracle failed for the DNSBL stats page: {result.detail}"
        body = "".join(panel["html"] for panel in _stats_data(webui, "dnsbl_stat")["panels"])
        assert left in body, "the seeded dnsbl.log row did not render at all (fixture broken)"
        assert SOFT_HYPHEN not in body, "U+00AD reached the rendered Reports markup"
        assert f"{left}{right}" in body, f"the domain is not listed as {left}{right!r} without the soft hyphen"
        guard.assert_no_growth()
    finally:
        restore = vm.ssh(f"truncate -s {original_size} {DNSBL_LOG}", timeout=15)
        helpers.config_set(vm, CFG_DNSBL_ENABLE, prior_dnsbl)
        assert restore.returncode == 0, f"failed to restore {DNSBL_LOG} size: {restore.stderr!r}"
