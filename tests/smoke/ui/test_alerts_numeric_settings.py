"""The Alerts tab save stores the parsed integer for its numeric settings, never the POST string.

``pfbunicnt`` was checked numerically but stored as the raw POST text, so zero-padded forms
landed verbatim in config.xml. What reaches the real config through ``PfbConfig::writeSection``
is observable only end to end; the PHPUnit harness doubles ``write_config``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

ALERTS_PAGE = "/pfblockerng/pfblockerng_alerts.php"
UNICNT_PATH = "installedpackages/pfblockerngglobal/pfbunicnt"
# A save rewrites all nine numeric settings, so the whole set is snapshotted and restored.
SETTING_PATHS = [
    f"installedpackages/pfblockerngglobal/{key}"
    for key in (
        "pfbunicnt",
        "pfbdenycnt",
        "pfbpermitcnt",
        "pfbmatchcnt",
        "pfbdnscnt",
        "pfbdnsreplycnt",
        "ipfilterlimitentries",
        "dnsblfilterlimitentries",
        "dnsfilterlimitentries",
    )
]


def test_alerts_save_stores_canonical_integer(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A padded value is stored as its integer; zero (disable) is kept.

    Scenario: Alerts tab save normalises the numeric settings.
      Background: pfBlockerNG deployed; webConfigurator authenticated.

    Given the Alerts page's scraped form (every other field posted unchanged),

    When ``pfbunicnt`` is posted as ``000000500``,
    Then the stored ``pfbunicnt`` is ``500``,

    When ``pfbunicnt`` is then posted as ``0``,
    Then the stored value is ``0`` and no php_error.log diagnostic was logged.
    """
    before = {path: helpers.config_get_state(smoke_vm, path) for path in SETTING_PATHS}
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()
    try:
        webui.post(ALERTS_PAGE, {"pfbunicnt": "000000500"}, submit=("save", "Save alert"))
        stored = helpers.config_get(smoke_vm, UNICNT_PATH)
        assert stored == "500", f"padded input stored as {stored!r} (expected '500')"

        webui.post(ALERTS_PAGE, {"pfbunicnt": "0"}, submit=("save", "Save alert"))
        stored = helpers.config_get(smoke_vm, UNICNT_PATH)
        assert stored == "0", f"zero (disable) stored as {stored!r} (expected '0')"
        guard.assert_no_growth()
    finally:
        for path, state in before.items():
            helpers.config_restore_state(smoke_vm, path, state)
