"""Tier-A coverage: a Blocks row naming a country the Locations file lacks is dropped and counted.

``pfblockerng_uc_countries()`` (the ``uc`` and ``ugc`` verbs, run by every GeoIP update) reads the MaxMind
Blocks CSVs. A row whose geoname id has no Locations entry has nothing to file its network
under. The conversion used to raise PHP warnings for each such row, build a country without a
name or continent, and log ``Failed to create Continent file`` for it; it now skips the row with
the other invalid rows and logs one ``Skipped N invalid rows`` line.

The seeded corpus carries no such row, so this module manufactures one on the live box: an
inert RFC 5737 network under a geoname id that the Locations file does not carry.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render

if TYPE_CHECKING:
    import subprocess

    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

_BLOCKS_V4 = f"{helpers.GEOIP_SHARE_DIR}/GeoLite2-Country-Blocks-IPv4.csv"
_CC_DIR = "/usr/local/share/GeoIP/cc"
_EXTRAS_LOG = f"{helpers.PFB_LOGDIR}/extras.log"
_BAK_SUFFIX = ".pfbunknowncountrybak"
_UNKNOWN_ROW = "192.0.2.0/24,99999999,99999999,,0,0,"
_UNKNOWN_NET = "192.0.2.0/24"
_AFRICA_PAGE = "/pfblockerng/pfblockerng_Africa.php"


def _extras_log_size(smoke_vm: SmokeVM) -> int:
    result = smoke_vm.ssh("/usr/bin/stat", "-f", "%z", _EXTRAS_LOG)
    return int(result.stdout.strip()) if result.returncode == 0 and result.stdout.strip().isdigit() else 0


def _extras_log_since(smoke_vm: SmokeVM, offset: int) -> str:
    result = smoke_vm.ssh("/usr/bin/tail", "-c", f"+{offset + 1}", _EXTRAS_LOG)
    assert result.returncode == 0, f"failed to read {_EXTRAS_LOG}: rc={result.returncode} {result.stderr!r}"
    return result.stdout


def _ugc(smoke_vm: SmokeVM) -> subprocess.CompletedProcess[str]:
    return smoke_vm.ssh(helpers.PHP_BIN, helpers.PFB_CLI, "ugc", timeout=600)


def test_blocks_row_for_an_unknown_country_is_dropped_and_counted(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """A Blocks row whose geoname id is not in the Locations file leaves one count line and no country.

    Scenario:
      Given the seeded MaxMind corpus converted cleanly,
        and one Blocks row appended that names a geoname id the Locations file lacks,
      When  ``ugc`` converts the share again,
      Then  the run exits 0 and prints no PHP diagnostic, the extras log gains a
            ``Skipped N invalid rows in GeoLite2-Country-Blocks-IPv4.csv`` line and no
            ``Failed to create Continent file`` line, the row's network is in no country file,
            and a continent page still renders cleanly.
    """
    mutated = False
    try:
        backup = smoke_vm.ssh(f"cp -p {_BLOCKS_V4} {_BLOCKS_V4}{_BAK_SUFFIX}")
        assert backup.returncode == 0, f"failed to back up the Blocks CSV: rc={backup.returncode} {backup.stderr!r}"
        mutated = True
        append = smoke_vm.ssh(f"printf '%s\\n' '{_UNKNOWN_ROW}' >> {_BLOCKS_V4}")
        assert append.returncode == 0, (
            f"failed to append the unknown-country row: rc={append.returncode} {append.stderr!r}"
        )

        guard = PhpErrorLogGuard(smoke_vm)
        guard.snapshot()
        offset = _extras_log_size(smoke_vm)

        run = _ugc(smoke_vm)
        assert run.returncode == 0, (
            f"ugc with an unknown-country row failed: rc={run.returncode} {run.stderr!r} {run.stdout!r}"
        )
        printed = f"{run.stdout}\n{run.stderr}"
        assert not re.search(r"(Warning|Notice|Deprecated|Undefined array key|offset on null)", printed), (
            f"ugc printed a PHP diagnostic for the unknown-country row: {printed!r}"
        )

        logged = _extras_log_since(smoke_vm, offset)
        assert re.search(r"Skipped \d+ invalid rows in GeoLite2-Country-Blocks-IPv4\.csv", logged), (
            f"the unknown-country row was not counted as skipped; log gained: {logged!r}"
        )
        assert "Failed to create Continent file" not in logged, (
            f"the unknown-country row built a country without a continent; log gained: {logged!r}"
        )

        found = smoke_vm.ssh(f"grep -rlF '{_UNKNOWN_NET}' {_CC_DIR}")
        assert found.returncode == 1, (
            f"the unknown-country row's network reached a country file: rc={found.returncode} {found.stdout!r}"
        )

        page = webui.get(_AFRICA_PAGE)
        result = evaluate_render(_AFRICA_PAGE, page.status_code, page.text, ("Continent - Africa",))
        assert result.ok, f"Africa render oracle failed after the conversion: {result.detail}"
        guard.assert_no_growth()
    finally:
        if mutated:
            restore = smoke_vm.ssh(f"mv {_BLOCKS_V4}{_BAK_SUFFIX} {_BLOCKS_V4}")
            assert restore.returncode == 0, (
                f"failed to restore the Blocks CSV: rc={restore.returncode} {restore.stderr!r}"
            )
            regen = _ugc(smoke_vm)
            assert regen.returncode == 0, (
                f"ugc after restore failed: rc={regen.returncode} {regen.stderr!r} {regen.stdout!r}"
            )
