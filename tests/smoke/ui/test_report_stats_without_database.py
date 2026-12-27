"""Report Stats answers when the DNSBL statistics database cannot be opened.

The page then has no groups to list. It is still a page, not a PHP error.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_dns_stats_review import _stats_data

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

PAGE = "/pfblockerng/pfblockerng_alerts.php?view=dnsbl_stat"
DATABASE = "/var/unbound/pfb_py_dnsbl.sqlite"
KEPT = "/var/unbound/pfb_smoke_kept"


@pytest.fixture
def database_is_a_folder(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    """No open of a folder succeeds. The files that were there come back."""
    vm = smoke_vm
    made = vm.ssh(
        f"rm -rf {KEPT} && mkdir -m 700 {KEPT} && for f in {DATABASE} {DATABASE}-wal {DATABASE}-shm; do"
        f" [ ! -e $f ] || mv $f {KEPT}/; done; mkdir {DATABASE}"
    )
    assert made.returncode == 0, made.stderr
    try:
        yield vm
    finally:
        back = vm.ssh(
            f"rmdir {DATABASE}; for f in {KEPT}/*; do [ ! -e $f ] || mv $f /var/unbound/; done; rm -rf {KEPT}"
        )
        assert back.returncode == 0, back.stderr


def test_report_stats_answers_without_the_database(webui: WebUI, database_is_a_folder: SmokeVM) -> None:
    vm = database_is_a_folder
    guard = PhpErrorLogGuard(vm)
    guard.snapshot()

    page = webui.get(PAGE)
    result = evaluate_render(PAGE, page.status_code, page.text, ("DNSBL Block Stats",))
    assert result.ok, f"Report Stats: {result.detail}"
    data = _stats_data(webui, "dnsbl_stat")
    assert [panel["id"] for panel in data["panels"]], data

    guard.assert_no_growth()
    kind = vm.ssh("stat", "-f", "%HT", DATABASE).stdout.strip()
    assert kind == "Directory", f"the page must not touch what has the name, found: {kind}"


def test_report_stats_lists_the_groups_of_the_database(webui: WebUI, smoke_vm: SmokeVM) -> None:
    """The other side: with a database the group and its size are in the page's answer."""
    made = helpers.php_eval(
        smoke_vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); pfb_global();"
        "$db = pfb_open_sqlite(1, 'smoke');"
        "$db->exec(\"INSERT INTO dnsbl VALUES ('DNSBL_smokestat', '2030-01-01 00:00:00', 32123, 0)\");"
        "pfb_close_sqlite($db); echo 'SEEDED';",
    )
    assert "SEEDED" in made.stdout, made.stdout + made.stderr
    try:
        panels = {panel["id"]: panel["html"] for panel in _stats_data(webui, "dnsbl_stat")["panels"]}
        assert "DNSBL_smokestat" in panels["dnsblgptotal"] and "32123" in panels["dnsblgptotal"], panels["dnsblgptotal"]
    finally:
        helpers.php_eval(
            smoke_vm,
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); pfb_global();"
            "$db = pfb_open_sqlite(1, 'smoke'); $db->exec(\"DELETE FROM dnsbl WHERE groupname = 'DNSBL_smokestat'\");"
            "pfb_close_sqlite($db);",
        )
