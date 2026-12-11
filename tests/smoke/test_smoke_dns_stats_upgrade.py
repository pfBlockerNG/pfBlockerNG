"""Issue #4449: an upgrade from 4.0 keeps the DNS statistics.

4.0 kept ``pfb_py_dnsbl.sqlite`` and ``pfb_py_resolver.sqlite`` in ``/var/unbound``; Core keeps them in its database
folder. The upgrade restarts Core, whose start (``--dns-stats-from /var/unbound``) moves them there with their counters.
The case stops Core, hands Core's trees back to root as 4.0 left them (#4229), plants 4.0-shaped databases in
``/var/unbound`` while its database folder has none, starts Core as the installer does, and reads the counters back
through Core's API.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM
from .test_smoke_core_api import await_core_up

_PFB_INC = "/usr/local/pkg/pfblockerng/pfblockerng.inc"
_RC = "/usr/local/etc/rc.d/pfb_core.sh"
_GROUP = "DNSBL_Smoke4449"
_COUNT = 4449
_CORE_TREES = (
    "/usr/local/etc/pfb_core",
    "/var/db/pfblockerng/core",
    "/var/log/pfblockerng/core",
    "/usr/local/share/pfb_core",
)


@pytest.fixture(scope="module")
def upgraded_vm(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    await_core_up(smoke_vm)
    try:
        yield smoke_vm
    finally:
        h.collect_host_diagnostics(smoke_vm)


def _plant_40_databases(vm: SmokeVM) -> None:
    result = h.php_eval(
        vm,
        "foreach (['pfb_py_dnsbl', 'pfb_py_resolver'] as $n) {"
        "  foreach (['', '-wal', '-shm'] as $s) { @unlink(\"/var/db/pfblockerng/core/{$n}.sqlite{$s}\"); }"
        "}"
        "$db = new SQLite3('/var/unbound/pfb_py_resolver.sqlite'); $db->enableExceptions(TRUE);"
        "$db->exec('CREATE TABLE resolver (row integer, totalqueries integer, queries integer)');"
        f"$db->exec('INSERT INTO resolver VALUES (0, {_COUNT}, 0)'); $db->close();"
        "$db = new SQLite3('/var/unbound/pfb_py_dnsbl.sqlite'); $db->enableExceptions(TRUE);"
        "$db->exec('CREATE TABLE dnsbl ( groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER )');"
        f"$db->exec(\"INSERT INTO dnsbl VALUES ('{_GROUP}', '', 1, {_COUNT})\"); $db->close();"
        "echo 'OK';",
    )
    assert result.returncode == 0 and "OK" in result.stdout, f"planting the 4.0 databases failed: {result}"


def _counters(vm: SmokeVM) -> str:
    return h._php_read_scalar(
        vm,
        f"require_once('{_PFB_INC}');$d = pfb_core_call('GetDNSBLStats');$r = pfb_core_call('GetResolverStats');"
        "$g = array_values(array_filter($d['body']['groups'] ?? [],"
        f" fn($x) => ($x['groupname'] ?? '') === '{_GROUP}'));",
        "($g[0]['counter'] ?? '-') . '|' . ($r['body']['resolver'][0]['totalqueries'] ?? '-')",
    )


@pytest.mark.smoke
@pytest.mark.timeout(300)
def test_core_moves_the_40_statistics_into_its_folder_with_their_counters(upgraded_vm: SmokeVM) -> None:
    vm = upgraded_vm
    stop = vm.ssh(_RC, "stop")
    assert stop.returncode == 0, f"Core stop failed: {stop}"
    # 4.0's Core ran as root: its trees are root's, so the Outpost hands them over at this start (#4229)
    as_40 = vm.ssh("/usr/sbin/chown", "-R", "-h", "root:wheel", *_CORE_TREES)
    assert as_40.returncode == 0, f"handing Core's trees back to root failed: {as_40}"
    _plant_40_databases(vm)
    start = vm.ssh(_RC, "start")
    assert start.returncode == 0, f"Core start failed: {start}"
    await_core_up(vm)

    folders = vm.ssh("/bin/ls", "-la", "/var/db/pfblockerng/core", "/var/unbound").stdout
    assert _counters(vm) == f"{_COUNT}|{_COUNT}", f"Core does not serve the counters of the 4.0 databases:\n{folders}"
    for name in ("pfb_py_dnsbl.sqlite", "pfb_py_resolver.sqlite"):
        in_core = vm.ssh("test", "-f", f"/var/db/pfblockerng/core/{name}").returncode == 0
        assert in_core, f"{name} is not in Core's folder"
        assert vm.ssh("test", "-e", f"/var/unbound/{name}").returncode != 0, f"/var/unbound keeps a copy of {name}"
