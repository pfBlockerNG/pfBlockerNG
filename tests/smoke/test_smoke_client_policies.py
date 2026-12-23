"""Issue #1621: what Group Policies need of pfSense, on a real box.

* Core gets the members of the Host and Network aliases, as pfSense itself expands them: nested aliases too, and for a
  host name the addresses its firewall table holds;
* it gets pfSense's Schedules with the fields config.xml holds;
* both are in the answer to the ``dns`` op;
* the Outpost reads the same neighbour table as arp(8) and ndp(8) print, with the LAN client in it.

The aliases and Schedules are only in the memory of the PHP process that asks: config.xml is never written. The op reads
the configuration again before it answers (issue #5148), so that process calls the functions behind the op.
Run it on the pool::

    scripts/local-smoke.sh --filter test_smoke_client_policies
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from . import helpers as h
from .conftest import CLIENT_LAN_IP, SmokeVM
from .test_smoke_dns_gateway import GoToolchain, _goarch, _upload
from .test_smoke_dns_gateway import go_toolchain as go_toolchain

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(900)]

PFCTL = "/sbin/pfctl"
ADAPTER = "/usr/local/pkg/pfblockerng/pfb_core_settings.sh"
NAMED = "smoke1621_named"
GO_DIR = Path(__file__).resolve().parents[2] / "go"
# On pfSense 26.10 config_set_path() takes effect in every process, unless this one works on its own copy (issue #5148)
MEMBERS_PHP = """
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');
config_read_file(FALSE, pfb_config_own_copy());
$alias = static fn(string $name, string $type, string $address): array =>
    ['name' => $name, 'type' => $type, 'address' => $address];
config_set_path('aliases/alias', [$alias('smoke1621_hosts', 'host', '192.0.2.7 2001:db8::7'),
    $alias('smoke1621_nets', 'network', '198.51.100.0/24 smoke1621_hosts'), $alias('smoke1621_empty', 'host', ''),
    $alias('smoke1621_named', 'host', 'nas.example.com 192.0.2.8'), $alias('smoke1621_ports', 'port', '80')]);
config_set_path('schedules/schedule', [['name' => 'smoke1621', 'descr' => 'x',
    'timerange' => [['position' => '1,2', 'hour' => '8:00-17:00']]]]);
echo 'REPLY ' . json_encode(['aliases' => pfb_core_client_policy_aliases(),
    'schedules' => pfb_core_client_policy_schedules()]) . "\\n";
"""


@pytest.fixture(scope="module")
def box(smoke_vm: SmokeVM) -> SmokeVM:
    """The box with the branch's package."""
    h.deploy(smoke_vm)
    return smoke_vm


@pytest.fixture
def named_table(box: SmokeVM) -> Iterator[None]:
    """The firewall table pfSense keeps for an alias with a host name, filled as filterdns does."""
    added = box.ssh(PFCTL, "-t", NAMED, "-T", "add", "192.0.2.8", "192.0.2.9")
    assert added.returncode == 0, f"cannot fill the table {NAMED}: {added.stderr!r}"
    try:
        yield
    finally:
        box.ssh(PFCTL, "-t", NAMED, "-T", "kill")


def test_core_gets_the_aliases_and_schedules_of_pfsense(box: SmokeVM, named_table: None) -> None:
    """Given aliases of every kind, Core gets the members of those that count."""
    result = h.php_eval(box, MEMBERS_PHP, timeout=120.0)
    replies = [line for line in result.stdout.splitlines() if line.startswith("REPLY ")]
    assert len(replies) == 1, f"rc={result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    reply = json.loads(replies[0].removeprefix("REPLY "))
    aliases = {name: sorted(members) for name, members in reply["aliases"].items()}
    assert aliases == {
        "smoke1621_hosts": ["192.0.2.7/32", "2001:db8::7/128"],
        "smoke1621_nets": ["192.0.2.7/32", "198.51.100.0/24", "2001:db8::7/128"],
        "smoke1621_empty": [],
        "smoke1621_named": ["192.0.2.8/32", "192.0.2.9/32"],
    }
    assert reply["schedules"] == {"smoke1621": [{"position": "1,2", "hour": "8:00-17:00"}]}


def test_the_installed_adapter_answers_with_them(box: SmokeVM) -> None:
    """Given the Outpost asks as it does, through the installed program, the aliases and Schedules are in the answer."""
    ran = box.ssh(f"""echo '{{"version":1,"op":"dns"}}' | {ADAPTER}""", timeout=120.0)
    assert ran.returncode == 0, ran.stdout + ran.stderr
    reply = json.loads(ran.stdout)
    assert {"dns", "aliases", "schedules"} <= reply.keys(), f"{sorted(reply)}\n{ran.stderr}"


def test_the_outpost_reads_the_kernels_neighbour_table(
    box: SmokeVM, client_vm: SmokeVM, go_toolchain: GoToolchain, tmp_path: Path
) -> None:
    """Given the LAN client just talked to the box, the Outpost reads the table arp and ndp print, with it in there."""
    binary, dest = tmp_path / "neighbours.test", "/var/tmp/pfb1621_neighbours.test"
    built = subprocess.run(
        [str(go_toolchain.go), "test", "-c", "-o", str(binary), "./internal/neighbours"],
        cwd=GO_DIR,
        env={**go_toolchain.env, "GOOS": "freebsd", "GOARCH": _goarch(box, "pfSense VM")},
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert built.returncode == 0, f"building the tests failed:\n{built.stderr}"
    ping = client_vm.ssh("ping -c 1 -W 2 192.168.1.1")
    assert ping.returncode == 0, f"the LAN client does not reach the box:\n{ping.stdout}{ping.stderr}"
    _upload(box, binary, dest, "root")
    try:
        ran = box.ssh(f"{dest} -test.run '^TestTheKernelsNeighbourTable$' -test.v", timeout=120.0)
    finally:
        box.ssh(f"rm -f {dest}")
    print(ran.stdout, flush=True)
    assert ran.returncode == 0 and "--- PASS: TestTheKernelsNeighbourTable" in ran.stdout, ran.stdout + ran.stderr
    assert f"{CLIENT_LAN_IP}:" in ran.stdout, f"the LAN client is not in the table:\n{ran.stdout}"
