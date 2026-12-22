"""Issue #5138: the pf reader and the firewall simulator, against pfSense's own rules and real traffic.

The box gets a port forward with reflection, outbound NAT (pfSense's automatic rules), a 1:1 NAT, an NPt, a rule that
routes by a gateway (policy routing) and a floating rule that blocks. Then:

* the reader, run on the box, reads every rule of each kind that ``pfctl`` lists, with no field it does not know;
* for each connection the LAN client (civm) opens, the simulator says what pf would do; the client then opens it,
  and pf's states show the rule that passed it and the addresses it was translated to, or the blocking rule counted it.

NPt and inbound port forwards are only read: no host on the WAN side can open a connection to the box (QEMU user
networking), and the LAN has no IPv6. Run it on the pool::

    scripts/local-smoke.sh --filter test_smoke_5138_simulate
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from . import helpers as h
from .conftest import CLIENT_LAN_IP, FIXTURES_DIR, GUEST_TO_HOST_ALIAS, PFSENSE_LAN_IP, SmokeVM, _MockFeedServer
from .test_smoke_dns_gateway import GoToolchain, _goarch, _upload
from .test_smoke_dns_gateway import go_toolchain as go_toolchain

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(1200)]

GO_DIR = Path(__file__).resolve().parents[2] / "go"
VICTIM = GUEST_TO_HOST_ALIAS  # the runner's WAN-side address, where the mock feed server answers
FORWARDED = 8085  # the WAN port that the port forward sends to the mock feed server
BLOCKED = 9  # a port of VICTIM that the floating rule blocks from the LAN
ONE_TO_ONE = ("192.168.1.77", "192.168.89.77")  # 1:1 NAT: a LAN address of civm and its WAN address
ROUTED = "192.168.1.78"  # a LAN address of civm whose traffic a rule sends to the WAN gateway
PASSED, BLOCKED_VERDICT = 1, 2
TAG = "smoke5138"

SAVE = "/var/tmp/smoke5138_saved.json"
SETUP_PHP = """
require_once('gwlb.inc');
file_put_contents('%(save)s', json_encode([config_get_path('nat', []), config_get_path('filter', [])]));
$gateway = '';
foreach (return_gateways_array() as $name => $g) {
    if (($g['friendlyiface'] ?? '') == 'wan' && ($g['ipprotocol'] ?? 'inet') == 'inet') { $gateway = $name; }
}
$tracker = 1513800000;
$rule = static function (array $r) use (&$tracker): array {
    return $r + ['tracker' => (string) $tracker++, 'ipprotocol' => 'inet', 'descr' => '%(tag)s'];
};
$filter = config_get_path('filter/rule', []);
array_unshift($filter,
    $rule(['type' => 'block', 'floating' => 'yes', 'quick' => 'yes', 'direction' => 'in', 'interface' => 'lan',
        'protocol' => 'tcp', 'source' => ['any' => ''],
        'destination' => ['address' => '%(victim)s', 'port' => '%(blocked)d']]),
    $rule(['type' => 'pass', 'interface' => 'lan', 'protocol' => 'tcp', 'gateway' => $gateway,
        'source' => ['address' => '%(routed)s'], 'destination' => ['any' => '']]));
config_set_path('filter/rule', $filter);
config_set_path('nat/rule', array_merge(config_get_path('nat/rule', []), [[
    'interface' => 'wan', 'ipprotocol' => 'inet', 'protocol' => 'tcp', 'source' => ['any' => ''],
    'destination' => ['network' => 'wanip', 'port' => '%(forwarded)d'],
    'target' => '%(victim)s', 'local-port' => '%(port)d',
    'natreflection' => 'purenat', 'associated-rule-id' => 'pass', 'descr' => '%(tag)s']]));
config_set_path('nat/onetoone', array_merge(config_get_path('nat/onetoone', []), [[
    'interface' => 'wan', 'ipprotocol' => 'inet', 'external' => '%(external)s',
    'source' => ['address' => '%(internal)s'],
    'destination' => ['any' => ''], 'descr' => '%(tag)s']]));
config_set_path('nat/npt', array_merge(config_get_path('nat/npt', []), [[
    'interface' => 'wan', 'source' => ['address' => 'fd00:5138::/64'],
    'destination' => ['address' => '2001:db8:5138::/64'],
    'descr' => '%(tag)s']]));
write_config('pfBlockerNG smoke: #5138 rules');
echo 'GATEWAY ' . $gateway . "\\n";
echo 'LAN ' . get_real_interface('lan') . "\\n";
echo 'WAN ' . get_real_interface('wan') . ' ' . get_interface_ip('wan') . "\\n";
"""
RESTORE_PHP = """
[$nat, $filter] = json_decode(file_get_contents('%(save)s'), TRUE);
config_set_path('nat', $nat);
config_set_path('filter', $filter);
write_config('pfBlockerNG smoke: #5138 rules removed');
unlink('%(save)s');
echo 'OK';
"""


class Box:
    """The box with the rules set up, and what the client needs to know of it."""

    def __init__(self, vm: SmokeVM, lan: str, wan: str, wan_ip: str, port: int) -> None:
        self.vm, self.lan, self.wan, self.wan_ip, self.port = vm, lan, wan, wan_ip, port


@pytest.fixture(scope="module")
def box(smoke_vm: SmokeVM, client_vm: SmokeVM) -> Iterator[Box]:
    """The branch's package, the rules above loaded, and civm's two more LAN addresses; all removed after."""
    h.deploy(smoke_vm)
    server = _MockFeedServer(FIXTURES_DIR)  # the mock_feeds fixture lives for one test only
    server.register("smoke5138.txt", "smoke5138\n")
    server.start()
    values = {
        "save": SAVE,
        "tag": TAG,
        "victim": VICTIM,
        "blocked": BLOCKED,
        "routed": ROUTED,
        "forwarded": FORWARDED,
        "port": server.port,
        "internal": ONE_TO_ONE[0],
        "external": ONE_TO_ONE[1],
    }
    try:
        ran = h.php_eval(smoke_vm, SETUP_PHP % values, timeout=120.0)
        facts = dict(
            line.split(" ", 1) for line in ran.stdout.splitlines() if line.split(" ", 1)[0] in {"GATEWAY", "LAN", "WAN"}
        )
        assert facts.keys() == {"GATEWAY", "LAN", "WAN"} and facts["GATEWAY"], (
            f"setup failed:\n{ran.stdout}\n{ran.stderr}"
        )
        _client(
            client_vm, f"for a in {ONE_TO_ONE[0]} {ROUTED}; do ip addr add $a/24 dev $dev 2>/dev/null || true; done"
        )
        h.apply_filter_sync(smoke_vm)
        wan, wan_ip = facts["WAN"].split()
        yield Box(smoke_vm, facts["LAN"], wan, wan_ip, server.port)
    finally:
        server.stop()
        _client(
            client_vm, f"for a in {ONE_TO_ONE[0]} {ROUTED}; do ip addr del $a/24 dev $dev 2>/dev/null || true; done"
        )
        restored = h.php_eval(smoke_vm, RESTORE_PHP % values, timeout=120.0)
        h.apply_filter_sync(smoke_vm)
        assert "OK" in restored.stdout, f"restoring the rules failed:\n{restored.stdout}\n{restored.stderr}"


def _client(client: SmokeVM, script: str, *, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    """Run ``script`` on civm with ``$dev`` set to its LAN interface."""
    return client.ssh(
        "/bin/sh",
        "-c",
        f"dev=$(ip -4 -o addr show | awk '/192\\.168\\.1\\./{{print $2; exit}}'); {script}",
        timeout=timeout,
    )


def test_the_reader_reads_every_loaded_rule(box: Box, go_toolchain: GoToolchain, tmp_path: Path) -> None:
    """Given pfSense's rules for all of the above, the reader reads what pfctl lists, and knows its fields."""
    binary, dest = tmp_path / "pfread.test", "/var/tmp/smoke5138_pfread.test"
    built = subprocess.run(
        [str(go_toolchain.go), "test", "-c", "-o", str(binary), "./internal/pfread"],
        cwd=GO_DIR,
        env={**go_toolchain.env, "GOOS": "freebsd", "GOARCH": _goarch(box.vm, "pfSense VM")},
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert built.returncode == 0, f"building the tests failed:\n{built.stderr}"
    _upload(box.vm, binary, dest, "root")
    try:
        ran = box.vm.ssh(f"{dest} -test.run '^TestTheLoaded' -test.v", timeout=120.0)
    finally:
        box.vm.ssh(f"rm -f {dest}")
    print(ran.stdout, flush=True)
    assert ran.returncode == 0, ran.stdout + ran.stderr
    for test in ("TestTheLoadedRules", "TestTheLoadedTables"):
        assert f"--- PASS: {test}" in ran.stdout, ran.stdout + ran.stderr
    rules = box.vm.ssh("/bin/sh", "-c", "pfctl -sn").stdout
    for wanted in (
        f"port = {FORWARDED}",
        f"binat on {box.wan} inet from {ONE_TO_ONE[0]}",
        "fd00:5138::/64",
        "rdr on " + box.lan,
    ):
        assert wanted in rules, f"pfSense did not load the rule with {wanted!r}:\n{rules}"
    assert "route-to" in box.vm.ssh("/bin/sh", "-c", "pfctl -sr").stdout, "pfSense did not load the policy routing rule"


def _simulate(vm: SmokeVM, packet: dict[str, Any]) -> dict[str, Any]:
    reply = h.core_call(vm, "SimulateFirewall", packet)
    assert reply["status"] == 200 and reply["body"], f"SimulateFirewall: {reply}"
    return reply["body"]


def _states(vm: SmokeVM, sport: int) -> list[tuple[str, int]]:
    """pf's states of a connection from ``sport``: the first line of each, with the number of the rule that made it."""
    text = vm.ssh("/bin/sh", "-c", "pfctl -vss").stdout
    found = []
    for state in re.split(r"\n(?=\S)", text):
        head = state.split("\n", 1)[0]
        if re.search(rf":{sport}\b", head) and (rule := re.search(r", rule (\d+)", state)):
            found.append((head, int(rule.group(1))))
    return found


def _blocked_packets(vm: SmokeVM, nr: int) -> int:
    lines = vm.ssh("/bin/sh", "-c", "pfctl -vvsr").stdout.splitlines()
    for line, counters in zip(lines, lines[1:]):
        if line.startswith(f"@{nr} ") and (m := re.search(r"Packets: (\d+)", counters)):
            return int(m.group(1))
    raise AssertionError(f"pf has no rule @{nr}")


def _nr(rule: str) -> int:
    return int(rule.rsplit("/", 1)[1])


CASES = {
    # civm's source address, the destination (None: the WAN address), the port, the translated source
    "outbound-nat": (CLIENT_LAN_IP, VICTIM, None, "wan"),
    "one-to-one": (ONE_TO_ONE[0], VICTIM, None, ONE_TO_ONE[1]),
    "policy-routing": (ROUTED, VICTIM, None, "wan"),
    "reflection": (CLIENT_LAN_IP, None, FORWARDED, None),
}


@pytest.mark.parametrize("case", list(CASES))
def test_pf_passes_and_translates_what_the_simulator_says(box: Box, client_vm: SmokeVM, case: str) -> None:
    """Given a connection civm opens, the simulator names what passes and translates it, and pf's states agree."""
    src, dst, dport, translated = CASES[case]
    dst, dport = dst or box.wan_ip, dport or box.port
    sport = 40000 + list(CASES).index(case)
    packet = {
        "In": box.lan,
        "Proto": 6,
        "Src": {"Addr": src, "Port": {"First": sport, "Last": sport}},
        "Dst": {"Addr": dst, "Port": {"First": dport, "Last": dport}},
    }
    result = _simulate(box.vm, packet)
    print(json.dumps(result, indent=1), flush=True)
    assert result["Verdict"] == PASSED, f"the simulator does not pass it: {result}"
    filters = [
        s for s in result["Steps"] if s["Kind"] == 0 and s["Action"] == PASSED and s["Rule"].startswith("filter/")
    ]
    assert filters, f"no filter rule passed it: {result}"

    ran = _client(
        client_vm,
        f'ip route replace {dst}/32 via {PFSENSE_LAN_IP} dev "$dev"; '
        f"curl -s -o /dev/null --connect-timeout 3 --max-time 5 --interface {src} --local-port {sport} "
        f"http://{dst}:{dport}/smoke5138.txt; echo rc=$?",
    )
    states = _states(box.vm, sport)
    print(f"civm: {ran.stdout.strip()} {ran.stderr.strip()}")
    print("\n".join(f"{head} rule {nr}" for head, nr in states), flush=True)
    for step in filters:
        assert _nr(step["Rule"]) in {nr for _, nr in states}, f"no state of {step['Rule']}: {states}"
    after = result["After"]
    want_dst = f"{after['Dst']['Addr']}:{after['Dst']['Port']['First']}"
    assert any(want_dst in head for head, _ in states), f"pf did not send it to {want_dst}: {states}"
    if translated:
        want_src = box.wan_ip if translated == "wan" else translated
        assert after["Src"]["Addr"] == want_src, (
            f"the simulator translates the source to {after['Src']}, not {want_src}"
        )
        assert any(f"({want_src}:" in head or f"{want_src}:" in head for head, _ in states if "->" in head), (
            f"pf did not translate the source to {want_src}: {states}"
        )
    if case == "policy-routing":
        routes = [r for s in result["Steps"] for r in s.get("Routes") or []]
        assert any(r.get("Out") == box.wan for r in routes), f"the simulator does not route it by the gateway: {result}"
    if case == "reflection":
        assert any(s["Kind"] == 1 and s["Rule"].startswith("rdr/") for s in result["Steps"]), (
            f"no port forward: {result}"
        )


def test_pf_blocks_what_the_simulator_says(box: Box, client_vm: SmokeVM) -> None:
    """Given a connection the floating rule blocks, the simulator names that rule, and pf counts the packet on it."""
    sport = 40100
    packet = {
        "In": box.lan,
        "Proto": 6,
        "Src": {"Addr": CLIENT_LAN_IP, "Port": {"First": sport, "Last": sport}},
        "Dst": {"Addr": VICTIM, "Port": {"First": BLOCKED, "Last": BLOCKED}},
    }
    result = _simulate(box.vm, packet)
    assert result["Verdict"] == BLOCKED_VERDICT, f"the simulator does not block it: {result}"
    nr = _nr(result["Steps"][-1]["Rule"])
    before = _blocked_packets(box.vm, nr)
    _client(
        client_vm,
        f'ip route replace {VICTIM}/32 via {PFSENSE_LAN_IP} dev "$dev"; '
        f"curl -s -o /dev/null --connect-timeout 3 --max-time 5 --local-port {sport} "
        f"http://{VICTIM}:{BLOCKED}/; echo rc=$?",
    )
    assert _blocked_packets(box.vm, nr) > before, f"pf did not count the connection on rule @{nr}"
    assert not _states(box.vm, sport), "pf made a state for a connection it should block"
