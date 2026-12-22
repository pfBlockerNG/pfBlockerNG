"""Issue #5138: the pf reader and the firewall simulator, against pfSense's own rules and real traffic.

The box gets a port forward with reflection, outbound NAT (pfSense's automatic rules), a 1:1 NAT, an NPt, a rule that
routes by a gateway (policy routing) and a floating rule that blocks. Then:

* the reader, run on the box, reads every rule of each kind that ``pfctl`` lists, with no field it does not know;
* for each connection the LAN client (civm) opens, the simulator says what pf would do; the client then opens it,
  and pf's states show the rule that passed it and the addresses it was translated to, or the blocking rule counted it.

* the runner opens a connection to a port forward from the WAN side, and the simulator and pf's states agree on it.

The same over IPv6, with NPt in place of the 1:1 NAT. Nothing on the WAN answers there, so only the first packets are
compared; a connection from the WAN is one SYN that the box puts into its own WAN interface. Run it on the pool::

    scripts/local-smoke.sh --filter test_smoke_5138_simulate
"""

from __future__ import annotations

import json
import re
import socket
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from . import helpers as h
from .conftest import CLIENT_LAN_IP, FIXTURES_DIR, GUEST_TO_HOST_ALIAS, PFSENSE_LAN_IP, SmokeVM, _MockFeedServer
from .screendump import _connect, _execute, _recv_json
from .test_smoke_dns_gateway import GoToolchain, _goarch, _upload
from .test_smoke_dns_gateway import go_toolchain as go_toolchain

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(1200)]

GO_DIR = Path(__file__).resolve().parents[2] / "go"
VICTIM = GUEST_TO_HOST_ALIAS  # the runner's WAN-side address, where the mock feed server answers
FORWARDED = 8085  # the WAN port that the port forward sends to the mock feed server
INBOUND = 8086  # the WAN port that the other port forward sends to civm's SSH server
BLOCKED_PORT, REJECTED_PORT = 9, 10  # ports of VICTIM and VICTIM6 that floating rules block and reject from the LAN
ONE_TO_ONE = ("192.168.1.77", "192.168.89.77")  # 1:1 NAT: a LAN address of civm and its WAN address
ROUTED = "192.168.1.78"  # a LAN address of civm whose traffic a rule sends to the WAN gateway
# go/fwsim/model.go: Verdict, StepKind and Point
PASSED, BLOCKED, REJECTED = 1, 2, 3
STEP_FILTER, STEP_TRANSLATION, STEP_ROUTE = 0, 1, 2
INGRESS = 0
TAG = "smoke5138"
VICTIM6 = "fec0::9"  # inside the WAN's IPv6 network, where nothing has it
NPT = ("fd00:5138::", "2001:db8:5138::")  # NPt: a second /64 of the LAN and what the WAN sees of it
NPT_HOST, NPT_ROUTED = "5", "6"  # civm's hosts in it; a rule sends the traffic of the second to the WAN's IPv6 gateway

SAVE = "/var/tmp/smoke5138_saved.json"
SETUP_PHP = """
require_once('gwlb.inc');
$saved = json_encode([config_get_path('nat', []), config_get_path('filter', [])]);
if ($saved === FALSE || file_put_contents('%(save)s', $saved) !== strlen($saved)) { exit(1); }
$gateway = $address = [];
foreach (return_gateways_array() as $name => $g) {
    if (($g['friendlyiface'] ?? '') == 'wan') {
        $gateway[$g['ipprotocol'] ?? 'inet'] = $name;
        $address[$g['ipprotocol'] ?? 'inet'] = $g['gateway'];
    }
}
$tracker = 1513800000;
$rule = static function (array $r) use (&$tracker): array {
    return $r + ['tracker' => (string) $tracker++, 'ipprotocol' => 'inet', 'descr' => '%(tag)s'];
};
$filter = config_get_path('filter/rule', []);
foreach (['inet' => '%(victim)s', 'inet6' => '%(victim6)s'] as $family => $victim) {
    array_unshift($filter, $rule(['type' => 'reject', 'floating' => 'yes', 'quick' => 'yes', 'direction' => 'in',
        'interface' => 'lan', 'ipprotocol' => $family, 'protocol' => 'tcp', 'source' => ['any' => ''],
        'destination' => ['address' => $victim, 'port' => '%(rejected)d']]));
}
array_unshift($filter,
    $rule(['type' => 'block', 'floating' => 'yes', 'quick' => 'yes', 'direction' => 'in', 'interface' => 'lan',
        'protocol' => 'tcp', 'source' => ['any' => ''],
        'destination' => ['address' => '%(victim)s', 'port' => '%(blocked)d']]),
    $rule(['type' => 'pass', 'interface' => 'lan', 'protocol' => 'tcp', 'gateway' => $gateway['inet'],
        'source' => ['address' => '%(routed)s'], 'destination' => ['any' => '']]),
    $rule(['type' => 'block', 'floating' => 'yes', 'quick' => 'yes', 'direction' => 'in', 'interface' => 'lan',
        'ipprotocol' => 'inet6', 'protocol' => 'tcp', 'source' => ['any' => ''],
        'destination' => ['address' => '%(victim6)s', 'port' => '%(blocked)d']]),
    $rule(['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet6', 'protocol' => 'tcp',
        'gateway' => $gateway['inet6'], 'source' => ['address' => '%(npt_routed)s'], 'destination' => ['any' => '']]),
    $rule(['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet6', 'protocol' => 'tcp',
        'source' => ['address' => '%(npt_in)s/64'], 'destination' => ['any' => '']]),
    $rule(['type' => 'pass', 'interface' => 'wan', 'ipprotocol' => 'inet6', 'protocol' => 'tcp',
        'source' => ['any' => ''], 'destination' => ['address' => '%(npt_host)s', 'port' => '22']]));
config_set_path('filter/rule', $filter);
config_set_path('nat/rule', array_merge(config_get_path('nat/rule', []), [[
    'interface' => 'wan', 'ipprotocol' => 'inet', 'protocol' => 'tcp', 'source' => ['any' => ''],
    'destination' => ['network' => 'wanip', 'port' => '%(forwarded)d'],
    'target' => '%(victim)s', 'local-port' => '%(port)d',
    'natreflection' => 'purenat', 'associated-rule-id' => 'pass', 'descr' => '%(tag)s'], [
    'interface' => 'wan', 'ipprotocol' => 'inet', 'protocol' => 'tcp', 'source' => ['any' => ''],
    'destination' => ['network' => 'wanip', 'port' => '%(inbound)d'],
    'target' => '%(client)s', 'local-port' => '22',
    'natreflection' => 'disable', 'associated-rule-id' => 'pass', 'descr' => '%(tag)s'], [
    'interface' => 'wan', 'ipprotocol' => 'inet6', 'protocol' => 'tcp', 'source' => ['any' => ''],
    'destination' => ['network' => 'wanip', 'port' => '%(forwarded)d'],
    'target' => '%(victim6)s', 'local-port' => '%(port)d',
    'natreflection' => 'purenat', 'associated-rule-id' => 'pass', 'descr' => '%(tag)s'], [
    'interface' => 'wan', 'ipprotocol' => 'inet6', 'protocol' => 'tcp', 'source' => ['any' => ''],
    'destination' => ['network' => 'wanip', 'port' => '%(inbound)d'],
    'target' => '%(npt_host)s', 'local-port' => '22',
    'natreflection' => 'disable', 'associated-rule-id' => 'pass', 'descr' => '%(tag)s']]));
config_set_path('nat/onetoone', array_merge(config_get_path('nat/onetoone', []), [[
    'interface' => 'wan', 'ipprotocol' => 'inet', 'external' => '%(external)s',
    'source' => ['address' => '%(internal)s'],
    'destination' => ['any' => ''], 'descr' => '%(tag)s']]));
config_set_path('nat/npt', array_merge(config_get_path('nat/npt', []), [[
    'interface' => 'wan', 'source' => ['address' => '%(npt_in)s/64'],
    'destination' => ['address' => '%(npt_out)s/64'],
    'descr' => '%(tag)s']]));
write_config('pfBlockerNG smoke: #5138 rules');
echo 'GATEWAY ' . $address['inet'] . ' ' . $address['inet6'] . "\\n";
echo 'LAN ' . get_real_interface('lan') . "\\n";
echo 'WAN ' . get_real_interface('wan') . ' ' . get_interface_ip('wan') . ' ' . get_interface_ipv6('wan') . "\\n";
"""
RESTORE_PHP = """
$saved = file_exists('%(save)s') ? json_decode(file_get_contents('%(save)s'), TRUE) : NULL;
if (is_array($saved) && count($saved) === 2 && is_array($saved[0]) && is_array($saved[1])) {
    config_set_path('nat', $saved[0]);
    config_set_path('filter', $saved[1]);
    if (write_config('pfBlockerNG smoke: #5138 rules removed') === -1) { exit(1); }
    unlink('%(save)s');
    echo 'RESTORED';
}
"""


class Box:
    """The box with the rules set up, and what the client needs to know of it."""

    def __init__(self, vm: SmokeVM, lan: str, wan: list[str], gateways: list[str], port: int, client6: str) -> None:
        self.vm, self.lan, self.port, self.client6 = vm, lan, port, client6
        self.wan, self.wan_ip, self.wan_ip6 = wan
        self.gateway, self.gateway6 = gateways


@pytest.fixture(scope="module")
def box(smoke_vm: SmokeVM, client_vm: SmokeVM) -> Iterator[Box]:
    """The branch's package, the rules above, and civm's two more LAN addresses; all but the package undone after."""
    h.deploy(smoke_vm)
    server = _MockFeedServer(FIXTURES_DIR)  # the mock_feeds fixture lives for one test only
    server.register("smoke5138.txt", "smoke5138\n")
    server.start()
    values = {
        "save": SAVE,
        "tag": TAG,
        "victim": VICTIM,
        "blocked": BLOCKED_PORT,
        "rejected": REJECTED_PORT,
        "inbound": INBOUND,
        "client": CLIENT_LAN_IP,
        "routed": ROUTED,
        "forwarded": FORWARDED,
        "port": server.port,
        "internal": ONE_TO_ONE[0],
        "external": ONE_TO_ONE[1],
        "victim6": VICTIM6,
        "npt_in": NPT[0],
        "npt_out": NPT[1],
        "npt_host": NPT[0] + NPT_HOST,
        "npt_routed": NPT[0] + NPT_ROUTED,
    }
    lan = ""
    try:
        ran = h.php_eval(smoke_vm, SETUP_PHP % values, timeout=120.0)
        facts = dict(
            line.split(" ", 1) for line in ran.stdout.splitlines() if line.split(" ", 1)[0] in {"GATEWAY", "LAN", "WAN"}
        )
        assert [len(facts.get(fact, "").split()) for fact in ("GATEWAY", "LAN", "WAN")] == [2, 1, 3], (
            f"setup failed:\n{ran.stdout}\n{ran.stderr}"
        )
        lan = facts["LAN"].strip()
        aliased = smoke_vm.ssh(f"ifconfig {lan} inet6 {NPT[0]}1/64 alias no_dad")
        assert aliased.returncode == 0, f"the LAN did not take its second network:\n{aliased.stderr}"
        added = _client(
            client_vm,
            f"for a in {ONE_TO_ONE[0]} {ROUTED}; do ip addr replace $a/24 dev $dev || exit 1; done; "
            f"for a in {NPT_HOST} {NPT_ROUTED}; do ip addr replace {NPT[0]}$a/64 dev $dev nodad || exit 1; done",
        )
        assert added.returncode == 0, f"civm did not take its addresses:\n{added.stderr}"
        client6 = h.pin_client_route6(client_vm, VICTIM6, h.get_lan_ipv6(smoke_vm))
        h.apply_filter_sync(smoke_vm)
        yield Box(smoke_vm, lan, facts["WAN"].split(), facts["GATEWAY"].split(), server.port, client6)
    finally:
        try:
            restored = h.php_eval(smoke_vm, RESTORE_PHP % values, timeout=120.0)
            h.apply_filter_sync(smoke_vm)
            assert "RESTORED" in restored.stdout, f"restoring the rules failed:\n{restored.stdout}\n{restored.stderr}"
        finally:
            _client(
                client_vm,
                f"for a in {ONE_TO_ONE[0]} {ROUTED}; do ip addr del $a/24 dev $dev; done; "
                f"for a in {NPT_HOST} {NPT_ROUTED}; do ip addr del {NPT[0]}$a/64 dev $dev; done; "
                f"ip route flush root {VICTIM.rsplit('.', 1)[0]}.0/24 via {PFSENSE_LAN_IP}; "
                f"ip -6 route flush root fec0::/64 dev $dev; true",
            )
            if lan:
                smoke_vm.ssh(f"ifconfig {lan} inet6 {NPT[0]}1 -alias")
            server.stop()


def _client(client: SmokeVM, script: str, *, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    """Run ``script`` on civm with ``$dev`` set to its LAN interface."""
    return client.ssh(
        "/bin/sh",
        "-c",
        f"dev=$(ip -4 -o addr show | awk '/192\\.168\\.1\\./{{print $2; exit}}'); {script}",
        timeout=timeout,
    )


@pytest.fixture(scope="module")
def pfread(box: Box, go_toolchain: GoToolchain, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """The live tests of go/internal/pfread, on the box: the path of their binary."""
    binary, dest = tmp_path_factory.mktemp("pfread") / "pfread.test", "/var/tmp/smoke5138_pfread.test"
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
        yield dest
    finally:
        box.vm.ssh(f"rm -f {dest}")


def test_the_reader_reads_every_loaded_rule(box: Box, pfread: str) -> None:
    """Given pfSense's rules for all of the above, the reader reads what pfctl lists, and knows its fields."""
    ran = box.vm.ssh(f"PFB_LIVE_PF=1 {pfread} -test.run '^TestTheLoaded' -test.v -test.timeout 100s", timeout=120.0)
    print(ran.stdout, flush=True)
    assert ran.returncode == 0, ran.stdout + ran.stderr
    for test in ("TestTheLoadedRules", "TestTheLoadedTables"):
        assert f"--- PASS: {test}" in ran.stdout, ran.stdout + ran.stderr
    rules = box.vm.ssh("/bin/sh", "-c", "pfctl -sn").stdout
    for wanted in (
        f"port = {FORWARDED}",
        f"binat on {box.wan} inet from {ONE_TO_ONE[0]}",
        f"{NPT[0]}/64",
    ):
        assert wanted in rules, f"pfSense did not load the rule with {wanted!r}:\n{rules}"
    # pfSense 26.10 loads a port forward as "rdr pass on".
    reflected = rf"rdr (pass )?on {box.lan} .*port = {FORWARDED} "
    assert re.search(reflected, rules), f"pfSense did not load the reflected port forward:\n{rules}"


def _simulate(vm: SmokeVM, packet: dict[str, Any]) -> dict[str, Any]:
    reply = h.core_call(vm, "SimulateFirewall", packet)
    assert reply["status"] == 200 and reply["body"], f"SimulateFirewall: {reply}"
    return reply["body"]


def _packet(iface: str, src: str, sport: int, dst: str, dport: int, proto: int = 6) -> dict[str, Any]:
    return {
        "In": iface,
        "Proto": proto,
        "Src": {"Addr": src, "Port": {"First": sport, "Last": sport}},
        "Dst": {"Addr": dst, "Port": {"First": dport, "Last": dport}},
    }


def _route(dst: str) -> str:
    """The command that has civm send what goes to ``dst`` through pfSense."""
    via, bits = (f"{NPT[0]}1", 128) if ":" in dst else (PFSENSE_LAN_IP, 32)
    return f'ip route replace {dst}/{bits} via {via} dev "$dev"'


def _open(client: SmokeVM, src: str, sport: int, dst: str, dport: int) -> int:
    """civm fetches a file from ``dst`` through pfSense; curl's exit code."""
    host = f"[{dst}]" if ":" in dst else dst
    ran = _client(
        client,
        f"{_route(dst)} && curl -g -s -o /dev/null --connect-timeout 3 --max-time 5 "
        f"--interface {src} --local-port {sport} 'http://{host}:{dport}/smoke5138.txt'; echo rc=$?",
    )
    return int(ran.stdout.rsplit("rc=", 1)[1])


def _pfctl(vm: SmokeVM, args: str) -> str:
    ran = vm.ssh(f"pfctl {args}")
    assert ran.returncode == 0, f"pfctl {args} failed:\n{ran.stderr}"
    return ran.stdout


def _at(addr: str, port: int) -> str:
    """The endpoint as pfctl prints it."""
    return f"{addr}[{port}]" if ":" in addr else f"{addr}:{port}"


def _states(vm: SmokeVM, addr: str, port: int) -> list[tuple[str, int]]:
    """pf's states with the endpoint ``addr``:``port``: the first line of each, and the number of the rule behind it."""
    text = _pfctl(vm, "-vss")
    found = []
    for state in re.split(r"\n(?=\S)", text):
        head = state.split("\n", 1)[0]
        if _at(addr, port) in re.split(r"[ ()]", head) and (rule := re.search(r", rule (\d+)", state)):
            found.append((head, int(rule.group(1))))
    print("\n".join(f"{head} rule {nr}" for head, nr in found), flush=True)
    return found


def _rule(vm: SmokeVM, rule: str) -> tuple[str, int]:
    """The rule of the simulator's ID, such as nat/8, as pfctl prints it, and the packets that pf counted on it."""
    kind, nr = rule.split("/")
    lines = _pfctl(vm, "-vvsr" if kind == "filter" else "-vvsn").splitlines()
    start = re.compile(rf"@{nr} " + ("" if kind == "filter" else rf"(no )?{kind}\b"))
    for line, counters in zip(lines, lines[1:]):
        if start.match(line) and (m := re.search(r"Packets: (\d+)", counters)):
            return line, int(m.group(1))
    raise AssertionError(f"pf has no rule {rule}")


def _agree(
    result: dict[str, Any], states: list[tuple[str, int]], src: str, dst: tuple[str, int], icmp: int = 0
) -> None:
    """The simulator passes the connection from ``src`` to ``dst``, by the rules and addresses of pf's states.

    pf's states have the type of an ICMP message, ``icmp``, where others have the destination port.
    """
    assert result["Verdict"] == PASSED, f"the simulator does not pass it: {result}"
    after = result["After"]
    assert after["Src"]["Addr"] == src, f"the simulator sends it from {after['Src']}, not {src}"
    assert (after["Dst"]["Addr"], after["Dst"]["Port"]["First"]) == dst, f"the simulator sends it to {after['Dst']}"
    named = [s["Rule"] for s in result["Steps"] if s["Kind"] == STEP_FILTER]
    if not any(s["Kind"] == STEP_FILTER and s["Point"] == INGRESS for s in result["Steps"]):  # rdr pass
        named += [s["Rule"] for s in result["Steps"] if s["Rule"].startswith("rdr/")]
    assert sorted(int(rule.split("/")[1]) for rule in named) == sorted(nr for _, nr in states), f"{named}: {states}"
    shown = _at(dst[0], icmp or dst[1])
    assert all(f" {shown} " in f"{head} " for head, _ in states), f"pf did not send it to {shown}: {states}"
    source = f" {src}{'[' if ':' in src else ':'}"  # and any port: NAT picks one
    assert [head for head, _ in states if "->" in head and source in head], f"pf did not send it from {src}: {states}"


CASES = {
    # civm's source address, the destination and port (None: the feed server's), the source after NAT (None: the WAN's)
    "outbound-nat": (CLIENT_LAN_IP, None, None),
    "one-to-one": (ONE_TO_ONE[0], None, ONE_TO_ONE[1]),
    "policy-routing": (ROUTED, None, None),
    "reflection": (CLIENT_LAN_IP, FORWARDED, None),
}


@pytest.mark.parametrize("case", list(CASES))
def test_pf_passes_and_translates_what_the_simulator_says(box: Box, client_vm: SmokeVM, case: str) -> None:
    """Given a connection civm opens, the simulator names what passes and translates it, and pf's states agree."""
    src, forwarded, translated = CASES[case]
    dst, dport = (box.wan_ip, forwarded) if forwarded else (VICTIM, box.port)
    sport = 40000 + list(CASES).index(case)
    result = _simulate(box.vm, _packet(box.lan, src, sport, dst, dport))
    print(json.dumps(result, indent=1), flush=True)
    translations = [s["Rule"] for s in result["Steps"] if s["Kind"] == STEP_TRANSLATION and s["Rule"]]
    before = {rule: _rule(box.vm, rule)[1] for rule in translations}

    opened = _open(client_vm, src, sport, dst, dport)
    # nothing on the WAN has the route back to the address of the 1:1 NAT, so only its first packets are compared
    assert opened == 0 or case == "one-to-one", f"civm did not reach {dst}:{dport}: curl says {opened}"
    _agree(result, _states(box.vm, src, sport), translated or box.wan_ip, (VICTIM, box.port))
    kinds = {"one-to-one": ["binat"], "reflection": ["rdr", "nat"]}.get(case, ["nat"])
    assert [rule.split("/")[0] for rule in translations] == kinds, f"the simulator translates by {translations}"
    for rule, packets in before.items():
        assert _rule(box.vm, rule)[1] > packets, f"pf did not count the connection on {rule}"
    if case == "policy-routing":
        route = next(s for s in result["Steps"] if s["Kind"] == STEP_ROUTE)
        assert [(r["Out"], r["NextHop"]) for r in route["Routes"]] == [(box.wan, box.gateway)], f"wrong route: {route}"
        rule = _rule(box.vm, route["Rule"])[0]
        assert "route-to" in rule and ROUTED in rule, f"{route['Rule']} is not the rule with the gateway: {rule}"


def test_a_port_forward_from_the_wan(box: Box, client_vm: SmokeVM) -> None:
    """Given the runner connects to the forwarded WAN port, it reaches civm, and the simulator and pf's states agree."""
    assert box.vm.qmp_sock
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    _client(client_vm, f'ip route replace {VICTIM}/32 via {PFSENSE_LAN_IP} dev "$dev"')
    try:
        failed = _monitor(box.vm.qmp_sock, f"hostfwd_add net0 tcp:127.0.0.1:{port}-{box.wan_ip}:{INBOUND}")
        assert not failed, f"QEMU did not add the forward: {failed}"
        with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
            with conn.makefile("rb") as banner:
                assert banner.read(4) == b"SSH-", "civm's SSH server did not answer"
    finally:
        _monitor(box.vm.qmp_sock, f"hostfwd_remove net0 tcp:127.0.0.1:{port}")
    arrived = [m for head, _ in _states(box.vm, box.wan_ip, INBOUND) if (m := re.search(r"<- (\S+):(\d+)", head))]
    assert len(arrived) == 1, "pf has no state of the connection"
    src, sport = arrived[0].group(1), int(arrived[0].group(2))
    result = _simulate(box.vm, _packet(box.wan, src, sport, box.wan_ip, INBOUND))
    print(json.dumps(result, indent=1), flush=True)
    _agree(result, _states(box.vm, src, sport), src, (CLIENT_LAN_IP, 22))
    ingress = {s["Rule"].split("/")[0] for s in result["Steps"] if s["Point"] == INGRESS and s["Rule"]}
    assert ingress == {"rdr"}, f"the port forward alone passes it in, not {ingress}"


def _monitor(sock: str, command: str) -> str:
    """Run a command of QEMU's monitor; the text it answers with."""
    with _connect(sock) as conn, conn.makefile("r", encoding="utf-8") as stream:
        _recv_json(stream)  # the greeting
        _execute(conn, stream, "qmp_capabilities")
        reply = _execute(conn, stream, "human-monitor-command", {"command-line": command})
    print(f"{command}: {reply}", flush=True)
    assert "error" not in reply, reply
    return reply["return"]


CASES6 = {
    # civm's source address (None: its own on the LAN), whether it goes to the port forward, the kinds that translate it
    "outbound": (None, False, []),
    "npt": (NPT_HOST, False, ["binat"]),
    "policy-routing": (NPT_ROUTED, False, ["binat"]),
    "reflection": (None, True, ["rdr"]),
}


@pytest.mark.parametrize("case", list(CASES6))
def test_pf_and_the_simulator_agree_over_ipv6(box: Box, client_vm: SmokeVM, case: str) -> None:
    """Given an IPv6 connection civm opens, the simulator names what passes and translates it, and pf's states agree."""
    host, forwarded, kinds = CASES6[case]
    src, translated = (NPT[0] + host, NPT[1] + host) if host else (box.client6, box.client6)
    dst, dport = (box.wan_ip6, FORWARDED) if forwarded else (VICTIM6, box.port)
    sport = 40200 + list(CASES6).index(case)
    result = _simulate(box.vm, _packet(box.lan, src, sport, dst, dport))
    print(json.dumps(result, indent=1), flush=True)
    translations = [s["Rule"] for s in result["Steps"] if s["Kind"] == STEP_TRANSLATION and s["Rule"]]
    assert [rule.split("/")[0] for rule in translations] == kinds, f"the simulator translates by {translations}"
    before = {rule: _rule(box.vm, rule)[1] for rule in translations}

    _open(client_vm, src, sport, dst, dport)
    _agree(result, _states(box.vm, src, sport), translated, (VICTIM6, box.port))
    for rule, packets in before.items():
        assert _rule(box.vm, rule)[1] > packets, f"pf did not count the connection on {rule}"
    if case == "policy-routing":
        route = next(s for s in result["Steps"] if s["Kind"] == STEP_ROUTE)
        hops = [(r["Out"], r["NextHop"].split("%")[0]) for r in route["Routes"]]
        assert hops == [(box.wan, box.gateway6.split("%")[0])], f"wrong route: {route}"
        rule = _rule(box.vm, route["Rule"])[0]
        assert "route-to" in rule and src in rule, f"{route['Rule']} is not the rule with the gateway: {rule}"


@pytest.mark.parametrize("case", ["npt", "port-forward"])
def test_pf_and_the_simulator_agree_on_ipv6_from_the_wan(box: Box, pfread: str, case: str) -> None:
    """Given an IPv6 SYN that arrives on the WAN for civm, the simulator and pf's states agree on its way to it."""
    dst, dport, kind = (NPT[1] + NPT_HOST, 22, "binat") if case == "npt" else (box.wan_ip6, INBOUND, "rdr")
    sport = 40300 + (case == "npt")
    result = _simulate(box.vm, _packet(box.wan, VICTIM6, sport, dst, dport))
    print(json.dumps(result, indent=1), flush=True)
    translations = [s["Rule"] for s in result["Steps"] if s["Kind"] == STEP_TRANSLATION and s["Rule"]]
    assert [rule.split("/")[0] for rule in translations] == [kind], f"the simulator translates by {translations}"
    before = _rule(box.vm, translations[0])[1]

    sent = box.vm.ssh(
        f"PFB_SEND_IN='{box.wan} [{VICTIM6}]:{sport} [{dst}]:{dport}' {pfread} -test.run '^TestSendIn$' -test.v"
    )
    assert "--- PASS: TestSendIn" in sent.stdout, sent.stdout + sent.stderr
    _agree(result, _states(box.vm, VICTIM6, sport), VICTIM6, (NPT[0] + NPT_HOST, 22))
    assert _rule(box.vm, translations[0])[1] > before, f"pf did not count the connection on {translations[0]}"


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
@pytest.mark.parametrize("proto", ["udp", "icmp"])
def test_pf_and_the_simulator_agree_on_udp_and_icmp(box: Box, client_vm: SmokeVM, proto: str, family: str) -> None:
    """Given a DNS query or a ping that civm sends, the simulator and pf's states agree on its way out."""
    src, dst, out = (CLIENT_LAN_IP, VICTIM, box.wan_ip) if family == "ipv4" else (box.client6, VICTIM6, box.client6)
    sport, dport = 40400 + 2 * (proto == "icmp") + (family == "ipv6"), 5300
    if proto == "udp":
        icmp, packet = 0, _packet(box.lan, src, sport, dst, dport, 17)
        send = f"dig -b '{src}#{sport}' -p {dport} +tries=1 +time=1 smoke5138.test '@{dst}'"
    else:
        icmp, dport = (8 if family == "ipv4" else 128), 0
        packet = _packet(box.lan, src, 0, dst, 0, 1 if family == "ipv4" else 58) | {"ICMPType": icmp}
        send = f"ping -n -c 1 -W 1 -e {sport} -I {src} {dst}"
    result = _simulate(box.vm, packet)
    print(json.dumps(result, indent=1), flush=True)
    print(_client(client_vm, f"{_route(dst)} && {send}"), flush=True)
    _agree(result, _states(box.vm, src, sport), out, (dst, dport), icmp)


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
@pytest.mark.parametrize(
    ("dport", "verdict", "curl"), [(BLOCKED_PORT, BLOCKED, 28), (REJECTED_PORT, REJECTED, 7)], ids=["block", "reject"]
)
def test_pf_blocks_what_the_simulator_says(
    box: Box, client_vm: SmokeVM, dport: int, verdict: int, curl: int, family: str
) -> None:
    """Given a connection a floating rule blocks or rejects, the simulator names that rule, and pf counts it there.

    curl times out (28) on a block, and is refused (7) on a reject.
    """
    src, dst = (CLIENT_LAN_IP, VICTIM) if family == "ipv4" else (box.client6, VICTIM6)
    sport = 40100
    result = _simulate(box.vm, _packet(box.lan, src, sport, dst, dport))
    assert result["Verdict"] == verdict, f"the simulator does not say so: {result}"
    rule = result["Steps"][-1]["Rule"]
    before = _rule(box.vm, rule)[1]
    assert _open(client_vm, src, sport, dst, dport) == curl, "civm did not see it so"
    assert _rule(box.vm, rule)[1] > before, f"pf did not count the connection on {rule}"
    assert not _states(box.vm, src, sport), "pf made a state for a connection it should block"
