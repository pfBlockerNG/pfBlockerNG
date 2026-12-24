"""Issue #5138: the pf reader and the firewall simulator, against pfSense's own rules and real traffic.

The box gets a port forward with reflection, outbound NAT (pfSense's automatic rules), a 1:1 NAT, an NPt, a rule that
routes by a gateway (policy routing), rules for single ICMP types, and floating rules that block and reject. Then:

* the reader, run on the box, reads every rule of each kind that ``pfctl`` lists, with no field it does not know;
* for each connection, DNS query or ping of the LAN client (civm), the simulator says what pf would do; civm then
  sends it, and pf's states show the rule that passed it and the addresses it was translated to, or the blocking rule
  counted it.

* the runner opens a connection to a port forward from the WAN side, and the simulator and pf's states agree on it;
* the same holds for civm's connections with rules in the anchors that pfSense's ruleset steps into, as
  OpenVPN fills them, and with routes that have two next hops;
* and with IPsec tunnels, with fixed keys, that end on civm: by policies, and by an interface of their own (VTI).

The same over IPv6, with NPt in place of the 1:1 NAT. Nothing on the WAN answers there, so only the first packets are
compared; a connection from the WAN is one SYN that the box puts into its own WAN interface. Run it on the pool::

    scripts/local-smoke.sh --filter test_smoke_5138_simulate
"""

from __future__ import annotations

import contextlib
import functools
import json
import re
import socket
import subprocess
import textwrap
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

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
UNKNOWN, PASSED, BLOCKED, REJECTED, NO_ROUTE = 0, 1, 2, 3, 4
STEP_FILTER, STEP_TRANSLATION, STEP_ROUTE = 0, 1, 2
INGRESS = 0
POINTS = (INGRESS, 5)  # and Egress
PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 58: "ipv6-icmp"}  # as pfctl prints them
TAG = "smoke5138"
VICTIM6 = "fec0::9"  # inside the WAN's IPv6 network, where nothing has it
NPT = ("fd00:5138::", "2001:db8:5138::")  # NPt: a second /64 of the LAN and what the WAN sees of it
NPT_HOST, NPT_ROUTED = "5", "6"  # civm's hosts in it; a rule sends the traffic of the second to the WAN's IPv6 gateway

PEER = "192.168.1.79"  # a LAN address of civm: the far end of the IPsec tunnels
# The /24 networks that IPsec policies are for: of a tunnel, of one that translates the LAN to NATTED, of a policy
# without keys, of one that discards, of a tunnel with a blackhole route over it, and of an inbound policy that wants
# what the LAN sends there out of a tunnel; and an IPv6 /64 in a tunnel
TUNNEL, TUNNEL_NAT, NATTED, NO_KEYS, DISCARDED = "10.51.38", "10.51.39", "10.51.40", "10.51.41", "10.51.42"
BLACKHOLE, CLEARTEXT = "10.51.43", "10.51.44"
TUNNEL6 = "2001:db8:5140::"
# A route-based tunnel (VTI): its interface and request ID, its two ends inside, and what the box routes into it; then
# an interface without keys, and what the box routes into that
VTI, VTI_ID, VTI_ENDS, ROUTED_IN, ROUTED_IN6 = "ipsec8", 8, ("10.51.50.1", "10.51.50.2"), "10.51.45", "2001:db8:5141::"
VTI_DOWN, VTI_DOWN_ID, VTI_DOWN_ENDS, ROUTED_DOWN = "ipsec9", 9, ("10.51.50.5", "10.51.50.6"), "10.51.46"

SAVE = "/var/tmp/smoke5138_saved.json"
SETUP_PHP = """
require_once('gwlb.inc');
$saved = json_encode([config_get_path('nat', []), config_get_path('filter', []), config_get_path('ipsec')]);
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
    foreach (['block' => '%(blocked)d', 'reject' => '%(rejected)d'] as $type => $port) {
        array_unshift($filter, $rule(['type' => $type, 'floating' => 'yes', 'quick' => 'yes', 'direction' => 'in',
            'interface' => 'lan', 'ipprotocol' => $family, 'protocol' => 'tcp', 'source' => ['any' => ''],
            'destination' => ['address' => $victim, 'port' => $port]]));
    }
    // a ping passes by the second rule, and not the first, only by its type
    array_unshift($filter, $rule(['type' => 'block', 'interface' => 'lan', 'ipprotocol' => $family,
        'protocol' => 'icmp', 'icmptype' => 'unreach', 'source' => ['any' => ''],
        'destination' => ['address' => $victim]]), $rule(['type' => 'pass', 'interface' => 'lan',
        'ipprotocol' => $family, 'protocol' => 'icmp', 'icmptype' => 'echoreq', 'source' => ['any' => ''],
        'destination' => ['address' => $victim]]));
}
array_unshift($filter,
    $rule(['type' => 'pass', 'interface' => 'lan', 'protocol' => 'tcp', 'gateway' => $gateway['inet'],
        'source' => ['address' => '%(routed)s'], 'destination' => ['any' => '']]),
    $rule(['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet6', 'protocol' => 'tcp',
        'gateway' => $gateway['inet6'], 'source' => ['address' => '%(npt_routed)s'], 'destination' => ['any' => '']]),
    $rule(['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet6', 'protocol' => 'tcp',
        'source' => ['address' => '%(npt_in)s/64'], 'destination' => ['any' => '']]),
    $rule(['type' => 'pass', 'interface' => 'wan', 'ipprotocol' => 'inet6', 'protocol' => 'tcp',
        'source' => ['any' => ''], 'destination' => ['address' => '%(npt_host)s', 'port' => '22']]));
// IPsec, for its rules alone: nothing starts its daemon. The second tunnel translates the LAN on its way in.
$net = static function (string $address): array {
    return ['type' => 'network', 'address' => $address, 'netbits' => '24'];
};
$phase2 = ['ikeid' => '1', 'mode' => 'tunnel', 'protocol' => 'esp', 'localid' => $net('192.168.1.0')];
config_set_path('ipsec', [
    'phase1' => [['ikeid' => '1', 'iketype' => 'ikev2', 'interface' => 'lan', 'protocol' => 'inet',
        'remote-gateway' => '%(peer)s', 'authentication_method' => 'pre_shared_key', 'descr' => '%(tag)s']],
    'phase2' => [$phase2 + ['uniqid' => '%(tag)sa', 'reqid' => '1', 'remoteid' => $net('%(tunnel)s.0')],
        $phase2 + ['uniqid' => '%(tag)sb', 'reqid' => '2', 'remoteid' => $net('%(tunnel_nat)s.0'),
            'natlocalid' => $net('%(natted)s.0')]]]);
array_unshift($filter,
    $rule(['type' => 'block', 'floating' => 'yes', 'quick' => 'yes', 'direction' => 'out', 'interface' => 'enc0',
        'protocol' => 'tcp', 'source' => ['any' => ''], 'destination' => ['any' => '', 'port' => '%(blocked)d']]),
    $rule(['type' => 'pass', 'interface' => 'enc0', 'protocol' => 'tcp', 'source' => ['any' => ''],
        'destination' => ['address' => '%(victim)s', 'port' => '%(port)d']]));
config_set_path('filter/rule', $filter);
$forward = static function (string $family, string $port, string $target, string $local, string $reflection): array {
    return ['interface' => 'wan', 'ipprotocol' => $family, 'protocol' => 'tcp', 'source' => ['any' => ''],
        'destination' => ['network' => 'wanip', 'port' => $port], 'target' => $target, 'local-port' => $local,
        'natreflection' => $reflection, 'associated-rule-id' => 'pass', 'descr' => '%(tag)s'];
};
config_set_path('nat/rule', array_merge(config_get_path('nat/rule', []), [
    $forward('inet', '%(forwarded)d', '%(victim)s', '%(port)d', 'purenat'),
    $forward('inet', '%(inbound)d', '%(client)s', '22', 'disable'),
    $forward('inet6', '%(forwarded)d', '%(victim6)s', '%(port)d', 'purenat'),
    $forward('inet6', '%(inbound)d', '%(npt_host)s', '22', 'disable')]));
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
if (is_array($saved) && count($saved) === 3 && is_array($saved[0]) && is_array($saved[1])) {
    config_set_path('nat', $saved[0]);
    config_set_path('filter', $saved[1]);
    $saved[2] === NULL ? config_del_path('ipsec') : config_set_path('ipsec', $saved[2]);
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
        "peer": PEER,
        "tunnel": TUNNEL,
        "tunnel_nat": TUNNEL_NAT,
        "natted": NATTED,
    }
    with contextlib.ExitStack() as undo:  # each step undone on its own, whatever happens to the others
        undo.callback(server.stop)
        undo.callback(_restore, smoke_vm, values)
        ran = h.php_eval(smoke_vm, SETUP_PHP % values, timeout=120.0)
        facts = dict(
            line.split(" ", 1) for line in ran.stdout.splitlines() if line.split(" ", 1)[0] in {"GATEWAY", "LAN", "WAN"}
        )
        assert [len(facts.get(fact, "").split()) for fact in ("GATEWAY", "LAN", "WAN")] == [2, 1, 3], (
            f"setup failed:\n{ran.stdout}\n{ran.stderr}"
        )
        lan, wan = facts["LAN"].strip(), facts["WAN"].split()
        undo.callback(_done, smoke_vm.ssh, f"ifconfig {lan} inet6 {NPT[0]}1 -alias")
        _done(smoke_vm.ssh, f"ifconfig {lan} inet6 {NPT[0]}1/64 alias no_dad")
        on_client = functools.partial(_client, client_vm)
        for addr in (f"{ONE_TO_ONE[0]}/24", f"{ROUTED}/24", f"{NPT[0]}{NPT_HOST}/64", f"{NPT[0]}{NPT_ROUTED}/64"):
            undo.callback(_done, on_client, f"ip addr del {addr} dev $dev")
            _done(on_client, f"ip addr replace {addr} dev $dev{' nodad' if ':' in addr else ''}")
        for dst in (VICTIM, wan[1]):
            undo.callback(_done, on_client, f"ip route del {dst}/32 via {PFSENSE_LAN_IP} dev $dev")
            _done(on_client, f"ip route replace {dst}/32 via {PFSENSE_LAN_IP} dev $dev")
        for dst in (VICTIM6, wan[2]):
            client6 = h.pin_client_route6(client_vm, dst, h.get_lan_ipv6(smoke_vm))
            undo.callback(h.unpin_client_route6, client_vm, dst)
        h.apply_filter_sync(smoke_vm)
        yield Box(smoke_vm, lan, wan, facts["GATEWAY"].split(), server.port, client6)


def _restore(vm: SmokeVM, values: dict[str, Any]) -> None:
    restored = h.php_eval(vm, RESTORE_PHP % values, timeout=120.0)
    h.apply_filter_sync(vm)
    assert "RESTORED" in restored.stdout, f"restoring the rules failed:\n{restored.stdout}\n{restored.stderr}"


def _done(run: Callable[[str], subprocess.CompletedProcess[str]], command: str) -> None:
    ran = run(command)
    assert ran.returncode == 0, f"{command} failed:\n{ran.stderr}"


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


def _open(client: SmokeVM, src: str, sport: int, dst: str, dport: int) -> int:
    """civm fetches a file from ``dst`` through pfSense; curl's exit code."""
    host = f"[{dst}]" if ":" in dst else dst
    ran = _client(
        client,
        f"curl -g -s -o /dev/null --connect-timeout 3 --max-time 5 "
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


class State(NamedTuple):
    """A state of pf: the endpoints left and right of pfctl's arrow, without the one before NAT, which it brackets."""

    iface: str
    proto: str
    left: tuple[str, int]
    arrow: str
    right: tuple[str, int]
    rule: int  # its number in its ruleset; the anchor that pfctl prints may be one that NAT looked in before


def _states(vm: SmokeVM, proto: int, addr: str, port: int) -> list[State]:
    """pf's states of ``proto`` with the endpoint ``addr``:``port``, before or after NAT; an ICMP ID is a port here."""
    found = []
    for state in re.split(r"\n(?=\S)", _pfctl(vm, "-vss")):
        head = state.split("\n", 1)[0]
        if _at(addr, port) in re.split(r"[ ()]", head) and (rule := re.search(r", rule (\d+)", state)):
            print(f"{head} rule {rule.group(1)}", flush=True)
            m = re.match(r"(\S+) (\S+) (\S+) (?:\(\S+\) )?(<-|->) (\S+) ", head)
            assert m, f"unknown form of a state: {head}"
            if m.group(2) == PROTOCOLS[proto]:
                left, right = _endpoint(m.group(3)), _endpoint(m.group(5))
                found.append(State(m.group(1), m.group(2), left, m.group(4), right, int(rule.group(1))))
    return found


def _endpoint(text: str) -> tuple[str, int]:
    """What _at made."""
    m = re.fullmatch(r"(.+?)(?:\[(\d+)\]|:(\d+))", text)
    assert m, f"unknown form of an endpoint: {text}"
    return m.group(1), int(m.group(2) or m.group(3))


def _rule(vm: SmokeVM, rule: str) -> tuple[str, int]:
    """The rule of the simulator's ID, as nat/8 or nat/natrules/x/0, as pfctl prints it, and pf's count of packets."""
    kind, *anchor, nr = rule.split("/")
    where = f"-a {'/'.join(anchor)} " if anchor else ""
    lines = _pfctl(vm, where + ("-vvsr" if kind == "filter" else "-vvsn")).splitlines()
    # -sr lists the scrub rules first, which have numbers of their own
    start = re.compile(rf"@{nr} " + (r"(?!scrub\b)" if kind == "filter" else rf"(no )?{kind}\b"))
    for line, counters in zip(lines, lines[1:]):
        if start.match(line) and (m := re.search(r"Packets: (\d+)", counters)):
            return line, int(m.group(1))
    raise AssertionError(f"pf has no rule {rule}")


def _agree(result: dict[str, Any], states: list[State], src: str, dst: tuple[str, int]) -> None:
    """The simulator passes the connection, from ``src`` to ``dst`` in the end, by the rules and way of pf's states."""
    assert result["Verdict"] == PASSED, f"the simulator does not pass it: {result}"
    after, steps = result["After"], result["Steps"]
    port = after["Dst"]["Port"]
    assert (after["Src"]["Addr"], after["Dst"]["Addr"], port["First"], port["Last"]) == (src, *dst, dst[1]), (
        f"the simulator sends it from {after['Src']} to {after['Dst']}, not from {src} to {dst}"
    )
    by_arrow = {state.arrow: state for state in states}
    assert len(states) == 2 and len(by_arrow) == 2, f"pf has not one state in and one out: {states}"
    into, out = by_arrow["<-"], by_arrow["->"]
    assert into.proto == out.proto == PROTOCOLS.get(after["Proto"]), f"the simulator has another protocol: {after}"

    named = {point: [s["Rule"] for s in steps if s["Kind"] == STEP_FILTER and s["Point"] == point] for point in POINTS}
    if not named[INGRESS]:  # rdr pass
        named[INGRESS] = [s["Rule"] for s in steps if s["Point"] == INGRESS and s["Rule"].startswith("rdr/")]
    numbers = [[int(rule.rsplit("/", 1)[1]) for rule in named[point]] for point in POINTS]
    assert numbers == [[into.rule], [out.rule]], f"the simulator names {named}, not the rules of {states}"

    routes = [route["Out"] for s in steps if s["Kind"] == STEP_ROUTE for route in s["Routes"]]
    assert set(routes) == {out.iface}, f"the simulator sends it out by {routes}, not as {out}"
    assert into.iface in (after["In"], "all"), f"the simulator has it come in by {after['In']}, not as {into}"

    icmp = after[
        "ICMPType"
    ]  # pf's states have the type where others have the destination port, and an ID for the other
    arrives = (dst[0], icmp or dst[1])
    assert (into.left, out.right) == (arrives, arrives), f"pf did not send it to {arrives}: {states}"
    assert out.left[0] == src, f"pf did not send it from {src}: {out}"
    ports = after["Src"]["Port"]
    assert icmp or ports["First"] <= out.left[1] <= ports["Last"], f"pf sent it from a port not in {ports}: {out}"


def _compare(
    box: Box,
    packet: dict[str, Any],
    send: Callable[[], object],
    kinds: list[str],
    src: str,
    dst: tuple[str, int],
    icmp_id: int = 0,
) -> dict[str, Any]:
    """Simulate ``packet``, then ``send`` it: pf's states agree, and pf counts it on the rules, of ``kinds``, for NAT.

    ``src`` and ``dst`` are its addresses in the end. The simulator's result.
    """
    result = _simulate(box.vm, packet)
    print(json.dumps(result, indent=1), flush=True)
    translations = [s["Rule"] for s in result["Steps"] if s["Kind"] == STEP_TRANSLATION and s["Rule"]]
    assert [rule.split("/")[0] for rule in translations] == kinds, f"the simulator translates by {translations}"
    before = {rule: _rule(box.vm, rule)[1] for rule in translations}
    came = packet["Proto"], packet["Src"]["Addr"], icmp_id or packet["Src"]["Port"]["First"]
    assert not _states(box.vm, *came), "pf has a state of it before it is sent"

    send()
    _agree(result, _states(box.vm, *came), src, dst)
    for rule, packets in before.items():
        assert _rule(box.vm, rule)[1] > packets, f"pf did not count the connection on {rule}"
    return result


def _routed(box: Box, result: dict[str, Any], gateway: str, src: str) -> None:
    """The simulator sends it to ``gateway`` by the rule for ``src`` that has one."""
    route = next(s for s in result["Steps"] if s["Kind"] == STEP_ROUTE)
    hops = [r["NextHop"].split("%")[0] for r in route["Routes"]]
    assert hops == [gateway.split("%")[0]], f"wrong route: {route}"
    rule = _rule(box.vm, route["Rule"])[0]
    assert "route-to" in rule and src in rule, f"{route['Rule']} is not the rule with the gateway: {rule}"


CASES = {
    # civm's source address, the port (None: the feed server's), the source after NAT (None: the WAN's), what does NAT
    "outbound-nat": (CLIENT_LAN_IP, None, None, ["nat"]),
    "one-to-one": (ONE_TO_ONE[0], None, ONE_TO_ONE[1], ["binat"]),
    "policy-routing": (ROUTED, None, None, ["nat"]),
    "reflection": (CLIENT_LAN_IP, FORWARDED, None, ["rdr", "nat"]),
}


@pytest.mark.parametrize("case", list(CASES))
def test_pf_passes_and_translates_what_the_simulator_says(box: Box, client_vm: SmokeVM, case: str) -> None:
    """Given a connection civm opens, the simulator names what passes and translates it, and pf's states agree."""
    src, forwarded, translated, kinds = CASES[case]
    dst, dport = (box.wan_ip, forwarded) if forwarded else (VICTIM, box.port)
    sport = 40000 + list(CASES).index(case)

    def send() -> None:
        opened = _open(client_vm, src, sport, dst, dport)
        # nothing on the WAN has the route back to the address of the 1:1 NAT, so only its first packets are compared
        assert opened == 0 or case == "one-to-one", f"civm did not reach {dst}:{dport}: curl says {opened}"

    packet = _packet(box.lan, src, sport, dst, dport)
    result = _compare(box, packet, send, kinds, translated or box.wan_ip, (VICTIM, box.port))
    if case == "policy-routing":
        _routed(box, result, box.gateway, src)


def test_a_port_forward_from_the_wan(box: Box) -> None:
    """Given the runner connects to the forwarded WAN port, it reaches civm, and the simulator and pf's states agree."""
    assert box.vm.qmp_sock
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    try:
        failed = _monitor(box.vm.qmp_sock, f"hostfwd_add net0 tcp:127.0.0.1:{port}-{box.wan_ip}:{INBOUND}")
        assert not failed, f"QEMU did not add the forward: {failed}"
        with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
            with conn.makefile("rb") as banner:
                assert banner.read(4) == b"SSH-", "civm's SSH server did not answer"
    finally:
        _monitor(box.vm.qmp_sock, f"hostfwd_remove net0 tcp:127.0.0.1:{port}")
    arrived = [state for state in _states(box.vm, 6, box.wan_ip, INBOUND) if state.arrow == "<-"]
    assert len(arrived) == 1, "pf has no state of the connection"
    src, sport = arrived[0].right
    result = _simulate(box.vm, _packet(box.wan, src, sport, box.wan_ip, INBOUND))
    print(json.dumps(result, indent=1), flush=True)
    _agree(result, _states(box.vm, 6, src, sport), src, (CLIENT_LAN_IP, 22))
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
    packet = _packet(box.lan, src, sport, dst, dport)
    # nothing has VICTIM6, so only the first packets are compared
    result = _compare(
        box, packet, lambda: _open(client_vm, src, sport, dst, dport), kinds, translated, (VICTIM6, box.port)
    )
    if case == "policy-routing":
        _routed(box, result, box.gateway6, src)


def _send_in(box: Box, pfread: str, iface: str, src: str, sport: int, dst: str, dport: int) -> None:
    """Have the box put an IPv6 SYN into its own interface, as if it arrived there."""
    sent = box.vm.ssh(
        f"PFB_SEND_IN='{iface} [{src}]:{sport} [{dst}]:{dport}' {pfread} -test.run '^TestSendIn$' -test.v"
    )
    assert "--- PASS: TestSendIn" in sent.stdout, sent.stdout + sent.stderr


@pytest.mark.parametrize("case", ["npt", "port-forward"])
def test_pf_and_the_simulator_agree_on_ipv6_from_the_wan(box: Box, pfread: str, case: str) -> None:
    """Given an IPv6 SYN that arrives on the WAN for civm, the simulator and pf's states agree on its way to it."""
    dst, dport, kind = (NPT[1] + NPT_HOST, 22, "binat") if case == "npt" else (box.wan_ip6, INBOUND, "rdr")
    sport = 40300 + (case == "npt")

    def send() -> None:
        _send_in(box, pfread, box.wan, VICTIM6, sport, dst, dport)

    packet = _packet(box.wan, VICTIM6, sport, dst, dport)
    _compare(box, packet, send, [kind], VICTIM6, (NPT[0] + NPT_HOST, 22))


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
@pytest.mark.parametrize("proto", ["udp", "icmp"])
def test_pf_and_the_simulator_agree_on_udp_and_icmp(box: Box, client_vm: SmokeVM, proto: str, family: str) -> None:
    """Given a DNS query or a ping that civm sends, the simulator and pf's states agree on its way out."""
    src, dst, out = (CLIENT_LAN_IP, VICTIM, box.wan_ip) if family == "ipv4" else (box.client6, VICTIM6, box.client6)
    number = 40400 + 2 * (proto == "icmp") + (family == "ipv6")  # the source port, or the ICMP ID
    kinds = ["nat"] if family == "ipv4" else []
    if proto == "udp":
        packet = _packet(box.lan, src, number, dst, 5300, 17)
        command = f"dig -b '{src}#{number}' -p 5300 +tries=1 +time=1 smoke5138.test '@{dst}'"
    else:
        protocol, echo = (1, 8) if family == "ipv4" else (58, 128)
        packet = _packet(box.lan, src, 0, dst, 0, protocol) | {"ICMPType": echo}
        command = f"ping -n -c 1 -W 1 -e {number} -I {src} {dst}"
    dport = packet["Dst"]["Port"]["First"]
    result = _compare(box, packet, lambda: print(_client(client_vm, command)), kinds, out, (dst, dport), number)
    if proto == "icmp":
        passed = next(s["Rule"] for s in result["Steps"] if s["Kind"] == STEP_FILTER)
        rule = _rule(box.vm, passed)[0]
        assert "echoreq" in rule and "pass" in rule, f"{passed} is not the rule for the type of a ping: {rule}"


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
    step = result["Steps"][-1]
    rule, reject = step["Rule"], verdict == REJECTED
    assert step["Reset"] == reject, f"the simulator answers it wrong: {step}"
    text = _rule(box.vm, rule)[0]
    assert f"to {dst} port = " in text and text.split()[1:3] == ["block", "return" if reject else "drop"], (
        f"{rule} is not the rule for it: {text}"
    )
    before = _rule(box.vm, rule)[1]
    assert _open(client_vm, src, sport, dst, dport) == curl, "civm did not see it so"
    assert _rule(box.vm, rule)[1] > before, f"pf did not count the connection on {rule}"
    assert not _states(box.vm, 6, src, sport), "pf made a state for a connection it should block"


# Rules for the anchors that pfSense's ruleset steps into: civm's source port says which case they are for.
ANCHORS = {
    "openvpn/smoke5138a": """
        pass in quick on {lan} inet proto tcp from any port = 40500 to any flags S/SA keep state
        block return in quick on {lan} inet proto tcp from any port = 40501 to any
        block in on {lan} inet proto tcp from any port = 40502 to any
    """,
    "tftp-proxy/smoke5138a": "rdr on {lan} inet proto tcp from any port = 40505 to any port = 8099 -> {victim} port 9",
    "tftp-proxy/smoke5138b": """
        rdr on {lan} inet proto tcp from any port {{ 40503, 40505 }} to any port = 8099 -> {victim} port {port}
    """,
    # pfSense's own outbound NAT has a rule for IPv4 too, and none for the IPv6 address of the feed server
    "natrules/smoke5138a": """
        nat on {wan} inet6 proto tcp from any port = 40504 to any -> {wan_ip6} port 50000:50010
        nat on {wan} inet proto tcp from any port = 40506 to any -> {wan_ip} port 50000:50010
    """,
}


def _load_anchor(vm: SmokeVM, undo: contextlib.ExitStack[bool | None], anchor: str, rules: str) -> None:
    """Load ``rules`` into ``anchor``; ``undo`` takes them out."""
    undo.callback(_pfctl, vm, f"-a {anchor} -F {'rules' if anchor.startswith('openvpn') else 'nat'}")
    _done(
        functools.partial(vm.ssh, "/bin/sh", "-c"), f"echo '{textwrap.dedent(rules).strip()}' | pfctl -a {anchor} -f -"
    )


@pytest.fixture(scope="module")
def anchors(box: Box) -> Iterator[None]:
    """The rules of ANCHORS, loaded; taken out after."""
    print(_pfctl(box.vm, "-sr"), _pfctl(box.vm, "-sn"), flush=True)
    with contextlib.ExitStack() as undo:
        for anchor, rules in ANCHORS.items():
            text = rules.format(
                lan=box.lan, wan=box.wan, wan_ip=box.wan_ip, wan_ip6=box.wan_ip6, victim=VICTIM, port=box.port
            )
            _load_anchor(box.vm, undo, anchor, text)
        yield


@pytest.mark.usefixtures("anchors")
@pytest.mark.parametrize(
    ("sport", "dport", "kinds", "names"),
    [
        (40500, None, ["nat"], "filter/openvpn/smoke5138a/0"),
        (40502, None, ["nat"], "filter/"),  # the anchor's rule is not quick, and a rule after the anchor passes it
        (40503, 8099, ["rdr", "nat"], "rdr/tftp-proxy/smoke5138b/0"),
        (40504, None, ["nat"], "nat/natrules/smoke5138a/0"),
    ],
    ids=["pass", "not-quick", "rdr", "nat-ipv6"],
)
def test_pf_and_the_simulator_agree_on_rules_in_anchors(
    box: Box, client_vm: SmokeVM, sport: int, dport: int | None, kinds: list[str], names: str
) -> None:
    """Given rules in anchors, the simulator names the one that decides, and pf's states and counters agree."""
    dport = dport or box.port
    v6 = sport == 40504
    src, dst, wan = (box.client6, VICTIM6, box.wan_ip6) if v6 else (CLIENT_LAN_IP, VICTIM, box.wan_ip)

    def send() -> None:
        opened = _open(client_vm, src, sport, dst, dport)
        assert opened == 0 or v6, "civm did not reach the feed server"  # nothing has VICTIM6

    result = _compare(box, _packet(box.lan, src, sport, dst, dport), send, kinds, wan, (dst, box.port))
    rules = [s["Rule"] for s in result["Steps"]]
    named = [rule for rule in rules if rule.startswith(names)]
    assert named, f"the simulator does not name {names}: {rules}"
    if names == "filter/":
        assert not [rule for rule in rules if "smoke5138" in rule], f"a rule in an anchor decided: {rules}"
    assert _rule(box.vm, named[0])[1] > 0, f"pf did not count the connection on {named[0]}"


@pytest.mark.usefixtures("anchors")
@pytest.mark.parametrize(
    ("sport", "dport", "rule"),
    [(40505, 8099, "rdr/tftp-proxy/smoke5138a/0"), (40506, None, "nat/natrules/smoke5138a/1")],
    ids=["two-anchors", "anchor-and-main"],
)
def test_which_translation_decides_is_unknown_when_pf_versions_differ(
    box: Box, sport: int, dport: int | None, rule: str
) -> None:
    """Given a translation in an anchor and another that matches after it, the simulator does not say which decides."""
    result = _simulate(box.vm, _packet(box.lan, CLIENT_LAN_IP, sport, VICTIM, dport or box.port))
    step = result["Steps"][-1]
    assert (result["Verdict"], step["Rule"], step["Why"]) == (UNKNOWN, rule, "order"), f"wrong answer: {result}"


@pytest.mark.usefixtures("anchors")
def test_a_rule_in_an_anchor_rejects(box: Box, client_vm: SmokeVM) -> None:
    """Given a rule in an anchor that rejects a connection, the simulator names it, and pf counts it there."""
    result = _simulate(box.vm, _packet(box.lan, CLIENT_LAN_IP, 40501, VICTIM, box.port))
    step, rule = result["Steps"][-1], "filter/openvpn/smoke5138a/1"
    assert (result["Verdict"], step["Rule"], step["Reset"]) == (REJECTED, rule, True), f"wrong answer: {result}"
    assert _open(client_vm, CLIENT_LAN_IP, 40501, VICTIM, box.port) == 7, "civm was not refused"
    assert _rule(box.vm, rule)[1] > 0, f"pf did not count the connection on {rule}"
    assert not _states(box.vm, 6, CLIENT_LAN_IP, 40501), "pf made a state for a connection it should reject"


# Destinations that the routing table has two next hops for, by the names of the next hops in the fixture below.
TWO_HOPS = {
    "198.51.100.0/24": ("wan", "wan_none"),  # both out of the WAN
    "203.0.113.0/24": ("wan", "lan"),
    "2001:db8:5139::/64": ("wan6", "wan6_none"),
}
# The ports of the connections that a rule drops, on the way in or out, when their source fails the check of its route
URPF_PORT, URPF_PORT_OUT = 8097, 8098
URPF_RULES = """
    block drop in quick on {lan} inet proto tcp from urpf-failed to any port = {port}
    pass in quick on {lan} inet proto tcp from any to any port = {port} flags S/SA keep state
    block drop in quick on {lan} inet6 proto tcp from urpf-failed to any port = {port}
    pass in quick on {lan} inet6 proto tcp from any to any port = {port} flags S/SA keep state
    block drop out quick on {wan} inet6 proto tcp from urpf-failed to any port = {port_out}
"""


@pytest.fixture(scope="module")
def two_hops(box: Box, client_vm: SmokeVM) -> Iterator[dict[str, str]]:
    """The routes of TWO_HOPS and the rules of URPF_RULES, taken out after: the next hops by name."""
    run = functools.partial(box.vm.ssh, "/bin/sh", "-c")
    on_client = functools.partial(_client, client_vm)
    hops = {
        "wan": box.gateway,
        "wan_none": box.wan_ip.rsplit(".", 1)[0] + ".238",  # nothing has it, nor the IPv6 one
        "lan": CLIENT_LAN_IP,
        "wan6": box.gateway6,
        "wan6_none": "fec0::8",
    }
    with contextlib.ExitStack() as undo:
        was = run("sysctl -n net.route.multipath").stdout.strip()
        assert was, "net.route.multipath was not read"
        print(f"net.route.multipath is {was!r}", flush=True)
        undo.callback(_done, run, f"sysctl net.route.multipath={was}")
        _done(run, "sysctl net.route.multipath=1")
        for net, names in TWO_HOPS.items():
            family = "-inet6" if ":" in net else "-inet"
            for name in names:
                _done(run, f"route -n add {family} -net {net} {hops[name]}")
                undo.callback(_done, run, f"route -n delete {family} -net {net} {hops[name]}")
        print(run("netstat -rnW").stdout, flush=True)
        for net in ("198.51.100", "203.0.113"):
            undo.callback(_done, on_client, f"ip addr del {net}.77/32 dev $dev")
            _done(on_client, f"ip addr replace {net}.77/32 dev $dev")
            undo.callback(_done, on_client, f"ip route del {net}.9/32 via {PFSENSE_LAN_IP} dev $dev")
            _done(on_client, f"ip route replace {net}.9/32 via {PFSENSE_LAN_IP} dev $dev")
        undo.callback(h.unpin_client_route6, client_vm, "2001:db8:5139::9")
        h.pin_client_route6(client_vm, "2001:db8:5139::9", h.get_lan_ipv6(box.vm))
        undo.callback(_pfctl, box.vm, "-a openvpn/smoke5138u -F rules")
        rules = textwrap.dedent(
            URPF_RULES.format(lan=box.lan, wan=box.wan, port=URPF_PORT, port_out=URPF_PORT_OUT)
        ).strip()
        _done(run, f"echo '{rules}' | pfctl -a openvpn/smoke5138u -f -")
        yield hops


def _hops(result: dict[str, Any]) -> list[str]:
    """The next hops that the simulator names, without the interface of a link-local one."""
    route = next(s for s in result["Steps"] if s["Kind"] == STEP_ROUTE)
    return sorted(r["NextHop"].split("%")[0] for r in route["Routes"])


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_a_route_with_two_next_hops_on_one_interface(
    box: Box, client_vm: SmokeVM, two_hops: dict[str, str], family: str
) -> None:
    """Given a route with two next hops out of the WAN, the simulator names both, and agrees with pf on the rest."""
    v4 = family == "ipv4"
    src, dst, out = (
        (CLIENT_LAN_IP, "198.51.100.9", box.wan_ip) if v4 else (box.client6, "2001:db8:5139::9", box.wan_ip6)
    )
    sport = 40600 + (not v4)
    packet = _packet(box.lan, src, sport, dst, 80)
    result = _compare(box, packet, lambda: _open(client_vm, src, sport, dst, 80), ["nat"], out, (dst, 80))
    names = TWO_HOPS["198.51.100.0/24" if v4 else "2001:db8:5139::/64"]
    assert _hops(result) == sorted(two_hops[name].split("%")[0] for name in names), f"wrong next hops: {result}"


def test_a_route_with_two_next_hops_on_two_interfaces(box: Box, client_vm: SmokeVM, two_hops: dict[str, str]) -> None:
    """Given a route with a next hop out of the WAN and one out of the LAN, the simulator says it is one of the two."""
    dst = "203.0.113.9"
    for sport in range(40610, 40614):
        result = _simulate(box.vm, _packet(box.lan, CLIENT_LAN_IP, sport, dst, 80))
        step = result["Steps"][-1]
        assert (result["Verdict"], step["Kind"], step["Why"]) == (UNKNOWN, STEP_ROUTE, "one_of_routes"), result
        hops = {r["NextHop"]: r["Out"] for r in step["Routes"]}
        assert hops == {two_hops["wan"]: box.wan, two_hops["lan"]: box.lan}, f"wrong next hops: {result}"
        _open(client_vm, CLIENT_LAN_IP, sport, dst, 80)
        out = [s.iface for s in _states(box.vm, 6, CLIENT_LAN_IP, sport) if s.arrow == "->"]
        assert len(out) == 1 and out[0] in hops.values(), f"pf sent it out by {out}: {step}"


def test_a_source_with_two_next_hops_passes_the_check_of_its_route(
    box: Box, client_vm: SmokeVM, two_hops: dict[str, str]
) -> None:
    """Given a source with a next hop on the interface it comes in on and one elsewhere, urpf-failed does not hold."""
    src, dst = "203.0.113.77", (VICTIM, URPF_PORT)
    result = _compare(box, _packet(box.lan, src, 40620, *dst), lambda: _open(client_vm, src, 40620, *dst), [], src, dst)
    passed = next(s["Rule"] for s in result["Steps"] if s["Kind"] == STEP_FILTER)
    assert passed == "filter/openvpn/smoke5138u/1", f"another rule passed it: {passed}"


def test_a_source_with_both_next_hops_elsewhere_fails_the_check_of_its_route(
    box: Box, client_vm: SmokeVM, two_hops: dict[str, str]
) -> None:
    """Given a source with both next hops out of another interface, urpf-failed holds it, and pf blocks it."""
    src, rule = "198.51.100.77", "filter/openvpn/smoke5138u/0"
    result = _simulate(box.vm, _packet(box.lan, src, 40621, VICTIM, URPF_PORT))
    assert (result["Verdict"], result["Steps"][-1]["Rule"]) == (BLOCKED, rule), f"wrong answer: {result}"
    before = _rule(box.vm, rule)[1]
    assert _open(client_vm, src, 40621, VICTIM, URPF_PORT) == 28, "civm did not see it blocked"
    assert _rule(box.vm, rule)[1] > before, f"pf did not count the connection on {rule}"


def test_the_firewalls_own_address_as_a_source_passes_the_check_of_its_route(
    box: Box, pfread: str, two_hops: dict[str, str]
) -> None:
    """Given a SYN from the box's own LAN address that arrives on the LAN, urpf-failed does not hold it.

    The route to that address leaves by the loopback; pf compares the interface that has the address.
    """
    src, dst = h.get_lan_ipv6(box.vm), (VICTIM6, URPF_PORT)

    def send() -> None:
        _send_in(box, pfread, box.lan, src, 40622, *dst)

    result = _compare(box, _packet(box.lan, src, 40622, *dst), send, [], src, dst)
    passed = next(s["Rule"] for s in result["Steps"] if s["Kind"] == STEP_FILTER)
    assert passed == "filter/openvpn/smoke5138u/3", f"another rule passed it: {passed}"


def test_a_rule_on_the_way_out_checks_the_route_for_the_interface_it_leaves_by(
    box: Box, client_vm: SmokeVM, two_hops: dict[str, str]
) -> None:
    """Given a connection from the LAN out of the WAN, urpf-failed of a rule on the WAN holds its source."""
    rule = "filter/openvpn/smoke5138u/4"
    result = _simulate(box.vm, _packet(box.lan, box.client6, 40623, VICTIM6, URPF_PORT_OUT))
    assert (result["Verdict"], result["Steps"][-1]["Rule"]) == (BLOCKED, rule), f"wrong answer: {result}"
    before = _rule(box.vm, rule)[1]
    _open(client_vm, box.client6, 40623, VICTIM6, URPF_PORT_OUT)
    assert _rule(box.vm, rule)[1] > before, f"pf did not count the connection on {rule}"


@pytest.fixture(scope="module")
def tunnel(box: Box, client_vm: SmokeVM) -> Iterator[None]:
    """IPsec tunnels with fixed keys between the box's LAN address and PEER on civm, and policies without one.

    The tunnel that translates is one behind NAT, in UDP; civm does not listen for that, but pf sees it leave before.
    """
    run = functools.partial(box.vm.ssh, "/bin/sh", "-c")
    on_client = functools.partial(_client, client_vm)
    aes, sha = (f"0x{bytes(range(n)).hex()}" for n in (16, 32))
    ways = [(PFSENSE_LAN_IP, PEER, spi) for spi in (0x5138, 0x5139)] + [(PEER, PFSENSE_LAN_IP, 0x513A)]
    keys = [
        f"add {src} {dst} esp {spi} -m tunnel -u {2 if spi == 0x5139 else 1} "
        f"{f'-natt {src} [4500] {dst} [4500] ' if spi == 0x5139 else ''}-E rijndael-cbc {aes} -A hmac-sha2-256 {sha};"
        for src, dst, spi in ways
    ]
    out, back = f"esp/tunnel/{PFSENSE_LAN_IP}-{PEER}", f"esp/tunnel/{PEER}-{PFSENSE_LAN_IP}"
    policies = [
        f"spdadd 0.0.0.0/0 {TUNNEL}.0/24 any -P out ipsec {out}/unique:1;",
        f"spdadd {TUNNEL}.0/24 0.0.0.0/0 any -P in ipsec {back}/unique:1;",
        f"spdadd 192.168.1.0/24 {TUNNEL_NAT}.0/24 any -P out ipsec {out}/unique:2;",
        f"spdadd ::/0 {TUNNEL6}/64 any -P out ipsec {out}/unique:1;",
        f"spdadd 0.0.0.0/0 {NO_KEYS}.0/24 any -P out ipsec {out}/unique:3;",
        f"spdadd 0.0.0.0/0 {DISCARDED}.0/24 any -P out discard;",
        f"spdadd 0.0.0.0/0 {BLACKHOLE}.0/24 any -P out ipsec {out}/unique:1;",
        f"spdadd 192.168.1.0/24 {CLEARTEXT}.0/24 any -P in ipsec {back}/unique:1;",
    ]
    with contextlib.ExitStack() as undo:
        undo.callback(_done, run, "ifconfig enc0 down")
        _done(run, "ifconfig enc0 up")
        undo.callback(_done, run, "echo 'flush; spdflush;' | setkey -c")
        _done(run, "echo '" + "\n".join(keys + policies) + "' | setkey -c")
        sas = run("setkey -D").stdout
        assert (sas.count("\tesp mode=tunnel"), sas.count("\tesp-udp mode=tunnel")) == (2, 1), (
            "the box did not take the keys"
        )
        listed = run("setkey -DP").stdout
        print(listed, flush=True)
        assert (listed.count("\tout "), listed.count("\tin ")) == (6, 2), (
            f"the box did not take the policies:\n{listed}"
        )
        undo.callback(_done, run, f"route -n delete -net {BLACKHOLE}.0/24")
        _done(run, f"route -n add -net {BLACKHOLE}.0/24 127.0.0.1 -blackhole")

        for addr in (f"{PEER}/24 dev $dev", f"{TUNNEL}.1/32 dev lo"):
            undo.callback(_done, on_client, f"ip addr del {addr}")
            _done(on_client, f"ip addr replace {addr}")
        undo.callback(_done, on_client, "ip xfrm policy flush && ip xfrm state flush")
        for src, dst, spi in ways:
            _done(
                on_client,
                f"ip xfrm state add src {src} dst {dst} proto esp spi {spi} reqid 1 mode tunnel "
                f"enc 'cbc(aes)' {aes} auth-trunc 'hmac(sha256)' {sha} 128",
            )
        _done(
            on_client,
            f"ip xfrm policy add src {TUNNEL}.0/24 dst 0.0.0.0/0 dir out "
            f"tmpl src {PEER} dst {PFSENSE_LAN_IP} proto esp reqid 1 mode tunnel",
        )
        for net in (TUNNEL, TUNNEL_NAT, NO_KEYS, DISCARDED, BLACKHOLE, CLEARTEXT):
            undo.callback(_done, on_client, f"ip route del {net}.9/32 via {PFSENSE_LAN_IP} dev $dev")
            _done(on_client, f"ip route replace {net}.9/32 via {PFSENSE_LAN_IP} dev $dev")
        undo.callback(h.unpin_client_route6, client_vm, f"{TUNNEL6}9")
        h.pin_client_route6(client_vm, f"{TUNNEL6}9", h.get_lan_ipv6(box.vm))
        yield


@pytest.mark.usefixtures("tunnel")
@pytest.mark.parametrize("case", ["ipv4", "translated", "ipv6"])
def test_a_connection_into_an_ipsec_tunnel(box: Box, client_vm: SmokeVM, case: str) -> None:
    """Given a connection that an IPsec policy takes, the simulator sends it out by enc0, as pf's states have it."""
    natted = f"{NATTED}.{CLIENT_LAN_IP.rsplit('.', 1)[1]}"
    sport, src, dst, out, kinds = {
        "ipv4": (40700, CLIENT_LAN_IP, f"{TUNNEL}.9", CLIENT_LAN_IP, []),
        "translated": (40701, CLIENT_LAN_IP, f"{TUNNEL_NAT}.9", natted, ["binat"]),
        "ipv6": (40702, box.client6, f"{TUNNEL6}9", box.client6, []),
    }[case]
    packet = _packet(box.lan, src, sport, dst, 80)
    result = _compare(box, packet, lambda: _open(client_vm, src, sport, dst, 80), kinds, out, (dst, 80))
    route = next(s for s in result["Steps"] if s["Kind"] == STEP_ROUTE)["Routes"]
    assert [(r["Out"], r["NextHop"]) for r in route] == [("enc0", PEER)], f"not into the tunnel: {route}"


@pytest.mark.usefixtures("tunnel")
def test_a_rule_with_a_gateway_goes_before_an_ipsec_policy(box: Box, client_vm: SmokeVM) -> None:
    """Given a connection that a rule sends to a gateway, no IPsec policy takes it: pf sends it itself."""
    dst = (f"{NO_KEYS}.9", 80)
    packet = _packet(box.lan, ROUTED, 40705, *dst)
    result = _compare(box, packet, lambda: _open(client_vm, ROUTED, 40705, *dst), ["nat"], box.wan_ip, dst)
    _routed(box, result, box.gateway, ROUTED)


@pytest.mark.usefixtures("tunnel")
def test_a_connection_out_of_an_ipsec_tunnel(box: Box, client_vm: SmokeVM) -> None:
    """Given a connection that arrives through the tunnel, the simulator and pf agree on it, in on enc0."""
    src, dst = f"{TUNNEL}.1", (VICTIM, box.port)
    _compare(box, _packet("enc0", src, 40710, *dst), lambda: _open(client_vm, src, 40710, *dst), [], src, dst)


@pytest.mark.usefixtures("tunnel")
@pytest.mark.parametrize("way", ["in", "out"])
def test_pf_blocks_on_ipsecs_interface_what_the_simulator_says(box: Box, client_vm: SmokeVM, way: str) -> None:
    """Given a connection that no rule passes out of the tunnel, or that a rule blocks into it, the two agree."""
    iface, src, dst = ("enc0", f"{TUNNEL}.1", VICTIM) if way == "in" else (box.lan, CLIENT_LAN_IP, f"{TUNNEL}.9")
    sport = 40720 + (way == "in")
    result = _simulate(box.vm, _packet(iface, src, sport, dst, BLOCKED_PORT))
    rule = result["Steps"][-1]["Rule"]
    assert result["Verdict"] == BLOCKED and rule.startswith("filter/"), f"the simulator does not say so: {result}"
    text, before = _rule(box.vm, rule)
    assert ("out quick on enc0" in text) == (way == "out"), f"{rule} is not the rule for it: {text}"
    assert _open(client_vm, src, sport, dst, BLOCKED_PORT) == 28, "civm did not see it blocked"
    assert _rule(box.vm, rule)[1] > before, f"pf did not count the connection on {rule}"


@pytest.mark.usefixtures("tunnel")
def test_the_firewalls_own_connection_into_an_ipsec_tunnel(box: Box) -> None:
    """Given a connection of the box itself that an IPsec policy takes, the simulator and pf's state agree on it."""
    dst = f"{TUNNEL}.9"
    packet = _packet("", PFSENSE_LAN_IP, 40730, dst, 80) | {"FromFirewall": True}
    result = _simulate(box.vm, packet)
    assert result["Verdict"] == PASSED, f"the simulator does not pass it: {result}"
    rule = int(result["Steps"][-1]["Rule"].rsplit("/", 1)[1])
    box.vm.ssh(f"nc -z -w 2 -s {PFSENSE_LAN_IP} -p 40730 {dst} 80")
    states = _states(box.vm, 6, PFSENSE_LAN_IP, 40730)
    assert [(s.iface, s.arrow, s.rule) for s in states] == [("enc0", "->", rule)], f"pf has it otherwise: {states}"


@pytest.mark.usefixtures("tunnel")
def test_the_firewalls_own_ipv6_connection_needs_a_route_before_the_tunnel(box: Box) -> None:
    """Given a connection of the box itself over IPv6, the tunnel takes it only while the box has a route for it."""
    src, dst = h.get_lan_ipv6(box.vm), f"{TUNNEL6}9"
    found = re.search(r"gateway: (\S+)", box.vm.ssh("route -n get -inet6 default").stdout)
    assert found, "the box has no IPv6 default route to take away"

    def answers(sport: int) -> tuple[int, str, list[str]]:
        result = _simulate(box.vm, _packet("", src, sport, dst, 80) | {"FromFirewall": True})
        route = next(s for s in result["Steps"] if s["Kind"] == STEP_ROUTE)["Rule"]
        box.vm.ssh(f"nc -6 -z -w 2 -s {src} -p {sport} {dst} 80")
        return result["Verdict"], route, [s.iface for s in _states(box.vm, 6, src, sport)]

    assert answers(40731) == (PASSED, f"ipsec/{TUNNEL6}/64", ["enc0"])
    with contextlib.ExitStack() as undo:
        undo.callback(_done, box.vm.ssh, f"route -n add -inet6 default {found[1]}")
        _done(box.vm.ssh, "route -n delete -inet6 default")
        assert answers(40732) == (NO_ROUTE, "route/none", [])


@pytest.mark.usefixtures("tunnel")
@pytest.mark.parametrize(
    ("net", "sport", "mask", "verdict", "why", "route"),
    [
        (NO_KEYS, 40740, 1, UNKNOWN, "ipsec_no_sa", ""),
        (DISCARDED, 40741, 1, NO_ROUTE, "", "ipsec/discard"),
        (BLACKHOLE, 40742, 1, NO_ROUTE, "", f"route/{BLACKHOLE}.0/24"),
        (CLEARTEXT, 40743, 1, NO_ROUTE, "", "ipsec/cleartext"),
        # as pfSense sets it to filter on the interfaces of route-based tunnels
        (TUNNEL, 40744, 0, UNKNOWN, "ipsec", ""),
    ],
    ids=["no-keys", "discard", "blackhole", "cleartext", "enc0-not-filtered"],
)
def test_pf_never_sees_on_its_way_out_what_ipsec_keeps_from_it(
    box: Box, client_vm: SmokeVM, net: str, sport: int, mask: int, verdict: int, why: str, route: str
) -> None:
    """Given that the kernel drops it before pf sees it leave, or keeps enc0 from pf, the simulator passes nothing."""
    dst = f"{net}.9"
    with contextlib.ExitStack() as undo:
        undo.callback(_done, box.vm.ssh, "sysctl net.enc.out.ipsec_filter_mask=1")
        _done(box.vm.ssh, f"sysctl net.enc.out.ipsec_filter_mask={mask}")
        result = _simulate(box.vm, _packet(box.lan, CLIENT_LAN_IP, sport, dst, 80))
        step = result["Steps"][-1]
        said = (result["Verdict"], step["Kind"], step["Why"], step["Rule"])
        assert said == (verdict, STEP_ROUTE, why, route), f"wrong answer: {result}"
        _open(client_vm, CLIENT_LAN_IP, sport, dst, 80)
        arrows = [s.arrow for s in _states(box.vm, 6, CLIENT_LAN_IP, sport)]
        assert arrows == ["<-"], f"pf saw it leave: {arrows}"


VTI_PHP = """
$phase1 = config_get_path('ipsec/phase1', []);
$phase2 = config_get_path('ipsec/phase2', []);
$phase1[] = ['ikeid' => '%(id)d', 'iketype' => 'ikev2', 'interface' => 'lan', 'protocol' => 'inet',
    'remote-gateway' => '%(peer)s', 'authentication_method' => 'pre_shared_key', 'descr' => '%(tag)s'];
$phase2[] = ['ikeid' => '%(id)d', 'uniqid' => '%(tag)sv', 'reqid' => '%(id)d', 'mode' => 'vti',
    'protocol' => 'esp', 'localid' => ['type' => 'network', 'address' => '%(near)s', 'netbits' => '30'],
    'remoteid' => ['type' => 'address', 'address' => '%(far)s']];
config_set_path('ipsec/phase1', $phase1);
config_set_path('ipsec/phase2', $phase2);
write_config('pfBlockerNG smoke: #5138 route-based tunnel');
echo 'ADDED';
"""
VTI_UNDO_PHP = """
foreach (['phase1', 'phase2'] as $phase) {
    config_set_path("ipsec/$phase", array_values(array_filter(config_get_path("ipsec/$phase", []),
        static function (array $p): bool { return $p['ikeid'] !== '%(id)d'; })));
}
write_config('pfBlockerNG smoke: #5138 route-based tunnel removed');
echo 'REMOVED';
"""
# civm's source port says which case a rule is for, or the port that its source is translated to. States of enc0 and the
# VTI float by pfSense's own rules, and these bind some to the VTI. The gateway is the far end of the VTI.
VTI_NAT = {40754: 50005, 40755: 50007, 40761: 50006, 40767: 50008}
VTI_ANCHORS = {
    "openvpn/smoke5138v": """
        pass out quick on {vti} inet proto tcp from any port {{ 40752, 40753, 40762, 40768 }} keep state (if-bound)
        pass out quick on {vti} inet proto tcp from any port {{ 40763, 40769, 40770, 50006 }} keep state (if-bound)
        pass out quick on {vti} inet proto tcp from any port = 40771 keep state (if-bound)
        pass out quick on {vti} inet proto tcp from any port = 50008 no state
        pass out quick on {vti} route-to ({vti} {far}) inet proto tcp from any port = 40766 keep state
        pass out quick on enc0 route-to ({vti} {far}) inet proto tcp from any port = 40770 keep state
        pass out quick on enc0 route-to ({wan} {gateway}) inet proto tcp from any port = 40771 keep state
        block out quick on enc0 inet proto tcp from any port = 40768 received-on {lan}
        block out quick on enc0 inet proto tcp from any port = 40768 received-on enc0
        pass in quick on {lan} route-to ({vti} {far}) inet proto tcp from any port {{ 40760, 40769 }} to any keep state
    """,
    "natrules/smoke5138v": """
        nat on {vti} inet proto tcp from any port = 40754 to any -> {near} port 50005
        nat on {vti} inet proto tcp from any port = 40755 to any -> {near} port 50007
        nat on {vti} inet proto tcp from any port = 40761 to any -> {near} port 50006
        nat on {vti} inet proto tcp from any port = 40767 to any -> {near} port 50008
    """,
}


@pytest.fixture(scope="module")
def vti(box: Box, client_vm: SmokeVM, tunnel: None) -> Iterator[None]:
    """A route-based tunnel with fixed keys, as pfSense makes it, to PEER on civm, one without keys, and VTI_ANCHORS."""
    del tunnel  # it has enc0 up and PEER on civm
    run = functools.partial(box.vm.ssh, "/bin/sh", "-c")
    on_client = functools.partial(_client, client_vm)
    values = {"id": VTI_ID, "tag": TAG, "peer": PEER, "near": VTI_ENDS[0], "far": VTI_ENDS[1]}

    def configure(php: str, said: str) -> None:
        ran = h.php_eval(box.vm, php % values, timeout=120.0)
        assert said in ran.stdout, f"the tunnel's configuration failed:\n{ran.stdout}\n{ran.stderr}"
        h.apply_filter_sync(box.vm)

    with contextlib.ExitStack() as undo:
        for name, reqid, (near, far), nets in (
            (VTI, VTI_ID, VTI_ENDS, [f"-net {ROUTED_IN}.0/24", f"-inet6 {ROUTED_IN6}/64"]),
            (VTI_DOWN, VTI_DOWN_ID, VTI_DOWN_ENDS, [f"-net {ROUTED_DOWN}.0/24"]),
        ):
            undo.callback(_done, run, f"ifconfig {name} destroy")
            _done(run, f"ifconfig {name} create reqid {reqid}")
            _done(run, f"ifconfig {name} inet tunnel {PFSENSE_LAN_IP} {PEER} up")
            _done(run, f"ifconfig {name} inet {near}/30 {far}")
            for net in nets:
                _done(run, f"route -n add {net} -interface {name}")
        undo.callback(configure, VTI_UNDO_PHP, "REMOVED")
        configure(VTI_PHP, "ADDED")
        for anchor, rules in VTI_ANCHORS.items():
            text = rules.format(
                vti=VTI, lan=box.lan, near=VTI_ENDS[0], far=VTI_ENDS[1], wan=box.wan, gateway=box.gateway
            )
            _load_anchor(box.vm, undo, anchor, text)

        aes, sha = (f"0x{bytes(range(n)).hex()}" for n in (16, 32))
        for src, dst, spi in ((PFSENSE_LAN_IP, PEER, 0x513B), (PEER, PFSENSE_LAN_IP, 0x513C)):
            undo.callback(_done, run, f"echo 'delete {src} {dst} esp {spi};' | setkey -c")
            _done(
                run,
                f"echo 'add {src} {dst} esp {spi} -m tunnel -u {VTI_ID} -E rijndael-cbc {aes} "
                f"-A hmac-sha2-256 {sha};' | setkey -c",
            )
            undo.callback(_done, on_client, f"ip xfrm state delete src {src} dst {dst} proto esp spi {spi}")
            _done(
                on_client,
                f"ip xfrm state add src {src} dst {dst} proto esp spi {spi} reqid {VTI_ID} mode tunnel "
                f"enc 'cbc(aes)' {aes} auth-trunc 'hmac(sha256)' {sha} 128",
            )
        policy = f"src {ROUTED_IN}.0/24 dst 0.0.0.0/0 dir out"
        undo.callback(_done, on_client, f"ip xfrm policy delete {policy}")
        _done(
            on_client,
            f"ip xfrm policy add {policy} tmpl src {PEER} dst {PFSENSE_LAN_IP} proto esp reqid {VTI_ID} mode tunnel",
        )
        undo.callback(_done, on_client, f"ip addr del {ROUTED_IN}.1/32 dev lo")
        _done(on_client, f"ip addr replace {ROUTED_IN}.1/32 dev lo")
        for dst in (f"{ROUTED_IN}.9", f"{ROUTED_DOWN}.9"):
            undo.callback(_done, on_client, f"ip route del {dst}/32 via {PFSENSE_LAN_IP} dev $dev")
            _done(on_client, f"ip route replace {dst}/32 via {PFSENSE_LAN_IP} dev $dev")
        undo.callback(h.unpin_client_route6, client_vm, f"{ROUTED_IN6}9")
        h.pin_client_route6(client_vm, f"{ROUTED_IN6}9", h.get_lan_ipv6(box.vm))
        print(run(f"setkey -DP; ifconfig {VTI}; pfctl -vvsr | grep -E 'ipsec|enc0'").stdout, flush=True)
        yield


def _follow(
    box: Box, packet: dict[str, Any], send: Callable[[], object], verdict: int, ifaces: list[str], why: str = ""
) -> dict[str, Any]:
    """Simulate ``packet``, then ``send`` it: pf has a state, on ``ifaces``, by each rule that passes it.

    A state that floats is on "all". A rule that blocks it counts it. ``why`` is the code of an unknown verdict, for
    what pf drops after the rules, so without a state by the last one. The simulator's result.
    """
    result = _simulate(box.vm, packet)
    print(json.dumps(result, indent=1), flush=True)
    last = result["Steps"][-1]
    assert (result["Verdict"], last["Why"]) == (verdict, why), f"the simulator does not say so: {result}"
    filters = [(s["Point"], s["Rule"]) for s in result["Steps"] if s["Kind"] == STEP_FILTER and not s["Why"]]
    if verdict == UNKNOWN and len(filters) > len(ifaces):
        filters.pop()  # the rule of enc0 whose state pf cannot keep
    blocks = filters.pop()[1] if verdict == BLOCKED else ""
    before = _rule(box.vm, blocks)[1] if blocks else 0
    send()
    src, port = packet["Src"]["Addr"], packet["Src"]["Port"]["First"]
    states = set(_states(box.vm, packet["Proto"], src, port))
    if port in VTI_NAT:
        source = result["After"]["Src"]
        assert (source["Addr"], source["Port"]["First"]) == (VTI_ENDS[0], VTI_NAT[port]), f"wrong source: {source}"
        states |= set(_states(box.vm, packet["Proto"], VTI_ENDS[0], VTI_NAT[port]))
    named = sorted(("<-" if point == INGRESS else "->", int(rule.rsplit("/", 1)[1])) for point, rule in filters)
    assert sorted((s.arrow, s.rule) for s in states) == named, f"pf has it otherwise than {filters}: {states}"
    assert sorted(s.iface for s in states) == sorted(ifaces), f"pf has its states elsewhere: {states}"
    if blocks:
        assert _rule(box.vm, blocks)[1] > before, f"pf did not count the connection on {blocks}"
    return result


def _encrypted(vm: SmokeVM) -> int:
    """The kernel's count of the packets that it encrypted."""
    m = re.search(r"^\s*(\d+) packets? out$", vm.ssh("netstat -s -p esp").stdout, re.MULTILINE)
    assert m, "netstat does not count them"
    return int(m[1])


@pytest.mark.usefixtures("vti")
@pytest.mark.parametrize(
    ("sport", "dport", "verdict", "ifaces"),
    [
        (40750, BLOCKED_PORT, PASSED, ["lan", "all"]),  # the state of the VTI holds on enc0, whose rule would block it
        (40751, 80, PASSED, ["lan", "all"]),
        (40752, 80, PASSED, ["lan", VTI, "all"]),
        (40753, BLOCKED_PORT, BLOCKED, ["lan", VTI]),
        (40754, 80, UNKNOWN, ["lan", "all"]),  # pf has no place for the second state, and drops it
        (40755, BLOCKED_PORT, BLOCKED, ["lan", "all"]),
        (40761, 80, PASSED, ["lan", VTI, "all"]),
        # on enc0 a state that floats sends it to its gateway again, until pf drops it
        (40760, 80, UNKNOWN, ["all", "all"]),
        (40769, 80, PASSED, ["all", VTI, "all"]),
        (40766, 80, UNKNOWN, ["lan", "all"]),
        (40770, 80, UNKNOWN, ["lan", VTI, "all"]),
        (40767, 80, UNKNOWN, ["lan", "all"]),  # as in "translated": pf keeps a state for a translation in any case
        (40768, 80, BLOCKED, ["lan", VTI]),
    ],
    ids=[
        "floating",
        "ipv6",
        "bound",
        "bound-blocked",
        "translated",
        "translated-blocked",
        "translated-bound",
        "policy-routing",
        "policy-routing-bound",
        "gateway-on-the-way-out",
        "gateway-on-enc0",
        "translated-without-a-state",
        "received-on",
    ],
)
def test_a_connection_into_a_route_based_tunnel(
    box: Box, client_vm: SmokeVM, sport: int, dport: int, verdict: int, ifaces: list[str]
) -> None:
    """Given a connection that is routed into a VTI, pf asks enc0's rules only where the VTI's state does not hold."""
    src, dst = (box.client6, f"{ROUTED_IN6}9") if sport == 40751 else (CLIENT_LAN_IP, f"{ROUTED_IN}.9")
    if sport in (40760, 40769):
        dst = VICTIM  # which the routing table sends out of the WAN
    on = [box.lan if iface == "lan" else iface for iface in ifaces]
    packet = _packet(box.lan, src, sport, dst, dport)
    before = _encrypted(box.vm)
    why = "passed_twice" if verdict == UNKNOWN else ""
    _follow(box, packet, lambda: _open(client_vm, src, sport, dst, dport), verdict, on, why)
    assert (_encrypted(box.vm) > before) == (verdict == PASSED), "the kernel did otherwise with it"


@pytest.mark.usefixtures("vti")
@pytest.mark.parametrize("way", ["passed", "blocked"])
def test_a_connection_out_of_a_route_based_tunnel(box: Box, client_vm: SmokeVM, way: str) -> None:
    """Given a connection that arrives through a VTI, pf asks enc0's rules, and not the VTI's, which would block it."""
    src, sport, dport, verdict, ifaces = {
        "passed": (f"{ROUTED_IN}.1", 40756, box.port, PASSED, ["all", box.wan]),
        "blocked": (f"{ROUTED_IN}.1", 40759, BLOCKED_PORT, BLOCKED, []),
    }[way]
    packet = _packet(VTI, src, sport, VICTIM, dport)
    result = _follow(box, packet, lambda: _open(client_vm, src, sport, VICTIM, dport), verdict, ifaces)
    assert result["Steps"][0]["After"]["In"] == "enc0", f"the simulator asks the rules of another interface: {result}"


@pytest.mark.usefixtures("vti")
def test_the_firewalls_own_connection_into_a_route_based_tunnel(box: Box) -> None:
    """Given a connection of the box itself that is routed into a VTI, the simulator and pf agree on both interfaces."""
    src, dst = VTI_ENDS[0], f"{ROUTED_IN}.9"
    packet = _packet("", src, 40762, dst, 80) | {"FromFirewall": True}
    before = _encrypted(box.vm)
    _follow(box, packet, lambda: box.vm.ssh(f"nc -z -w 2 -s {src} -p 40762 {dst} 80"), PASSED, [VTI, "all"])
    assert _encrypted(box.vm) > before, "the kernel encrypted nothing"


@pytest.mark.usefixtures("vti")
def test_a_gateway_on_enc0_takes_a_connection_out_of_the_tunnel(box: Box, client_vm: SmokeVM) -> None:
    """Given a rule of enc0 with the WAN's gateway, pf sends what was routed into a VTI out of the WAN, in the clear."""
    dst, seen = f"{ROUTED_IN}.9", "/tmp/smoke5138.pcap"
    run = functools.partial(box.vm.ssh, "/bin/sh", "-c")
    with contextlib.ExitStack() as undo:
        undo.callback(run, f"rm -f {seen}")
        filt = f"tcp and src port 40771 and dst host {dst}"
        _done(run, f"timeout 20 tcpdump -Uni {box.wan} -c 1 -w {seen} '{filt}' >/dev/null 2>&1 & sleep 1")
        before = _encrypted(box.vm)
        packet = _packet(box.lan, CLIENT_LAN_IP, 40771, dst, 80)
        send = functools.partial(_open, client_vm, CLIENT_LAN_IP, 40771, dst, 80)
        result = _follow(box, packet, send, PASSED, [box.lan, VTI, "all"])
        assert [r["Out"] for r in result["Steps"][-1]["Routes"]] == [box.wan], f"the simulator sends it on: {result}"
        assert _encrypted(box.vm) == before, "the kernel encrypted it"
        assert "40771" in run(f"tcpdump -nr {seen} 2>/dev/null").stdout, "it did not leave by the WAN"


@pytest.mark.usefixtures("vti")
@pytest.mark.parametrize("way", ["in", "out"])
def test_enc0_is_not_asked_when_pfsense_filters_on_the_tunnels_interface(
    box: Box, client_vm: SmokeVM, way: str
) -> None:
    """Given pfSense's setting that filters IPsec on assigned interfaces, the rules of the VTI alone decide."""
    sysctls = {
        "net.enc.in.ipsec_filter_mask": 0,
        "net.enc.out.ipsec_filter_mask": 0,
        "net.inet.ipsec.filtertunnel": 1,
        "net.inet6.ipsec6.filtertunnel": 1,
    }
    with contextlib.ExitStack() as undo:
        for name, wanted in sysctls.items():
            undo.callback(_done, box.vm.ssh, f"sysctl {name}={int(box.vm.ssh(f'sysctl -n {name}').stdout)}")
            _done(box.vm.ssh, f"sysctl {name}={wanted}")
        # as the connections above that enc0's rules pass, and block
        iface, src, sport, dst, dport, verdict, on = (
            (VTI, f"{ROUTED_IN}.1", 40764, VICTIM, box.port, BLOCKED, [])
            if way == "in"
            else (box.lan, CLIENT_LAN_IP, 40763, f"{ROUTED_IN}.9", BLOCKED_PORT, PASSED, [box.lan, VTI])
        )
        packet = _packet(iface, src, sport, dst, dport)
        before = _encrypted(box.vm)
        _follow(box, packet, lambda: _open(client_vm, src, sport, dst, dport), verdict, on)
        assert (_encrypted(box.vm) > before) == (way == "out"), "the kernel did otherwise with it"


@pytest.mark.usefixtures("vti")
def test_a_route_based_tunnel_without_keys(box: Box, client_vm: SmokeVM) -> None:
    """Given a VTI without a security association, the kernel drops the connection between pf's two looks at it."""

    def sent() -> str:
        return box.vm.ssh("netstat -n -b -I enc0").stdout  # which counts what gets as far as the encryption

    dst = f"{ROUTED_DOWN}.9"
    result = _simulate(box.vm, _packet(box.lan, CLIENT_LAN_IP, 40765, dst, 80))
    last = result["Steps"][-1]
    assert (result["Verdict"], last["Point"], last["Why"]) == (UNKNOWN, POINTS[1], "ipsec_no_sa"), f"wrong: {result}"
    before = sent()
    _open(client_vm, CLIENT_LAN_IP, 40765, dst, 80)
    assert [s.iface for s in _states(box.vm, 6, CLIENT_LAN_IP, 40765) if s.arrow == "->"] == [VTI_DOWN]
    assert sent() == before, "enc0 saw it"
