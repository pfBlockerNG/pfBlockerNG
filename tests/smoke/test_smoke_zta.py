"""Issue #5744: pfB-ZTA tags the connections of a protected interface, on a real box.

``dns/pfb_zta_interfaces`` protects the LAN, and an administrator's own rule blocks what is tagged ``pfb_zta_denied``:

* a client connects to an address only once pfB-DNS gave it that address, and right after the reply;
* it opens nothing for another device, nor another address, and the administrator's other rules still decide;
* an address that the client gets later has what the client has open, once a connection of it was denied;
* a lookup over IPv4 permits the client's connection over IPv6;
* DNS, the firewall itself, IPv6 neighbour discovery, broadcast and multicast are never denied;
* Monitor logs the connections that are tagged as denied, and no others, for the reports;
* Enforce rejects and logs them without a rule of the administrator, also in safe mode, until Core
  cannot run or the service stops;
* a Group Policy has a mode and exempt destinations of its own for its clients, and can have a lookup by one of
  them open the address to all of them;
* a network of an interface without a gateway, the alias of exempt destinations and a bypassed client are
  never denied, and are again once that ends;
* the pinholes outlive a filter reload and a restart of Core;
* a client that a Captive Portal lets through still gets through it: our tag does not take the place of pfSense's;
* turned off, or with the package removed, nothing is tagged and nothing is left in pf.

Run it on the pool::

    scripts/local-smoke.sh --filter test_smoke_zta
"""

from __future__ import annotations

import csv
import http.server
import json
import socket
import threading
import time
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import CLIENT_LAN_IP, GUEST_TO_HOST_ALIAS, SmokeVM

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(900)]

FIREWALL = "192.168.1.1"
SECOND = "192.168.1.11"  # a second device: an interface with a MAC address of its own, on the LAN client
THIRD = "192.168.1.12"  # a further address of the LAN client's own interface
SIX, OTHER_SIX = "2001:db8:5744::1", "2001:db8:5744::2"  # no host has them: what counts is what the firewall says
ZTA = h.dns_config_path("pfb_zta_interfaces")
MODE = h.dns_config_path("pfb_zta_mode")
EXEMPT = h.dns_config_path("pfb_zta_exempt")
ALIAS = "smoke5744"
INSIDE, INSIDE_FIREWALL = "10.57.44.2", "10.57.44.1"  # a second network of the LAN interface; no host has the first
SAVED = "/var/tmp/smoke5744.json"
RESET = "/usr/local/bin/php -f /usr/local/pkg/pfblockerng/pfblockerng.inc core_reset"
DOMAIN = h.unique_domain("zta")
PATHS = json.dumps(
    [
        ZTA,
        MODE,
        EXEMPT,
        h.CFG_DNSBL_SETTINGS,
        h.CFG_DNSBL_LISTS,
        "aliases/alias",
        h.dns_config_path("pfb_dns"),
        f"{h.CFG_GLOBAL}/enable_cb",
        "filter/rule",
        "unbound/hosts",
        "captiveportal",
    ]
)
SETUP = """
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');
file_put_contents('%(saved)s', json_encode(array_map(fn($p) => config_get_path($p), json_decode('%(paths)s'))));
$block = ['type' => 'reject', 'interface' => 'lan', 'source' => ['any' => ''], 'destination' => ['any' => '']];
$rules = config_get_path('filter/rule', []);
$denied = ['ipprotocol' => 'inet46', 'tagged' => 'pfb_zta_denied', 'log' => '', 'descr' => 'smoke5744 denied'] + $block;
$port = ['destination' => ['any' => '', 'port' => '%(port)d'], 'ipprotocol' => 'inet', 'protocol' => 'tcp'] + $block;
array_unshift($rules, $denied, $port);
config_set_path('filter/rule', $rules);
$aliases = config_get_path('aliases/alias', []);
$aliases[] = ['name' => '%(alias)s', 'type' => 'host', 'address' => '%(two)s', 'descr' => '', 'detail' => ''];
config_set_path('aliases/alias', $aliases);
config_set_path('unbound/hosts', [['host' => 'one', 'domain' => '%(domain)s', 'ip' => '%(one)s'],
    ['host' => 'two', 'domain' => '%(domain)s', 'ip' => '%(two)s'],
    ['host' => 'six', 'domain' => '%(domain)s', 'ip' => '%(six)s']]);
config_set_path('%(enable)s', 'on');
config_set_path('%(pfb_dns)s', 'on');
config_set_path('%(mode)s', 'tag');
write_config('smoke 5744');
echo 'OK';
"""
PORTAL = """
require_once('captiveportal.inc');
global $cpzone, $cpzoneid;  // pfSsh.php runs this inside a function
$cpzone = 'smoke5744';
$cpzoneid = 5744;
$zone = ['zone' => $cpzone, 'zoneid' => $cpzoneid, 'interface' => 'lan', 'auth_method' => 'none', 'enable' => '',
    'allowedip' => [['ip' => '%s', 'sn' => '32', 'dir' => 'both']]];
config_set_path("captiveportal/{$cpzone}", $zone);
write_config('smoke 5744: portal');
captiveportal_configure_zone($zone);
echo 'OK';
"""
PORTAL_OFF = """
require_once('captiveportal.inc');
global $cpzone, $cpzoneid;  // pfSsh.php runs this inside a function
$cpzone = 'smoke5744';
$cpzoneid = 5744;
if (config_get_path("captiveportal/{$cpzone}") !== NULL) {
    config_del_path("captiveportal/{$cpzone}/enable");
    captiveportal_configure_zone(config_get_path("captiveportal/{$cpzone}"));
}
"""
# What the editors of the User Group and the Group Policy post for clients, as the page's administrator
POLICY = """
require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');
if (!function_exists('isAllowedPage')) { function isAllowedPage($page) { return TRUE; } }
$of = fn(string $kind): string => pfb_core_policy_clients_settings()[$kind][0]['id'] ?? '';
$no = pfb_policy_user_group_save(['name' => 'Second', 'networks' => "%(clients)s", 'loaded' => $of('userGroups')]);
$post = ['ztaMode' => '%(mode)s', 'ztaExempt' => '%(exempt)s', 'ztaShared' => '%(shared)s',
    'loaded' => $of('policies'), 'name' => 'Second', 'enabled' => 'on', 'userGroups' => [$of('userGroups')],
    'top1mCount' => '1000', 'logging' => 'disabled_log'];
$no = array_merge($no, pfb_policy_save($post + array_fill_keys(array_keys(pfb_policy_features()), 'fallthrough')));
echo $no ? implode('; ', $no) : 'OK';
"""
RESTORE = (
    PORTAL_OFF
    + """
foreach (array_combine(json_decode('%(paths)s'), json_decode(file_get_contents('%(saved)s'), TRUE)) as $path => $was) {
    if ($was === NULL) { config_del_path($path); } else { config_set_path($path, $was); }
}
write_config('smoke 5744: restore');
echo 'OK';
"""
)


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


class Net:
    """The box, its LAN client and two web servers behind the WAN, each on two addresses."""

    def __init__(self, box: SmokeVM, client: SmokeVM, two: str, port: int, blocked_port: int) -> None:
        self.box, self.client = box, client
        self.one, self.two, self.port, self.blocked_port = GUEST_TO_HOST_ALIAS, two, port, blocked_port

    def on_client(self, script: str) -> str:
        dev = "dev=$(ip -4 -o addr show | awk '/192\\.168\\.1\\./{print $2; exit}'); "
        ran = self.client.ssh("/bin/sh", "-c", dev + script, timeout=60)
        return (ran.stdout + ran.stderr).strip()

    def curl(self, src: str, dst: str, port: int) -> str:
        return f"curl -s -o /dev/null --connect-timeout 3 --interface {src} http://{dst}:{port}/; echo rc=$?"

    def reaches(self, src: str, dst: str, port: int | None = None) -> bool:
        return self.on_client(self.curl(src, dst, port or self.port)).endswith("rc=0")

    def denied(self, src: str, dst: str) -> bool:
        """Whether the administrator's rule on the tag logs a new connection, also to an address that no host has."""
        count = f"grep -c ',{src},{dst},' /var/log/filter.log"
        to = f"[{dst}]" if ":" in dst else dst
        before = self.box.ssh(count).stdout
        self.on_client(f"curl -gs -o /dev/null --connect-timeout 3 --interface {src} 'http://{to}:{self.port}/'")
        time.sleep(2)  # the log is written a moment later
        return self.box.ssh(count).stdout != before

    def pf(self) -> str:
        return self.box.ssh(
            "a=userrules/pfb_zta; for s in r T; do /sbin/pfctl -a ${a}_enforce -s$s; done; /sbin/pfctl -a $a -sr;"
            " for b in $(jot 64 0); do /sbin/pfctl -a $a/b$b -sr; done;"
            ' /sbin/pfctl -a "$a/*" -vsT'
        ).stdout

    def logged(self, log: str, tracker: str) -> list[tuple[str, str]]:
        """Client and destination of each connection that pfB-ZTA's rule logged for the reports."""
        rows = csv.reader(self.box.ssh(f"cat /var/log/pfblockerng/core/{log}").stdout.splitlines())
        return [(row[8], row[9]) for row in rows if row[1] == tracker and (row[14], row[16]) == ("pfb_zta", "pfB-ZTA")]

    def monitored(self) -> list[tuple[str, str]]:
        return self.logged("ip_match.log", "177400701")

    def rejects(self, src: str, dst: str) -> bool:
        """Whether Enforce rejects a new connection, at once."""
        return self.on_client(self.curl(src, dst, self.port)).endswith("rc=7")

    def enforced(self) -> bool:
        return "block return" in self.pf()

    def asks(self, src: str) -> str:
        """curl's exit status for the first server, right after a lookup of its name."""
        dig = f"dig +short +tries=1 +time=5 -b {src} @{FIREWALL} one.{DOMAIN}; "
        said = self.on_client(dig + self.curl(src, self.one, self.port)).split()
        return said[-1] if said[0] == self.one else f"DNS answers {said[:-1]}"

    def without_a_rule_on_the_tag(self) -> None:
        """No rule of the administrator on the tag, no portal (it blocks the second device) and no crash of Core."""
        self.box.ssh(RESET, timeout=120)
        done = h.php_eval(
            self.box,
            PORTAL_OFF
            + "$rules = array_filter(config_get_path('filter/rule', []), fn($r) => $r['descr'] !== 'smoke5744 denied');"
            "config_set_path('filter/rule', array_values($rules)); write_config('smoke 5744: no rule'); echo 'OK';",
        )
        assert "OK" in done.stdout, done.stdout + done.stderr
        h.apply_filter_sync(self.box)
        h.wait_core_api(self.box)

    def kill_core_until(self, mark: str) -> None:
        """Kill each Core as it comes up until the Outpost's crash file has mark."""
        for _ in range(12):
            pid = ""

            def up() -> bool:
                nonlocal pid
                pid = h.pfb_core_pid(self.box)
                return pid != "" or mark in self.crashes()

            h.wait_until(up, timeout=60, interval=1, what=f"no Core, and no {mark} in the crash file")
            if mark in self.crashes():
                return
            self.box.ssh(f"/bin/kill -KILL {pid}")
            h.wait_until(lambda: h.pfb_core_pid(self.box) != pid, timeout=20, interval=1, what="Core lives on")
        raise AssertionError(f"no {mark} in the crash file: {self.crashes()}")

    def crashes(self) -> str:
        return self.box.ssh("cat /var/run/pfb_core.crashes 2>/dev/null").stdout

    def status(self) -> str:
        """What DNS > General says of pfB-ZTA."""
        return h.php_eval(
            self.box,
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');"
            "echo pfb_zta_status((string) PfbConfig::read('dns/pfb_zta_mode'), pfb_dns_core_status(),"
            " pfb_core_policy_clients_settings()['policies']);",
        ).stdout

    def portal(self) -> str:
        return self.box.ssh(
            "/sbin/pfctl -a 'cpzoneid_5744_allowedhosts/*' -se; /sbin/pfctl -se; /sbin/pfctl -sr | grep -i portal"
        ).stdout


@pytest.fixture(scope="module")
def net(smoke_vm: SmokeVM, client_vm: SmokeVM) -> Iterator[Net]:
    servers = [http.server.ThreadingHTTPServer(("0.0.0.0", 0), _Handler) for _ in range(2)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    port, blocked_port = (server.server_address[1] for server in servers)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:  # the runner's own address, which the WAN reaches too
        s.connect(("192.0.2.1", 9))
        two = str(s.getsockname()[0])
    values = {
        "saved": SAVED,
        "paths": PATHS,
        "port": blocked_port,
        "one": GUEST_TO_HOST_ALIAS,
        "two": two,
        "six": SIX,
        "domain": DOMAIN,
        "enable": f"{h.CFG_GLOBAL}/enable_cb",
        "pfb_dns": h.dns_config_path("pfb_dns"),
        "mode": MODE,
        "alias": ALIAS,
    }
    h.deploy(smoke_vm)
    n = Net(smoke_vm, client_vm, two, port, blocked_port)
    hosts = f"{n.one} {n.two}"
    try:
        done = h.php_eval(smoke_vm, SETUP % values)
        assert "OK" in done.stdout, done.stdout + done.stderr
        n.on_client(
            # each interface answers ARP for its own address only
            "sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2; "
            "ip link add zta5744 link $dev type macvlan mode bridge && ip link set zta5744 up && "
            f"ip addr replace {SECOND}/24 dev zta5744 && ip rule add from {SECOND} table 5744 && "
            f"ip route replace default via {FIREWALL} dev zta5744 table 5744; "
            f"for d in {hosts}; do ip route replace $d/32 via {FIREWALL} dev $dev; done"
        )
        h.await_pfb_dns_settings(smoke_vm)
        yield n
    finally:
        try:
            n.on_client(
                f"ip rule del from {SECOND} table 5744; ip link del zta5744; ip addr del {THIRD}/24 dev $dev; "
                "sysctl -qw net.ipv4.conf.all.arp_ignore=0 net.ipv4.conf.all.arp_announce=0; "
                f"for d in {hosts}; do ip route del $d/32; done"
            )
        finally:
            for server in servers:
                server.shutdown()
            h.release_pfb_dns(smoke_vm)  # while pfBlockerNG is still on: off, no Update gives port 53 back
            done = h.php_eval(smoke_vm, RESTORE % values)
            h.tell_core_the_settings_changed(smoke_vm)
            h.apply_filter_sync(smoke_vm)
        assert "OK" in done.stdout, done.stdout + done.stderr


def test_what_is_exempt_is_never_denied(net: Net) -> None:
    # Given the administrator's rules in pf, the LAN protected, and no lookup of anybody
    h.apply_filter_sync(net.box)
    h.config_set(net.box, ZTA, "lan")
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: ":network" in net.pf(), timeout=20, interval=1, what="no internal networks in pf")
    assert not net.reaches(CLIENT_LAN_IP, net.two), f"a connection without a lookup is not denied:\n{net.pf()}"

    # When the LAN interface gets another network: pf follows, with no reload and no Core
    net.on_client(f"ip route replace {INSIDE}/32 via {FIREWALL} dev $dev")
    lan = h.php_eval(net.box, "echo get_real_interface('lan');").stdout.split()[-1]
    try:
        assert net.denied(CLIENT_LAN_IP, INSIDE), f"an address of no network of the firewall is not denied:\n{net.pf()}"
        net.box.ssh(f"/sbin/ifconfig {lan} inet {INSIDE_FIREWALL}/24 alias")
        assert not net.denied(CLIENT_LAN_IP, INSIDE), f"an internal network is denied:\n{net.pf()}"
    finally:
        net.box.ssh(f"/sbin/ifconfig {lan} inet {INSIDE_FIREWALL} -alias")
        gone = net.denied(CLIENT_LAN_IP, INSIDE)
        net.on_client(f"ip route del {INSIDE}/32")
    assert gone, f"a network that the interface has no more is still exempt:\n{net.pf()}"

    # When an alias is exempt: its address is reached, by every client, and no other is; a filter reload keeps that
    h.config_set(net.box, EXEMPT, ALIAS)
    h.apply_filter_sync(net.box)
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: "pfb_zta_exempt_to" in net.pf(), timeout=20, interval=1, what="no exempt alias in pf")
    for src in (CLIENT_LAN_IP, SECOND):
        assert net.reaches(src, net.two), f"{src} does not reach the exempt alias:\n{net.pf()}"
        assert not net.reaches(src, net.one), f"{src} reaches what is not in the alias:\n{net.pf()}"
    assert not net.reaches(CLIENT_LAN_IP, net.two, net.blocked_port), "the exemption overrides the administrator's rule"
    h.apply_filter_sync(net.box)
    assert net.reaches(CLIENT_LAN_IP, net.two), f"the reload lost the exemption:\n{net.pf()}"
    h.config_set(net.box, EXEMPT, "")
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: "pfb_zta_exempt_to" not in net.pf(), timeout=20, interval=1, what="the alias stays in pf")
    for src in (CLIENT_LAN_IP, SECOND):
        assert not net.reaches(src, net.two), f"the alias is still exempt for {src}:\n{net.pf()}"

    # When a client gets a temporary bypass: it is not held to the answers of pfB-DNS either, until the bypass ends
    feed = h.write_local_feed(net.box, "smoke5744.txt", f"{h.unique_domain('listed')}\n")
    h.inject(net.box, h.DnsblCase(aliasname=ALIAS, feed_url=feed, header=ALIAS, control=True))
    try:
        h.reload(net.box, "update")
        h.dnsbl_control_cli(net.box, "addbypass", SECOND)
        h.wait_until(lambda: "pfb_zta_exempt_from" in net.pf(), timeout=20, interval=1, what="no bypassed client in pf")
        assert net.reaches(SECOND, net.two), f"the bypassed client is denied:\n{net.pf()}"
        assert not net.reaches(CLIENT_LAN_IP, net.two), f"another client is bypassed too:\n{net.pf()}"
        h.dnsbl_control_cli(net.box, "removebypass", SECOND)
        h.wait_until(
            lambda: "pfb_zta_exempt_from" not in net.pf(), timeout=20, interval=1, what="the bypass stays in pf"
        )
        assert not net.reaches(SECOND, net.two), f"the client is still bypassed:\n{net.pf()}"
    finally:
        h.clear_dnsbl_settings(net.box)
        h.reload(net.box, "update")

    h.config_set(net.box, ZTA, "")
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: net.pf().strip() == "", timeout=20, interval=1, what="pfB-ZTA stays in pf")


def test_only_an_address_from_a_dns_reply_can_be_connected_to(net: Net) -> None:
    # Given no protected interface: the administrator's rule on the tag matches nothing
    h.apply_filter_sync(net.box)
    for src in (CLIENT_LAN_IP, SECOND):
        assert net.reaches(src, net.one) and net.reaches(src, net.two), f"{src} is blocked with pfB-ZTA off"
    assert not net.reaches(CLIENT_LAN_IP, net.one, net.blocked_port), "the administrator's port rule does not block"

    # As the Outpost relies on: pfctl lists the tables of an anchor that holds no other yet
    anchor = "userrules/smoke5744"
    listed = net.box.ssh(
        f"echo 'anchor \"*\"' | /sbin/pfctl -q -a {anchor} -f - && /sbin/pfctl -a '{anchor}/*' -vsT; rc=$?;"
        f" /sbin/pfctl -q -a {anchor} -F rules; exit $rc"
    )
    assert (listed.returncode, listed.stdout) == (0, ""), listed.stdout + listed.stderr

    # and pfctl fills a table that no rule names yet, and empties it by an empty list; rules that name it change nothing
    kept = net.box.ssh(
        f"for list in 192.0.2.1 ''; do echo $list > /tmp/smoke5744; "
        f"/sbin/pfctl -q -a {anchor} -t smoke -T replace -f /tmp/smoke5744; "
        f"echo 'table <smoke> persist' | /sbin/pfctl -q -a {anchor} -f -; "
        f'echo "[$(/sbin/pfctl -q -a {anchor} -t smoke -T show)]"; done; '
        f"/sbin/pfctl -q -a {anchor} -t smoke -T kill; rm /tmp/smoke5744"
    )
    assert kept.stdout.replace(" ", "").split() == ["[192.0.2.1]", "[]"], kept.stdout + kept.stderr

    # When the LAN is protected, before any lookup: nothing outside can be reached, and what is on the network can.
    # No filter reload is needed: pfSense's own ruleset has the anchor's place
    h.config_set(net.box, ZTA, "lan")
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: "pfb_zta_denied" in net.pf(), timeout=20, interval=1)
    held = net.pf()
    assert "pfb_zta_denied" in held, f"Core set up no tagging:\n{held}"
    assert not net.reaches(CLIENT_LAN_IP, net.one), f"a connection without a lookup is not denied:\n{held}"
    assert net.on_client(f"ping -c 1 -W 2 {FIREWALL} >/dev/null; echo rc=$?").endswith("rc=0")
    lan6 = h.get_lan_ipv6(net.box)
    pinged = net.on_client(f"ip -6 neigh flush dev $dev; ping -6 -c 3 -W 2 {lan6}; echo rc=$?")
    assert pinged.endswith("rc=0"), f"the firewall is not reached over IPv6: {pinged}"
    net.on_client(
        "bash -c 'echo x > /dev/udp/224.0.0.251/5353'; "
        "for d in 255.255.255.255 192.168.1.255; do ping -b -c 1 -W 1 $d; done"
    )
    logged = net.box.ssh(f"tail -n 300 /var/log/filter.log | grep ',{CLIENT_LAN_IP},'").stdout
    assert f",{CLIENT_LAN_IP},{net.one}," in logged, f"the denied connection is not logged:\n{logged}"
    for to in ("224.0.0.251", "255.255.255.255", "192.168.1.255"):
        assert f",{CLIENT_LAN_IP},{to}," not in logged, f"broadcast or multicast is denied:\n{logged}"

    # When the client asks for a name: its address is open as soon as the reply is there, for it alone
    asked = f"dig +short +tries=1 +time=5 -b {CLIENT_LAN_IP} @{FIREWALL} one.{DOMAIN}; "
    said = net.on_client(asked + net.curl(CLIENT_LAN_IP, net.one, net.port))
    assert said.split() == [net.one, "rc=0"], f"{said}\n{net.pf()}"
    assert not net.reaches(SECOND, net.one), "another client can use the pinhole"
    assert not net.reaches(CLIENT_LAN_IP, net.two), "another address is open"
    assert not net.reaches(CLIENT_LAN_IP, net.one, net.blocked_port), "the pinhole overrides the administrator's rule"

    # Then a filter reload keeps it
    before = net.pf()
    h.apply_filter_sync(net.box)
    assert net.pf() == before
    assert net.reaches(CLIENT_LAN_IP, net.one), f"the reload lost the pinhole:\n{before}"
    assert not net.reaches(SECOND, net.one), f"the reload opened the pinhole to another client:\n{before}"

    # When Monitor is on: each connection that is tagged as denied is in the log of the reports once, and no other is
    assert " log " not in net.pf(), f"a rule logs without Monitor:\n{net.pf()}"
    h.config_set(net.box, MODE, "monitor")
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: " log " in net.pf(), timeout=20, interval=1, what="no Monitor rule in pf")
    assert net.reaches(CLIENT_LAN_IP, net.one), f"Monitor lost the pinhole:\n{net.pf()}"
    assert not net.reaches(CLIENT_LAN_IP, net.two) and not net.reaches(SECOND, net.one)
    net.on_client(f"ping -c 1 -W 1 -I {SECOND} {net.two}")  # and what is no TCP connection
    denied = [(CLIENT_LAN_IP, net.two), (SECOND, net.one), (SECOND, net.two)]
    h.wait_until(
        lambda: set(denied) <= set(net.monitored()), timeout=30, interval=1, what=f"not all of {denied} in ip_match.log"
    )
    logged = net.box.ssh("tail -n 20 /var/log/filter.log").stdout
    ours = [pair for pair in net.monitored() if pair[1] in (net.one, net.two)]
    assert sorted(ours) == sorted(denied), f"{ours}\n{logged}\n{net.pf()}"
    # When it asks over IPv4 for a name with an IPv6 address: its own IPv6 address can connect to that one
    lan_v6 = [h.pin_client_route6(net.client, dst, lan6) for dst in (SIX, OTHER_SIX)][0]
    try:
        assert net.denied(lan_v6, SIX), f"IPv6 without a lookup is not denied:\n{net.pf()}"
        said = net.on_client(f"dig +short +tries=1 +time=5 -b {CLIENT_LAN_IP} @{FIREWALL} AAAA six.{DOMAIN}")
        assert said == SIX, said
        assert not net.denied(lan_v6, SIX), f"the client's IPv6 address has no pinhole:\n{net.pf()}"
        assert net.denied(lan_v6, OTHER_SIX), f"another IPv6 address is open:\n{net.pf()}"
    finally:
        for dst in (SIX, OTHER_SIX):
            h.unpin_client_route6(net.client, dst)
    # When the client gets another address: its first connection is denied, which tells Core of it; the next
    # ones have what the client has open
    net.on_client(f"ip addr replace {THIRD}/24 dev $dev")
    assert not net.reaches(THIRD, net.one), f"a new address is known before its first connection:\n{net.pf()}"
    h.wait_until(
        lambda: net.reaches(THIRD, net.one), timeout=30, interval=1, what="the client's new address has no pinhole"
    )
    assert not net.reaches(THIRD, net.two), f"the client's new address has more than the client:\n{net.pf()}"
    assert not net.reaches(SECOND, net.one), f"another device has it too:\n{net.pf()}"
    h.config_set(net.box, MODE, "tag")
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: " log " not in net.pf(), timeout=20, interval=1, what="the Monitor rule stays in pf")
    assert "pfb_zta_denied" in net.pf(), net.pf()

    # and so does the next Core, which knows no lookup; it opens more
    pid = h.pfb_core_pid(net.box)
    assert pid, "no Core runs"
    net.box.ssh(f"kill {pid}")
    h.wait_until(lambda: h.pfb_core_pid(net.box) not in ("", pid), timeout=60, interval=1)
    assert h.pfb_core_pid(net.box) not in ("", pid), "the Outpost started no new Core"
    h.wait_core_api(net.box)
    h.await_pfb_dns_settings(net.box)
    said = net.on_client(asked.replace("one.", "two.") + net.curl(CLIENT_LAN_IP, net.two, net.port))
    assert said.split() == [net.two, "rc=0"], f"{said}\n{net.pf()}"
    assert net.reaches(CLIENT_LAN_IP, net.one), f"the new Core lost the pinhole:\n{net.pf()}"
    assert not net.reaches(SECOND, net.one), f"the new Core opened the pinhole to another client:\n{net.pf()}"

    # When the package is removed: Core stops and leaves pf as it is, and the teardown leaves no rule and no table there
    net.box.ssh(f"{h.PFB_CORE_RC} stop")
    assert h.pfb_core_pid(net.box) == "", "Core still runs"
    assert "pfb_zta_denied" in net.pf(), "a Core that stops took the tagging away"
    h.php_eval(net.box, "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); pfb_zta_teardown();")
    assert net.pf().strip() == ""
    assert net.reaches(SECOND, net.one), "a connection is denied after the removal"
    h.config_set(net.box, ZTA, "")
    net.box.ssh(f"{h.PFB_CORE_RC} start")
    h.wait_core_api(net.box)
    h.await_pfb_dns_settings(net.box)

    # Given a Captive Portal that knows one client: it lets that one through by a tag of its own
    done = h.php_eval(net.box, PORTAL % CLIENT_LAN_IP)
    assert "OK" in done.stdout, done.stdout + done.stderr
    h.apply_filter_sync(net.box)
    assert net.reaches(CLIENT_LAN_IP, net.one), f"the portal blocks a client it knows:\n{net.portal()}"
    assert not net.reaches(SECOND, net.one), f"the portal lets a client through that it does not know:\n{net.portal()}"

    # When the LAN is protected again: the portal still lets it through, to the address from the reply only
    h.config_set(net.box, ZTA, "lan")
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: "pfb_zta_denied" in net.pf(), timeout=20, interval=1)
    said = net.on_client(asked + net.curl(CLIENT_LAN_IP, net.one, net.port))
    assert said.split() == [net.one, "rc=0"], f"{said}\n{net.portal()}\n{net.pf()}"
    assert not net.reaches(CLIENT_LAN_IP, net.two), "another address is open behind the portal"

    # When it is turned off: nothing is tagged, and pf holds no rule and no table of it
    h.config_set(net.box, ZTA, "")
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: net.pf().strip() == "", timeout=20, interval=1)
    assert net.pf().strip() == ""
    assert net.reaches(CLIENT_LAN_IP, net.two), "a connection is denied with pfB-ZTA off"


def test_enforce_rejects_until_core_cannot_run_or_the_service_stops(net: Net) -> None:
    net.without_a_rule_on_the_tag()
    h.config_set(net.box, ZTA, "lan")
    h.config_set(net.box, MODE, "tag")
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: "pfb_zta_denied" in net.pf(), timeout=20, interval=1, what="no tagging in pf")
    assert net.reaches(CLIENT_LAN_IP, net.two), f"something blocks without Enforce:\n{net.pf()}"

    # When Enforce is on: a connection without a lookup is rejected, at once, and logged as blocked
    h.config_set(net.box, MODE, "enforce")
    h.await_pfb_dns_settings(net.box)
    h.wait_until(net.enforced, timeout=20, interval=1, what="no Enforce rule in pf")
    refused = net.on_client(net.curl(CLIENT_LAN_IP, net.two, net.port))
    assert refused.endswith("rc=7"), f"not rejected (curl 7) but {refused}:\n{net.pf()}"
    blocked = (CLIENT_LAN_IP, net.two)
    h.wait_until(
        lambda: blocked in net.logged("ip_block.log", "177400702"),
        timeout=30,
        interval=1,
        what="the rejected connection is not in ip_block.log",
    )
    assert "Active: rejects" in net.status(), net.status()

    # and one to an address of a reply is let through, by the administrator's other rules
    assert net.asks(CLIENT_LAN_IP) == "rc=0", net.pf()
    assert not net.reaches(CLIENT_LAN_IP, net.one, net.blocked_port), "Enforce overrides the administrator's rule"
    h.apply_filter_sync(net.box)
    assert not net.reaches(CLIENT_LAN_IP, net.two), f"the reload lost Enforce:\n{net.pf()}"
    assert net.reaches(CLIENT_LAN_IP, net.one), f"the reload lost the pinhole:\n{net.pf()}"

    try:
        # When Core crashes until safe mode: Enforce goes on, and the DNS-only Core opens what it answers
        net.kill_core_until('"safe"')
        assert not net.reaches(CLIENT_LAN_IP, net.two), f"safe mode suspended Enforce:\n{net.pf()}"
        assert not net.reaches(SECOND, net.one), f"a device that asked nothing has a pinhole:\n{net.pf()}"
        h.wait_until(lambda: net.asks(SECOND) == "rc=0", timeout=60, interval=2, what="no pinhole in safe mode")
        h.wait_until(lambda: "Active: rejects" in net.status(), timeout=60, interval=2, what="no Enforce in safe mode")

        # When that one keeps crashing too: nothing is blocked, also not once a Core runs again, until the reset
        net.kill_core_until('"suspended"')
        h.wait_until(lambda: not net.enforced(), timeout=20, interval=1, what="Enforce is not suspended")
        assert net.reaches(CLIENT_LAN_IP, net.two), f"a connection is blocked while Enforce is suspended:\n{net.pf()}"
        assert "pfb_zta_denied" in net.pf(), f"the tagging went too:\n{net.pf()}"
        assert "Suspended since" in net.status(), net.status()
        h.wait_until(lambda: net.asks(CLIENT_LAN_IP) == "rc=0", timeout=90, interval=2, what="DNS does not come back")
        assert not net.enforced(), f"the next Core ended the suspension:\n{net.pf()}"
    finally:
        net.box.ssh(RESET, timeout=120)
    h.wait_core_api(net.box)
    h.wait_until(net.enforced, timeout=60, interval=1, what="the reset did not bring Enforce back")
    assert not net.reaches(CLIENT_LAN_IP, net.two), f"the reset did not bring Enforce back:\n{net.pf()}"

    # When the administrator stops the service: nothing is blocked until it starts again
    try:
        net.box.ssh(f"{h.PFB_CORE_RC} stop")
        assert not net.enforced(), f"Enforce outlives the service:\n{net.pf()}"
        assert net.reaches(CLIENT_LAN_IP, net.two), f"a connection is blocked without the service:\n{net.pf()}"
        assert "does not answer" in net.status(), net.status()
    finally:
        net.box.ssh(f"{h.PFB_CORE_RC} start")  # it stops first, and finds no Enforce rules: no failure either
    said = net.box.ssh("grep -c 'Enforce could not be suspended' /var/log/system.log || true").stdout.strip()
    assert said == "0", f"{said} stops say that they could not suspend Enforce"
    h.wait_core_api(net.box)
    h.wait_until(net.enforced, timeout=60, interval=1, what="the start did not bring Enforce back")
    assert not net.reaches(CLIENT_LAN_IP, net.two), f"the start did not bring Enforce back:\n{net.pf()}"

    # When it is turned off: pf holds no rule and no table of it
    h.config_set(net.box, ZTA, "")
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: net.pf().strip() == "", timeout=20, interval=1, what="pfB-ZTA stays in pf")
    assert net.reaches(CLIENT_LAN_IP, net.two), "a connection is blocked with pfB-ZTA off"


def test_a_group_policy_sets_the_mode_of_its_clients(net: Net) -> None:
    """What a policy says applies with the Update; the mode on DNS > General, that of everybody else, at once."""

    def policy(mode: str, exempt: str, clients: str = SECOND, shared: str = "") -> None:
        values = {"clients": clients, "mode": mode, "exempt": exempt, "shared": shared}
        done = h.php_eval(net.box, POLICY % values)
        assert "OK" in done.stdout, done.stdout + done.stderr
        h.reload(net.box, "update")

    # Given pfB-ZTA off on DNS > General, but with an interface, and DNSBL on
    net.without_a_rule_on_the_tag()
    h.config_set(net.box, MODE, "off")
    h.config_set(net.box, ZTA, "lan")
    feed = h.write_local_feed(net.box, "smoke5744.txt", f"{h.unique_domain('listed')}\n")
    h.inject(net.box, h.DnsblCase(aliasname=ALIAS, feed_url=feed, header=ALIAS))
    try:
        h.reload(net.box, "update")
        h.await_pfb_dns_settings(net.box)
        assert net.pf().strip() == "", f"something is in pf with pfB-ZTA off:\n{net.pf()}"

        # When a policy enforces for the second device: that one alone is rejected, but not to what the policy exempts
        policy("enforce", ALIAS)
        h.wait_until(net.enforced, timeout=30, interval=1, what="no Enforce rule in pf")
        assert net.rejects(SECOND, net.one), f"a client of the policy is not rejected:\n{net.pf()}"
        assert net.reaches(SECOND, net.two), f"what the policy exempts is denied:\n{net.pf()}"
        assert net.reaches(CLIENT_LAN_IP, net.one), f"a client without a policy is rejected:\n{net.pf()}"
        said = net.status()
        assert "Active: rejects" in said and "Only clients of a Group Policy" in said, said
        assert net.asks(SECOND) == "rc=0", net.pf()
        h.apply_filter_sync(net.box)
        assert net.reaches(SECOND, net.two), f"the reload lost the exemption:\n{net.pf()}"
        assert net.reaches(CLIENT_LAN_IP, net.two), f"the reload has everybody rejected:\n{net.pf()}"

        # When it is the other way around: everybody but the second device is rejected, and nothing is exempt
        policy("off", "")
        h.wait_until(lambda: net.pf().strip() == "", timeout=30, interval=1, what="the policy's rules stay in pf")
        h.config_set(net.box, MODE, "enforce")
        h.await_pfb_dns_settings(net.box)
        h.wait_until(net.enforced, timeout=30, interval=1, what="no Enforce rule in pf")
        assert net.rejects(CLIENT_LAN_IP, net.two), f"a client without a policy is not rejected:\n{net.pf()}"
        assert net.reaches(SECOND, net.two), f"a client of a policy that is off is rejected:\n{net.pf()}"

        # When only Monitor is left, and for the second device alone: nothing is rejected, and the log has it alone
        h.config_set(net.box, MODE, "off")
        policy("monitor", "")
        h.wait_until(lambda: "pfb_zta_monitor" in net.pf(), timeout=30, interval=1, what="no Monitor rule in pf")
        assert not net.enforced(), f"Enforce stays in pf:\n{net.pf()}"
        seen = net.monitored()
        assert net.reaches(CLIENT_LAN_IP, net.two) and net.reaches(SECOND, net.two), net.pf()
        h.wait_until(
            lambda: (SECOND, net.two) in net.monitored()[len(seen) :],
            timeout=30,
            interval=1,
            what="the connection is not in ip_match.log",
        )
        new = net.monitored()[len(seen) :]
        assert CLIENT_LAN_IP not in {client for client, _ in new}, f"a client without a policy is logged: {new}"

        # When the policy is for both and they share: what one looks up is open to the other too, and nothing else is
        both = f"{SECOND}\\n{CLIENT_LAN_IP}"
        policy("enforce", "", both, "on")
        h.wait_until(lambda: "pfb_zta_shared_to_" in net.pf(), timeout=30, interval=1, what="nothing is shared in pf")
        h.wait_until(net.enforced, timeout=30, interval=1, what="no Enforce rule in pf")
        assert net.rejects(CLIENT_LAN_IP, net.one), f"an address that nobody looked up is open:\n{net.pf()}"
        assert net.asks(SECOND) == "rc=0", net.pf()
        assert net.reaches(CLIENT_LAN_IP, net.one), f"the lookup did not count for the other client:\n{net.pf()}"
        assert net.rejects(CLIENT_LAN_IP, net.two), f"another address is open:\n{net.pf()}"

        # and it is after a filter reload, and with the next Core, which reads it back from pf
        h.apply_filter_sync(net.box)
        assert net.reaches(CLIENT_LAN_IP, net.one), f"the reload lost what is shared:\n{net.pf()}"
        pid = h.pfb_core_pid(net.box)
        net.box.ssh(f"kill {pid}")
        h.wait_until(lambda: h.pfb_core_pid(net.box) not in ("", pid), timeout=60, interval=1, what="no new Core")
        h.wait_core_api(net.box)
        h.await_pfb_dns_settings(net.box)
        h.wait_until(lambda: "Active: rejects" in net.status(), timeout=60, interval=2, what="no Enforce after it")
        assert net.reaches(CLIENT_LAN_IP, net.one), f"the new Core lost what is shared:\n{net.pf()}"

        # When they no longer share: each has its own lookups again
        policy("enforce", "", both)
        h.wait_until(lambda: "pfb_zta_shared_" not in net.pf(), timeout=30, interval=1, what="it stays shared in pf")
        assert net.rejects(CLIENT_LAN_IP, net.one), f"what was shared is still open:\n{net.pf()}"
        assert net.reaches(SECOND, net.one), f"the client that asked lost its own:\n{net.pf()}"
    finally:
        h.clear_dnsbl_settings(net.box)
        h.reload(net.box, "update")

    # Then nothing is left in pf without the policy
    h.await_pfb_dns_settings(net.box)
    h.wait_until(lambda: net.pf().strip() == "", timeout=20, interval=1, what="pfB-ZTA stays in pf")
