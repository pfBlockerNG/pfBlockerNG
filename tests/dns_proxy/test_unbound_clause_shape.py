"""Integration: the clause the package's Resolver hook (pfb_core_include.inc) adds to the Resolver's
Custom Options, in a REAL Unbound (Docker).

pfSense keeps `port: 53` and `interface: 127.0.0.1` / `::1` for a Resolver moved onto lo0. Our marked clause then sets
`port: 5354` and listens on loopback 5353 for the proxy's PROXYv2, so Unbound must hold exactly loopback 5353 and 5354
and leave loopback 53 to the proxy. unbound-checkconf accepts both a clause that does that and one that does not, so
the sockets are what is asserted, read from the container's own /proc/net (its own network namespace: no host port is
touched): every listening socket on any address, so that a wildcard listener is seen too. The texts are the fixtures
fixtures/resolver_clause*.conf: the Custom Options the hook writes, the admin's own lines, then the clause, which
tests/php/PfbCoreIncludeHookTest.php pins the hook's output against. The admin's own access-control there must win over
the grants the clause includes, as it wins over pfSense's own grants on an unmoved Resolver (Unbound applies the last
access-control for a netblock, which a client's rcode shows), and an admin's zone line without a clause header must stay
in the forward-zone pfSense writes before Custom Options.
No Docker (or an image that cannot be built) is a FAILURE, never a skip, like the other integration tests.
"""

from __future__ import annotations

import contextlib
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from test_integration_unbound import BUILD_TIMEOUT, DOCKERFILE, IMAGE, LogTail, _docker

CLAUSE = Path(__file__).parent / "fixtures" / "resolver_clause.conf"
FORWARD_CLAUSE = Path(__file__).parent / "fixtures" / "resolver_clause_forward.conf"

# What pfSense (2.8) writes for a Resolver on lo0 that forwards, then the Custom Options text, which it writes last.
PREAMBLE = """server:
    verbosity: 1
    chroot: ""
    username: ""
    pidfile: ""
    do-daemonize: no
    use-syslog: no
    logfile: ""
    do-ip6: yes
    port: 53
    interface: 127.0.0.1
    interface: ::1
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow

forward-zone:
    name: "."
    forward-addr: 192.0.2.53
"""

LOOPBACK_V4 = "0100007F"  # /proc/net/{tcp,udp}: the address as a host-order hex word
LOOPBACK_V6 = "00000000000000000000000001000000"  # /proc/net/{tcp6,udp6}: four host-order words
LISTEN = "0A"  # tcp socket state; a udp socket is simply bound


def _our_clause() -> str:
    """The Custom Options the hook writes: the admin's own lines, then its clause."""
    return CLAUSE.read_text(encoding="utf-8")


def _shown(address: str) -> str:
    return {LOOPBACK_V4: "127.0.0.1", LOOPBACK_V6: "::1", "0" * 8: "0.0.0.0", "0" * 32: "::"}.get(address, address)


def _sockets(container: str) -> set[tuple[str, str, int]]:
    """(tcp|udp, address, port) of every LISTENing tcp socket on any address, and of every bound udp socket that shares
    its address and port with one (Unbound's outgoing udp sockets are bound to the wildcard and listen for nothing)."""
    listening: set[tuple[str, str, int]] = set()
    datagram: set[tuple[str, str, int]] = set()
    for table, proto in (("tcp", "tcp"), ("tcp6", "tcp"), ("udp", "udp"), ("udp6", "udp")):
        text = _docker("exec", container, "cat", f"/proc/net/{table}").stdout
        for line in text.splitlines()[1:]:
            fields = line.split()
            address, _, port = fields[1].partition(":")
            socket_ = (proto, _shown(address), int(port, 16))
            if proto == "udp":
                datagram.add(socket_)
            elif fields[3] == LISTEN:
                listening.add(socket_)
    return listening | {socket_ for socket_ in datagram if ("tcp", *socket_[1:]) in listening}


@contextlib.contextmanager
def _unbound(conf_dir: Path) -> Iterator[str]:
    """A running Unbound on `conf_dir`/unbound.conf in its own network namespace; yields the container name."""
    probe = _docker("version", "--format", "{{.Server.Version}}")
    if probe.returncode != 0:
        pytest.fail(f"docker daemon unreachable (this must fail, not skip): {probe.stderr.strip()}")
    if _docker("image", "inspect", IMAGE).returncode != 0:
        build = _docker("build", "-t", IMAGE, "-", stdin=DOCKERFILE, timeout=BUILD_TIMEOUT)
        if build.returncode != 0:
            pytest.fail(f"cannot build the Unbound test image:\n{build.stdout}\n{build.stderr}")
    mounts = ("-v", f"{conf_dir}:/conf:ro", "-v", f"{conf_dir}/pfb:/var/unbound/pfb:ro")
    check = _docker("run", "--rm", "--network", "none", *mounts, IMAGE,
                    "unbound-checkconf", "/conf/unbound.conf")  # fmt: skip
    assert check.returncode == 0, f"unbound-checkconf rejected the configuration:\n{check.stdout}\n{check.stderr}"
    name = f"pfb-clause-shape-{uuid.uuid4().hex[:8]}"
    run = _docker(
        "run", "-d", "--rm", "--network", "none", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
        "--name", name, *mounts, IMAGE, "unbound", "-d", "-c", "/conf/unbound.conf",
    )  # fmt: skip
    if run.returncode != 0:
        pytest.fail(f"cannot start Unbound: {run.stderr}")
    tail = LogTail(name)
    try:
        tail.wait_for("start of service")  # every listener is bound before Unbound says so
        yield name
    finally:
        _docker("rm", "-f", name)
        tail.close()


def _conf_dir(tmp_path: Path, text: str) -> Path:
    """unbound.conf, and the grants pfSense writes for pfB-DNS's interfaces where the clause includes them."""
    (tmp_path / "unbound.conf").write_text(text, encoding="utf-8")
    (tmp_path / "pfb").mkdir()
    grants = "access-control: 192.0.2.0/24 allow\naccess-control: 198.51.100.0/24 allow\n"
    (tmp_path / "pfb" / "access_lists.conf").write_text(grants, encoding="utf-8")
    return tmp_path


def test_the_clause_is_marked_and_moves_unbound_to_5354() -> None:
    clause = _our_clause()
    assert "\nserver:\n# pfBlockerNG DNS proxy\n# takeover {" in clause, clause
    assert "}\nport: 5354\n" in clause, clause
    assert clause.endswith("\n# end pfBlockerNG DNS proxy\n"), clause


def test_without_our_clause_unbound_holds_loopback_53(tmp_path: Path) -> None:
    """The premise: pfSense's own preamble puts Unbound on loopback 53, the port the proxy needs for the firewall."""
    with _unbound(_conf_dir(tmp_path, PREAMBLE)) as name:
        sockets = _sockets(name)
    assert {("tcp", "127.0.0.1", 53), ("udp", "127.0.0.1", 53), ("tcp", "::1", 53), ("udp", "::1", 53)} <= sockets, (
        sockets
    )


def test_with_our_clause_unbound_holds_only_loopback_5353_and_5354(tmp_path: Path) -> None:
    """Our clause moves Unbound to 5354 and adds the PROXYv2 port 5353; loopback 53 is left free for the proxy."""
    with _unbound(_conf_dir(tmp_path, PREAMBLE + "\n" + _our_clause())) as name:
        sockets = _sockets(name)
    expected = {
        (proto, host, port) for proto in ("tcp", "udp") for host in ("127.0.0.1", "::1") for port in (5353, 5354)
    }
    assert sockets == expected, f"listening sockets: {sorted(sockets)}; expected {sorted(expected)}"


def test_a_wildcard_listener_is_seen_by_the_enumeration_that_pins_the_clause(tmp_path: Path) -> None:
    """A check that looked at loopback only would accept a clause that also listened on every address."""
    stray = "\nserver:\ninterface: 0.0.0.0@5399\n"
    with _unbound(_conf_dir(tmp_path, PREAMBLE + "\n" + _our_clause() + stray)) as name:
        sockets = _sockets(name)
    assert {("tcp", "0.0.0.0", 5399), ("udp", "0.0.0.0", 5399)} <= sockets, sorted(sockets)


# A DNS client inside the container: one TCP query for localhost. (Unbound answers it itself) through the PROXYv2 port,
# with the header naming the client address given; prints the reply's rcode.
_ASK = r"""
import socket, struct, sys
source = bytes(int(octet) for octet in sys.argv[1].split("."))
header = b"\r\n\r\n\x00\r\nQUIT\n" + bytes([0x21, 0x11]) + struct.pack("!H", 12) + source + bytes([127, 0, 0, 1])
header += struct.pack("!HH", 40000, 5353)
query = struct.pack("!HHHHHH", 0x4303, 0x0100, 1, 0, 0, 0) + b"\x09localhost\x00" + struct.pack("!HH", 1, 1)
with socket.create_connection(("127.0.0.1", 5353), timeout=5) as conn:
    conn.sendall(header + struct.pack("!H", len(query)) + query)
    reply = b""
    while len(reply) < 6:
        chunk = conn.recv(512)
        if not chunk:
            break
        reply += chunk
print(reply[5] & 0x0F if len(reply) >= 6 else "no reply")
"""


def _rcode(container: str, client: str) -> str:
    result = _docker("exec", container, "python3", "-c", _ASK, client)
    assert result.returncode == 0, f"the client failed: {result.stdout}\n{result.stderr}"
    return result.stdout.strip()


def test_the_admins_own_refusal_wins_over_the_grant_the_clause_includes(tmp_path: Path) -> None:
    """pfSense's grants allow 192.0.2.0/24 and 198.51.100.0/24; the admin's Custom Options refuse 192.0.2.0/24."""
    with _unbound(_conf_dir(tmp_path, PREAMBLE + "\n" + _our_clause())) as name:
        refused, granted = _rcode(name, "192.0.2.7"), _rcode(name, "198.51.100.7")
    assert (refused, granted) == ("5", "0"), f"rcode of the refused client {refused}, of the granted one {granted}"


def test_an_admins_zone_line_without_a_header_stays_in_the_forward_zone_before_the_clause(tmp_path: Path) -> None:
    """Forwarding on (the preamble ends in its forward-zone), Custom Options `forward-first: yes`: Unbound accepts."""
    with _unbound(_conf_dir(tmp_path, PREAMBLE + "\n" + FORWARD_CLAUSE.read_text(encoding="utf-8"))) as name:
        sockets = _sockets(name)
    assert ("tcp", "127.0.0.1", 5354) in sockets, sorted(sockets)
