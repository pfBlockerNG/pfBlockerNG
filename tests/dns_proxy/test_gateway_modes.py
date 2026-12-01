"""pfB-DNS's modes through the REAL Go gateway, the REAL decider and a real Unbound in Docker (issue #3513).

DNSBL off is the gateway's `NoModule` (with `ReplyLog`): the decider boots no pfb_unbound.py, a name on a feed is
Unbound's own answer, the Resolver ACL is still enforced before any forward, and with the DNS Reply Logging preference
on each reply is one row of the existing DNS Reply log. (The upstream observer of DNSBL on with the Resolver forwarding
went in #4303.)
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import subprocess
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import dnswire
import pytest
from dot_helpers import control_socket, dot_exchange, make_certificate, write_certificate_file
from frontend_constants import BLOCKED, REPO_ROOT
from frontend_helpers import build_query
from test_gateway_e2e import ACL_FILE, Running, _answers, _gateway_process, _tcp, _udp, gateway_binary  # noqa: F401
from test_integration_unbound import (  # noqa: F401  (fixtures: the Docker Unbound)
    ALLOWED_CLIENT,
    ALLOWED_CLIENT_TCP,
    EDE_BLOCKED,
    NXDOMAIN,
    REFUSED_CLIENT,
    RunningUnbound,
    unbound,
)

ROWS = json.loads((REPO_ROOT / "tests" / "fixtures" / "dns_reply_standalone_rows.json").read_text(encoding="utf-8"))
UNBOUNDS_ANSWER_FOR_BLOCKED = (BLOCKED, dnswire.TYPE_A, bytes([192, 0, 2, 99]))
STAMP = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")

StartGateway = Callable[..., Running]


def _fresh(prefix: str) -> str:
    """A name nothing has asked for yet: Unbound's cache would answer a repeat without asking upstream."""
    return f"{prefix}-{uuid.uuid4().hex[:10]}.example."


@pytest.fixture
def no_module_dir(tmp_path: Path) -> Path:
    """What NoModule is given: nothing there, no pfb_unbound.py, ini, manifest or feed."""
    return tmp_path / "no-module-here"


@pytest.fixture
def start_gateway(gateway_binary: Path, unbound: RunningUnbound, tmp_path: Path) -> Iterator[StartGateway]:
    """start(module_dir, config, paths=..., behind=...): the gateway serving `config` (dns.Config fields) in front
    of `behind` (the plain Unbound by default)."""
    stack = contextlib.ExitStack()
    started = 0

    def start(
        module_dir: Path,
        config: dict[str, Any],
        paths: dict[str, str] | None = None,
        behind: RunningUnbound | None = None,
    ) -> Running:
        nonlocal started
        started += 1
        rig = tmp_path / f"gateway-{started}"
        rig.mkdir()
        process, log_dir = stack.enter_context(
            _gateway_process(gateway_binary, module_dir, behind or unbound, rig, ACL_FILE, config, paths=paths)
        )
        return Running(process, process.server(), log_dir)

    try:
        yield start
    finally:
        stack.close()


# --- DNSBL off ---------------------------------------------------------------------------------------------


def test_with_dnsbl_off_a_listed_name_is_unbounds_own_answer_and_unbound_logs_the_real_client(
    start_gateway: StartGateway, no_module_dir: Path, unbound: RunningUnbound
) -> None:
    mark = unbound.tail.mark()
    pfb_dns = start_gateway(no_module_dir, {"NoModule": True})
    udp = _udp(pfb_dns.server, BLOCKED, ALLOWED_CLIENT)
    tcp = _tcp(pfb_dns.server, BLOCKED, ALLOWED_CLIENT_TCP)

    for reply in (udp, tcp):
        assert _answers(reply) == [UNBOUNDS_ANSWER_FOR_BLOCKED], "Unbound's answer, not the DNSBL block"
    logged = unbound.tail.wait_for(f"{ALLOWED_CLIENT_TCP} {BLOCKED} A IN", since=mark)
    assert any(f"{ALLOWED_CLIENT} {BLOCKED} A IN" in line for line in logged)
    assert not any(f"127.0.0.1 {BLOCKED}" in line for line in logged), "the client, not the gateway"
    assert not no_module_dir.exists(), "the decider needed no module directory at all"


def test_with_dnsbl_off_the_resolver_acl_still_refuses_before_anything_is_forwarded(
    start_gateway: StartGateway, no_module_dir: Path, unbound: RunningUnbound
) -> None:
    pfb_dns = start_gateway(no_module_dir, {"NoModule": True})
    mark = unbound.tail.mark()

    for send in (_udp, _tcp):
        parsed = dnswire.parse(send(pfb_dns.server, BLOCKED, REFUSED_CLIENT))
        assert (parsed.rcode, parsed.answers) == (5, []), "REFUSED from the gateway's own early ACL"
    assert _answers(_udp(pfb_dns.server, BLOCKED, ALLOWED_CLIENT)) == [UNBOUNDS_ANSWER_FOR_BLOCKED]  # the barrier
    logged = unbound.tail.wait_for(f"{ALLOWED_CLIENT} {BLOCKED} A IN", since=mark)
    assert not any(REFUSED_CLIENT in line for line in logged), "the refused client never reached Unbound"


def test_with_dnsbl_off_dot_forwards_a_listed_name_and_unbound_logs_the_tls_client(
    start_gateway: StartGateway, no_module_dir: Path, unbound: RunningUnbound, tmp_path: Path
) -> None:
    crt, key = make_certificate(tmp_path)
    pem = write_certificate_file(tmp_path, crt, key)
    mark = unbound.tail.mark()
    with control_socket() as ctl:
        pfb_dns = start_gateway(
            no_module_dir,
            {"NoModule": True, "DoTListen": ["127.0.0.1"], "DoTPort": 0},
            {"TLSPEM": str(pem), "CtlSocket": str(ctl)},
        )
        reply = asyncio.run(
            dot_exchange(
                pfb_dns.process.listening("dot"),
                build_query(BLOCKED),
                tmp_path / "server.crt",
                source=ALLOWED_CLIENT_TCP,
            )
        )[0]

    assert _answers(reply) == [UNBOUNDS_ANSWER_FOR_BLOCKED], "Unbound's answer, not the DNSBL block"
    logged = unbound.tail.wait_for(f"{ALLOWED_CLIENT_TCP} {BLOCKED} A IN", since=mark)
    assert not any(f"127.0.0.1 {BLOCKED}" in line for line in logged), "the TLS client, not the gateway"
    assert not no_module_dir.exists(), "the decider needed no module directory at all"


def _reply_rows(running: Running) -> list[str]:
    path = running.log_dir / "dns_reply.log"
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def test_with_dnsbl_off_and_reply_logging_on_the_reply_is_one_row_the_reports_tab_reads(
    start_gateway: StartGateway, no_module_dir: Path, unbound: RunningUnbound
) -> None:
    name = _fresh("replylog")
    unbound.zone[(name, dnswire.TYPE_A)] = [f"{name} 300 IN A 192.0.2.77"]
    pfb_dns = start_gateway(no_module_dir, {"NoModule": True, "ReplyLog": True})

    reply = _udp(pfb_dns.server, name, ALLOWED_CLIENT)
    pfb_dns.process.stop()  # the decider flushes the rows it still holds when the gateway ends its session

    assert _answers(reply) == [(name, dnswire.TYPE_A, bytes([192, 0, 2, 77]))]
    [line] = _reply_rows(pfb_dns)
    fields = line.split(",")
    assert STAMP.match(fields[1]), f"stamped as the module stamps: {fields[1]!r}"
    [expected] = ROWS["rows"]["a"]  # the row the PHP viewer tests read, for a reply of this shape
    shaped = [*expected.split(","), "UDP", pfb_dns.server[0], ""]
    shaped[1], shaped[6], shaped[7] = fields[1], name.rstrip("."), ALLOWED_CLIENT
    assert fields == shaped, "the existing row, with the name and the real client of this query"
    php = "echo json_encode(fgetcsv(STDIN, 0, ',', '\"', ''));"  # the Reports readers' own call
    parsed = json.loads(
        subprocess.run(["php", "-r", php], input=line, capture_output=True, check=True, text=True).stdout
    )
    assert len(parsed) == 13 and parsed[0] == "DNS-reply" and parsed[10:] == ["UDP", pfb_dns.server[0], ""]


def test_with_dnsbl_off_and_reply_logging_off_no_log_is_written(
    start_gateway: StartGateway, no_module_dir: Path
) -> None:
    pfb_dns = start_gateway(no_module_dir, {"NoModule": True})

    assert _answers(_udp(pfb_dns.server, BLOCKED, ALLOWED_CLIENT)) == [UNBOUNDS_ANSWER_FOR_BLOCKED]
    pfb_dns.process.stop()

    assert sorted(path.name for path in pfb_dns.log_dir.iterdir()) == [], "not a log file was created"
