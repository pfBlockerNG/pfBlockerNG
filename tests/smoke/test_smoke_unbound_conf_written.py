"""An installation leaves the Resolver with the configuration pfSense wrote, and a LAN client gets its answer.

When /var/unbound is not complete, the package keeps the name unbound.conf with a file Unbound does not start with.
pfSense then writes its files again. All slow VM I/O is in the module fixture; each test judges one part of it.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator

import pytest

from . import helpers as h
from .conftest import STUB_DNS_A, SmokeVM, _StubDnsServer
from .test_smoke_dns_proxy import _query

pytestmark = pytest.mark.smoke

ROOT = "/var/unbound"
CONF = f"{ROOT}/unbound.conf"
# What is changed in the folder before the package is installed
BEFORE_THE_INSTALLATION = {
    "complete": "true",
    "no unbound.conf": f"rm {CONF}",
    "no access list": f"rm {ROOT}/access_lists.conf",
    "no remote control": f"rm {ROOT}/remotecontrol.conf",
    "second name": f"ln {ROOT}/host_entries.conf {ROOT}/.second",
}
STATE = (
    f"stat -f '%Su %N' {CONF}; grep -c '^server:' {CONF}; grep -c access-control: {ROOT}/access_lists.conf;"
    f" grep -c '^remote-control:' {ROOT}/remotecontrol.conf; rm -f {ROOT}/.second"
)


@pytest.fixture(scope="module")
def seen(smoke_vm: SmokeVM, client_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[dict[str, str]]:  # noqa: ARG001
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    out: dict[str, str] = {}

    def record(name: str, step: Callable[[], str]) -> None:
        try:
            out[name] = step()
        except Exception as exc:  # noqa: BLE001 -- each part is judged by its own test
            out[name] = f"RAISED {type(exc).__name__}: {exc}"
        print(f"\n[unbound-conf] ===== {name} =====\n{out[name]}", flush=True)

    def client() -> str:
        name = h.unique_domain("client")
        answer, raw = _query(client_vm, name)
        return "client-answered" if h.resolves_to(answer, STUB_DNS_A) else f"{name}: {answer}\n{raw}"

    def installation(change: str) -> str:
        h.undeploy(vm)
        before = client()
        changed = vm.ssh(change)
        h.deploy(vm)
        state = vm.ssh(STATE)
        return f"before: {before}\nchange rc={changed.returncode}\n{state.stdout}{state.stderr}after: {client()}"

    def held() -> str:
        """The file itself, without the package's next step: neither Unbound nor pfSense's start takes it."""
        shell = vm.ssh(
            f"rm {CONF}; /usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache own; cat {CONF};"
            f" /usr/local/sbin/unbound-checkconf {CONF}; echo check=$?;"
            " pkill -TERM -x unbound; for i in $(jot 30); do pgrep -x unbound >/dev/null || break; sleep 1; done"
        )
        started = h.php_eval(
            vm,
            "require_once('service-utils.inc'); require_once('unbound.inc'); unbound_control('start'); echo 'PHP-OK';",
        )
        running = vm.ssh("sleep 3; pgrep -x unbound; echo running=$?")
        return f"{shell.stdout}{shell.stderr}{started.stdout[-300:]}\n{running.stdout}"

    def written_again() -> str:
        h.php_eval(vm, "require_once('unbound.inc'); services_unbound_configure(false);", timeout=180.0)
        h.wait_unbound_ready(vm)
        return client()

    h.deploy(vm)
    h.use_system_dns_upstream(vm)
    for name, change in BEFORE_THE_INSTALLATION.items():
        record(name, lambda change=change: installation(change))  # type: ignore[misc]
    record("held", held)
    record("written again", written_again)
    try:
        yield out
    finally:
        h.deploy(vm)


@pytest.mark.parametrize("name", list(BEFORE_THE_INSTALLATION))
def test_a_lan_client_is_answered_after_the_installation(seen: dict[str, str], name: str) -> None:
    got = seen[name]
    assert "before: client-answered\nchange rc=0\n" in got, got
    assert got.endswith("after: client-answered"), got


@pytest.mark.parametrize("name", list(BEFORE_THE_INSTALLATION))
def test_pfsense_wrote_a_complete_configuration(seen: dict[str, str], name: str) -> None:
    lines = seen[name].splitlines()
    assert f"root {CONF}" in lines, seen[name]
    counts = lines[lines.index(f"root {CONF}") + 1 :][:3]
    assert len(counts) == 3 and all(count.isdigit() and int(count) > 0 for count in counts), seen[name]


def test_unbound_does_not_start_before_pfsense_wrote_the_configuration(seen: dict[str, str]) -> None:
    got = seen["held"]
    assert "check=1\n" in got and "PHP-OK" in got and got.endswith("\nrunning=1\n"), got


def test_the_resolver_is_back_once_pfsense_wrote_it(seen: dict[str, str]) -> None:
    assert seen["written again"] == "client-answered", seen["written again"]
