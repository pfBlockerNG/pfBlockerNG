"""Live test of a package built from ``release/3.3`` (issues #6753, #6761).

That branch has no live tests, so ``release-line-smoke.yml`` builds its package and runs this module from
``devel`` against it, on the newest pfSense image. The marker is its own: no other run selects this module, as
the package of ``devel`` runs its Update in Core and does not have the PHP lookup used here.

One Update has two lists that hold a network, then a feed that cannot be downloaded and whose host has an
address in the listed IPv6 network, then one more list. The Update looks up which list holds that address; this
ended with ``Class "Net_IPv6" not found`` on pfSense 26.10 (#6741), and the later list was never loaded.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer

pytestmark = [pytest.mark.release_3_3, pytest.mark.timeout(600)]

V4_NET, V4_HOST = "192.0.2.0/24", "192.0.2.77"
V6_NET, V6_HOST = "2606:4700:7777::/48", "2606:4700:7777::1111"
LATER_NET = "2606:4700:8888::/48"
ERROR_LOG = "/var/log/pfblockerng/error.log"
PHP_FATAL = re.compile(r".*(?:PHP ERROR: Type: 1,|Fatal error|Uncaught ).*")


@pytest.fixture(autouse=True, scope="module")
def _pfb_module_baseline() -> Iterator[None]:
    """Replace conftest's reset after a module: it calls Core, which 3.3 does not have, and this VM is not reused."""
    yield


@pytest.fixture(scope="module")
def failed_host() -> str:
    return h.unique_domain("failedfeed")


@pytest.fixture(scope="module")
def update(smoke_vm: SmokeVM, stub_dns: _StubDnsServer, failed_host: str) -> subprocess.CompletedProcess[str]:
    """Install the package and run one Update over the four lists; the tests judge its result."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    h.use_system_dns_upstream(vm)  # before the package: with one installed, this helper calls functions 3.3 lacks
    h.deploy(vm)
    stub_dns.set_records(failed_host, aaaa=(V6_HOST,))
    # Nothing answers at the public V6_HOST, and no packet to it may leave the box.
    route = vm.ssh("/sbin/route", "-6", "add", "-host", V6_HOST, "::1", "-blackhole")
    assert route.returncode == 0, f"blackhole route: {route.stdout} {route.stderr}"

    def case(name: str, family: str, url: str) -> h.IpCase:
        return h.IpCase(aliasname=name, header=name, family=family, action="Deny_Outbound", feed_url=url)

    h.inject_ip_lists(
        vm,
        [
            case("Net4", "v4", h.write_local_feed(vm, "net4.txt", f"{V4_NET}\n")),
            case("Net6", "v6", h.write_local_feed(vm, "net6.txt", f"{V6_NET}\n")),
            case("Failed6", "v6", f"http://{failed_host}/list.txt"),
            case("Later6", "v6", h.write_local_feed(vm, "later6.txt", f"{LATER_NET}\n")),
        ],
    )
    return vm.ssh(h.PHP_BIN, h.PFB_CLI, "update", timeout=400)


def test_update_goes_on_after_the_failed_feed(
    smoke_vm: SmokeVM, update: subprocess.CompletedProcess[str], failed_host: str
) -> None:
    """The Update ends without a PHP fatal error, names the list that holds the failed host's address, and loads
    the list after the failed one."""
    output = update.stdout + update.stderr
    assert update.returncode == 0, f"Update: rc={update.returncode} {output[-2000:]}"
    php_log = h.read_log_file(smoke_vm, h.php_error_log_path(smoke_vm))
    fatal = PHP_FATAL.findall(output + php_log)
    assert fatal == [], f"PHP fatal error: {fatal}"

    log = h.read_log_file(smoke_vm, ERROR_LOG)
    assert "Failed6_v6 ] Download FAIL" in log, f"error.log has no failed download: {log[-1500:]}"
    found = f"[ {V6_HOST} ] Firewall IP block found in: [ Net6_v6 | {V6_NET} ] for HOST:{failed_host}!"
    assert found in log, f"error.log does not name the list that holds {V6_HOST}: {log[-1500:]}"

    # The Update asks pfSense to reload the filter and does not wait for it. Starting a reload here would hide an
    # Update that did not ask.
    h.wait_until(
        lambda: smoke_vm.ssh(h.PFCTL, "-t", "pfB_Later6_v6", "-T", "show").returncode == 0,
        timeout=90,
        what="the Update's own filter reload creates the tables",
    )
    for alias, net in (("pfB_Net4_v4", V4_NET), ("pfB_Net6_v6", V6_NET), ("pfB_Later6_v6", LATER_NET)):
        members = h.pfctl_table_members(smoke_vm, alias)
        assert members == [net], f"{alias}: expected [{net!r}], got {members}"


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        (V4_HOST, ["Net4_v4", V4_NET]),
        (V6_HOST, ["Net6_v6", V6_NET]),
        ("198.51.100.7", ["Unknown", "Unknown"]),
        ("2606:4700:aaaa::1", ["Unknown", "Unknown"]),
    ],
)
def test_lookup_names_the_list(
    smoke_vm: SmokeVM, update: subprocess.CompletedProcess[str], address: str, expected: list[str]
) -> None:
    """The lookup that the Alerts page and the IP log use names the list and the network that hold an address."""
    result = h.php_eval(
        smoke_vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); pfb_global();\n"
        f"echo '<<<' . json_encode(find_reported_header('{address}', \"{{$pfb['denydir']}}/*.txt\")) . '>>>';",
    )
    answer = re.search(r"<<<(\[.*\])>>>", result.stdout)
    assert answer, f"the lookup of {address} gave no answer: {(result.stdout + result.stderr)[-1500:]}"
    assert json.loads(answer.group(1)) == expected
