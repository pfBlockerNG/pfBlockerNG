"""Live-VM smoke coverage for the AWS region pre-script's checks under FreeBSD's own sh, awk and jq.

The shell spec (``tests/shell/ip_pre_aws_spec.sh``) runs the script on Linux with dash, mawk and
jq. These cases run the INSTALLED script (``/usr/local/pkg/pfblockerng/list_scripts/``) on the
appliance, so the IPv6 group check (an awk program) and the stream filter (a jq program) are
proven with the awk and jq the package really runs with:

* the IPv6 check keeps a prefix only when each group is 1 to 4 hex digits with at most one
  ``::``, drops and counts the rest;
* a document of only bad IPv6 shapes fails and leaves the input as it was (the last good list);
* an entry whose ``region`` is missing or not a string is dropped and counted, with a region
  filter and for all regions.
"""

from __future__ import annotations

import os
import shlex
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM

pytestmark = pytest.mark.smoke

SCRIPTS = "/usr/local/pkg/pfblockerng/list_scripts"
WORK = "/tmp/pfb_smoke_aws_prescript.json"

V6_MIXED = (
    '{"prefixes":[],"ipv6_prefixes":['
    + ",".join(
        f'{{"ipv6_prefix":"{p}","region":"af-south-1"}}'
        for p in (
            "2001:db8::/32",
            "::/0",
            "::1/128",
            "2001:0db8:0000:0000:0000:0000:0000:0001/128",
            "fe80::1:2/64",
            "1::/16",
            "2001:DB8:5::/48",
            "1:2:3:4:5:6:7::/112",
            "2001:db8:::/48",
            "12345::/64",
            ":::::::::/64",
            "1.2.3.4:/0",
            ":/0",
            "1::2::3/64",
            "1:2:3:4:5:6:7/112",
            "1:2:3:4:5:6:7:8:9/128",
            "1:2:3:4::5:6:7:8/128",
            "2001:db8:g::/48",
        )
    )
    + "]}"
)
V6_KEPT = [
    "1:2:3:4:5:6:7::/112",
    "1::/16",
    "2001:0db8:0000:0000:0000:0000:0000:0001/128",
    "2001:DB8:5::/48",
    "2001:db8::/32",
    "::/0",
    "::1/128",
    "fe80::1:2/64",
]
V6_ALL_BAD = (
    '{"prefixes":[],"ipv6_prefixes":['
    + ",".join(
        f'{{"ipv6_prefix":"{p}","region":"af-south-1"}}'
        for p in ("2001:db8:::/48", "12345::/64", ":::::::::/64", "1.2.3.4:/0", ":/0")
    )
    + "]}"
)
REGIONLESS = (
    '{"prefixes":[{"ip_prefix":"10.0.0.0/24","region":"af-south-1"},{"ip_prefix":"10.1.0.0/24"},'
    '{"ip_prefix":"10.2.0.0/24","region":7},{"ip_prefix":"10.3.0.0/24","region":null},'
    '{"ip_prefix":"10.4.0.0/24","region":{"name":"af-south-1"}},{"ip_prefix":"10.5.0.0/24","region":["af-south-1"]}],'
    '"ipv6_prefixes":[]}'
)


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    """Deploy the branch .pkg once, so the scripts run are the ones it installs."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    try:
        yield smoke_vm
    finally:
        h.collect_host_diagnostics(smoke_vm)


def _run(vm: SmokeVM, script: str, document: str, family: str) -> tuple[int, str, str]:
    """Write document to the guest, run the installed script on it, and return its status, output and the file after."""
    command = (
        f"printf '%s' {shlex.quote(document)} > {WORK} && "
        f"sh {SCRIPTS}/{script} {WORK} {family} 2>&1; echo \"status=$?\"; echo '--- file'; cat {WORK}; rm -f {WORK}"
    )
    result = vm.ssh(command, timeout=60)
    assert result.returncode == 0, f"ssh failed: rc={result.returncode} stderr={result.stderr!r}"
    head, _, after = result.stdout.partition("--- file\n")
    lines = head.splitlines()
    status = int(lines[-1].removeprefix("status="))
    return status, "\n".join(lines[:-1]), after


def test_aws_prescript_keeps_only_v6_prefixes_of_valid_groups(deployed_vm: SmokeVM) -> None:
    """Under the appliance's awk and jq: 8 valid IPv6 forms kept, 10 bad shapes dropped and counted."""
    status, output, after = _run(deployed_vm, "ip_pre_AWS_AF.sh", V6_MIXED, "_v6")
    assert status == 0, f"status {status}, output {output!r}"
    assert "dropped 10 " in output, f"expected 'dropped 10', got {output!r}"
    assert after.splitlines() == V6_KEPT, f"expected {V6_KEPT}, got {after.splitlines()}"


def test_aws_prescript_keeps_the_input_when_no_v6_line_is_a_prefix(deployed_vm: SmokeVM) -> None:
    """A document of only bad IPv6 shapes fails, and the file it was given is left as it was."""
    status, output, after = _run(deployed_vm, "ip_pre_AWS_AF.sh", V6_ALL_BAD, "_v6")
    assert status != 0, f"expected a failure, got status 0, output {output!r}"
    assert "no prefixes matched" in output, f"expected 'no prefixes matched', got {output!r}"
    assert after == V6_ALL_BAD, f"expected the input untouched, got {after!r}"


@pytest.mark.parametrize("script", ["ip_pre_AWS_AF.sh", "ip_pre_AWS_ALL_REGIONS.sh"])
def test_aws_prescript_drops_an_entry_without_a_string_region(deployed_vm: SmokeVM, script: str) -> None:
    """An entry whose region is missing, a number, null, an object or an array is dropped and counted."""
    status, output, after = _run(deployed_vm, script, REGIONLESS, "_v4")
    assert status == 0, f"status {status}, output {output!r}"
    assert "dropped 5 " in output, f"expected 'dropped 5', got {output!r}"
    assert after.splitlines() == ["10.0.0.0/24"], f"expected only 10.0.0.0/24, got {after.splitlines()}"
