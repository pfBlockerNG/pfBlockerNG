"""Live-VM smoke for whoisconvert()'s ASN branch on the appliance's own awk (issue #4605).

The shellspec suite covers the same function with the host's tools. This module runs
``pfblockerng.sh whoisconvert`` on pfSense against a synthetic IPinfo-shaped asn.csv, so no
IPinfo token is needed; any asn.csv already on the box is put back afterwards.

DESELECTED from the default ``python -m pytest`` (``--ignore=tests/smoke``). Run with::

    python -m pytest tests/smoke/test_smoke_whoisconvert_asn.py -m smoke --override-ini="addopts="
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM

pytestmark = pytest.mark.smoke

_GEOIP_DIR = "/usr/local/share/GeoIP"
_ASN_CSV = f"{_GEOIP_DIR}/asn.csv"
_ASN_CSV_SAVED = f"{_ASN_CSV}.smoke-saved"
_ORIG_DIR = "/var/db/pfblockerng/original"
_ALIAS = "SmokeAsnMulti"

# start_ip,end_ip,asn,name,domain (RFC 5737/3849 ranges, private-use AS numbers). AS64500 owns
# 203.0.113.0/24 and 2001:db8::; its other ranges are row-shaped lines inside a quoted name.
_MULTILINE_CSV = (
    "start_ip,end_ip,asn,name,domain\n"
    '203.0.113.0,203.0.113.63,AS64500,Stray 5" Net,example.net\n'
    '198.51.100.128,198.51.100.191,AS64503,"Example Org\r\n'
    '192.0.2.0,192.0.2.15,AS64500,Ltd",example.org\r\n'
    '198.51.100.192,198.51.100.255,AS64503,"Three ""Lines""\n'
    "192.0.2.16,192.0.2.31,AS64500,line,example.org\n"
    "2001:db8:2::,2001:db8:2::ffff,AS64500,line,example.org\n"
    'Ltd",example.org\n'
    '203.0.113.64,203.0.113.127,AS64500,"Own\n'
    '192.0.2.64,192.0.2.79,AS64500,end",example.org\n'
    "2001:db8::,2001:db8::ffff,AS64500,V6Net,example.net\n"
    '203.0.113.128,203.0.113.191,AS64500,QuotedDomain,"example.net"\r\n'
    "203.0.113.192,203.0.113.255,AS64500,LastRow,example.net\n"
)


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    """Deploy the branch .pkg once and keep any asn.csv already on the box."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    smoke_vm.ssh(f"mkdir -p {_GEOIP_DIR} {_ORIG_DIR}; if [ -e {_ASN_CSV} ]; then mv {_ASN_CSV} {_ASN_CSV_SAVED}; fi")
    try:
        yield smoke_vm
    finally:
        smoke_vm.ssh(f"rm -f {_ASN_CSV} {_ORIG_DIR}/{_ALIAS}_v[46].*")
        smoke_vm.ssh(f"if [ -e {_ASN_CSV_SAVED} ]; then mv {_ASN_CSV_SAVED} {_ASN_CSV}; fi")
        h.collect_host_diagnostics(smoke_vm)


@pytest.mark.timeout(300)
@pytest.mark.parametrize(
    ("vtype", "expected"),
    [
        (
            "_v4",
            "203.0.113.0-203.0.113.63\n203.0.113.64-203.0.113.127\n"
            "203.0.113.128-203.0.113.191\n203.0.113.192-203.0.113.255\n",
        ),
        ("_v6", "2001:db8::-2001:db8::ffff\n"),
    ],
    ids=["v4", "v6"],
)
def test_whoisconvert_asn_skips_lines_inside_a_quoted_name(deployed_vm: SmokeVM, vtype: str, expected: str) -> None:
    """Scenario: on the appliance, a line inside a quoted multi-line name is not a row.

    Given an asn.csv with two- and four-line quoted names whose inner lines read like AS64500
      rows, AS64500's own row opening one, a bare quote inside an unquoted name, and CRLF,
    When whoisconvert runs for AS64500 as an IPv4 or an IPv6 list,
    Then the list holds exactly AS64500's own ranges of that family.
    """
    alias = f"{_ALIAS}{vtype}"
    staged = subprocess.run(
        deployed_vm.ssh_argv("tee", _ASN_CSV), input=_MULTILINE_CSV.encode(), capture_output=True, timeout=30
    )
    assert staged.returncode == 0, f"could not stage {_ASN_CSV}: rc={staged.returncode} {staged.stderr!r}"

    run = deployed_vm.ssh(h.PFB_SH, "whoisconvert", alias, vtype, "AS64500", timeout=120)
    assert run.returncode == 0, f"whoisconvert failed: rc={run.returncode} {run.stdout!r} {run.stderr!r}"

    got = deployed_vm.ssh(f"cat {_ORIG_DIR}/{alias}.orig").stdout
    assert got == expected, f"{alias}.orig: expected {expected!r}, got {got!r}; stdout={run.stdout!r}"
    failed = deployed_vm.ssh(f"ls {_ORIG_DIR}/{alias}.fail").returncode == 0
    assert not failed, f"whoisconvert marked {alias} as failed; stdout={run.stdout!r}"
