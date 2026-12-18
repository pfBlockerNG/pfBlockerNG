"""Live-VM smoke for asn_table() reading asn.csv names as CSV fields on the appliance's own awk and sort.

The shellspec suite runs asn_table() under dash with the host's tools; this module runs
``pfblockerng.sh asn_table`` on pfSense against a synthetic IPinfo-shaped asn.csv and reads
the published ASN lookup list. No IPinfo token is needed: the file is staged where the script
reads it, and any existing asn.csv and lookup list are put back afterwards.

DESELECTED from the default ``python -m pytest`` (``--ignore=tests/smoke``). Run with::

    python -m pytest tests/smoke/test_smoke_asn_table.py -m smoke --override-ini="addopts="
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
_ASN_TABLE = "/usr/local/www/pfblockerng/pfblockerng_asn.txt"
_SAVED = ".smoke-saved"

# start_ip,end_ip,asn,name,domain (RFC 5737 ranges, private-use AS numbers)
_NAMES_CSV = (
    "start_ip,end_ip,asn,name,domain\n"
    '1.0.0.0,1.0.0.255,AS13335,"Cloudflare, Inc.",cloudflare.com\n'
    '198.51.100.0,198.51.100.63,AS64501,"Example\n64500,Continuation, Ltd",example.org\n'
    "203.0.113.64,203.0.113.127,AS64500,FirstName,example.net\n"
    "203.0.113.128,203.0.113.191,AS64500,SecondName,example.net\n"
    '203.0.113.0,203.0.113.63,AS64503,"The ""Best"", Net",example.com\n'
    "198.51.100.64,198.51.100.127,AS9,NineNet,example.org\n"
)


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    """Deploy the branch .pkg once and keep any asn.csv and lookup list already on the box."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    files = f"{_ASN_CSV} {_ASN_TABLE}"
    backed_up = False
    try:
        moved = smoke_vm.ssh(
            f"mkdir -p {_GEOIP_DIR} && for f in {files}; do if [ -e $f ]; then mv $f $f{_SAVED} || exit 1; fi; done"
        )
        if moved.returncode != 0:
            pytest.fail(f"could not set aside asn.csv and the lookup list: rc={moved.returncode} {moved.stderr!r}")
        backed_up = True
        yield smoke_vm
    finally:
        # Put back only what was moved aside; delete the staged files only once the backup ran.
        clear = "rm -f $f; " if backed_up else ""
        restore = smoke_vm.ssh(
            f"for f in {files}; do {clear}if [ -e $f{_SAVED} ]; then mv -f $f{_SAVED} $f || exit 1; fi; done"
        )
        h.collect_host_diagnostics(smoke_vm)
        if restore.returncode != 0:
            pytest.fail(f"could not restore asn.csv and the lookup list: rc={restore.returncode} {restore.stderr!r}")


@pytest.mark.timeout(300)
def test_asn_table_keeps_quoted_names_whole(deployed_vm: SmokeVM) -> None:
    """Scenario: on the appliance, a quoted asn.csv name shows whole in the ASN lookup list.

    Given an asn.csv with a name holding a comma, a name running over two lines, a doubled
    quote, two rows of one AS number and an AS number shorter than the rest,
    When  asn_table runs,
    Then  the list holds one line per AS number in numeric order, each name whole, and no
          line for the continuation.
    """
    staged = subprocess.run(
        deployed_vm.ssh_argv("tee", _ASN_CSV), input=_NAMES_CSV, capture_output=True, text=True, timeout=30
    )
    assert staged.returncode == 0, f"could not stage {_ASN_CSV}: rc={staged.returncode} {staged.stderr!r}"
    run = deployed_vm.ssh(h.PFB_SH, "asn_table", timeout=120)
    assert run.returncode == 0, f"asn_table failed: rc={run.returncode} {run.stdout[-2000:]!r} {run.stderr!r}"
    table = deployed_vm.ssh(f"cat {_ASN_TABLE}").stdout
    expected = (
        "AS9 [ NineNet ]\n"
        "AS13335 [ Cloudflare, Inc. ]\n"
        "AS64500 [ FirstName ]\n"
        "AS64501 [ Example 64500,Continuation, Ltd ]\n"
        "AS64503 [ The Best, Net ]\n"
    )
    assert table == expected, f"lookup list:\n{table!r}\nexpected:\n{expected!r}"


@pytest.mark.timeout(300)
def test_asn_table_keeps_previous_list_on_unclosed_quote(deployed_vm: SmokeVM) -> None:
    """Scenario: on the appliance, an asn.csv with a quote that never closes leaves the lookup list as it was.

    Given a published lookup list and an asn.csv whose fourth row has a space after its closing quote,
    When  asn_table runs,
    Then  it says so (the script's own exit status is always 0) and the lookup list is unchanged.
    """
    seeded = deployed_vm.ssh(f"printf 'AS1 [ Old ]\\n' > {_ASN_TABLE}")
    assert seeded.returncode == 0, f"could not seed {_ASN_TABLE}: rc={seeded.returncode} {seeded.stderr!r}"
    bad = (
        "start_ip,end_ip,asn,name,domain\n"
        "1.0.0.0,1.0.0.255,AS1,One,a.com\n"
        "2.0.0.0,2.0.0.255,AS2,Two,b.com\n"
        "3.0.0.0,3.0.0.255,AS3,Three,c.com\n"
        '4.0.0.0,4.0.0.255,AS100,"Bad Co" ,b.com\n'
        "5.0.0.0,5.0.0.255,AS5,Five,e.com\n"
    )
    staged = subprocess.run(
        deployed_vm.ssh_argv("tee", _ASN_CSV), input=bad, capture_output=True, text=True, timeout=30
    )
    assert staged.returncode == 0, f"could not stage {_ASN_CSV}: rc={staged.returncode} {staged.stderr!r}"
    run = deployed_vm.ssh(h.PFB_SH, "asn_table", timeout=120)
    assert "ASN Lookup Table not updated" in run.stdout, f"no failure message: {run.stdout[-2000:]!r}"
    table = deployed_vm.ssh(f"cat {_ASN_TABLE}").stdout
    assert table == "AS1 [ Old ]\n", f"lookup list changed:\n{table!r}"
