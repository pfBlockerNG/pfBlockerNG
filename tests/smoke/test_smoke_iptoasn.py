"""Live-VM smoke for the ASN lookup line: a separator inside an AS name starts no other field (issue #6000).

The shellspec suite runs iptoasn() on a stand-in for mmdblookup and the host's awk. This module runs
``pfblockerng.sh iptoasn`` on pfSense, with its own mmdblookup, awk and sed, on a small asn.mmdb. No IPinfo
token is needed: the database is staged where the script reads it, and any existing one is put back.

DESELECTED from the default ``python -m pytest`` (``--ignore=tests/smoke``). Run with::

    python -m pytest tests/smoke/test_smoke_iptoasn.py -m smoke --override-ini="addopts="
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator

import pytest

from tests.mmdb_writer import Data, database

from . import helpers as h
from .conftest import SmokeVM

pytestmark = pytest.mark.smoke

_ASN_MMDB = "/usr/local/share/GeoIP/asn.mmdb"
_SAVED = f"{_ASN_MMDB}.smoke-saved"

# network -> the name in the database, and the line's name (RFC 5737 / 3849 ranges, private-use AS numbers)
_NAMES = {
    "198.51.100.0/24": ("Example Hosting", "Example Hosting"),
    "203.0.113.0/24": ("Example|asn: AS64511", "Example asn AS64511"),
    "192.0.2.0/24": ("Example\nasn: AS64511", "Example asn AS64511"),
    "2001:db8:1::/48": ("Example 2001:db8::1", "Example 2001 db8 1"),
}


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    """Deploy the branch .pkg once, stage the database, and put back any asn.mmdb already on the box."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    data = Data()
    networks = {
        net: data.add({"asn": "AS64500", "domain": "example.net", "name": name}) for net, (name, _) in _NAMES.items()
    }
    aside = smoke_vm.ssh(f"mkdir -p {os.path.dirname(_ASN_MMDB)}; [ ! -e {_ASN_MMDB} ] || mv {_ASN_MMDB} {_SAVED}")
    assert aside.returncode == 0, f"could not set aside {_ASN_MMDB}: rc={aside.returncode} {aside.stderr!r}"
    try:
        staged = subprocess.run(
            smoke_vm.ssh_argv("tee", _ASN_MMDB),
            input=database(data, networks),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=30,
        )
        assert staged.returncode == 0, f"could not stage {_ASN_MMDB}: rc={staged.returncode} {staged.stderr!r}"
        yield smoke_vm
    finally:
        restore = smoke_vm.ssh(f"rm -f {_ASN_MMDB}; [ ! -e {_SAVED} ] || mv {_SAVED} {_ASN_MMDB}")
        h.collect_host_diagnostics(smoke_vm)
        if restore.returncode != 0:
            pytest.fail(f"could not restore {_ASN_MMDB}: rc={restore.returncode} {restore.stderr!r}")


@pytest.mark.timeout(300)
def test_iptoasn_keeps_a_separator_in_a_name_inside_the_name(deployed_vm: SmokeVM) -> None:
    """Scenario: on the appliance, a name with | or : stays one field of the ASN lookup line.

    Given an asn.mmdb with a plain name, one with a |, one of two lines and one with an IPv6 address,
    When  iptoasn looks up an address of each network,
    Then  each line holds one ASN, one domain and one name, with a blank for each separator in the name.
    """
    lines = {}
    for network in _NAMES:
        run = deployed_vm.ssh(h.PFB_SH, "iptoasn", network.split("/")[0], timeout=60)
        assert run.returncode == 0, f"iptoasn {network}: rc={run.returncode} {run.stdout!r} {run.stderr!r}"
        lines[network] = run.stdout.strip()
    assert lines == {
        network: f"ASN:  AS64500 | domain:  example.net | name:  {shown} |" for network, (_, shown) in _NAMES.items()
    }
