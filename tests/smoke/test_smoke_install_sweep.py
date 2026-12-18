"""Live-VM smoke: an upgrade removes root's old /tmp work files and moves a pending unlock to its new place.

Earlier versions kept root's work files under fixed names in /tmp, where names may already exist.
The install block removes what they left, never through a link. An unlock still pending
in an old store moves: root's own store (a regular file with one name) is carried over with its rows;
any other is not read and leaves the re-block marker beside the new store, so the next update blocks
again whatever it held.

Run via::

    python -m pytest tests/smoke/test_smoke_install_sweep.py -m smoke --override-ini="addopts="
"""

from __future__ import annotations

import os
import subprocess

import pytest

from . import helpers as h
from .conftest import SmokeVM

pytestmark = pytest.mark.smoke

# A reinstall of the version already on the guest does not run the install hook, so the package is removed first.
_REMOVE_SH = r"""
for n in $(pkg query -g '%n' 'pfSense-pkg-pfBlockerNG*'); do
	env ASSUME_ALWAYS_YES=yes pkg delete -y "$n" >/dev/null 2>&1 || true
done
"""

# What an upgrade from an older version, or an earlier run, can leave in /tmp: plain files, links to a
# root-owned file, and an old country directory holding a link. The IP unlock store is root's own file with a
# pending row; the DNSBL one is a second name of another file, so it is not read.
_SEED_SH = r"""
set -u
TARGET=/var/db/pfb-sweep-target
echo "root only" > "$TARGET"
rm -rf /tmp/geoip_cc
rm -f /var/db/pfblockerng/ip_unlock /var/db/pfblockerng/dnsbl_unlock
rm -f /var/db/pfblockerng/ip_unlock.reblock /var/db/pfblockerng/dnsbl_unlock.reblock
echo "198.51.100.20,pfB_Deny_v4" > /tmp/ip_unlock
echo "unlocked.example,DNSBL" > /tmp/pfb-sweep-twin
ln /tmp/pfb-sweep-twin /tmp/dnsbl_unlock
echo old > /tmp/pfb_debug
ln -s "$TARGET" /tmp/pfb_continent
ln -s "$TARGET" /tmp/pfb_states
mkdir /tmp/geoip_cc
echo old > /tmp/geoip_cc/US.txt
ln -s "$TARGET" /tmp/geoip_cc/linked
echo keep > /tmp/ip_unlock_keep
"""

_PROBE_SH = r"""
set -u
for n in ip_unlock dnsbl_unlock pfb_debug pfb_continent pfb_states geoip_cc; do
	if [ -e "/tmp/$n" ] || [ -L "/tmp/$n" ]; then echo "LEFT=$n"; fi
done
for n in ip_unlock dnsbl_unlock ip_unlock.reblock dnsbl_unlock.reblock; do
	if [ -e "/var/db/pfblockerng/$n" ]; then echo "PENDING=$n:$(tr '\n' ' ' < "/var/db/pfblockerng/$n")"; fi
done
echo "TARGET=$(cat /var/db/pfb-sweep-target 2>/dev/null)"
echo "KEEP=$(cat /tmp/ip_unlock_keep 2>/dev/null)"
"""

_CLEAN_SH = r"""
rm -f /var/db/pfb-sweep-target /tmp/ip_unlock_keep /tmp/pfb-sweep-twin
rm -f /var/db/pfblockerng/ip_unlock /var/db/pfblockerng/dnsbl_unlock
rm -f /var/db/pfblockerng/ip_unlock.reblock /var/db/pfblockerng/dnsbl_unlock.reblock
"""

# The sweep the install block runs, called in the guest's own package code. The install's own update may consume
# what the sweep moved (a re-block removes the store and the marker), so the moved files are observed here.
_SWEEP_PHP = """
require_once('/usr/local/pkg/pfblockerng/pfblockerng_extra.inc');
if (!function_exists('pfb_sweep_legacy_tmp')) { require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); }
if (function_exists('pfb_global')) { pfb_global(); }
pfb_sweep_legacy_tmp();
echo "SWEPT";
"""

# What the sweep leaves for the stores above: the IP rows carried over, and the DNSBL re-block marker only.
_MOVED = ["PENDING=dnsbl_unlock.reblock: ", "PENDING=ip_unlock:198.51.100.20,pfB_Deny_v4 "]


def _guest_sh(vm: SmokeVM, script: str) -> str:
    result = subprocess.run(
        vm.ssh_argv("/bin/sh"), input=script, capture_output=True, text=True, timeout=120, check=False
    )
    assert result.returncode == 0, f"guest script failed: rc={result.returncode} {result.stderr!r}"
    return result.stdout


def _assert_names_swept(out: str) -> None:
    left = [line for line in out.splitlines() if line.startswith("LEFT=")]
    assert not left, f"old work files are left in /tmp: {left}\n{out}"
    assert "TARGET=root only" in out, f"the sweep touched the file a link pointed at:\n{out}"
    assert "KEEP=keep" in out, f"the sweep removed a name that is not one of ours:\n{out}"


@pytest.mark.timeout(900)
def test_upgrade_sweeps_the_old_tmp_work_files_and_keeps_pending_unlocks_re_blockable(smoke_vm: SmokeVM) -> None:
    """The install removes the old /tmp work files, never follows a link, and moves pending unlocks.

    Scenario: an upgrade from a version that kept its work files under fixed names in /tmp.
      Given plain files, links to a root-owned file, an old country directory holding a link, and an unlock
        still pending in each old unlock store,
      When the branch .pkg is installed (the previous install removed first, so its hook runs again),
      Then every old name is gone, the file the links pointed at is untouched and a look-alike name stays.
      And when the same names are made again and the package's own sweep runs on the guest,
      Then root's own IP store is carried over with its row, and the DNSBL store, a second name of another file,
        is not read and leaves only the re-block marker, so the next update blocks again what was unlocked.
    """
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to install")
    vm = smoke_vm
    _guest_sh(vm, _REMOVE_SH)
    _guest_sh(vm, _SEED_SH)

    h.deploy(vm)

    _assert_names_swept(_guest_sh(vm, _PROBE_SH))

    _guest_sh(vm, _CLEAN_SH)
    _guest_sh(vm, _SEED_SH)
    swept = h.php_eval(vm, _SWEEP_PHP)
    assert "SWEPT" in swept.stdout, f"the package sweep did not run on the guest: {swept.stdout!r} {swept.stderr!r}"
    out = _guest_sh(vm, _PROBE_SH)
    _assert_names_swept(out)
    pending = sorted(line for line in out.splitlines() if line.startswith("PENDING="))
    assert pending == _MOVED, f"a pending unlock was not moved to its new place: {pending}\n{out}"
    _guest_sh(vm, _CLEAN_SH)
