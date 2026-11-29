"""issue #4259: on a RAM-disk box, a pfB-DNS stop writes the DNSBL archive with the Core input's cache folder in it.

``/var/unbound/pfb_dns`` (#4251) is what pfB-DNS last fetched from Core. On a RAM-disk ``/var`` (``use_mfs_tmpvar``) the
pfb_dns_proxy rc script's stop, the one pfSense makes with no argument, archives it (``pfblockerng.inc dnsbl_cache``)
once pfB-DNS has exited, while ``config.xml`` registers the boot's restore. The test turns the RAM-disk switch on in
``config.xml`` (no reboot: the stop reads the switch, the RAM disks themselves come only with one), lets an update pass
register the restore, plants a file in the folder a serving pfB-DNS keeps there (since the cutover, #3977, pfB-DNS
runs on the Core input and makes the folder at its start) and runs the stop.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM

pytestmark = pytest.mark.smoke

CACHE = "/var/unbound/pfb_dns"
ARCHIVE = "/usr/local/etc/pfb_dnsbl_cache.tar"
RC = "/usr/local/etc/rc.d/pfb_dns_proxy.sh"
RESTORE = "grep -q -F 'pfblockerng.sh dnsbl_cache restore' /cf/conf/config.xml"


@pytest.fixture(scope="module")
def serving_vm(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    """The branch package deployed, DNSBL on, so pfB-DNS serves; the Resolver is given back after."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    h.set_package_enabled(smoke_vm, on=True)
    h.set_dnsbl_enabled(smoke_vm, on=True)
    h.reload(smoke_vm, "updatednsbl")
    try:
        yield smoke_vm
    finally:
        h.release_pfb_dns(smoke_vm)


def _running(vm: SmokeVM) -> bool:
    pre = "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');"
    return h._php_read_scalar(vm, pre, "json_encode(pfb_dns_proxy_running())") == "true"


def test_a_pfb_dns_stop_leaves_an_archive_that_holds_the_core_input_folder(serving_vm: SmokeVM) -> None:
    vm = serving_vm
    assert _running(vm), "before: pfB-DNS is not serving"
    if vm.ssh("grep -q '<use_mfs_tmpvar' /cf/conf/config.xml", timeout=30).returncode == 0:
        pytest.skip("the box already has RAM disks: turning the switch on and off would lose the box's own setting")
    listed = vm.ssh(f'for a in {ARCHIVE}.zst {ARCHIVE}.bz2; do if [ -e "$a" ]; then echo "$a"; fi; done', timeout=30)
    assert listed.returncode == 0, f"could not list the box's archives: {listed.stderr}"
    had = listed.stdout.split()
    assert vm.ssh(f"test -d {CACHE}", timeout=30).returncode == 0, f"before: the serving pfB-DNS keeps no {CACHE}"
    moved: list[str] = []  # the box's own archives, set aside so that the archive found after the stop is the stop's
    passed = planted_here = False
    cleanup_error = ""
    try:
        for a in had:
            aside = vm.ssh(f"test ! -e {a}.aside4259 && mv {a} {a}.aside4259", timeout=30)
            assert aside.returncode == 0, f"could not set {a} aside (or {a}.aside4259 exists): {aside.stderr}"
            moved.append(a)
        h.set_ramdisk(vm, True)
        h.reload(vm, "updatednsbl")
        registered = vm.ssh(RESTORE, timeout=30)
        assert registered.returncode == 0, "the update pass did not register the boot's archive restore"
        # the pass writes a missing archive itself: the one found after the stop must be the stop's
        cleared = vm.ssh(f"rm -f {ARCHIVE}.zst {ARCHIVE}.bz2", timeout=30)
        assert cleared.returncode == 0, f"could not remove the pass's archive: {cleared.stderr}"
        assert _running(vm), "after the pass pfB-DNS is not serving"
        assert vm.ssh(f"test -e {CACHE}/feed-F", timeout=30).returncode != 0, (
            f"{CACHE}/feed-F exists: it is not this test's"
        )
        planted_here = True
        planted = vm.ssh(
            f"echo feed-body > {CACHE}/feed-F && chmod 600 {CACHE}/feed-F && chown unbound:unbound {CACHE}/feed-F",
            timeout=30,
        )
        assert planted.returncode == 0, f"could not plant {CACHE}: {planted.stdout}{planted.stderr}"

        stopped = vm.ssh(RC, "stop", timeout=120)

        assert stopped.returncode == 0, f"stop: {stopped.stdout}{stopped.stderr}"
        assert not _running(vm), "after the stop pfB-DNS still runs"
        archive = vm.ssh(f"ls {ARCHIVE}.zst {ARCHIVE}.bz2 2>/dev/null", timeout=30).stdout.split()
        assert len(archive) == 1, f"the stop left {archive}: one archive expected"
        held = vm.ssh(f"tar -xOf {archive[0]} {CACHE}/feed-F", timeout=60)
        assert held.returncode == 0 and held.stdout.split() == ["feed-body"], (
            f"the archive does not hold {CACHE}/feed-F: {held.stdout}{held.stderr}"
        )
        passed = True
    finally:
        h.set_ramdisk(vm, False)
        if planted_here:
            vm.ssh(f"rm -f {CACHE}/feed-F", timeout=30)
        # the pass with the switch off removes the restore it registered, and deletes the archive it finds: the box's
        # own are still set aside. A failed pass is reported after the box's archives are back.
        try:
            h.reload(vm, "updatednsbl")
        except RuntimeError as e:
            cleanup_error = str(e)
        if len(moved) == len(had):
            vm.ssh(f"rm -f {ARCHIVE}.zst {ARCHIVE}.bz2", timeout=30)
        back = [a for a in moved if vm.ssh(f"mv {a}.aside4259 {a}", timeout=30).returncode != 0]
        if back:
            print(f"WARNING: the box's archive was not put back: {back} (still at .aside4259)")
        started = vm.ssh(RC, "start", timeout=120)
    assert not cleanup_error, f"the cleanup pass failed: {cleanup_error}"
    assert passed and not back, f"the box's archive was not put back: {back} (still at .aside4259)"
    assert started.returncode == 0, f"pfB-DNS did not start again: {started.stdout}{started.stderr}"
    assert vm.ssh(RESTORE, timeout=30).returncode != 0, "the box's config.xml still registers the archive restore"
