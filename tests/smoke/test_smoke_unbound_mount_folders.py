"""On a real box: the mounts of the DNS Resolver are at their own places below /var/unbound, and DNSBL blocks.

The unit tests use stand-ins for mount and for FreeBSD's rm. Here nullfs, devfs, mount, rm and the owners are the
box's own.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer
from .test_smoke_unbound_dir_owner import _php, _sh

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(900)]

ROOT = "/var/unbound"
PYTHON = {"/usr/local/bin": f"{ROOT}/usr/local/bin", "/usr/local/lib": f"{ROOT}/usr/local/lib"}
MOUNTS = {
    **PYTHON,
    "/lib": f"{ROOT}/lib",
    "devfs": f"{ROOT}/dev",
    "/var/log/pfblockerng": f"{ROOT}/var/log/pfblockerng",
    "/usr/local/share/GeoIP": f"{ROOT}/usr/local/share/GeoIP",
}
FOLDERS = " ".join(
    f"{ROOT}/{name}"
    for name in ("usr", "usr/local", "usr/local/share", "var", "var/log", "lib", "dev", "usr/local/lib")
)
HOST = "stat -f '%Su:%Sg %Mp%Lp %N' /lib /usr/local/bin /usr/local/lib /usr/local/share/GeoIP /var/log/pfblockerng"
OUTSIDE = "/root/pfb_mounts_outside"
ELSEWHERE = f"{ROOT}/pfb_elsewhere"  # in the chroot, so that Unbound can follow a relative link to it
HOST_FOLDER = "/root/pfb_mounts_host"
DATA_NAME = f"{ROOT}/pfb_py_ss.txt"  # SafeSearch is off, so no list needs it
SCRIPT = "/usr/local/pkg/pfblockerng/pfblockerng.sh"
REPAIRED = f"{ROOT}/usr was no folder and is one now"


def _mounts(vm: SmokeVM) -> list[tuple[str, str]]:
    """What is mounted below the folder of the Resolver, and where."""
    lines = _sh(vm, "/sbin/mount").splitlines()
    pairs = [line.split(" (")[0].split(" on ", 1) for line in lines if " on " in line]
    return sorted((what, where) for what, where in pairs if where.startswith(f"{ROOT}/"))


def _assert_all_mounted(vm: SmokeVM) -> None:
    assert _mounts(vm) == sorted(MOUNTS.items())


def _assert_blocks(vm: SmokeVM, name: str) -> None:
    h.wait_unbound_ready(vm)
    h.wait_until(lambda: h.resolves_to(h.dns_probe(vm, name, "A"), h.NULL_IP4), timeout=240.0, interval=5.0)


def _dnsbl(vm: SmokeVM, on: bool) -> None:
    h.set_dnsbl_enabled(vm, on)
    h.reload(vm, "update")
    h.wait_unbound_ready(vm)


@pytest.fixture(scope="module")
def blocked(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[str]:  # noqa: ARG001
    """A name DNSBL blocks. Nothing is left to do for the next Update."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    h.deploy(vm)
    h.use_system_dns_upstream(vm)
    name = h.unique_domain("mounts")
    feed = h.write_local_feed(vm, "mount_folders.txt", f"{name}\n")
    h.inject(vm, h.DnsblCase(aliasname="smokemounts", feed_url=feed, header="smokemounts", mode=h.DnsblMode.NULL))
    h.reload(vm, "update")
    h.reload(vm, "update")
    _assert_blocks(vm, name)
    yield name


def test_an_update_without_a_change_leaves_the_folders_and_the_resolver_alone(smoke_vm: SmokeVM, blocked: str) -> None:
    """Given all mounts in place, When an Update has nothing to do, Then Unbound is the same process, and no folder
    has a new mode, owner or time."""
    vm = smoke_vm
    _assert_all_mounted(vm)
    state = f"ps -o pid= -o lstart= -p $(cat /var/run/unbound.pid); stat -f '%i %Su %Mp%Lp %c %N' {FOLDERS}"
    before = _sh(vm, state)
    log = int(_sh(vm, f"wc -l < {h.PFB_LOG}").split()[0])

    h.reload(vm, "update")

    assert _sh(vm, state) == before
    said = _sh(vm, f"tail -n +{log + 1} {h.PFB_LOG} | grep -oE 'UPDATE PROCESS ENDED|Stopping Unbound|python mounts'")
    assert said == "UPDATE PROCESS ENDED\nrc=0", said
    _assert_all_mounted(vm)
    _assert_blocks(vm, blocked)


def test_dnsbl_off_and_on_mounts_everything_at_its_own_place(smoke_vm: SmokeVM, blocked: str) -> None:
    """Given a blocked name, When DNSBL is switched off and on, Then the Python mounts go and come back, the name
    is blocked again, and the folders of the host have the owners and modes they had."""
    vm = smoke_vm
    host = _sh(vm, HOST)
    assert host.endswith("rc=0"), host
    try:
        _dnsbl(vm, False)
        off = _mounts(vm)
        answer = h.dns_probe(vm, blocked, "A")
    finally:
        _dnsbl(vm, True)
    assert not set(PYTHON.items()) & set(off), off
    assert not h.resolves_to(answer, h.NULL_IP4), answer
    _assert_all_mounted(vm)
    _assert_blocks(vm, blocked)
    assert _sh(vm, HOST) == host


def test_a_link_in_place_of_a_folder_gives_way_to_a_folder(smoke_vm: SmokeVM, blocked: str) -> None:
    """Given DNSBL off and a link at the name usr, When DNSBL is switched on, Then usr is root's folder, every mount is
    at its own place, the folder the link named is empty as before, and the name is blocked."""
    vm = smoke_vm
    host = _sh(vm, HOST)
    said = f"cat /var/log/pfblockerng/error.log 2>/dev/null | grep -c '{REPAIRED}'"
    try:
        _dnsbl(vm, False)
        before = int(_sh(vm, said).split()[0])
        # rmdir only: it takes empty folders, and never a mounted one
        made = _sh(
            vm,
            f"set -e; cd {ROOT}; /sbin/umount -t nullfs {ROOT}/usr/local/share/GeoIP; "
            f"find -d usr -type d -exec rmdir {{}} + ; mkdir -m 0755 {OUTSIDE}; ln -s {OUTSIDE} usr; stat -f %HT usr",
        )
        assert made == "Symbolic Link\nrc=0", made
        _dnsbl(vm, True)
        after = _sh(
            vm, f"stat -f '%Su %HT %Mp%Lp' {ROOT}/usr; ls -A {OUTSIDE}; ls -A {ROOT} | grep -cE '^[.][A-Za-z0-9]{{6}}$'"
        )
        _assert_all_mounted(vm)
        _assert_blocks(vm, blocked)
        assert after == "root Directory 0755\n0\nrc=1", after
        assert int(_sh(vm, said).split()[0]) == before + 1
        assert _sh(vm, HOST) == host
    finally:
        # Whatever was mounted through the link goes first. rmdir leaves a folder that is not empty.
        cleaned = _sh(
            vm,
            f"/sbin/mount | sed -n 's#.* on \\({OUTSIDE}/.*\\) (.*#\\1#p' | "
            'while read -r m; do /sbin/umount -f "$m"; done; '
            f"[ ! -L {ROOT}/usr ] || rm {ROOT}/usr; "
            f"[ ! -d {OUTSIDE} ] || find -d {OUTSIDE} -type d -exec rmdir {{}} + ; /sbin/mount | grep -c {OUTSIDE}",
        )
        print(f"\n[mount-folders] {cleaned}", flush=True)
        _dnsbl(vm, True)
    assert cleaned == "0\nrc=1", cleaned


def test_a_link_at_lib_gives_way_with_dnsbl_off_and_on(smoke_vm: SmokeVM, blocked: str) -> None:
    """Unbound does not start without lib. Given a link at lib, first while DNSBL is off and then while Unbound runs
    with lib mounted through the link, When DNSBL is switched on, and an Update runs, Then lib is root's folder each
    time, every mount is at its own place, and the name is blocked."""
    vm = smoke_vm
    link = f"set -e; cd {ROOT}; /sbin/umount -t nullfs {ROOT}/lib; rmdir lib; ln -s pfb_elsewhere lib; stat -f %HT lib"
    folder = f"stat -f '%Su %HT %Mp%Lp %l' {ELSEWHERE}; stat -f %HT {ROOT}/lib"
    pid = "cat /var/run/unbound.pid"
    try:
        _dnsbl(vm, False)
        made = _sh(vm, f"mkdir -m 0755 {ELSEWHERE}; {link}")
        assert made == "Symbolic Link\nrc=0", made
        _dnsbl(vm, True)
        assert _sh(vm, f"stat -f %HT {ROOT}/lib; ls -A {ELSEWHERE}") == "Directory\nrc=0"
        _assert_all_mounted(vm)
        _assert_blocks(vm, blocked)

        print(_sh(vm, f"/usr/local/sbin/unbound-control -c {ROOT}/unbound.conf stop"), flush=True)
        h.wait_until(lambda: _sh(vm, "pgrep -x unbound").endswith("rc=1"), timeout=60.0, interval=2.0)
        made = _sh(vm, link)
        assert made == "Symbolic Link\nrc=0", made
        started = _php(vm, "require_once('unbound.inc'); services_unbound_configure(false);")
        _assert_blocks(vm, blocked)
        through = _mounts(vm)
        assert ("/lib", ELSEWHERE) in through and ("/lib", f"{ROOT}/lib") not in through, f"{through}\n{started}"
        before = _sh(vm, pid)

        h.reload(vm, "update")

        _assert_blocks(vm, blocked)
        assert _sh(vm, folder).endswith("\nDirectory\nrc=0")
        after = _mounts(vm)
        assert after == sorted([*MOUNTS.items(), ("/lib", ELSEWHERE)]), after
        assert _sh(vm, pid) != before, "the Resolver runs with the new mount"
    finally:
        # Unbound stops first when it still uses the mount behind the link
        cleaned = _sh(
            vm,
            f"if [ -L {ROOT}/lib ]; then /usr/local/sbin/unbound-control -c {ROOT}/unbound.conf stop; sleep 5; fi; "
            f"! /sbin/mount | grep -q ' on {ELSEWHERE} (' || /sbin/umount -f {ELSEWHERE}; "
            f"[ ! -L {ROOT}/lib ] || rm {ROOT}/lib; [ ! -d {ELSEWHERE} ] || rmdir {ELSEWHERE}; "
            f"ls -d {ELSEWHERE}; /sbin/mount | grep -c ' on {ELSEWHERE} ('",
        )
        print(f"\n[mount-folders] {cleaned}", flush=True)
        _dnsbl(vm, True)
    assert cleaned.endswith("\n0\nrc=1"), cleaned
    _assert_all_mounted(vm)
    _assert_blocks(vm, blocked)


def test_an_update_removes_nothing_through_a_mount(smoke_vm: SmokeVM, blocked: str) -> None:
    """Given a folder at the name of a data file with a mount in it, When an Update runs, Then what is mounted keeps
    its file, the other file in the folder is gone, and the name is still blocked. Without the mount the next Update
    removes the folder."""
    vm = smoke_vm
    target = f"{DATA_NAME}/in"
    try:
        made = _sh(
            vm,
            f"set -e; [ ! -e {DATA_NAME} ] || rm {DATA_NAME}; mkdir -p {target} {HOST_FOLDER}; "
            f"echo kept > {HOST_FOLDER}/file; echo old > {DATA_NAME}/old; "
            f"/sbin/mount_nullfs {HOST_FOLDER} {target}; cat {target}/file",
        )
        assert made == "kept\nrc=0", made
        h.reload(vm, "update")
        after = _sh(vm, f"cat {HOST_FOLDER}/file; ls -A {DATA_NAME}")
        assert after == "kept\nin\nrc=0", after
        _assert_blocks(vm, blocked)
    finally:
        # rm only once nothing is mounted there
        freed = _sh(
            vm,
            f"! /sbin/mount | grep -q ' on {target} (' || /sbin/umount -f {target}; "
            f"/sbin/mount | grep -c ' on {target} ('",
        )
        assert freed == "0\nrc=1", freed
        h.reload(vm, "update")
        left = _sh(vm, f"rm -r {HOST_FOLDER}; [ ! -d {DATA_NAME} ] && echo gone")
    assert left == "gone\nrc=0", left
    _assert_all_mounted(vm)
    _assert_blocks(vm, blocked)


def test_an_update_keeps_what_is_mounted_at_the_name_of_a_file(smoke_vm: SmokeVM, blocked: str) -> None:
    """Given a mount at the name of a data file itself, When an Update runs, Then what is mounted keeps its file and the
    name is still blocked. Without the mount the next Update removes the folder."""
    vm = smoke_vm
    try:
        made = _sh(
            vm,
            f"set -e; [ ! -e {DATA_NAME} ] || rm {DATA_NAME}; mkdir -p {DATA_NAME} {HOST_FOLDER}; "
            f"echo kept > {HOST_FOLDER}/file; /sbin/mount_nullfs {HOST_FOLDER} {DATA_NAME}; cat {DATA_NAME}/file",
        )
        assert made == "kept\nrc=0", made
        staged = _sh(vm, f"{SCRIPT} dnsbl_cache stage")
        assert f"{DATA_NAME} was not removed" in staged and staged.endswith("rc=1"), staged
        h.reload(vm, "update")
        after = _sh(vm, f"cat {HOST_FOLDER}/file")
        assert after == "kept\nrc=0", after
        _assert_blocks(vm, blocked)
    finally:
        # rm only once nothing is mounted there
        freed = _sh(
            vm,
            f"! /sbin/mount | grep -q ' on {DATA_NAME} (' || /sbin/umount -f {DATA_NAME}; "
            f"/sbin/mount | grep -c ' on {DATA_NAME} ('",
        )
        assert freed == "0\nrc=1", freed
        h.reload(vm, "update")
        left = _sh(vm, f"rm -r {HOST_FOLDER}; [ ! -d {DATA_NAME} ] && echo gone")
    assert left == "gone\nrc=0", left
    _assert_all_mounted(vm)
    _assert_blocks(vm, blocked)


def test_nothing_is_changed_through_a_mount_on_a_parent(smoke_vm: SmokeVM, blocked: str) -> None:
    """Given DNSBL off and another folder mounted at usr, When the folders for the mounts are made, Then nothing in that
    folder changes. After the unmount DNSBL is switched on, every mount is at its own place and the name is blocked."""
    vm = smoke_vm
    state = f"cd {HOST_FOLDER} && find . -exec stat -f '%Su %Mp%Lp %i %c %N' {{}} +"
    try:
        _dnsbl(vm, False)
        made = _sh(
            vm,
            f"set -e; /sbin/umount -t nullfs {ROOT}/usr/local/share/GeoIP; mkdir -p {HOST_FOLDER}/local/share/GeoIP; "
            f"chown nobody {HOST_FOLDER}/local/share/GeoIP; chmod 0777 {HOST_FOLDER}/local/share/GeoIP; "
            f"/sbin/mount_nullfs {HOST_FOLDER} {ROOT}/usr; stat -f '%Su %Mp%Lp' {ROOT}/usr/local/share/GeoIP",
        )
        assert made == "nobody 0777\nrc=0", made
        before = _sh(vm, state)
        assert _sh(vm, f"{SCRIPT} dnsbl_cache mounts") == "rc=0"
        assert _sh(vm, state) == before
    finally:
        # What is mounted below usr goes first. rmdir takes empty folders only.
        freed = _sh(
            vm,
            f'for m in local/bin local/lib local/share/GeoIP; do ! /sbin/mount | grep -q " on {ROOT}/usr/$m (" || '
            f"/sbin/umount -f {ROOT}/usr/$m; done; "
            f"! /sbin/mount | grep -q ' on {ROOT}/usr (' || /sbin/umount -f {ROOT}/usr; "
            f"[ ! -d {HOST_FOLDER} ] || find -d {HOST_FOLDER} -type d -exec rmdir {{}} + ; "
            f"/sbin/mount | grep -c ' on {ROOT}/usr'",
        )
        print(f"\n[mount-folders] {freed}", flush=True)
        _dnsbl(vm, True)
    assert freed == "0\nrc=1", freed
    _assert_all_mounted(vm)
    _assert_blocks(vm, blocked)
