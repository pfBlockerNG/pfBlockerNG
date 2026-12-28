"""On a real box: files get exactly their names in /var/unbound, and the RAM-disk archive is complete or not written.

The unit tests use a stand-in for FreeBSD's mv, and this user's files in place of root's. Here mv, tar and the owners
are the box's own. The RAM-disk setting is only switched on in the configuration, which is what an Update asks for;
/var stays on the disk, because no test reboots the box.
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
SCRIPT = "/usr/local/pkg/pfblockerng/pfblockerng.sh"
ARCHIVE = "/usr/local/etc/pfb_dnsbl_cache.tar"
ERROR_LOG = "/var/log/pfblockerng/error.log"
REFUSED = "archive for the RAM disk was not written"
ARCHIVES = f"ls {ARCHIVE}.* 2>/dev/null | sed 's#.*/##'"
# The folder of lists the manifest names
LISTS = f'{ROOT}/$(sed -n \'s#.*"raw": "\\(pfb_py_raw[^/]*\\)/.*#\\1#p\' {ROOT}/pfb_py_sources.json | head -1)'
# What is not root's plain file in that folder, and the folder itself when it is not root's
NOT_ROOTS = f"find {LISTS} \\( ! -user root -o ! -type f ! -type d \\)"

# dnsbl_cache() defines its functions when it is called. An unknown verb does nothing else.
MOVES = f"""
box=$(mktemp -d /root/pfbmoves.XXXXXX) || exit 1
trap 'rm -rf "$box"' EXIT
PFB_SOURCED=1
. {SCRIPT}
pfbchroot="$box" pfbowner=0 errorlog=/dev/null
dnsbl_cache none
echo "option:$_mvopt"
mkdir "$box/outside" "$box/folder" "$box/taken"
ln -s "$box/outside" "$box/link"
echo one > "$box/.new.1"; echo two > "$box/.new.2"; echo three > "$box/.new.3"
dnsbl_cache_move "$box/.new.1" "$box/link"
echo "link:$?:$(stat -f %HT "$box/link"):$(cat "$box/link"):outside=$(ls -A "$box/outside")"
mv "$_mvopt" "$box/.new.2" "$box/folder"
echo "mv alone:$?:$(ls -A "$box/folder")"
dnsbl_cache_move "$box/.new.3" "$box/taken"
echo "folder:$?:$(stat -f %HT "$box/taken"):in it=$(ls -A "$box/taken"):kept=$(cat "$box/.new.3")"
"""


@pytest.fixture(scope="module")
def blocked(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[str]:  # noqa: ARG001
    """A name DNSBL blocks. Nothing is left to do for the next Update."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    h.deploy(vm)
    h.use_system_dns_upstream(vm)
    name = h.unique_domain("moves")
    feed = h.write_local_feed(vm, "folder_moves.txt", f"{name}\n")
    h.inject(vm, h.DnsblCase(aliasname="smokemoves", feed_url=feed, header="smokemoves", mode=h.DnsblMode.NULL))
    h.reload(vm, "update")
    h.reload(vm, "update")
    _assert_blocks(vm, name)
    yield name


@pytest.fixture
def ramdisk_setting(smoke_vm: SmokeVM, blocked: str) -> Iterator[None]:
    """The RAM-disk setting is on, so Updates keep the archive. Afterwards it is off, and the lists are root's."""
    vm = smoke_vm
    try:
        h.set_ramdisk(vm, True)
        h.reload(vm, "update")
        yield
    finally:
        print(_sh(vm, f"chown -R root {ROOT}/pfb_py_raw.*"), flush=True)
        h.set_ramdisk(vm, False)
        h.reload(vm, "updatednsbl")  # removes the archive, and publishes the lists again
        _assert_blocks(vm, blocked)
        left = _sh(vm, ARCHIVES)
    assert left == "rc=0", f"no archive is left without RAM disks: {left}"


def _assert_blocks(vm: SmokeVM, name: str) -> None:
    h.wait_unbound_ready(vm)
    h.wait_until(lambda: h.resolves_to(h.dns_probe(vm, name, "A"), h.NULL_IP4), timeout=240.0, interval=5.0)


def _refusals(vm: SmokeVM) -> int:
    return int(_sh(vm, f"cat {ERROR_LOG} 2>/dev/null | grep -c '{REFUSED}'").split("rc=")[0])


def test_a_file_never_ends_up_in_a_folder_of_its_name(smoke_vm: SmokeVM, blocked: str) -> None:  # noqa: ARG001
    """FreeBSD's mv -h replaces a link to a folder and still moves into a real one, which the script notices."""
    seen = _sh(smoke_vm, MOVES)
    print(f"\n[folder-moves] {seen}", flush=True)
    assert seen.splitlines() == [
        "option:-fh",
        "link:0:Regular File:one:outside=",
        "mv alone:0:.new.2",
        "folder:1:Directory:in it=:kept=three",
        "rc=0",
    ], seen


def test_files_come_back_where_folders_have_their_names(smoke_vm: SmokeVM, blocked: str) -> None:
    """Given folders named like a shipped file and like the settings, When the stage and an Update run, Then both are
    root's files again, nothing is left beside them, and DNSBL blocks."""
    vm = smoke_vm
    files = f"{ROOT}/pfb_py_hsts.txt {ROOT}/pfb_unbound.ini"
    state = f"stat -f '%Su %HT %l %N' {files}"
    try:
        staged = _sh(
            vm, f"for f in {files}; do rm $f && mkdir -p $f/in || exit 9; done; {state}; {SCRIPT} dnsbl_cache stage"
        )
        shipped = _sh(
            vm,
            f"stat -f '%Su %HT %l' {ROOT}/pfb_py_hsts.txt; "
            f"cmp /usr/local/pkg/pfblockerng/pfb_py_hsts.txt {ROOT}/pfb_py_hsts.txt",
        )
        h.reload(vm, "update")
        after = _sh(vm, f"{state}; ls -A {ROOT} | grep -E '^[.](pfb_|[A-Za-z0-9]{{6}}$)'; echo end")
        php = _php(vm, "require_once('unbound.inc'); services_unbound_configure(false);")
        _assert_blocks(vm, blocked)
    finally:
        _sh(vm, f"for f in {files}; do [ ! -d $f ] || rm -rf $f; done")
        h.reload(vm, "updatednsbl")
    print(f"\n[folder-moves] {staged}\n{shipped}\n{after}\n{php}", flush=True)
    assert staged.count(" Directory ") == 2 and staged.endswith("rc=0"), staged
    assert shipped == "root Regular File 1\nrc=0", shipped
    assert after == "".join(f"root Regular File 1 {path}\n" for path in files.split()) + "end\nrc=0", after


def test_the_archive_waits_for_a_list_folder_that_is_not_roots(
    smoke_vm: SmokeVM,
    blocked: str,
    ramdisk_setting: None,  # noqa: ARG001
) -> None:
    """Given a saved archive and a list folder in use that is unbound's, When a save and an Update run, Then each says
    so once and the last archive stays as .old. Once the folder is root's again, the next save writes a new archive."""
    vm = smoke_vm
    assert _sh(vm, ARCHIVES) == "pfb_dnsbl_cache.tar.zst\nrc=0"
    before = _refusals(vm)
    assert _sh(vm, f"d={LISTS}; [ -d $d ] && chown -h unbound $d && stat -f %Su $d") == "unbound\nrc=0"

    saved = _sh(vm, f"{SCRIPT} dnsbl_cache save")
    assert saved.endswith("rc=1") and saved.count(REFUSED) == 1 and "/pfb_py_raw." in saved, saved
    assert _sh(vm, ARCHIVES) == "pfb_dnsbl_cache.tar.old\nrc=0"
    assert _refusals(vm) == before + 1

    log = int(_sh(vm, f"wc -l < {h.PFB_LOG}").split()[0])
    h.reload(vm, "update")
    said = _sh(vm, f"tail -n +{log + 1} {h.PFB_LOG} | grep -c 'UPDATE PROCESS ENDED'")
    assert said == "1\nrc=0", said
    assert _sh(vm, ARCHIVES) == "pfb_dnsbl_cache.tar.old\nrc=0"
    assert _refusals(vm) == before + 2, "an Update without a change tries again"
    _assert_blocks(vm, blocked)

    assert _sh(vm, f"chown -h root {LISTS}") == "rc=0"
    saved = _sh(vm, f"{SCRIPT} dnsbl_cache save")
    assert saved == "rc=0", saved
    assert _sh(vm, ARCHIVES) == "pfb_dnsbl_cache.tar.zst\nrc=0"


def test_a_restore_gives_the_lists_back_as_roots(
    smoke_vm: SmokeVM,
    blocked: str,
    ramdisk_setting: None,  # noqa: ARG001
) -> None:
    """Given a saved archive, no lists and a stopped Resolver, as at the boot of a RAM disk, When the restore runs, Then
    the list folder and its files are root's, and DNSBL blocks without an Update."""
    vm = smoke_vm
    listed = f"cd {LISTS} && pwd && cksum *"
    before = _sh(vm, listed)
    assert "/pfb_py_raw." in before and before.endswith("rc=0"), before
    try:
        stopped = _sh(vm, f"/usr/local/sbin/unbound-control -c {ROOT}/unbound.conf stop")
        h.wait_until(lambda: _sh(vm, "pgrep -x unbound").endswith("rc=1"), timeout=60.0, interval=2.0)
        gone = _sh(vm, f"rm -rf {ROOT}/pfb_py_raw.* {ROOT}/pfb_py_sources.json; ls -d {ROOT}/pfb_py_raw.*")
        restored = _sh(vm, f"{SCRIPT} dnsbl_cache restore")
        after = _sh(vm, listed)
        others = _sh(vm, f"{NOT_ROOTS}; stat -f '%Su %HT' {LISTS} {ROOT}/pfb_py_sources.json")
    finally:
        started = _php(vm, "require_once('unbound.inc'); services_unbound_configure(false);")
    print(f"\n[folder-moves] {stopped}\n{gone}\n{restored}\n{after}\n{others}\n{started}", flush=True)
    assert "No such file" in gone, gone
    assert restored.endswith("rc=0"), restored
    assert after == before
    assert others == "root Directory\nroot Regular File\nrc=0", others
    _assert_blocks(vm, blocked)
