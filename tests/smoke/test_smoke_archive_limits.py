"""Archive extraction limits, against the appliance's own tools (live pfSense CE VM).

The limits were built and unit-tested against libarchive 3.7.4 and GNU tools on a
Debian host. Four of their premises are properties of the appliance's binaries, so only
a pfSense guest can confirm them:

- its `unzip -t` (bsdunzip) passes a ZIP whose entries overlap, so the probe alone does
  not stop one, and the layout check has to;
- its `tar -tv` lists a sparse member at its logical size, so the size budget counts
  what an extraction would write;
- its `timeout(1)` still ends an archive command that ignores SIGTERM, and the time
  limit's report reads that end as a timeout (GNU timeout returns 137 there, and
  the report matches 124 only);
- its `tr`, `fold` and `grep` bound what the xlsx helper hands `grep` per line, and
  still publish exactly the addresses `grep -w` matched before, without splitting a run of word characters into new word
  matches.

Dispatch:
    pfb-test smoke --filter "archive_limits"

Tests:
    test_overlapping_zip_is_refused_although_the_appliance_unzip_passes_it
    test_sparse_archive_over_the_budget_is_refused_before_extraction
    test_command_ignoring_term_is_reported_as_timed_out
    test_xlsx_helper_bounds_each_grep_line_and_keeps_its_matches
    test_xlsx_helper_drops_a_run_over_the_bound_instead_of_splitting_it
"""

from __future__ import annotations

import io
import os
import struct
import subprocess
import tarfile
import time
import zipfile
import zlib
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM

pytestmark = pytest.mark.smoke

_WORK = "/tmp/pfb43_archive_limits"


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    """Deploy the branch .pkg once for this module; no feed traffic, so no egress or DNS setup."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    try:
        yield smoke_vm
    finally:
        h.collect_host_diagnostics(smoke_vm)


def _upload(vm: SmokeVM, path: str, data: bytes) -> None:
    """Write `data` to `path` on the guest byte-for-byte (binary: no text-mode round trip)."""
    res = subprocess.run(vm.ssh_argv(f"/bin/cat > {path}"), input=data, capture_output=True, timeout=60, check=False)
    assert res.returncode == 0, f"upload of {path} failed: rc={res.returncode} {res.stderr!r}"
    size = vm.ssh(f"/usr/bin/stat -f %z {path}").stdout.strip()
    assert size == str(len(data)), f"{path} arrived as {size} bytes, sent {len(data)}"


def _php(vm: SmokeVM, body: str, *, prelude: str = "", timeout: float = 120.0) -> str:
    """Run `body` with pfblockerng.inc loaded and the logs pointed at the work dir; return stdout.

    `prelude` runs BEFORE the include, so it can lower a limit the include defines only
    when it is not already defined.
    """
    snippet = (
        f"{prelude}\n"
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        "pfb_global();\n"
        f"$pfb['log'] = {h._php_str(_WORK + '/pfblockerng.log')};\n"  # noqa: SLF001
        f"$pfb['errlog'] = {h._php_str(_WORK + '/error.log')};\n"  # noqa: SLF001
        f"{body}"
    )
    return h.php_eval(vm, snippet, timeout=timeout).stdout


def _logs(vm: SmokeVM) -> str:
    return vm.ssh(f"/bin/cat {_WORK}/pfblockerng.log {_WORK}/error.log 2>/dev/null").stdout


@pytest.fixture
def work(deployed_vm: SmokeVM) -> Iterator[str]:
    deployed_vm.ssh(f"/bin/rm -rf {_WORK} && /bin/mkdir -p {_WORK}")
    try:
        yield _WORK
    finally:
        deployed_vm.ssh(f"/bin/rm -rf {_WORK}")


# --------------------------------------------------------------------------- #
# The overlapping ZIP: entry i's data is a stored block quoting entry i+1's local
# header, then runs on into entry i+1's data; the last entry's data is one deflated
# kernel. Every entry inflates and CRC-checks, so `unzip -t` reports no error, and
# libarchive extracts each one at its full size. The same layout as
# tests/php/ZipOverlapRefusalTest.php's overlappingZip().
# --------------------------------------------------------------------------- #


def _local_header(name: bytes, crc: int, csize: int, usize: int) -> bytes:
    return struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0, crc, csize, usize, len(name), 0) + name


def _central_record(name: bytes, crc: int, csize: int, usize: int, offset: int) -> bytes:
    return (
        struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,
            20,
            20,
            0,
            8,
            0,
            0,
            crc,
            csize,
            usize,
            len(name),
            0,
            0,
            0,
            0,
            0o100644 << 16,
            offset,
        )
        + name
    )


def _overlapping_zip(members: int, kernel_bytes: int) -> bytes:
    deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
    zeros = b"\0" * kernel_bytes
    kernel = deflate.compress(zeros) + deflate.flush()
    names = [f"f{i:03d}".encode() for i in range(members)]
    last = members - 1
    crc = [0] * members
    csize = [0] * members
    usize = [0] * members
    headers = [b""] * members
    csize[last], usize[last], crc[last] = len(kernel), kernel_bytes, zlib.crc32(zeros)
    headers[last] = _local_header(names[last], crc[last], csize[last], usize[last])
    for i in range(last - 1, -1, -1):
        quoted = b"".join(headers[i + 1 :])
        csize[i] = 5 + len(headers[i + 1]) + csize[i + 1]
        usize[i] = len(headers[i + 1]) + usize[i + 1]
        crc[i] = zlib.crc32(quoted + zeros)
        headers[i] = _local_header(names[i], crc[i], csize[i], usize[i])
    body = b""
    cd = b""
    for i in range(members):
        cd += _central_record(names[i], crc[i], csize[i], usize[i], len(body))
        body += headers[i]
        if i < last:
            n = len(headers[i + 1])
            body += struct.pack("<BHH", 0, n, 0xFFFF ^ n)
    body += kernel
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, members, members, len(cd), len(body), 0)
    return body + cd + eocd


@pytest.mark.timeout(180)
def test_overlapping_zip_is_refused_although_the_appliance_unzip_passes_it(deployed_vm: SmokeVM, work: str) -> None:
    """The layout check refuses what the appliance's probe passes.

    Given a 20-entry ZIP whose entries share one compressed body, which the guest's own
          `unzip -t` reports clean
    When  pfb_validate_archive() probes it as application/zip on the guest
    Then  it is refused, and the log names the overlap.
    """
    zip_path = f"{work}/overlap.zip"
    _upload(deployed_vm, zip_path, _overlapping_zip(20, 1048576))

    probe = deployed_vm.ssh(f"/usr/bin/unzip -t {zip_path} >/dev/null 2>&1; echo rc=$?").stdout.strip()
    assert probe == "rc=0", (
        f"premise: the appliance's unzip passes the overlapping ZIP, or the probe alone would refuse it; got {probe!r}"
    )

    out = _php(
        deployed_vm,
        f"echo pfb_validate_archive({h._php_str(zip_path)}, 'application/zip') ? 'PFB_VA_TRUE' : 'PFB_VA_FALSE';",  # noqa: SLF001
    )
    assert "PFB_VA_FALSE" in out, f"an overlapping ZIP must fail the structural probe on the appliance; got {out!r}"
    logs = _logs(deployed_vm)
    assert "zip layout refused: zip entries overlap" in logs, f"the refusal must name the overlap; logs:\n{logs}"


@pytest.mark.timeout(300)
def test_sparse_archive_over_the_budget_is_refused_before_extraction(deployed_vm: SmokeVM, work: str) -> None:
    """Sparse members: the budget counts logical sizes on the appliance.

    Given a GeoIP share in service, and the archive_sparse_over_budget.tar.gz fixture: two
          sparse 1.5 GiB members -- each under the per-file ceiling, 3 GiB together, a few
          hundred bytes on the wire. Such an archive is built off the appliance, so the
          fixture is too; the guest's own tar stores holes as zeros (3.1 MB, run
          20261211T130232Z), and its part here is the reading.
    When  it extracts through the GeoIP tar branch on the guest
    Then  the download is refused before extraction, the share keeps the file it served,
          and the log names the size refusal with the declared total.
    """
    member_bytes = 1610612736
    share = f"{work}/share"
    archive = f"{work}/feed.tar.gz"
    _upload(deployed_vm, archive, (h.FIXTURES_DIR / "archive_sparse_over_budget.tar.gz").read_bytes())
    seeded = deployed_vm.ssh(f"/bin/mkdir -p {share}/cc && echo 'last-good-mmdb' > {share}/GeoLite2-Country.mmdb")
    assert seeded.returncode == 0, f"the share in service must be seeded: {seeded.stderr!r}"

    out = _php(
        deployed_vm,
        f"$pfb['geoipshare'] = {h._php_str(share)};\n"  # noqa: SLF001
        f"$pfb['ccdir'] = {h._php_str(share + '/cc')};\n"  # noqa: SLF001
        "$retval = pfb_download_initial_retval();\n"
        f"$r = pfb_geoip_extract_tar_to_share('GeoIP', {h._php_str(archive)}, "  # noqa: SLF001
        f"escapeshellarg({h._php_str(archive)}), $retval);\n"  # noqa: SLF001
        "echo $r->success ? 'PFB_DL_TRUE' : 'PFB_DL_FALSE';",
        timeout=240,
    )
    assert "PFB_DL_FALSE" in out, f"an archive declaring more than the budget must fail the download; got {out!r}"
    served = deployed_vm.ssh(f"/bin/cat {share}/GeoLite2-Country.mmdb; /bin/ls -A {share}").stdout.split()
    assert served == ["last-good-mmdb", "GeoLite2-Country.mmdb", "cc"], (
        f"the share must keep only what it served, untouched; found {served!r}"
    )
    logs = _logs(deployed_vm)
    assert "stage=size reason=archive_over_budget" in logs, f"the refusal must be a size refusal; logs:\n{logs}"
    assert str(2 * member_bytes) in logs, f"the log must name the logical total the guest's tar declared; logs:\n{logs}"


@pytest.mark.timeout(120)
def test_command_ignoring_term_is_reported_as_timed_out(deployed_vm: SmokeVM, work: str) -> None:
    """The appliance's timeout(1) after -k.

    The limit sends SIGTERM, then SIGKILL after a grace. GNU timeout exits 137 when it
    had to KILL; the limit's report matched 124 only. What FreeBSD's timeout returns
    decides whether that matters on the appliance.

    Given a 1 s limit with a 1 s grace, and an archive command that ignores SIGTERM
    When  pfb_archive_exec() runs it on the guest
    Then  it is ended within the limit and grace, returns non-zero, and is logged as
          timed out -- never as an ordinary failure.
    """
    raw = deployed_vm.ssh(
        "/usr/bin/timeout -s TERM -k 1 1 /bin/sh -c \"trap '' TERM; sleep 30\"; echo rc=$?", timeout=30
    ).stdout.strip()
    print(f"appliance timeout(1) status after -k: {raw}")

    started = time.monotonic()
    out = _php(
        deployed_vm,
        "$o = array();\n"
        "$s = pfb_archive_exec(\"trap '' TERM; sleep 30\", 'pfb43 probe', $o);\n"
        "echo 'PFB_LIMIT=' . PFB_ARCHIVE_TIMEOUT . ' PFB_STATUS=' . $s . ' PFB_END';",
        prelude="define('PFB_ARCHIVE_TIMEOUT', 1);\ndefine('PFB_HOOK_KILL_GRACE', 1);",
        timeout=90,
    )
    elapsed = time.monotonic() - started
    assert "PFB_LIMIT=1 " in out, f"the lowered limit must be the one in force, or the run proves nothing; got {out!r}"
    status = out.split("PFB_STATUS=", 1)[1].split(" ", 1)[0]
    assert status not in ("0", "-1"), f"a command killed by the limit must fail; status {status} ({raw})"
    assert elapsed < 30, f"the command must be ended by the limit and grace, not run its 30 s; took {elapsed:.1f}s"
    logs = _logs(deployed_vm)
    assert "archive pfb43 probe timed out after 1s" in logs, (
        f"a command the limit had to KILL must be reported as timed out (status {status}; raw {raw}); logs:\n{logs}"
    )


def _tar_of(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _run_xlsx_helper(vm: SmokeVM, work: str, shared: bytes) -> list[str]:
    """Run processxlsx() on the guest over one workbook holding `shared` as its shared strings.

    A grep shim records each line grep is handed (stdin closed: the helper's later
    `grep -c FILE` would otherwise make the shim's tee wait on the ssh channel). Asserts
    the helper published and handed grep no line over 4096 bytes; returns the feed.
    """
    book = io.BytesIO()
    with zipfile.ZipFile(book, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("xl/sharedStrings.xml", shared)
    _upload(vm, f"{work}/XlsxFeed.raw", _tar_of({"XlsxFeed.xlsx": book.getvalue()}))
    shim = f'#!/bin/sh\n/usr/bin/tee -a {work}/grep_input | /usr/bin/grep "$@"\n'
    runner = (
        "#!/bin/sh\n"
        "PFB_SOURCED=1\n"
        ". /usr/local/pkg/pfblockerng/pfblockerng.sh\n"
        f"TMPDIR={work}/tmp\n"
        "pathtar=/usr/bin/tar\n"
        f"pfborig={work}/orig/\n"
        "alias=XlsxFeed\n"
        f"errorlog={work}/error.log\n"
        "now='2026-01-01 00:00:00'\n"
        "ip_placeholder2='127\\.1\\.7\\.7'\n"
        "pfb_ensure_tmpdir\n"
        "processxlsx\n"
        'exitnow "$?"\n'
    )
    _upload(vm, f"{work}/shim_grep", shim.encode())
    _upload(vm, f"{work}/run.sh", runner.encode())
    staged = vm.ssh(
        f"/bin/mkdir -p {work}/shim {work}/tmp {work}/orig && /bin/mv {work}/shim_grep {work}/shim/grep && "
        f"/bin/chmod +x {work}/shim/grep && /bin/mv {work}/XlsxFeed.raw {work}/orig/"
    )
    assert staged.returncode == 0, f"the guest run must be staged: {staged.stderr!r}"

    run = vm.ssh(
        f'PATH="{work}/shim:$PATH" /bin/sh {work}/run.sh </dev/null >/dev/null 2>&1; echo "rc=$?"; '
        f"/usr/bin/awk '{{ if (length($0) > m) m = length($0) }} END {{ print \"longest=\" m + 0 }}' {work}/grep_input",
        timeout=120,
    )
    out = run.stdout
    assert "rc=0" in out, f"the helper must publish the workbook; got {out!r} {run.stderr!r}"
    longest = int(out.split("longest=", 1)[1].split()[0])
    assert 0 < longest <= 4096, f"grep must be handed no line over 4096 bytes on the appliance; longest {longest}"
    feed = vm.ssh(f"/bin/cat {work}/orig/XlsxFeed.orig").stdout.split()
    return feed


@pytest.mark.timeout(180)
def test_xlsx_helper_bounds_each_grep_line_and_keeps_its_matches(deployed_vm: SmokeVM, work: str) -> None:
    """The xlsx helper's grep lines on the appliance.

    Given a feed container holding one workbook whose shared strings carry two addresses,
          an address glued to ASCII letters, one glued to a UTF-8 letter, and one
          200,000-byte cell of word characters
    When  processxlsx() reads it on the guest, with a grep shim recording each line (stdin
          closed: the helper's later `grep -c FILE` would otherwise make the shim's tee
          wait on the ssh channel)
    Then  no line grep is handed exceeds 4096 bytes, and the feed holds exactly the two
          addresses `grep -w` matches.
    """
    shared = (
        b"<sst><si><t>192.0.2.10</t></si><si><t>host192.0.2.99x</t></si>"
        + "<si><t>\u00e9192.0.2.98</t></si><si><t>".encode()
        + b"a" * 200000
        + b"</t></si><si><t>198.51.100.20</t></si></sst>\n"
    )
    feed = _run_xlsx_helper(deployed_vm, work, shared)
    assert feed == ["192.0.2.10", "198.51.100.20"], f"the feed must hold exactly the word-matched addresses; {feed!r}"


@pytest.mark.timeout(180)
def test_xlsx_helper_drops_a_run_over_the_bound_instead_of_splitting_it(deployed_vm: SmokeVM, work: str) -> None:
    """The line bound must not add a word boundary.

    Given a workbook whose shared strings hold one control address in its own cell, and
          five cells of 4094, 4095, 4096, 8191 and 8192 letters each glued to an address
    When  processxlsx() reads it on the guest
    Then  no line grep is handed exceeds 4096 bytes, and the feed holds the control
          address only: a split inside a run is a line end `grep -w` would read as a word
          boundary the cell never had (4095 letters then 192.0.2.22 published 92.0.2.22).
    """
    glued = {4094: b"192.0.2.21", 4095: b"192.0.2.22", 4096: b"192.0.2.23", 8191: b"192.0.2.24", 8192: b"192.0.2.25"}
    shared = (
        b"<sst><si><t>198.51.100.20</t></si>"
        + b"".join(b"<si><t>" + b"a" * n + addr + b"</t></si>" for n, addr in glued.items())
        + b"</sst>\n"
    )
    feed = _run_xlsx_helper(deployed_vm, work, shared)
    assert feed == ["198.51.100.20"], f"the feed must hold the control address only; {feed!r}"
