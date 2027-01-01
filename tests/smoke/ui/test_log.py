"""Tier-B functional flows for the Log/File browser (pfblockerng_log.php).

Marker ``ui_e2e`` runs on demand. The handler's load/download requests use the
inactive listed ``wizard.log`` as test-owned scratch; every scratch file is
removed in ``finally``. Clear-shape coverage for the logs Core writes
(``py_error.log``, ``dnsbl.log``) is hermetic in ``go/pfb_core/logs_api_test.go``
so active logs are never modified by this live suite; scratch deny files cover
a type Core serves, with Core serving and with Core stopped (issue #4453). Security rejects remain read-only checks for
package files, ``/etc/passwd``, and the legitimate ``dnsbl_psl`` download.
"""

from __future__ import annotations

import base64
import contextlib
import os
import subprocess
import uuid
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from ..test_smoke_core_api import CORE_RC, await_core_up, core_dns
from .webui import extract_csrf_token, looks_like_login_page

if TYPE_CHECKING:
    from collections.abc import Iterator

    import requests

    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

# ``defaultlogs`` authorizes exact listed basenames; wizard.log is inactive and
# reserved as this suite's test-owned scratch log. The Core cases use their own
# scratch files in ``deny/``.
LOG_PAGE = "/pfblockerng/pfblockerng_log.php"
LOG_DIR = "/var/log/pfblockerng"

# A path outside every logtype tuple; the handler must refuse it.
EVIL_PATH = "/etc/passwd"

# Package source sits in no logtype's folder since the PSL moved into Core's
# install (#4454), so it must reject while dnsbl_psl still downloads. The
# per-logtype extension patterns are pinned by LogValidateFilepathTest.
PKG_DIR = "/usr/local/pkg/pfblockerng"
PKG_SOURCE = f"{PKG_DIR}/pfblockerng.inc"
DNSBL_PSL_FILE = f"{PKG_DIR}/core/share/dnsbl_psl"  # issue #4454: the PSL ships in Core's install


def _csrf(webui: WebUI) -> str:
    """GET the log page and return its freshly-injected ``__csrf_magic`` token.

    csrf-magic rewrites the token per render, so it must be re-harvested for each
    manual POST (cf. webui.post's re-GET). Asserts the GET is authenticated so a
    dropped session fails loudly here, not as an opaque CSRF rejection later.
    """
    resp = webui.get(LOG_PAGE)
    assert not looks_like_login_page(resp.text), "log page GET returned the login form (session lost)"
    return extract_csrf_token(resp.text)


def _post_load(webui: WebUI, token: str, file_path: str, *, timeout: float = 60.0) -> requests.Response:
    """POST the page's ``act=load`` AJAX exactly as its JS does (+ the CSRF token).

    The handler keys on ``$_REQUEST['ajax']`` being set and ``action == 'load'``,
    reading the target from ``$_REQUEST['file']`` (NOT ``logFile``). Returns the
    raw response so the caller can parse the ``|code|info|base64|`` envelope.
    """
    return webui.session.post(
        webui.url(LOG_PAGE),
        data={"__csrf_magic": token, "ajax": "ajax", "action": "load", "file": file_path},
        verify=webui._verify,
        timeout=timeout,
    )


def _post_clear(webui: WebUI, token: str, log_file: str, *, timeout: float = 120.0) -> requests.Response:
    """POST the download/clear handler in CLEAR mode (``logFile`` + ``clear``).

    The handler gates on ``logFile`` non-empty AND (isset(download) || isset(clear)),
    then takes the clear branch on a TRUTHY ``clear`` -- so the value must be a
    non-empty string (the page's JS sends ``'clear'``).
    """
    return webui.session.post(
        webui.url(LOG_PAGE),
        data={"__csrf_magic": token, "logFile": log_file, "clear": "clear"},
        verify=webui._verify,
        timeout=timeout,
    )


def _post_download(webui: WebUI, token: str, log_file: str, *, timeout: float = 60.0) -> requests.Response:
    """POST the download/clear handler in DOWNLOAD mode (``logFile`` + ``download``).

    ``clear`` is sent EMPTY so the ``if ($pconfig['clear'])`` branch is falsy and
    control reaches the ``elseif ($pconfig['download'])`` download branch.
    """
    return webui.session.post(
        webui.url(LOG_PAGE),
        data={"__csrf_magic": token, "logFile": log_file, "download": "download", "clear": ""},
        verify=webui._verify,
        timeout=timeout,
    )


def _seed_file(vm: helpers.SmokeVM, path: str, contents: str) -> None:
    """Write ``contents`` to ``path`` on the guest via a direct ``tee`` argv.

    Direct argv (never ``ssh sh -c``, which double-parses under the root tcsh
    login shell). The log dir is created by a pfBlockerNG reload, but POST-INSTALL
    may not have run one yet, so ``mkdir -p`` it first.
    """
    mk = vm.ssh("/bin/mkdir", "-p", LOG_DIR)
    assert mk.returncode == 0, f"mkdir {LOG_DIR} failed: {mk.stderr!r}"
    res = subprocess.run(
        vm.ssh_argv("tee", path),
        input=contents,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res.returncode == 0, f"seed {path} failed: {res.stderr!r}"


def _cat(vm: helpers.SmokeVM, path: str) -> str:
    """Return the on-box file contents (the load/download oracle), '' if absent."""
    res = vm.ssh("/bin/cat", path)
    return res.stdout if res.returncode == 0 else ""


def _exists(vm: helpers.SmokeVM, path: str) -> bool:
    """True iff ``path`` exists on the guest (stat rc; the clear oracle)."""
    return vm.ssh("/usr/bin/stat", "-f", "%z", path).returncode == 0


def _size(vm: helpers.SmokeVM, path: str) -> int:
    """Byte size of ``path`` on the guest via ``stat -f %z`` (assumes it exists)."""
    res = vm.ssh("/usr/bin/stat", "-f", "%z", path)
    assert res.returncode == 0, f"stat {path} failed (absent?): {res.stderr!r}"
    return int(res.stdout.strip())


def _rm(vm: helpers.SmokeVM, path: str) -> None:
    """Best-effort delete (teardown); never raises so a finally can't mask a fault."""
    vm.ssh("/bin/rm", "-f", path)


def _scratch_log(vm: helpers.SmokeVM) -> str:
    """Return the inactive listed wizard.log path, starting absent."""
    path = f"{LOG_DIR}/wizard.log"
    _rm(vm, path)
    return path


def _disposition(resp: requests.Response) -> str:
    """The Content-Disposition type alone, lower case (RFC 6266: case-insensitive, parameters after ``;``)."""
    return resp.headers.get("Content-Disposition", "").split(";")[0].strip().lower()


def _decode_load_body(body: str) -> tuple[str, str]:
    """Parse the ``|code|info|base64|`` AJAX envelope -> ``(code, decoded_text)``.

    The handler prints ``|<code>|<info>|<base64-of-content>|``; on the load path
    code '0' is success and the third field is base64 of the file's raw bytes
    (verbatim, no HTML-escaping). Mirrors the page's JS (``responseText.split('|')``
    then ``atob``).
    """
    parts = body.split("|")
    # parts[0] is the leading '' before the first '|'; [1]=code, [2]=info, [3]=b64.
    code = parts[1] if len(parts) > 1 else ""
    b64 = parts[3] if len(parts) > 3 else ""
    try:
        decoded = base64.b64decode(b64).decode("utf-8", "replace")
    except (ValueError, IndexError):
        decoded = ""
    return code, decoded


# --------------------------------------------------------------------------- #
# act=load
# --------------------------------------------------------------------------- #


def test_load_returns_real_file_content(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """``act=load`` returns the exact content of listed inactive wizard.log."""
    vm = smoke_vm
    target = _scratch_log(vm)
    marker = f"pfb-ui-load-{helpers.unique_domain('load')}"
    expected = f"{marker}\n"
    _seed_file(vm, target, expected)
    try:
        # BEFORE: the seed is the file's content on the box.
        assert _cat(vm, target) == expected, "seed line not present on the box before load"

        token = _csrf(webui)
        resp = _post_load(webui, token, target)
        assert not looks_like_login_page(resp.text), "load POST returned the login form (session lost)"
        code, decoded = _decode_load_body(resp.text)
        assert code == "0", f"load did not report success: envelope={resp.text!r}"
        # AFTER (oracle): the returned content equals the file's actual content.
        assert decoded == _cat(vm, target), (
            f"load body content {decoded!r} != on-box file {_cat(vm, target)!r} (handler must return the real file)"
        )
        assert marker in decoded, f"seeded marker missing from the loaded content: {decoded!r}"
    finally:
        _rm(vm, target)


def test_load_shows_the_last_ten_thousand_lines_of_a_longer_log(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Issue #6433: a log over the cap is shown from the line that leaves exactly 10,000, as the status says."""
    vm = smoke_vm
    target = _scratch_log(vm)
    try:
        _seed_file(vm, target, "".join(f"line {number}\n" for number in range(1, 10002)))
        resp = _post_load(webui, _csrf(webui), target)
        assert not looks_like_login_page(resp.text), "load POST returned the login form (session lost)"
        code, decoded = _decode_load_body(resp.text)
        assert code == "0", f"load did not report success: envelope={resp.text[:200]!r}"
        assert "[ Displaying last 10000 lines only ]" in resp.text.split("|")[2], "the status does not name the cap"
        shown = decoded.splitlines()
        assert (len(shown), shown[0], shown[-1]) == (10000, "line 2", "line 10001"), (
            f"the page shows {len(shown)} lines, from {shown[0]!r} to {shown[-1]!r}; expected the last 10000"
        )
    finally:
        _rm(vm, target)


def test_load_does_not_html_escape_content(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """``act=load`` preserves characters that need HTML escaping in markup."""
    vm = smoke_vm
    target = _scratch_log(vm)
    marker = helpers.unique_domain("esc")
    expected = f"<{marker}> & \"quoted\" 'single'\n"
    _seed_file(vm, target, expected)
    try:
        assert _cat(vm, target) == expected, "seed line not present on the box before load"

        token = _csrf(webui)
        resp = _post_load(webui, token, target)
        assert not looks_like_login_page(resp.text), "load POST returned the login form (session lost)"
        code, decoded = _decode_load_body(resp.text)
        assert code == "0", f"load did not report success: envelope={resp.text!r}"
        assert decoded == expected, (
            f"load body {decoded!r} != raw seeded content {expected!r} "
            "(handler must not HTML-escape -- the textarea sink never decodes entities)"
        )
        assert "&lt;" not in decoded and "&gt;" not in decoded and "&amp;" not in decoded, (
            f"load body still HTML-escaped: {decoded!r}"
        )
    finally:
        _rm(vm, target)


def test_load_does_not_double_escape_write_time_escaped_lines(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """``act=load`` does not add an escape layer to already escaped-looking text."""
    vm = smoke_vm
    target = _scratch_log(vm)
    marker = helpers.unique_domain("dblesc")
    expected = f"pfb_validate: REJECT feed=x stage=y reason=z detected=&lt;{marker}&gt; &amp; done\n"
    _seed_file(vm, target, expected)
    try:
        assert _cat(vm, target) == expected, "seed line not present on the box before load"

        token = _csrf(webui)
        resp = _post_load(webui, token, target)
        assert not looks_like_login_page(resp.text), "load POST returned the login form (session lost)"
        code, decoded = _decode_load_body(resp.text)
        assert code == "0", f"load did not report success: envelope={resp.text!r}"
        assert decoded == expected, (
            f"load body {decoded!r} != raw seeded content {expected!r} "
            "(handler re-escaped an already-escaped line -- double escape regression)"
        )
        assert "&amp;lt;" not in decoded and "&amp;amp;" not in decoded, (
            f"load body double-escaped the write-time-escaped line: {decoded!r}"
        )
    finally:
        _rm(vm, target)


def test_load_rejects_path_outside_allowed_dirs(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """``act=load`` rejects a path outside every logtype's authorized tuple."""
    vm = smoke_vm
    before = _cat(vm, EVIL_PATH)
    assert before, "could not read /etc/passwd before the rejected load"

    token = _csrf(webui)
    resp = _post_load(webui, token, EVIL_PATH)
    assert not looks_like_login_page(resp.text), "load POST returned the login form (session lost)"
    assert resp.text.startswith("|3|"), f"rejected path did not return the |3| envelope: {resp.text!r}"
    assert "Invalid filename/path" in resp.text, f"reject envelope missing the message: {resp.text!r}"
    assert _cat(vm, EVIL_PATH) == before, "/etc/passwd changed after a rejected load (must be untouched)"


def test_only_the_alias_files_of_the_package_are_offered(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Issue #5276: the alias browser lists and loads only pfBlockerNG aliases."""
    vm = smoke_vm
    name = f"uilog{uuid.uuid4().hex[:8]}"
    own, other = (f"/var/db/aliastables/{prefix}{name}.txt" for prefix in ("pfB_", "Office_pfB_"))
    try:
        for path in (own, other):
            _seed_file(vm, path, "203.0.113.7\n")
        token = _csrf(webui)
        page = webui.session.post(
            webui.url(LOG_PAGE),
            data={"__csrf_magic": token, "logtype": "aliaslogs"},
            verify=webui._verify,
            timeout=60,
        ).text
        assert own in page, f"{own} is not listed"
        assert other not in page, f"{other} is listed"
        assert _decode_load_body(_post_load(webui, token, own).text) == ("0", "203.0.113.7\n")
        assert _post_load(webui, token, other).text.startswith("|3|"), f"{other} was loaded"
    finally:
        _rm(vm, own)
        _rm(vm, other)


def test_load_reports_failure_for_nonexistent_file(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A listed but absent wizard.log reports failure rather than success."""
    vm = smoke_vm
    target = _scratch_log(vm)
    try:
        assert not _exists(vm, target), "listed target unexpectedly present after clear (precondition)"

        token = _csrf(webui)
        resp = _post_load(webui, token, target)
        assert not looks_like_login_page(resp.text), "load POST returned the login form (session lost)"
        code, _ = _decode_load_body(resp.text)
        assert code != "0", f"missing-file load reported success: envelope={resp.text!r}"
        assert "Log file does not exist" in resp.text, f"reject envelope missing the message: {resp.text!r}"
    finally:
        _rm(vm, target)


def test_load_reports_failure_for_unopenable_socket_node(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A listed UNIX socket node reports a read failure rather than success."""
    vm = smoke_vm
    target = _scratch_log(vm)
    launch = vm.ssh(f"nohup /usr/bin/nc -lU {target} >/dev/null 2>&1 </dev/null & echo $!")
    assert launch.returncode == 0, f"failed to launch the nc -lU listener: {launch.stderr!r}"
    pid = launch.stdout.strip()
    assert pid.isdigit(), f"did not capture a PID for the nc -lU listener: {launch.stdout!r}"
    try:
        assert _exists(vm, target), "socket node was not created by nc -lU before load"

        token = _csrf(webui)
        resp = _post_load(webui, token, target)
        assert not looks_like_login_page(resp.text), "load POST returned the login form (session lost)"
        code, _ = _decode_load_body(resp.text)
        assert code != "0", f"socket-node load reported success: envelope={resp.text!r}"
        assert "Failed to read log file" in resp.text, f"reject envelope missing the message: {resp.text!r}"
    finally:
        vm.ssh("kill", pid)
        _rm(vm, target)


def test_load_reports_correct_line_count_for_literal_zero_content(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A one-character ``0`` file reports one loaded line."""
    vm = smoke_vm
    target = _scratch_log(vm)
    _seed_file(vm, target, "0")
    try:
        assert _cat(vm, target) == "0", "seed content not present on the box before load"

        token = _csrf(webui)
        resp = _post_load(webui, token, target)
        assert not looks_like_login_page(resp.text), "load POST returned the login form (session lost)"
        code, decoded = _decode_load_body(resp.text)
        assert code == "0", f"load of literal-zero content did not report success: envelope={resp.text!r}"
        assert decoded == "0", f"load body {decoded!r} != raw seeded content '0'"
        assert "Total Lines: 1" in resp.text, f"expected 'Total Lines: 1', got: {resp.text!r}"
    finally:
        _rm(vm, target)


def test_load_reports_zero_lines_for_empty_file(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """An empty listed file reports zero loaded lines."""
    vm = smoke_vm
    target = _scratch_log(vm)
    _seed_file(vm, target, "")
    try:
        assert _cat(vm, target) == "", "seed content not empty on the box before load"

        token = _csrf(webui)
        resp = _post_load(webui, token, target)
        assert not looks_like_login_page(resp.text), "load POST returned the login form (session lost)"
        code, _ = _decode_load_body(resp.text)
        assert code == "0", f"load of empty file did not report success: envelope={resp.text!r}"
        assert "Total Lines: 0" in resp.text, f"expected 'Total Lines: 0', got: {resp.text!r}"
    finally:
        _rm(vm, target)


# --------------------------------------------------------------------------- #
# act=download
# --------------------------------------------------------------------------- #


def test_download_streams_file_with_attachment_header(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Download of listed inactive wizard.log streams bytes with its basename."""
    vm = smoke_vm
    target = _scratch_log(vm)
    payload = f"pfb-ui-download-{helpers.unique_domain('dl')}\n"
    _seed_file(vm, target, payload)
    try:
        assert _cat(vm, target) == payload, "seed not present on the box before download"

        token = _csrf(webui)
        resp = _post_download(webui, token, target)
        assert not looks_like_login_page(resp.text), "download POST returned the login form (session lost)"
        # AFTER (oracle): the streamed body equals the on-box file content.
        assert resp.text == _cat(vm, target), f"download body {resp.text!r} != on-box file {_cat(vm, target)!r}"
        # The attachment header names the file's OWN basename (source: header() call).
        disp = resp.headers.get("Content-Disposition", "")
        expected_name = os.path.basename(target)
        assert f'attachment; filename="{expected_name}"' in disp, f"unexpected Content-Disposition: {disp!r}"
        # The file is read-only on download -- it must remain on the box, unchanged.
        assert _cat(vm, target) == payload, "download altered the source file (must be read-only)"
    finally:
        _rm(vm, target)


def test_download_rejects_package_source(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Package source, in a folder no logtype owns, is never downloaded."""
    vm = smoke_vm
    before = _cat(vm, PKG_SOURCE)
    assert before, "could not read pfblockerng.inc before the rejected download"

    token = _csrf(webui)
    resp = _post_download(webui, token, PKG_SOURCE)
    assert not looks_like_login_page(resp.text), "download POST returned the login form (session lost)"
    assert "Invalid filename/path" in resp.text, f"reject envelope missing the message: {resp.text!r}"
    code, _ = _decode_load_body(resp.text)
    assert code == "3", f"package source download was not rejected with code 3: {resp.text!r}"
    # The source itself must not have leaked into the response body.
    assert "<?php" not in resp.text, f"download leaked pfblockerng.inc source: {resp.text[:200]!r}"
    assert _cat(vm, PKG_SOURCE) == before, "pfblockerng.inc changed after a rejected download (must be untouched)"


def test_clear_rejects_package_source(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Package source, in a folder no logtype owns, is never cleared."""
    vm = smoke_vm
    before = _cat(vm, PKG_SOURCE)
    assert before, "could not read pfblockerng.inc before the rejected clear"
    before_size = _size(vm, PKG_SOURCE)
    assert before_size > 0, "pfblockerng.inc unexpectedly empty before the rejected clear"

    token = _csrf(webui)
    resp = _post_clear(webui, token, PKG_SOURCE)
    assert not looks_like_login_page(resp.text), "clear POST returned the login form (session lost)"
    assert "Invalid filename/path" in resp.text, f"reject envelope missing the message: {resp.text!r}"
    code, _ = _decode_load_body(resp.text)
    assert code == "3", f"package source clear was not rejected with code 3: {resp.text!r}"
    # AFTER (oracle): the package source is wholly intact -- not unlinked, not truncated.
    assert _exists(vm, PKG_SOURCE), "pfblockerng.inc was removed by a rejected clear (validator failed!)"
    assert _size(vm, PKG_SOURCE) == before_size, "pfblockerng.inc was truncated by a rejected clear (validator failed!)"
    assert _cat(vm, PKG_SOURCE) == before, "pfblockerng.inc content changed after a rejected clear"


def test_clear_rejects_dnsbl_psl_whose_logtype_forbids_clear(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The listed dnsbl_psl file remains read-only because its type forbids clear."""
    vm = smoke_vm
    before = _cat(vm, DNSBL_PSL_FILE)
    assert before, "could not read the dnsbl_psl file before the rejected clear"
    before_size = _size(vm, DNSBL_PSL_FILE)

    token = _csrf(webui)
    resp = _post_clear(webui, token, DNSBL_PSL_FILE)
    assert not looks_like_login_page(resp.text), "clear POST returned the login form (session lost)"
    assert "Invalid filename/path" in resp.text, f"reject envelope missing the message: {resp.text!r}"
    code, _ = _decode_load_body(resp.text)
    assert code == "3", f"dnsbl_psl clear was not rejected with code 3: {resp.text!r}"
    assert _exists(vm, DNSBL_PSL_FILE), "dnsbl_psl file removed by a clear its logtype forbids (validator failed!)"
    assert _size(vm, DNSBL_PSL_FILE) == before_size, "dnsbl_psl file truncated by a forbidden clear (validator failed!)"
    assert _cat(vm, DNSBL_PSL_FILE) == before, "dnsbl_psl file content changed after a clear its logtype forbids"


def test_download_allows_dnsbl_psl_file_its_logtype_owns(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The listed dnsbl_psl file remains available through its own download type."""
    vm = smoke_vm
    before = _cat(vm, DNSBL_PSL_FILE)
    assert before, "could not read the dnsbl_psl file before download"

    token = _csrf(webui)
    resp = _post_download(webui, token, DNSBL_PSL_FILE)
    assert not looks_like_login_page(resp.text), "download POST returned the login form (session lost)"
    assert "Invalid filename/path" not in resp.text, f"legit dnsbl_psl download was rejected: {resp.text!r}"
    assert resp.text == _cat(vm, DNSBL_PSL_FILE), (
        "download body != on-box dnsbl_psl file (handler must stream the real file)"
    )
    disp = resp.headers.get("Content-Disposition", "")
    assert 'attachment; filename="dnsbl_psl"' in disp, f"unexpected Content-Disposition: {disp!r}"
    assert _cat(vm, DNSBL_PSL_FILE) == before, "download altered the dnsbl_psl file (must be read-only)"


def test_download_rejects_path_outside_allowed_dirs(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Download rejects a path outside every logtype tuple and leaves it unchanged."""
    vm = smoke_vm
    before = _cat(vm, EVIL_PATH)
    assert before, "could not read /etc/passwd before the rejected download"

    token = _csrf(webui)
    resp = _post_download(webui, token, EVIL_PATH)
    assert not looks_like_login_page(resp.text), "download POST returned the login form (session lost)"
    assert "Invalid filename/path" in resp.text, f"reject envelope missing the message: {resp.text!r}"
    assert "root:" not in resp.text, f"download leaked /etc/passwd content: {resp.text!r}"
    code, _ = _decode_load_body(resp.text)
    assert code == "3", f"reject envelope reused a non-reject code (issue #991): {resp.text!r}"
    assert _cat(vm, EVIL_PATH) == before, "/etc/passwd changed after a rejected download (must be untouched)"


# --------------------------------------------------------------------------- #
# act=clear -- plain inactive scratch file; other shapes are hermetic PHPUnit,
# and Core's own logs are covered in go/pfb_core/logs_api_test.go
# --------------------------------------------------------------------------- #


def test_clear_plain_log_unlinks_file(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Clearing inactive listed wizard.log removes the file."""
    vm = smoke_vm
    target = _scratch_log(vm)
    _seed_file(vm, target, f"pfb-ui-clear-plain-{helpers.unique_domain('clr')}\n")
    try:
        assert _exists(vm, target), "seeded file missing before clear"
        assert _size(vm, target) > 0, "seeded file unexpectedly empty before clear"

        token = _csrf(webui)
        resp = _post_clear(webui, token, target)
        assert not looks_like_login_page(resp.text), "clear POST returned the login form (session lost)"
        assert not _exists(vm, target), "plain log still present after clear (expected unlink)"
    finally:
        _rm(vm, target)


def test_clear_absent_scratch_log_is_noop(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Clearing absent inactive wizard.log returns without creating it."""
    vm = smoke_vm
    target = _scratch_log(vm)
    try:
        assert not _exists(vm, target), "wizard.log unexpectedly present before absent clear"

        token = _csrf(webui)
        resp = _post_clear(webui, token, target)
        assert not looks_like_login_page(resp.text), "clear POST returned the login form (session lost)"
        assert resp.status_code == 200, f"clear of absent wizard.log did not return 200: {resp.status_code}"
        assert not _exists(vm, target), "clearing absent wizard.log unexpectedly created the file"
    finally:
        _rm(vm, target)


def test_clear_rejects_path_outside_allowed_dirs(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Clear rejects a path outside every logtype tuple and leaves it unchanged."""
    vm = smoke_vm
    before = _cat(vm, EVIL_PATH)
    assert before, "could not read /etc/passwd before the rejected clear"
    before_size = _size(vm, EVIL_PATH)
    assert before_size > 0, "/etc/passwd unexpectedly empty before the rejected clear"

    token = _csrf(webui)
    resp = _post_clear(webui, token, EVIL_PATH)
    assert not looks_like_login_page(resp.text), "clear POST returned the login form (session lost)"
    assert "Invalid filename/path" in resp.text, f"reject envelope missing the message: {resp.text!r}"
    code, _ = _decode_load_body(resp.text)
    assert code == "3", f"reject envelope reused a non-reject code (issue #991): {resp.text!r}"
    assert _exists(vm, EVIL_PATH), "/etc/passwd was removed by a rejected clear (validator failed!)"
    assert _size(vm, EVIL_PATH) == before_size, "/etc/passwd was truncated by a rejected clear (validator failed!)"
    assert _cat(vm, EVIL_PATH) == before, "/etc/passwd content changed after a rejected clear"


# --------------------------------------------------------------------------- #
# A type Core serves (issue #4453): listed, loaded, downloaded and cleared through Core's API
# --------------------------------------------------------------------------- #

CORE_DENY_FILE = "/var/db/pfblockerng/core/deny/pfb_ui_core_scratch.txt"


def test_a_core_file_is_listed_loaded_downloaded_and_cleared(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A deny file is offered, read and removed by Core, with the page's answers unchanged."""
    vm = smoke_vm
    payload = "192.0.2.7\n198.51.100.7\n"
    mk = vm.ssh("/bin/mkdir", "-p", os.path.dirname(CORE_DENY_FILE))
    assert mk.returncode == 0, f"mkdir failed: {mk.stderr!r}"
    _seed_file(vm, CORE_DENY_FILE, payload)
    try:
        token = _csrf(webui)
        listed = webui.session.post(
            webui.url(LOG_PAGE),
            data={"__csrf_magic": token, "logtype": "denylogs"},
            verify=webui._verify,
            timeout=60,
        )
        assert f'value="{CORE_DENY_FILE}"' in listed.text, "Core's listing did not offer the deny file"

        resp = _post_load(webui, _csrf(webui), CORE_DENY_FILE)
        code, decoded = _decode_load_body(resp.text)
        assert code == "0", f"load did not report success: envelope={resp.text!r}"
        assert "Total Lines: 2|" in resp.text, f"the line count is not the file's: {resp.text!r}"
        assert decoded == payload, f"load body {decoded!r} != the seeded file"

        resp = _post_download(webui, _csrf(webui), CORE_DENY_FILE)
        assert resp.text == payload, f"download body {resp.text!r} != the seeded file"
        assert _disposition(resp) == "attachment", "download lacks its attachment header"
        assert resp.headers.get("Content-Length") == str(len(payload)), "download lacks Core's length"

        resp = _post_clear(webui, _csrf(webui), CORE_DENY_FILE)
        assert resp.status_code == 200, f"clear POST answered HTTP {resp.status_code}"
        assert not looks_like_login_page(resp.text), "clear POST returned the login form (session lost)"
        assert not _exists(vm, CORE_DENY_FILE), "clear did not remove the deny file"
        assert not resp.history, f"clear POST was redirected: {[h.status_code for h in resp.history]}"
        assert CORE_FAILED not in resp.text, "a clear Core did still says it failed"

        resp = _post_load(webui, _csrf(webui), CORE_DENY_FILE)
        assert resp.text.startswith("|1|Log file does not exist"), f"not reported missing: {resp.text!r}"
    finally:
        _rm(vm, CORE_DENY_FILE)


CORE_LINK = "/var/db/pfblockerng/core/deny/pfb_ui_core_link.txt"
CORE_LINK_TARGET = "/var/db/pfblockerng/pfb_ui_core_link_target"


def test_a_core_file_is_opened_by_core_never_by_the_page(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A link in a Core folder is not followed: Core opens no link, where the page's own fopen would have."""
    vm = smoke_vm
    secret = "pfb-ui-core-link-target\n"
    _seed_file(vm, CORE_LINK_TARGET, secret)
    mk = vm.ssh("/bin/mkdir", "-p", os.path.dirname(CORE_LINK))
    assert mk.returncode == 0, f"mkdir failed: {mk.stderr!r}"
    try:
        ln = vm.ssh("/bin/ln", "-sf", CORE_LINK_TARGET, CORE_LINK)
        assert ln.returncode == 0, f"ln failed: {ln.stderr!r}"
        listed = webui.session.post(
            webui.url(LOG_PAGE),
            data={"__csrf_magic": _csrf(webui), "logtype": "denylogs"},
            verify=webui._verify,
            timeout=60,
        )
        assert f'value="{CORE_LINK}"' not in listed.text, "a link was listed: the page globbed the folder itself"

        resp = _post_load(webui, _csrf(webui), CORE_LINK)
        assert resp.text.startswith("|3|"), f"a link was not refused: {resp.text!r}"
        assert secret not in _decode_load_body(resp.text)[1], "the link's target was read"

        resp = _post_download(webui, _csrf(webui), CORE_LINK)
        assert secret not in resp.text, "the link's target was downloaded"
    finally:
        _rm(vm, CORE_LINK)
        _rm(vm, CORE_LINK_TARGET)


CORE_FAILED = "the pfBlockerNG service did not"
CLEAR_FAILED = f"could not be cleared: {CORE_FAILED} confirm it."
DOWNLOAD_FAILED = f"could not be downloaded: {CORE_FAILED} send it."
CORE_STOPPED_FILE = "/var/db/pfblockerng/core/deny/pfb_ui_core_stopped.txt"
CORE_STOPPED_NAME = CORE_STOPPED_FILE.rsplit("/", 1)[-1]
CORE_STOPPED_LINE = "192.0.2.9\n"


@contextlib.contextmanager
def _core_file_with_core_stopped(vm: helpers.SmokeVM) -> Iterator[None]:
    """A test-owned file in a folder Core serves, with Core stopped; afterwards Core serves and the file is gone."""
    await_core_up(vm)
    helpers.wait_no_active_pfb_task(vm)
    mk = vm.ssh("/bin/mkdir", "-p", os.path.dirname(CORE_STOPPED_FILE))
    assert mk.returncode == 0, f"mkdir failed: {mk.stderr!r}"
    try:
        _seed_file(vm, CORE_STOPPED_FILE, CORE_STOPPED_LINE)
        stop = vm.ssh(f"{CORE_RC} stop", timeout=60)
        assert stop.returncode == 0, f"{CORE_RC} stop failed: {stop.stdout}{stop.stderr}"
        assert core_dns(vm) is None, "before-state: Core must be unreachable"
        yield
    finally:
        # Removed before Core starts, so its startup reload never reads the file.
        try:
            _rm(vm, CORE_STOPPED_FILE)
        finally:
            start = vm.ssh(f"{CORE_RC} start", timeout=60)
            assert start.returncode == 0, f"{CORE_RC} start failed: {start.stdout}{start.stderr}"
            await_core_up(vm)


def test_a_clear_core_cannot_do_says_so_and_leaves_the_file(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A file Core serves, cleared while Core is stopped, is kept and the page says so, naming it.

    Given: a deny file holds a line and Core is stopped
    When:  the page is asked to clear it
    Then:  the page says Core could not clear it, names it, and the file still holds its line
    """
    vm = smoke_vm
    with _core_file_with_core_stopped(vm):
        resp = _post_clear(webui, _csrf(webui), CORE_STOPPED_FILE)

        assert resp.status_code == 200, f"clear POST answered HTTP {resp.status_code}"
        assert not looks_like_login_page(resp.text), "clear POST returned the login form (session lost)"
        assert CLEAR_FAILED in resp.text, "the page did not say the clear failed"
        assert f"{CORE_STOPPED_NAME} {CLEAR_FAILED}" in resp.text, "the notice does not name the file"
        assert _cat(vm, CORE_STOPPED_FILE) == CORE_STOPPED_LINE, "the file changed although Core did not clear it"


def test_a_download_core_cannot_serve_says_so(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A file Core serves, downloaded while Core is stopped: the page says it was not sent, naming it.

    Given: a deny file holds a line and Core is stopped
    When:  the page is asked to download it
    Then:  no attachment is sent and the page says Core could not send the file, naming it
    """
    vm = smoke_vm
    with _core_file_with_core_stopped(vm):
        resp = _post_download(webui, _csrf(webui), CORE_STOPPED_FILE)

        assert resp.status_code == 200, f"download POST answered HTTP {resp.status_code}"
        assert not looks_like_login_page(resp.text), "download POST returned the login form (session lost)"
        assert _disposition(resp) != "attachment", "an attachment was sent without Core"
        assert CORE_STOPPED_LINE.strip() not in resp.text, "the file's contents reached the page without Core"
        assert DOWNLOAD_FAILED in resp.text, "the page did not say the download failed"
        assert f"{CORE_STOPPED_NAME} {DOWNLOAD_FAILED}" in resp.text, "the notice does not name the file"
        assert _cat(vm, CORE_STOPPED_FILE) == CORE_STOPPED_LINE, "the file was not there to withhold"


LIST_FAILED = f"The files of this type could not be listed: {CORE_FAILED} answer."


@pytest.mark.ui_render
def test_a_listing_core_cannot_answer_says_so(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A type whose files Core lists, chosen while Core is stopped: the page says Core could not list them.

    Given: Core is stopped
    When:  the page is asked for the DNSBL Public Suffix List type (issue #4454: Core lists its share)
    Then:  the page says Core could not list the files and offers none, where it used to offer an empty choice
    """
    with _core_file_with_core_stopped(smoke_vm):
        resp = webui.session.post(
            webui.url(LOG_PAGE),
            data={"__csrf_magic": _csrf(webui), "logtype": "dnsbl_psl"},
            verify=webui._verify,
            timeout=60,
        )

        assert resp.status_code == 200, f"logtype POST answered HTTP {resp.status_code}"
        assert not looks_like_login_page(resp.text), "logtype POST returned the login form (session lost)"
        assert LIST_FAILED in resp.text, "the page did not say Core could not list the files"
        assert f'value="{DNSBL_PSL_FILE}"' not in resp.text, "the PSL was offered without Core"
