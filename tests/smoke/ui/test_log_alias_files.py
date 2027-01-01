"""Log Browser "Alias Files": pfBlockerNG's own tables for every page user, the rest with Diagnostics: Tables.

The Alias Files folder (``/var/db/aliastables``) is pfSense's own: it holds the table of
every URL Table alias, not only pfBlockerNG's ``pfB_`` ones. pfSense shows the other tables
on Diagnostics > Tables, behind "WebCfg - Diagnostics: pf Table IP addresses". The Log Browser lists and
opens the ``pfB_`` files for every user of the page, and any other file there only for a
user who may also open ``diag_tables.php``; an admin's list is unchanged (issue #5276).

Two alias table files are seeded on the box for each test (a ``pfB_`` one and another one,
with unique names) and removed afterwards; scoped users are created and removed by the
helpers ``test_general_scoped_operator.py`` provides.
"""

from __future__ import annotations

import base64
import re
import uuid
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_general_scoped_operator import _create_scoped_user, _delete_scoped_user
from .test_log import LOG_PAGE, _csrf, _post_download, _post_load, _seed_file
from .webui import WebUI, looks_like_login_page

if TYPE_CHECKING:
    from collections.abc import Iterator

ALIAS_DIR = "/var/db/aliastables"
LOG_MARKERS = ("Log/File Browser selections",)
TABLES_PRIV = "page-diagnostics-tables"
TABLES_PRIV_LABEL = "WebCfg - Diagnostics: pf Table IP addresses"
REFUSED = "|3|Invalid filename/path|IA==|"
_LOGFILE_SELECT = re.compile(r'<select[^>]*name="logFile"[^>]*>(.*?)</select>', re.DOTALL)
_OPTION_VALUE = re.compile(r'<option[^>]*value="([^"]*)"')


@pytest.fixture
def alias_files(smoke_vm: helpers.SmokeVM) -> Iterator[dict[str, tuple[str, str]]]:
    """Seed one ``pfB_`` alias table file and one other alias table file: name -> (path, contents)."""
    tag = uuid.uuid4().hex[:10]
    files = {
        "own": (f"{ALIAS_DIR}/pfB_LogSmoke{tag}.txt", f"198.51.100.{int(tag[:2], 16) % 250 + 1}\n"),
        "other": (f"{ALIAS_DIR}/Other_pfB_LogSmoke{tag}.txt", f"203.0.113.{int(tag[2:4], 16) % 250 + 1}\n"),
    }
    mk = smoke_vm.ssh("/bin/mkdir", "-p", ALIAS_DIR)
    assert mk.returncode == 0, f"mkdir {ALIAS_DIR} failed: {mk.stderr!r}"
    try:
        for path, contents in files.values():
            _seed_file(smoke_vm, path, contents)
        yield files
    finally:
        for path, _ in files.values():
            smoke_vm.ssh("/bin/rm", "-f", path)


def _listed(session: WebUI) -> list[str]:
    """The Log/File selection the page renders for the Alias Files type."""
    resp = session.session.post(
        session.url(LOG_PAGE),
        data={"__csrf_magic": _csrf(session), "logtype": "aliaslogs"},
        verify=session._verify,
        timeout=60.0,
    )
    assert resp.status_code == 200, f"Alias Files render -> HTTP {resp.status_code}"
    assert not looks_like_login_page(resp.text), "the Alias Files render returned the login form"
    result = evaluate_render(LOG_PAGE, resp.status_code, resp.text, LOG_MARKERS)
    assert result.ok, f"Log Browser render oracle failed: {result.detail}"
    select = _LOGFILE_SELECT.search(resp.text)
    assert select is not None, "the page must render the Log/File selection list"
    return _OPTION_VALUE.findall(select.group(1))


def _loads(session: WebUI, path: str) -> str:
    """The decoded file a Load answers with, or the raw answer when it is not a success."""
    body = _post_load(session, _csrf(session), path).text.strip()
    parts = body.split("|")
    if len(parts) >= 4 and parts[1] == "0":
        return base64.b64decode(parts[3]).decode()
    return body


def _scoped(deployed_vm: helpers.SmokeVM, webgui_protocol: str, username: str, password: str) -> WebUI:
    https = webgui_protocol == "https"
    session = WebUI(
        host=deployed_vm.host,
        port=deployed_vm.web_port,
        username=username,
        password=password,
        scheme="https" if https else "http",
        verify=not https,
    )
    session.login()
    return session


@pytest.mark.ui_render
def test_admin_is_offered_and_can_open_every_alias_file(
    webui: WebUI, smoke_vm: helpers.SmokeVM, alias_files: dict[str, tuple[str, str]]
) -> None:
    """Given a pfB_ and another alias table file, the admin's Alias Files list holds both, as before,
    and both load with their contents."""
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()

    listed = _listed(webui)
    for key in ("own", "other"):
        path, contents = alias_files[key]
        assert path in listed, f"the admin's Alias Files list must hold {path}; listed: {listed!r}"
        assert _loads(webui, path) == contents, f"the admin's Load of {path} must return its contents"

    guard.assert_no_growth()


@pytest.mark.ui_e2e
def test_diagnostics_tables_privilege_label_is_cores(smoke_vm: helpers.SmokeVM) -> None:
    """The privilege that opens the other alias files is core's Diagnostics: Tables, matching diag_tables.php."""
    open_, close = "<<<PRIVOPEN>>>", "<<<PRIVCLOSE>>>"
    snippet = (
        "global $priv_list; require_once('priv.defs.inc'); "
        f"$p = $priv_list['{TABLES_PRIV}'] ?? array(); "
        f"echo '{open_}' . ($p['name'] ?? 'ABSENT') . '|' . implode(',', (array)($p['match'] ?? array())) . '{close}';"
    )
    result = helpers.php_eval(smoke_vm, snippet)
    out = result.stdout
    start, end = out.find(open_), out.find(close)
    assert result.returncode == 0 and start != -1 and end != -1, f"no delimited answer in pfSsh.php output: {out!r}"
    label, _, matches = out[start + len(open_) : end].partition("|")
    assert label == TABLES_PRIV_LABEL, f"core's label for {TABLES_PRIV} is {label!r}, expected {TABLES_PRIV_LABEL!r}"
    assert "diag_tables.php*" in matches.split(","), f"{TABLES_PRIV} must match diag_tables.php*, got {matches!r}"


@pytest.mark.ui_e2e
@pytest.mark.parametrize("may_open_tables", [False, True], ids=["pfblockerng-only", "with-diagnostics-tables"])
def test_scoped_user_sees_other_alias_files_only_with_diagnostics_tables(
    smoke_vm: helpers.SmokeVM,
    deployed_vm: helpers.SmokeVM,
    webgui_protocol: str,
    alias_files: dict[str, tuple[str, str]],
    may_open_tables: bool,
) -> None:
    """Scenario:
    Given a pfB_ and another alias table file, and a user holding the pfBlockerNG pages
      (plus Diagnostics: Tables in the second case),
    When  the user opens the Alias Files type, and loads and downloads each file,
    Then  the pfB_ file is listed and opens for both users, and the other file is listed
      and opens only for the user who also holds Diagnostics: Tables.
    """
    username = f"pfblog{uuid.uuid4().hex[:10]}"
    password = uuid.uuid4().hex
    orig_nextuid = helpers.config_get(smoke_vm, "system/nextuid")
    privileges = ("page-firewall-pfblockerng", TABLES_PRIV) if may_open_tables else ("page-firewall-pfblockerng",)
    created = False
    try:
        _create_scoped_user(smoke_vm, username, password, privileges)
        created = True
        session = _scoped(deployed_vm, webgui_protocol, username, password)

        guard = PhpErrorLogGuard(smoke_vm)
        guard.snapshot()

        listed = _listed(session)
        own_path, own_contents = alias_files["own"]
        other_path, other_contents = alias_files["other"]
        assert own_path in listed, f"pfBlockerNG's own {own_path} must be listed for every page user; {listed!r}"
        assert _loads(session, own_path) == own_contents, f"Load of {own_path} must return its contents"
        own_download = _post_download(session, _csrf(session), own_path)
        assert own_download.text == own_contents, f"Download of {own_path} must return the file for every page user"

        if may_open_tables:
            assert other_path in listed, f"{other_path} must be listed with Diagnostics: Tables; {listed!r}"
            assert _loads(session, other_path) == other_contents, f"Load of {other_path} must return its contents"
            download = _post_download(session, _csrf(session), other_path)
            assert download.text == other_contents, f"Download of {other_path} must return the file"
        else:
            assert other_path not in listed, f"{other_path} must not be listed without Diagnostics: Tables"
            assert _loads(session, other_path) == REFUSED, f"Load of {other_path} must be refused"
            download = _post_download(session, _csrf(session), other_path)
            assert download.text.strip() == REFUSED, (
                f"Download of {other_path} must be refused, got {download.text[:200]!r}"
            )

        guard.assert_no_growth()
    finally:
        if created:
            _delete_scoped_user(smoke_vm, username, orig_nextuid)
