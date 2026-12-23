"""Tier B: a GeoIP page saves when the continent name in the MaxMind file holds text XML cannot store (issue #5709).

The page hands pfSense a description of the save, which goes into ``config.xml``. pfSense reads the file back after it
wrote it, and puts the previous one back when it does not parse. The name is set live, as in
``test_render_continent_name_text.py``: the continent header of Africa's two files is rewritten and ``gc`` generates the
pages again.
"""

from __future__ import annotations

import base64
import re
import subprocess
from collections.abc import Callable
from functools import partial
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

PAGE = "/pfblockerng/pfblockerng_Africa.php"
SECTION = "installedpackages/pfblockerngafrica"
FIELD = f"{SECTION}/config/0/aliaslog"
FILES = ("/usr/local/share/GeoIP/cc/Africa_v4.txt", "/usr/local/share/GeoIP/cc/Africa_v6.txt")
BACKUP = ".pfbsavebak"
NAME = "Afrique\ufffe"
HEADER = re.compile(r"^# Continent IPv([46]): .*$", re.MULTILINE)


def test_a_continent_name_xml_cannot_store_does_not_stop_the_save(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given an Africa page generated from files whose continent name ends in U+FFFE,

    When  the page is saved with another Logging choice,
    Then  the choice is in ``config.xml``, and the newest entry of the configuration history names the page in English.
    """
    vm = smoke_vm
    section = _section(vm)
    try:
        for path in FILES:
            _ok(vm.ssh(f"cp -p {path} {path}{BACKUP} || {{ rm -f {path}{BACKUP}; false; }}"), f"back up {path}")
        for path in FILES:
            current = _ok(vm.ssh("cat", path), f"read {path}")
            renamed, count = HEADER.subn(lambda m: f"# Continent IPv{m.group(1)}: {NAME}", current)
            assert count == 1, f"{path} must hold one continent header line, found {count}"
            _ok(_write(vm, path, renamed), f"rewrite {path}")
        _ok(vm.ssh(helpers.PHP_BIN, helpers.PFB_CLI, "gc", timeout=600), "gc with the renamed continent")
        assert NAME in _ok(vm.ssh("cat", f"/usr/local/www{PAGE}"), "read the page"), "the page must hold the name"

        present, before = helpers.config_get_state(vm, FIELD)
        choice = "disabled" if before != "disabled" else "enabled"
        resp = webui.post(PAGE, {"aliaslog": choice}, submit=("save", "Save"))
        assert not looks_like_login_page(resp.text), "GeoIP POST returned the login form (session lost)"

        after = helpers.config_get_state(vm, FIELD)
        assert after == (True, choice), f"Logging was {(present, before)!r}, saved {choice!r}, config.xml has {after!r}"
        description = helpers.config_get(vm, "revision/description")
        assert "[pfBlockerNG] save GeoIP [ Africa ] settings" in description, f"newest history entry: {description!r}"
    finally:
        _restore(vm, section)


def _ok(result: subprocess.CompletedProcess[str], what: str) -> str:
    assert result.returncode == 0, f"{what} failed: rc={result.returncode} {result.stderr!r} {result.stdout[-2000:]!r}"
    return result.stdout


def _write(vm: helpers.SmokeVM, path: str, text: str) -> subprocess.CompletedProcess[str]:
    """Write ``text`` over ``path`` on the box through ``tee`` (stdin keeps the bytes off the shell line)."""
    return subprocess.run(
        vm.ssh_argv("tee", path), input=text, capture_output=True, encoding="utf-8", timeout=30, check=False
    )


def _section(vm: helpers.SmokeVM) -> str:
    """The stored Africa settings, base64 of their JSON."""
    out = _ok(
        helpers.php_eval(vm, f"echo '<<<' . base64_encode(json_encode(config_get_path('{SECTION}', NULL))) . '>>>';"),
        "read the Africa settings",
    )
    found = re.findall(r"<<<([A-Za-z0-9+/=]+)>>>", out)
    assert found, f"no Africa settings in the output: {out!r}"
    base64.b64decode(found[-1], validate=True)
    return str(found[-1])


def _restore(vm: helpers.SmokeVM, section: str) -> None:
    """Put back the Africa files, pages and settings; a step that fails does not keep the later ones from running."""
    steps: list[tuple[str, Callable[[], object]]] = [
        # No backup: the test stopped before it changed this file.
        (path, partial(vm.ssh, f"if [ -e {path}{BACKUP} ]; then mv {path}{BACKUP} {path}; fi"))
        for path in FILES
    ]
    steps.append(("gc", lambda: vm.ssh(helpers.PHP_BIN, helpers.PFB_CLI, "gc", timeout=600)))
    steps.append(("the Africa settings", lambda: _restore_section(vm, section)))
    failed = []
    for what, step in steps:
        try:
            result = step()
            if isinstance(result, subprocess.CompletedProcess):
                _ok(result, what)
        except Exception as exc:  # reported below, with those of the other steps
            failed.append(f"{what}: {exc}")
    assert not failed, f"the box was not restored: {failed}"


def _restore_section(vm: helpers.SmokeVM, section: str) -> None:
    out = _ok(
        helpers.php_eval(
            vm,
            f"$v = json_decode(base64_decode('{section}'), TRUE);\n"
            f"if ($v === NULL) {{ config_del_path('{SECTION}'); }} else {{ config_set_path('{SECTION}', $v); }}\n"
            "write_config('pfBlockerNG smoke: restore the Africa settings');\n"
            "echo 'PFB' . 'RESTORED';",
        ),
        "restore the Africa settings",
    )
    assert "PFBRESTORED" in out, f"the Africa settings were not restored: {out!r}"
