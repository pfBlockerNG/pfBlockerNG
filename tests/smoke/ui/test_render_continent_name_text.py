"""Tier-A coverage: a continent name with an ampersand, quotes and markup shows as text in the breadcrumb.

The continent pages are generated PHP. The continent name read from the MaxMind
Locations file (locale specific) is the page's last ``$pgtitle`` crumb, and
pfSense prints crumb labels as HTML, so the page must hand it over encoded
(issue #5217).

The name is set live: the continent header line of Africa's two continent files
is rewritten, ``gc`` regenerates the pages, and the page is read back through
the web UI. The continent files are restored and the pages regenerated afterwards.
"""

from __future__ import annotations

import html
import re
import subprocess
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render

if TYPE_CHECKING:
    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

_CC_DIR = "/usr/local/share/GeoIP/cc"
_AFRICA_FILES = (f"{_CC_DIR}/Africa_v4.txt", f"{_CC_DIR}/Africa_v6.txt")
_BAK_SUFFIX = ".pfbcrumbbak"
_AFRICA_PAGE = "/pfblockerng/pfblockerng_Africa.php"
_NAME = 'Afrique & "Sud" <b>Nord</b>'
_HEADER = re.compile(r"^# Continent IPv([46]): .*$", re.MULTILINE)
_BREADCRUMB = re.compile(r'<ol class="breadcrumb">(.*?)</ol>', re.DOTALL)
_CRUMB = re.compile(r"<li>(?:<a [^>]*>)?(.*?)(?:</a>)?</li>", re.DOTALL)


def test_continent_name_with_ampersand_quotes_and_markup_shows_as_text_in_breadcrumb(
    smoke_vm: SmokeVM, webui: WebUI
) -> None:
    """Scenario:
    Given the seeded Africa continent files, with their continent header renamed to a
      name holding an ampersand, double quotes and an HTML tag,
    When  ``gc`` regenerates the pages and the Africa page is requested,
    Then  the page passes the Tier-A render oracle, its last breadcrumb label is the
      name as text (the tag is not present as markup and the label reads back as the
      name), and neither the page nor the PHP error log shows an error.
    """
    mutated = False
    try:
        for path in _AFRICA_FILES:
            backup = smoke_vm.ssh(f"cp -p {path} {path}{_BAK_SUFFIX}")
            assert backup.returncode == 0, f"failed to back up {path}: rc={backup.returncode} {backup.stderr!r}"
        mutated = True

        for path in _AFRICA_FILES:
            current = smoke_vm.ssh("cat", path)
            assert current.returncode == 0, f"failed to read {path}: rc={current.returncode} {current.stderr!r}"
            renamed, count = _HEADER.subn(lambda m: f"# Continent IPv{m.group(1)}: {_NAME}", current.stdout)
            assert count == 1, f"{path} must hold one continent header line, found {count}"
            write = _write_to_box(smoke_vm, path, renamed)
            assert write.returncode == 0, f"failed to rewrite {path}: rc={write.returncode} {write.stderr!r}"

        gc = smoke_vm.ssh(helpers.PHP_BIN, helpers.PFB_CLI, "gc", timeout=600)
        assert gc.returncode == 0, f"gc with the renamed name failed: rc={gc.returncode} {gc.stderr!r} {gc.stdout!r}"

        guard = PhpErrorLogGuard(smoke_vm)
        guard.snapshot()

        resp = webui.get(_AFRICA_PAGE)
        result = evaluate_render(_AFRICA_PAGE, resp.status_code, resp.text, ("Continent - Afrique",))
        assert result.ok, f"Africa render oracle failed with the renamed continent: {result.detail}"
        for php_error in ("Parse error", "Fatal error"):
            assert php_error not in resp.text, f"the page must render with no PHP error text, saw {php_error!r}"

        breadcrumb = _BREADCRUMB.search(resp.text)
        assert breadcrumb is not None, "the page must carry a breadcrumb"
        crumbs = _CRUMB.findall(breadcrumb.group(1))
        assert crumbs, f"the breadcrumb must hold labels, got {breadcrumb.group(1)!r}"
        assert "<b>" not in crumbs[-1], f"the tag in the continent name must not be emitted as markup: {crumbs[-1]!r}"
        assert html.unescape(crumbs[-1]) == _NAME, f"the last crumb must read {_NAME!r}, got {crumbs[-1]!r}"

        guard.assert_no_growth()
    finally:
        if mutated:
            restore = smoke_vm.ssh(" && ".join(f"mv {path}{_BAK_SUFFIX} {path}" for path in _AFRICA_FILES))
            if restore.returncode != 0:
                raise AssertionError(f"failed to restore Africa cc files: rc={restore.returncode} {restore.stderr!r}")
            regen = smoke_vm.ssh(helpers.PHP_BIN, helpers.PFB_CLI, "gc", timeout=600)
            if regen.returncode != 0:
                raise AssertionError(
                    f"gc after restore failed: rc={regen.returncode} {regen.stderr!r} {regen.stdout!r}"
                )


def _write_to_box(smoke_vm: SmokeVM, path: str, text: str) -> subprocess.CompletedProcess[str]:
    """Write ``text`` over ``path`` on the box through ``tee`` (stdin keeps the bytes off the shell line)."""
    return subprocess.run(
        smoke_vm.ssh_argv("tee", path),
        input=text,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
