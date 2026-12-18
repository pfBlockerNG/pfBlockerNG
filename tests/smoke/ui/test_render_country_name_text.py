"""Tier-A coverage: a country name with quotes, a dollar sign and markup renders as text.

The continent pages are generated PHP. A country name read from the MaxMind
Locations file is written into the page as a string value, and the page's
select must show it as plain text rather than as markup.

The name is manufactured live: one extra country block (name, ISO code, one
network) is appended to Africa's two continent files, ``gc`` regenerates the
pages, and the page is read back through the web UI. The continent files are
restored and the pages regenerated afterwards.
"""

from __future__ import annotations

import html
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
_AFRICA_V4 = f"{_CC_DIR}/Africa_v4.txt"
_AFRICA_V6 = f"{_CC_DIR}/Africa_v6.txt"
_BAK_SUFFIX = ".pfbnamebak"
_AFRICA_PAGE = "/pfblockerng/pfblockerng_Africa.php"
_ISO = "ZQ"
_NAME = 'Odd "quoted" $name <b>bold</b>'


def test_country_name_with_quotes_dollar_and_markup_renders_as_text(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """Scenario:
    Given the seeded Africa continent files plus one extra country whose name
      holds double quotes, a dollar sign and an HTML tag,
    When  ``gc`` regenerates the pages and the Africa page is requested,
    Then  the page passes the Tier-A render oracle, the name is shown as text
      (the tag is not present as markup), and neither the page nor the PHP error log shows an error.
      A generated page that no longer parses is caught by the render oracle and the error text check.
    """
    mutated = False
    try:
        backup = smoke_vm.ssh(
            f"cp -p {_AFRICA_V4} {_AFRICA_V4}{_BAK_SUFFIX} && cp -p {_AFRICA_V6} {_AFRICA_V6}{_BAK_SUFFIX}"
        )
        assert backup.returncode == 0, f"failed to back up Africa cc files: rc={backup.returncode} {backup.stderr!r}"
        mutated = True

        block = f"# Country: {_NAME}\n# ISO Code: {_ISO}\n# Total Networks: 1\n"
        for path, network in ((_AFRICA_V4, "203.0.113.0/24"), (_AFRICA_V6, "2001:db8:ffff::/48")):
            append = _append_to_box(smoke_vm, path, f"{block}{network}\n")
            assert append.returncode == 0, f"failed to extend {path}: rc={append.returncode} {append.stderr!r}"

        gc = smoke_vm.ssh(helpers.PHP_BIN, helpers.PFB_CLI, "gc", timeout=600)
        assert gc.returncode == 0, f"gc with the extra country failed: rc={gc.returncode} {gc.stderr!r} {gc.stdout!r}"

        guard = PhpErrorLogGuard(smoke_vm)
        guard.snapshot()

        resp = webui.get(_AFRICA_PAGE)
        result = evaluate_render(_AFRICA_PAGE, resp.status_code, resp.text, ("Continent - Africa",))
        assert result.ok, f"Africa render oracle failed with the extra country: {result.detail}"
        assert _NAME in html.unescape(resp.text), "the country name must be shown in full on the page"
        # The 4.0 page carries "<strong>Warning:</strong>" help text, so PHP warnings and notices are
        # caught by the error-log guard below, not by the page text.
        for php_error in ("Parse error", "Fatal error"):
            assert php_error not in resp.text, f"the page must render with no PHP error text, saw {php_error!r}"
        assert "<b>bold</b>" not in resp.text, "the tag inside a country name must not be emitted as markup"

        guard.assert_no_growth()
    finally:
        if mutated:
            restore = smoke_vm.ssh(
                f"mv {_AFRICA_V4}{_BAK_SUFFIX} {_AFRICA_V4} && mv {_AFRICA_V6}{_BAK_SUFFIX} {_AFRICA_V6}"
                f" && rm -f {_CC_DIR}/{_ISO}_v4.txt {_CC_DIR}/{_ISO}_v6.txt"
            )
            if restore.returncode != 0:
                raise AssertionError(f"failed to restore Africa cc files: rc={restore.returncode} {restore.stderr!r}")
            regen = smoke_vm.ssh(helpers.PHP_BIN, helpers.PFB_CLI, "gc", timeout=600)
            if regen.returncode != 0:
                raise AssertionError(
                    f"gc after restore failed: rc={regen.returncode} {regen.stderr!r} {regen.stdout!r}"
                )


def _append_to_box(smoke_vm: SmokeVM, path: str, text: str) -> subprocess.CompletedProcess[str]:
    """Append ``text`` to ``path`` on the box through ``tee -a`` (stdin keeps the bytes off the shell line)."""
    return subprocess.run(
        smoke_vm.ssh_argv("tee", "-a", path),
        input=text,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
