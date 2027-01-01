"""The clean baseline of the smoke suite turns Suppression off on pfSense 26.10 too (#5148)."""

from __future__ import annotations

import shutil
import subprocess
from types import SimpleNamespace
from typing import cast

import pytest

from tests.smoke import helpers
from tests.smoke.conftest import SmokeVM

PHP = shutil.which("php")


# A process of 26.10 without its own copy, as probed: a row it deleted cannot be set again, and nothing says so.
SHARED_STORE = """
$conf = array(); $gone = array();
function config_get_path($p, $d = NULL) { global $conf; return $conf[$p] ?? $d; }
function config_del_path($p) { global $conf, $gone; unset($conf[$p]); $gone[$p] = TRUE; }
function config_set_path($p, $v) { global $conf, $gone; if (!isset($gone[$p])) { $conf[$p] = $v; } }
function write_config($why) {}
function services_unbound_configure() {}
"""


def test_the_clean_baseline_leaves_suppression_off_on_26_10(monkeypatch: pytest.MonkeyPatch) -> None:
    if PHP is None:
        pytest.skip("php is not installed")
    snippets: list[str] = []

    def php_eval(_vm: object, snippet: str, **_k: object) -> subprocess.CompletedProcess[str]:
        snippets.append(snippet)
        raise RuntimeError("the snippet is all this test needs")

    monkeypatch.setattr(helpers, "php_eval", php_eval)
    with pytest.raises(RuntimeError, match="all this test needs"):
        helpers.reset_pfb_baseline(cast(SmokeVM, SimpleNamespace()))

    before = f"$conf = array('{helpers.CFG_IP_SETTINGS}' => array('suppression' => 'on', 'spoa_enable' => 'on'));"
    after = f"echo json_encode($conf['{helpers.CFG_IP_SETTINGS}'] ?? NULL);"
    code = f"{SHARED_STORE}{before}ob_start();{snippets[0]}ob_end_clean();{after}"
    result = subprocess.run([PHP, "-r", code], capture_output=True, text=True, timeout=30, check=False)

    assert result.stdout == '{"suppression":"off"}', result
