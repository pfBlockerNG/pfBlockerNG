"""Putting config.xml back on a smoke guest also puts the live configuration back (issue #5148).

pfSense 26.10 keeps one live configuration for all processes: replacing ``/conf/config.xml`` and dropping
``/tmp/config.cache`` leaves it as it was, so the HA pair stayed on HTTPS and every later reboot test failed.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.smoke import helpers

SMOKE = Path(__file__).parent / "smoke"
PHP = shutil.which("php")
# The store of 26.10, as probed: only a read past the cache by a process with its own copy resets what is live.
STORE_2610 = """<?php
$own = FALSE;
function config_provider_force_local(?bool $on = NULL) { global $own; return $own = (bool) $on; }
function config_read_file(bool $use_backup = FALSE, bool $use_cache = TRUE): bool {
    global $own;
    if ($own && !$use_cache) { copy('{dir}/config.xml', '{dir}/live'); }
    return {answer};
}
"""


def _run_restore(tmp_path: Path, config_inc: str) -> subprocess.CompletedProcess[str]:
    if PHP is None:
        pytest.skip("php is not installed")
    (tmp_path / "config.inc").write_text(config_inc.replace("{dir}", str(tmp_path)))
    (tmp_path / "snap.xml").write_text("baseline")
    for changed in ("config.xml", "live"):
        (tmp_path / changed).write_text("left by the test")
    command = helpers.restore_config_command(str(tmp_path / "snap.xml"))
    for guest, here in (
        (helpers.PHP_BIN, f"{shlex.quote(PHP)} -d include_path={shlex.quote(str(tmp_path))}"),
        ("/conf/config.xml", shlex.quote(str(tmp_path / "config.xml"))),
        ("/tmp/config.cache", shlex.quote(str(tmp_path / "config.cache"))),
    ):
        assert guest in command, f"{guest} is not in {command!r}"
        command = command.replace(guest, here)
    return subprocess.run(["sh", "-c", command], capture_output=True, text=True, timeout=30, check=False)


def test_the_restore_resets_what_is_live_on_26_10(tmp_path: Path) -> None:
    result = _run_restore(tmp_path, STORE_2610.replace("{answer}", "TRUE"))

    assert result.returncode == 0, result
    assert (tmp_path / "config.xml").read_text() == "baseline"
    assert (tmp_path / "live").read_text() == "baseline", "the live configuration still holds what the test left"


def test_the_restore_fails_when_26_10_cannot_read_the_file(tmp_path: Path) -> None:
    result = _run_restore(tmp_path, STORE_2610.replace("{answer}", "FALSE"))

    assert (tmp_path / "config.xml").read_text() == "baseline", f"the copy failed, not the read: {result}"
    assert result.returncode == 1, "a restore that pfSense did not read passed for a good one"


def test_the_restore_is_the_file_copy_alone_before_26_10(tmp_path: Path) -> None:
    result = _run_restore(tmp_path, "<?php\n")

    assert result.returncode == 0, result
    assert (tmp_path / "config.xml").read_text() == "baseline"


def test_the_restore_never_shows_a_half_written_file(tmp_path: Path) -> None:
    """pfSense puts its last backup back when it reads a half-written config.xml (issue #6337)."""
    (tmp_path / "config.xml").touch()
    with (tmp_path / "config.xml").open() as reader:
        result = _run_restore(tmp_path, "<?php\n")

        assert result.returncode == 0, result
        assert reader.read() == "left by the test", "the restore wrote into the file that another process reads"


def test_no_smoke_file_puts_the_config_back_by_hand() -> None:
    by_hand = re.compile(r"rm -f /tmp/config\.cache")
    found = {p.name: len(by_hand.findall(p.read_text())) for p in SMOKE.rglob("*.py")}

    assert {name: n for name, n in found.items() if n} == {"helpers.py": 1}, "use helpers.restore_config_command()"


# A process of 26.10 without its own copy, as probed: a row it deleted cannot be set again, and nothing says so.
SHARED_STORE = """
$conf = array(); $gone = array();
function config_get_path($p, $d = NULL) { global $conf; return $conf[$p] ?? $d; }
function config_del_path($p) { global $conf, $gone; unset($conf[$p]); $gone[$p] = TRUE; }
function config_set_path($p, $v) { global $conf, $gone; if (!isset($gone[$p])) { $conf[$p] = $v; } }
function write_config($why) {}
function services_unbound_configure() {}
function unlink_if_exists($file) { global $conf; $conf['unlinked'] = $file; }
"""


def _after_baseline(monkeypatch: pytest.MonkeyPatch, before: str, path: str) -> str:
    """The configuration at ``path``, as JSON, once the clean baseline's PHP ran on ``before`` (a PHP array)."""
    if PHP is None:
        pytest.skip("php is not installed")
    snippets: list[str] = []

    def php_eval(_vm: object, snippet: str, **_k: object) -> subprocess.CompletedProcess[str]:
        snippets.append(snippet)
        raise RuntimeError("the snippet is all this test needs")

    monkeypatch.setattr(helpers, "release_pfb_dns", lambda *_a, **_k: None)
    monkeypatch.setattr(helpers, "php_eval", php_eval)
    with pytest.raises(RuntimeError, match="all this test needs"):
        helpers.reset_pfb_baseline(SimpleNamespace())  # type: ignore[arg-type]

    after = f"echo json_encode($conf['{path}'] ?? NULL);"
    code = f"{SHARED_STORE}$conf = {before};ob_start();{snippets[0]}ob_end_clean();{after}"
    result = subprocess.run([PHP, "-r", code], capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, result
    return result.stdout


def test_the_clean_baseline_leaves_suppression_off_on_26_10(monkeypatch: pytest.MonkeyPatch) -> None:
    before = f"array('{helpers.CFG_IP_SETTINGS}' => array('suppression' => 'on', 'spoa_enable' => 'on'))"

    assert _after_baseline(monkeypatch, before, helpers.CFG_IP_SETTINGS) == '{"suppression":"off"}'


def test_the_clean_baseline_drops_the_rules_of_the_lists_it_deletes(monkeypatch: pytest.MonkeyPatch) -> None:
    """A rule left behind still matches the addresses of its list in the next module (issue #5556)."""
    rows = "array('descr' => 'Default allow LAN'), array('descr' => 'pfB_smoke_v4'), array('type' => 'pass')"
    before = f"array('filter/rule' => array({rows}))"

    assert _after_baseline(monkeypatch, before, "filter/rule") == '[{"descr":"Default allow LAN"},{"type":"pass"}]'


def test_the_clean_baseline_drops_the_record_of_the_rules_it_deletes(monkeypatch: pytest.MonkeyPatch) -> None:
    """With the record left behind, an Update that makes the same rules again reports them as missing (issue #5556)."""
    assert "pfb_sync_copied.json" in _after_baseline(monkeypatch, "array()", "unlinked")
