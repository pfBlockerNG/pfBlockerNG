"""The update check reads both catalogues of a channel (issue #4836)."""

from __future__ import annotations

import subprocess
from pathlib import Path


def test_php_update_check_reads_both_catalogues() -> None:
    runner = Path(__file__).with_name("php") / "assert_software_two_catalogues_3_3.php"
    result = subprocess.run(["php", str(runner)], check=False, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PASS" in result.stdout
