"""Release/3.3: the package resync runs an install step that a pfSense upgrade skipped (issue #4064)."""

from __future__ import annotations

import subprocess
from pathlib import Path


def test_the_resync_runs_an_install_step_that_a_pfsense_upgrade_skipped() -> None:
    runner = Path(__file__).with_name("php") / "assert_skipped_install_step_3_3.php"
    result = subprocess.run(
        ["php", str(runner)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PASS" in result.stdout
