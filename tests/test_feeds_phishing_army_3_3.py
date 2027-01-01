"""The Feeds page and the group editor offer Phishing Army once, at its current address (issue #6799)."""

from __future__ import annotations

import subprocess
from pathlib import Path


def test_phishing_army_is_offered_once_at_its_current_address() -> None:
    runner = Path(__file__).with_name("php") / "assert_feeds_phishing_army_3_3.php"
    result = subprocess.run(
        ["php", "-d", "display_errors=stderr", str(runner)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PASS" in result.stdout
    assert result.stderr == "", result.stderr
