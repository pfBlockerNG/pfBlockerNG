"""The Feeds page and the group editor do not offer MS_1 and MS_2, at their provider's request (issue #4232)."""

from __future__ import annotations

import subprocess
from pathlib import Path


def test_the_feeds_of_bbcan177_are_not_offered() -> None:
    runner = Path(__file__).with_name("php") / "assert_feeds_bbcan177_discontinued_3_3.php"
    result = subprocess.run(
        ["php", "-d", "display_errors=stderr", str(runner)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PASS" in result.stdout
    assert result.stderr == "", result.stderr
