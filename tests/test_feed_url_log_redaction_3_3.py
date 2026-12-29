"""Feed URLs reach the logs without the parts that can hold a credential (#4216)."""

from __future__ import annotations

import subprocess
from pathlib import Path


def test_feed_urls_are_redacted_in_the_logs() -> None:
    runner = Path(__file__).with_name("php") / "assert_feed_url_log_redaction_3_3.php"
    result = subprocess.run(
        ["php", str(runner)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PASS" in result.stdout
