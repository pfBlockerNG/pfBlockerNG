"""resolve_host_addresses() fallback for pfSense 26.10 (issue #4505)."""

from __future__ import annotations

import subprocess
from pathlib import Path


def test_php_resolve_host_addresses_fallback_defined() -> None:
    runner = Path(__file__).with_name("php") / "assert_resolve_host_addresses_3_3.php"
    result = subprocess.run(
        ["php", "-d", "display_errors=stderr", str(runner)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PASS" in result.stdout
    assert result.stderr == "", result.stderr
