"""resolve_host_addresses() fallback record mapping and core precedence (issue #4505)."""

from __future__ import annotations

import subprocess
from pathlib import Path


def test_php_resolve_host_addresses_fallback_maps_records() -> None:
    runner = Path(__file__).with_name("php") / "assert_resolve_host_addresses_records_3_3.php"
    result = subprocess.run(
        ["php", str(runner)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PASS" in result.stdout
