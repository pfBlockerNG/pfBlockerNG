"""The DNSBL Category page keeps, stores and refuses a provider's login as it should (#6302)."""

from __future__ import annotations

import subprocess
from pathlib import Path


def test_category_login_is_kept_stored_as_typed_or_refused() -> None:
    runner = Path(__file__).with_name("php") / "assert_category_login_3_3.php"
    result = subprocess.run(
        ["php", str(runner)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PASS" in result.stdout
