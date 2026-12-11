"""Release/3.3: the package's install step runs the boot hook (issue #4586)."""

from __future__ import annotations

import subprocess
from pathlib import Path


def test_php_assertion_runner() -> None:
    root = Path(__file__).parents[1] / "src/usr/local/pkg/pfblockerng"
    for source in (root / "pfblockerng.inc", root / "pfblockerng_install.inc"):
        lint = subprocess.run(["php", "-l", str(source)], check=False, capture_output=True, text=True)
        assert lint.returncode == 0, lint.stdout + lint.stderr
    runner = Path(__file__).with_name("php") / "assert_repo_hook_install_3_3.php"
    result = subprocess.run(["php", str(runner)], check=False, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PASS" in result.stdout
