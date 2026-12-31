"""The list lookup of an IPv6 address works without PEAR's Net_IPv6 (issue #6741)."""

from __future__ import annotations

import subprocess
from pathlib import Path


def test_ipv6_list_lookup_without_net_ipv6() -> None:
    runner = Path(__file__).with_name("php") / "assert_ipv6_list_lookup_3_3.php"
    result = subprocess.run(
        ["php", "-d", "display_errors=stderr", str(runner)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ALL PASS" in result.stdout
    assert result.stderr == "", result.stderr
