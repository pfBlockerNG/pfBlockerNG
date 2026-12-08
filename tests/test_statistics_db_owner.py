"""Core alone keeps the DNS statistics databases (#4449).

The package reads, writes and clears them only through Core's API (GetDNSBLStats, GetResolverStats,
ClearDNSCounters, SaveDNSBLStats, MetricsClientReconcile), so no shipped PHP or sh names either file.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from tests.gitenv import scrubbed_git_env

ROOT = Path(__file__).resolve().parent.parent


def test_no_shipped_php_or_sh_names_a_statistics_database() -> None:
    found = subprocess.run(
        ["git", "grep", "-n", "-E", r"pfb_py_(dnsbl|resolver)\.sqlite", "--", "src/*.php", "src/*.inc", "src/*.sh"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=scrubbed_git_env(),
    )
    assert found.returncode == 1, f"use Core's statistics API instead:\n{found.stdout}{found.stderr}"
