"""Core alone keeps the DNS statistics databases (#4449).

The package reads, writes and clears them only through Core's API (GetDNSBLStats, GetResolverStats,
ClearDNSCounters, SaveDNSBLStats, MetricsClientReconcile), so no shipped PHP or sh names either file. The one
exception is the upgrade's list of dead top-level copies (``PFB_PKGDB_RETIRED``, #4619), which only deletes them.
"""

from __future__ import annotations

import re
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
    assert found.returncode in (0, 1), found.stderr
    sh = (ROOT / "src/usr/local/pkg/pfblockerng/pfblockerng.sh").read_text()
    retired = re.search(r"^\s*PFB_PKGDB_RETIRED='([^']*)'", sh, re.MULTILINE)
    assert retired is not None, "PFB_PKGDB_RETIRED assignment not found in pfblockerng.sh"
    first = sh.count("\n", 0, retired.start(1)) + 1
    last = first + retired.group(1).count("\n")
    exempt = {f"src/usr/local/pkg/pfblockerng/pfblockerng.sh:{n}" for n in range(first, last + 1)}
    named = [line for line in found.stdout.splitlines() if ":".join(line.split(":", 2)[:2]) not in exempt]
    assert named == [], "use Core's statistics API instead:\n" + "\n".join(named)
