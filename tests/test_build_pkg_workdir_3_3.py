"""Work directory cleanup of the 3.3 release builder (#5110)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

BUILDER = Path(__file__).parents[1] / "scripts" / "build-pkg-portable.py"


@pytest.mark.parametrize(
    ("options", "kept"),
    [pytest.param([], 0, id="removed"), pytest.param(["--keep-work"], 1, id="kept-on-request")],
)
def test_a_failed_build_removes_its_work_directory(tmp_path: Path, options: list[str], kept: int) -> None:
    """A build that fails partway leaves nothing in the temporary directory unless --keep-work asks for it."""
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    port = tmp_path / "ports" / "net" / "pfSense-pkg-pfBlockerNG-testing"
    port.mkdir(parents=True)
    (port / "Makefile").write_text("PORTNAME=\tpfSense-pkg-pfBlockerNG-testing\n")

    # The recipe's identity is checked after the work directory is created, and it is not the stable one.
    build = subprocess.run(
        [sys.executable, str(BUILDER), "--ports", str(tmp_path / "ports"), "--port-dir", str(port),
         "--channel", "stable", "--abi", "FreeBSD:15:amd64", "--py-flavor", "py311", "--php", "8.3",
         "--out", str(tmp_path / "out"), *options],
        env={"PATH": "/usr/bin:/bin", "TMPDIR": str(scratch)}, capture_output=True, text=True, timeout=60,
    )
    assert build.returncode == 1, build.stderr
    assert "requires native recipe identity" in build.stderr
    left = [path.name for path in scratch.glob("pfbng-pkg-*")]
    assert len(left) == kept, f"expected {kept} work directories, found {left}"
