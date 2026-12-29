"""The workflow fakes record who called git (issue #4979).

Two contract tests require an empty git log when the step itself must not run git.
A stray call has been seen there. The fake keeps that call in the log, and adds the
parent pids and short command names so the next failure names the process.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from tests.test_image_refresh_plan_contract import FAKE_GIT_ACT
from tests.test_version_tracker_reconcile_contract import FAKE_GIT


def _run_fake(tmp_path: Path, script: str) -> str:
    fake = tmp_path / "git"
    fake.write_text(script, encoding="utf-8")
    fake.chmod(0o755)
    log = tmp_path / "git.log"
    env = os.environ | {"GIT_LOG": str(log), "FAKE_MATRIX": str(tmp_path / "matrix")}
    subprocess.run([str(fake), "status"], cwd=tmp_path, env=env, check=True)
    return log.read_text(encoding="utf-8")


def _assert_parents(log: str) -> None:
    assert "git status\n" in log
    parents = [line for line in log.splitlines() if line.startswith("# parents:")]
    assert parents, f"the fake git log does not name the parent processes:\n{log}"
    assert f"{os.getpid()}:" in parents[0]
    assert "push" not in parents[0]


def test_version_tracker_fake_git_records_its_parents(tmp_path: Path) -> None:
    """A call through the version-tracker fake names this process in the git log."""
    _assert_parents(_run_fake(tmp_path, FAKE_GIT))


def test_activation_fake_git_records_its_parents(tmp_path: Path) -> None:
    """A call through the image-refresh activation fake names this process in the git log."""
    _assert_parents(_run_fake(tmp_path, FAKE_GIT_ACT))
