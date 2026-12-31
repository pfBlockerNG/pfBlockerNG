"""The pull requests of the scheduled refresh workflows can pass the merge queue of devel."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.gitenv import scrubbed_git_env

_ROOT = Path(__file__).resolve().parents[1]
_WORKFLOWS = _ROOT / ".github/workflows"
_TABLE = "tests/smoke/module-durations.txt"


def _steps(workflow: str) -> dict[str, dict[str, Any]]:
    steps = yaml.safe_load((_WORKFLOWS / workflow).read_text())["jobs"]["refresh"]["steps"]
    return {step.get("name", ""): step for step in steps}


def _run(workflow: str, step: str, tmp_path: Path, changed: str, open_pr: str) -> list[list[str]]:
    """Run the step in a clone whose file `changed` differs from devel; the calls of `gh`."""
    env = {
        **scrubbed_git_env(drop_git_vars=True),
        "GIT_CONFIG_GLOBAL": str(tmp_path / "gitconfig"),
        "GIT_CONFIG_SYSTEM": os.devnull,
    }
    (tmp_path / "gitconfig").write_text("[user]\nname = t\nemail = t@example.com\n[init]\ndefaultBranch = devel\n")

    def git(cwd: Path, *args: str) -> None:
        subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True)

    clone = tmp_path / "clone"
    if not clone.exists():
        git(tmp_path, "init", "-q", "--bare", "origin")
        git(tmp_path, "clone", "-q", "origin", "clone")
        (clone / changed).parent.mkdir(parents=True)
        (clone / changed).write_text("old\n")
        git(clone, "add", "-A")
        git(clone, "commit", "-q", "-m", "base")
        git(clone, "push", "-q", "origin", "devel")
    (clone / changed).write_text(f"new, open: {open_pr}\n")
    calls = tmp_path / "calls"
    calls.unlink(missing_ok=True)
    (tmp_path / "bin").mkdir(exist_ok=True)
    gh = tmp_path / "bin/gh"
    gh.write_text(
        '#!/bin/sh\nprintf \'%s\\037\' "$@" >> "$CALLS"; printf \'\\036\' >> "$CALLS"\n'
        'case "$1 $2" in "pr list") echo "$OPEN_PR" ;; esac\n'
    )
    gh.chmod(0o755)
    path = f"{tmp_path / 'bin'}:{env['PATH']}"
    job_env = yaml.safe_load((_WORKFLOWS / workflow).read_text())["jobs"]["refresh"].get("env", {})
    run_env = {**env, "PATH": path, "CALLS": str(calls), "OPEN_PR": open_pr, "BRANCH": str(job_env.get("BRANCH", ""))}
    script = _steps(workflow)[step]["run"]
    subprocess.run(["bash", "-e", "-c", script], cwd=clone, env=run_env, check=True, capture_output=True)
    return [call.split("\x1f")[:-1] for call in calls.read_text().split("\x1e")[:-1]]


def _on_origin(tmp_path: Path, ref: str, name: str) -> str:
    show = ["git", "--git-dir", str(tmp_path / "origin"), "show", f"{ref}:{name}"]
    return subprocess.run(
        show, env=scrubbed_git_env(drop_git_vars=True), check=True, capture_output=True, text=True
    ).stdout


def test_the_durations_table_goes_through_one_pull_request(tmp_path: Path) -> None:
    step = "Open or update the refresh PR (only if the table changed)"

    calls = _run("module-durations.yml", step, tmp_path, _TABLE, open_pr="")
    (create,) = [call for call in calls if call[:2] == ["pr", "create"]]
    branch = create[create.index("--head") + 1]
    assert create[create.index("--base") + 1] == "devel"
    assert _on_origin(tmp_path, "devel", _TABLE) == "old\n", "nothing goes to devel without a pull request"
    assert _on_origin(tmp_path, branch, _TABLE) == "new, open: \n"

    calls = _run("module-durations.yml", step, tmp_path, _TABLE, open_pr="7")
    assert not [call for call in calls if call[:2] == ["pr", "create"]], "the open pull request is reused"
    assert _on_origin(tmp_path, branch, _TABLE) == "new, open: 7\n"


def test_the_tld_pull_request_says_why_it_brings_no_test(tmp_path: Path) -> None:
    page = "src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php"
    calls = _run("tld-refresh.yml", "Open or update the refresh PR", tmp_path, page, open_pr="")
    (create,) = [call for call in calls if call[:2] == ["pr", "create"]]
    assert "no-test-needed" in [value for flag, value in zip(create, create[1:], strict=False) if flag == "--label"]
    (tmp_path / "body").write_text(create[create.index("--body") + 1])
    gate = [sys.executable, str(_ROOT / "scripts/check_coverage_pairing.py"), "--name-status-z", "--warn-only"]
    changed = f"M\0{page}\0".encode()
    assert subprocess.run([*gate, "--pr-body-file", str(tmp_path / "body")], input=changed, check=False).returncode == 0


@pytest.mark.parametrize("workflow", ["module-durations.yml", "psl-refresh.yml", "tld-refresh.yml"])
def test_the_pull_request_says_that_a_person_starts_its_checks(workflow: str) -> None:
    (step,) = [step for name, step in _steps(workflow).items() if name.startswith("Open or update the refresh PR")]
    assert "Approve workflows to run" in step["run"]
