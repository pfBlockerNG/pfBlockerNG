"""The required check of the merge queue, "All tests passed", reports on every pull request and merge group."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.gitenv import scrubbed_git_env

_WORKFLOW = yaml.safe_load((Path(__file__).resolve().parents[1] / ".github/workflows/test.yml").read_text())
_TRIGGERS: dict[str, Any] = _WORKFLOW[True]  # YAML reads the key `on` as true
_JOBS: dict[str, Any] = _WORKFLOW["jobs"]
_AGGREGATE = _JOBS["all-tests-passed"]
# They need the pull request itself, or run for every change.
_NOT_CODE_ONLY = {"read-matrix", "changes", "markdownlint", "ui-suite", "coverage-pairing", "comment-narration"}
_CODE_JOBS = sorted(set(_AGGREGATE["needs"]) - _NOT_CODE_ONLY)


def _script(job: str) -> str:
    return str(_JOBS[job]["steps"][-1]["run"])


def test_the_workflow_runs_for_every_pull_request_and_merge_group() -> None:
    # A path filter would leave the required check unreported, and the pull request blocked for ever.
    assert "paths-ignore" not in _TRIGGERS["pull_request"] and "paths" not in _TRIGGERS["pull_request"]
    assert _TRIGGERS["merge_group"] == {"types": ["checks_requested"]}


@pytest.mark.parametrize("job", _CODE_JOBS)
def test_a_code_job_is_skipped_for_documentation_only(job: str) -> None:
    assert _JOBS[job]["if"] == "needs.changes.outputs.code == 'true'"
    assert "changes" in _JOBS[job]["needs"]


def _aggregate(results: dict[str, str], code: str) -> int:
    """The exit status of the aggregate's script with these job results; every other job succeeded."""

    def value(match: re.Match[str]) -> str:
        expression = match[1].strip()
        if expression == "needs.changes.outputs.code":
            return code
        job = re.fullmatch(r"needs\.([a-z-]+)\.result", expression)
        assert job is not None and job[1] in _AGGREGATE["needs"], expression
        return results.get(job[1], "success")

    script = re.sub(r"\$\{\{(.*?)\}\}", value, _script("all-tests-passed"))
    return subprocess.run(["bash", "-e", "-c", script], capture_output=True, check=False).returncode


_SKIPPED = dict.fromkeys(_CODE_JOBS, "skipped")


def test_the_aggregate_passes_a_documentation_change_whose_code_jobs_were_skipped() -> None:
    assert _aggregate(_SKIPPED, code="false") == 0


@pytest.mark.parametrize("job", _CODE_JOBS)
def test_the_aggregate_fails_when_a_code_job_did_not_succeed(job: str) -> None:
    assert _aggregate({}, code="true") == 0
    assert _aggregate({job: "skipped"}, code="true") == 1
    assert _aggregate({job: "failure"}, code="true") == 1
    assert _aggregate({**_SKIPPED, job: "cancelled"}, code="false") == 1


def test_the_aggregate_fails_when_the_kind_of_change_is_unknown() -> None:
    assert _aggregate({**_SKIPPED, "changes": "failure"}, code="") == 1
    assert _aggregate({**_SKIPPED, "changes": "cancelled"}, code="false") == 1


@pytest.mark.parametrize(
    ("event", "changed", "code"),
    [
        ("pull_request", ["docs/misc/a.txt", "legacy/x.py", "README.md", "src/deep/notes.md"], "false"),
        ("pull_request", ["docs/misc/a.txt", "src/a.php"], "true"),
        ("merge_group", ["AGENTS.md"], "false"),
        ("merge_group", ["AGENTS.md", "tests/docs/a.py"], "true"),
        ("workflow_dispatch", ["AGENTS.md"], "true"),
        ("push", ["AGENTS.md"], "true"),
    ],
)
def test_the_kind_of_change(tmp_path: Path, event: str, changed: list[str], code: str) -> None:
    env = {**scrubbed_git_env(), "GIT_CONFIG_GLOBAL": os.devnull}

    def git(*args: str) -> str:
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
        return subprocess.run(["git", *identity, *args], cwd=tmp_path, env=env, text=True, stdout=-1, check=True).stdout

    git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", "base")
    base = git("rev-parse", "HEAD").strip()
    for name in changed:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "change")
    output = tmp_path / "output"
    run_env = {**env, "EVENT_NAME": event, "BASE": base, "GITHUB_OUTPUT": str(output)}
    subprocess.run(["bash", "-e", "-c", _script("changes")], cwd=tmp_path, env=run_env, check=True)
    assert output.read_text(encoding="utf-8") == f"code={code}\n"
