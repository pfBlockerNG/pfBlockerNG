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
# ci-image: every job that uses it fails with it. The benchmarks run by hand only.
_NOT_REQUIRED = {"all-tests-passed", "ci-image", "benchmarks"}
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


def test_the_required_check_has_its_name_and_waits_for_every_job() -> None:
    assert _AGGREGATE["name"] == "All tests passed", "the ruleset of devel and the release gate look for this name"
    assert set(_AGGREGATE["needs"]) == set(_JOBS) - _NOT_REQUIRED


def test_the_ui_suite_runs_for_the_tld_refresh_without_the_event_label() -> None:
    # Its label is set after the pull request opens, and GitHub starts no run for a label that a workflow sets.
    assert _JOBS["ui-suite"]["if"] == (
        "github.event_name == 'pull_request' && (contains(github.event.pull_request.labels.*.name, 'ui-tests')"
        " || github.head_ref == 'tld-refresh/auto')"
    )


def test_the_expressions_that_the_scripts_depend_on() -> None:
    (step,) = [step for step in _JOBS["changes"]["steps"] if step.get("id") == "changes"]
    assert step["env"] == {
        "EVENT_NAME": "${{ github.event_name }}",
        "BASE": "${{ github.event.merge_group.base_sha || 'HEAD^1' }}",
    }
    assert _JOBS["changes"]["outputs"] == {"code": "${{ steps.changes.outputs.code }}"}
    (checkout,) = [step for step in _JOBS["changes"]["steps"] if "checkout" in step.get("uses", "")]
    assert checkout["with"]["fetch-depth"] == 0
    assert _AGGREGATE["if"] == "always()", "GitHub takes a skipped required check for a passed one"
    for job in ("ui-suite", "coverage-pairing", "comment-narration"):
        assert _JOBS[job]["if"].startswith("github.event_name == 'pull_request'"), job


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


@pytest.mark.parametrize("job", sorted(_NOT_CODE_ONLY))
def test_a_failure_of_any_other_job_blocks_documentation_too(job: str) -> None:
    assert _aggregate({job: "failure"}, code="true") == 1
    assert _aggregate({**_SKIPPED, job: "failure"}, code="false") == 1


def test_the_aggregate_fails_when_the_kind_of_change_is_unknown() -> None:
    assert _aggregate({**_SKIPPED, "changes": "failure"}, code="") == 1
    assert _aggregate({**_SKIPPED, "changes": "cancelled"}, code="false") == 1


class _Repo:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.env = {**scrubbed_git_env(drop_git_vars=True), "GIT_CONFIG_GLOBAL": os.devnull}
        self.git("init", "-q", "-b", "devel")
        self.commit("src/old.php")

    def git(self, *args: str) -> str:
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.com"]
        run = subprocess.run(["git", *identity, *args], cwd=self.path, env=self.env, text=True, stdout=-1, check=True)
        return run.stdout.strip()

    def commit(self, *names: str) -> str:
        for name in names:
            (self.path / name).parent.mkdir(parents=True, exist_ok=True)
            (self.path / name).write_text(f"{name}\n" * 9, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "change")
        return self.git("rev-parse", "HEAD")

    def kind(self, event: str, base: str) -> str:
        output = self.path / ".git/output"
        env = {**self.env, "EVENT_NAME": event, "BASE": base, "GITHUB_OUTPUT": str(output)}
        subprocess.run(["bash", "-e", "-c", _script("changes")], cwd=self.path, env=env, check=True)
        return output.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("changed", "code"),
    [
        (["docs/misc/a.txt", "legacy/x.py", "README.md", "src/deep/notes.md"], "false"),
        (["docs/misc/a.txt", "src/a.php"], "true"),
        (["AGENTS.md", "tests/docs/a.py"], "true"),
    ],
)
def test_the_kind_of_change(tmp_path: Path, changed: list[str], code: str) -> None:
    repo = _Repo(tmp_path)
    base = repo.git("rev-parse", "HEAD")
    repo.git("switch", "-q", "-c", "pr")
    repo.commit(*changed)
    assert repo.kind("merge_group", base) == f"code={code}\n"

    # A pull request is checked out as its merge with a devel that has moved on.
    repo.git("switch", "-q", "devel")
    repo.commit("src/moved.php")
    repo.git("merge", "-q", "--no-ff", "-m", "merge", "pr")
    assert repo.kind("pull_request", "HEAD^1") == f"code={code}\ncode={code}\n"


@pytest.mark.parametrize("event", ["push", "workflow_dispatch"])
def test_every_other_event_tests_the_code(tmp_path: Path, event: str) -> None:
    repo = _Repo(tmp_path)
    repo.commit("AGENTS.md")
    assert repo.kind(event, "HEAD^1") == "code=true\n"


def test_code_that_moves_to_the_documentation_is_a_code_change(tmp_path: Path) -> None:
    repo = _Repo(tmp_path)
    (tmp_path / "docs").mkdir()
    repo.git("mv", "src/old.php", "docs/old.php")
    repo.commit()
    assert repo.kind("pull_request", "HEAD^1") == "code=true\n"


def test_an_unknown_base_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(subprocess.CalledProcessError):
        _Repo(tmp_path).kind("merge_group", "0" * 40)
