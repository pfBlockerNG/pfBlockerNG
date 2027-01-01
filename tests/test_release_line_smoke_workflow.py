"""Release line live tests (issue #6761): what runs, what starts them, and who reports a failure."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"
RELEASE_LINES: dict[Any, Any] = yaml.safe_load((WORKFLOWS / "release-line-smoke.yml").read_text(encoding="utf-8"))
JOBS: dict[str, Any] = RELEASE_LINES["jobs"]
REFRESH: dict[str, Any] = yaml.safe_load((WORKFLOWS / "image-refresh.yml").read_text(encoding="utf-8"))["jobs"]
READ_NEWEST = "Read the newest pfSense version of the CI matrix"
START_SUITE = "Start the suite on release/4.0 and wait for it"
START_TESTS = "Start the release line live tests on a new build of the newest version"
ROWS = [{"pfsense_version": v} for v in ("26.03", "26.10", "2.9")]


def _run(
    job: dict[str, Any], step: str, cwd: Path, gh: str, env: dict[str, str]
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run the step with a fake `gh`, `sleep` and matrix reader; return it and the calls of `gh`."""
    (cwd / "scripts").mkdir()
    reader = f"""[ "$*" = "--print-ci --line release/4.0" ] || exit 9\necho '{json.dumps(ROWS)}'\n"""
    (cwd / "scripts/read-version-matrix.sh").write_text(reader, encoding="utf-8")
    for name, body in {"gh": f'echo "$*" >> "$LOG"\n{gh}', "sleep": "exit 0"}.items():
        (cwd / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (cwd / name).chmod(0o755)
    log = cwd / "log"
    log.touch()
    done = subprocess.run(
        ["bash", "-e", "-c", next(s["run"] for s in job["steps"] if s.get("name") == step)],
        env=os.environ
        | {"PATH": f"{cwd}:{os.environ['PATH']}", "LOG": str(log), "GITHUB_OUTPUT": str(cwd / "out")}
        | {"GITHUB_STEP_SUMMARY": str(cwd / "summary"), "GH_REPO": "o/r"}
        | env,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return done, log.read_text(encoding="utf-8").splitlines()


def test_the_newest_version_is_the_highest_number_not_the_last_row(tmp_path: Path) -> None:
    done, _ = _run(JOBS["prepare"], READ_NEWEST, tmp_path, "", {})
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out").read_text() == 'row={"pfsense_version":"26.10"}\n'


@pytest.mark.parametrize(("conclusion", "code"), [("success", 0), ("failure", 1), ("cancelled", 1)])
def test_release_4_0_waits_for_its_suite_and_takes_its_result(tmp_path: Path, conclusion: str, code: int) -> None:
    # The first query fails and the second finds the run still going; neither is a verdict.
    gh = f"""case "$*" in
  "workflow run"*) echo https://github.com/o/r/actions/runs/11 ;;
  *) case "$(grep -c "^run view 11 " "$LOG")" in 1) exit 1 ;; 2) echo ;; *) echo {conclusion} ;; esac ;;
esac"""
    env = {"WORKFLOW": "smoke.yml", "VERSION": "26.10"}
    done, calls = _run(JOBS["release-4-0"], START_SUITE, tmp_path, gh, env)
    assert done.returncode == code, done.stderr
    assert calls[0] == "workflow run smoke.yml --ref release/4.0 -f scope=full -f version=26.10"
    assert len(calls) == 4
    assert JOBS["release-4-0"]["strategy"]["matrix"]["workflow"] == ["smoke.yml", "ui-tests.yml"]


def test_release_4_0_fails_when_its_suite_does_not_start(tmp_path: Path) -> None:
    env = {"WORKFLOW": "smoke.yml", "VERSION": "26.10"}
    done, calls = _run(JOBS["release-4-0"], START_SUITE, tmp_path, "exit 1", env)
    assert done.returncode != 0
    assert len(calls) == 1


def test_release_3_3_runs_its_own_test_on_the_package_built_from_its_branch() -> None:
    build, smoke = JOBS["build-3-3"], JOBS["release-3-3"]
    assert build["steps"][0]["with"]["ref"] == "release/3.3"
    assert smoke["with"]["pkg_artifact"] == build["steps"][-1]["with"]["name"]
    marker = smoke["with"]["pytest_marker"]
    marked = [p for p in (ROOT / "tests/smoke").rglob("*.py") if f"pytest.mark.{marker}" in p.read_text()]
    assert [p.name for p in marked] == ["test_release_3_3.py"]
    assert "pytest.mark.smoke" not in marked[0].read_text()  # the suites of devel must not select it


@pytest.mark.parametrize(
    ("facts", "family", "starts"),
    [("etc_version=26.10-RC\n", "26.10", True), ("etc_version=2.9\n", "2.9", False), ("", "26.10", False)],
)
def test_image_refresh_starts_the_tests_only_for_a_published_build_of_the_newest_version(
    tmp_path: Path, facts: str, family: str, starts: bool
) -> None:
    (tmp_path / "box-facts.env").write_text(facts, encoding="utf-8")
    done, calls = _run(REFRESH["refresh"], START_TESTS, tmp_path, "", {"FAMILY": family})
    assert done.returncode == 0, done.stderr
    assert calls == (["workflow run release-line-smoke.yml --ref devel"] if starts else [])
    assert REFRESH["refresh"]["permissions"]["actions"] == "write"
    assert "workflow_dispatch" in RELEASE_LINES[True]  # YAML 1.1 reads the key `on` as true
    steps = [step.get("id") or step.get("name") for step in REFRESH["refresh"]["steps"]]
    assert steps.index("upgrade") < steps.index(START_TESTS)


@pytest.mark.parametrize(("open_for", "opens"), [("26.10", False), ("26.07", True)])
def test_a_failure_on_a_new_build_opens_one_issue_with_the_version_and_the_run(
    tmp_path: Path, open_for: str, opens: bool
) -> None:
    job = JOBS["new-build-issue"]
    # Only a run that image-refresh.yml started, also when a person runs it again: nightly-failure-alert.yml reports
    # the Sunday run.
    assert job["if"] == (
        "failure() && github.event_name == 'workflow_dispatch' && github.actor == 'github-actions[bot]'"
    )
    # The default keeps one waiting run and cancels it for a newer one, and its report with it.
    assert RELEASE_LINES["concurrency"]["queue"] == "max"
    assert set(job["needs"]) == set(JOBS) - {"new-build-issue"}
    url = "https://github.com/o/r/actions/runs/5"
    title = "[nightly-red] Release line live tests failed on a new build of pfSense"
    issues = json.dumps([{"number": 7, "title": f"{title} {open_for}", "state": "OPEN"}])
    gh = f"""[ "$2" != list ] || echo '{issues}'"""
    done, calls = _run(job, "Open the issue", tmp_path, gh, {"VERSION": "26.10", "RUN_URL": url})
    assert done.returncode == 0, done.stderr
    created = [call for call in calls if call.startswith("issue create ")]
    assert len(created) == opens
    for call in created:
        assert f"--label nightly-red --title {title} 26.10 --body " in call
        assert call.endswith(url)
