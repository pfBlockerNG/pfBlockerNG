"""Release line live tests (issue #6761): what runs when, and one tracking issue per line."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/release-line-smoke.yml").read_text(encoding="utf-8"))
JOBS: dict[str, Any] = WORKFLOW["jobs"]
WEEKLY, DAILY = (entry["cron"] for entry in WORKFLOW[True]["schedule"])  # YAML 1.1 reads the key `on` as true
TITLE = "[nightly-red] Live tests on the newest pfSense image failing on release/4.0"


def _script(job: str, step: str) -> str:
    return next(s["run"] for s in JOBS[job]["steps"] if s.get("name") == step)


def _run(script: str, tmp_path: Path, fakes: dict[str, str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    for name, body in fakes.items():
        fake = tmp_path / name
        fake.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        fake.chmod(0o755)
    (tmp_path / "out").touch()
    return subprocess.run(
        ["bash", "-e", "-c", script],
        env=os.environ
        | {"PATH": f"{tmp_path}:{os.environ['PATH']}", "GITHUB_OUTPUT": str(tmp_path / "out"), "REPO": "o/r"}
        | env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def test_the_newest_version_is_the_highest_number_not_the_last_row(tmp_path: Path) -> None:
    rows = [{"pfsense_version": v} for v in ("26.03", "26.10", "2.9")]
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/read-version-matrix.sh").write_text(f"echo '{json.dumps(rows)}'\n", encoding="utf-8")
    done = _run(_script("prepare", "Read the newest pfSense version of the CI matrix"), tmp_path, {}, {})
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out").read_text().splitlines() == ['row={"pfsense_version":"26.10"}', "version=26.10"]


MANIFEST = '{"layers":[]}'
MARKER = f"release-lines-tested-{hashlib.sha256(MANIFEST.encode()).hexdigest()}"


def _due(tmp_path: Path, cron: str, marker_runs: list[int], raw: str = f"printf %s '{MANIFEST}'") -> Any:
    """Run the step as run 100; the artifact API knows a marker for the image from each of ``marker_runs``."""
    answer = {"artifacts": [{"name": MARKER, "workflow_run": {"id": run}} for run in marker_runs]}
    return _run(
        _script("prepare", "Decide whether the tests are due"),
        tmp_path,
        {
            "docker": f'[ "$1" = buildx ] || {{ cat >/dev/null; exit 0; }}\n{raw}',
            "gh": f"""[ "$2" = "repos/o/r/actions/artifacts?name={MARKER}" ] || exit 1
printf '%s' '{json.dumps(answer)}' | jq -r "$4\"""",
        },
        {"CRON": cron, "RUN_ID": "100", "IMAGE": "x", "SMOKE_GHCR_USER": "u", "SMOKE_GHCR_TOKEN": "t"},
    )


@pytest.mark.parametrize(
    ("cron", "marker_runs", "due"),
    [
        (WEEKLY, [99], "true"),
        ("", [99], "true"),  # started by hand
        (DAILY, [99], "false"),
        (DAILY, [], "true"),
        (DAILY, [100], "true"),  # another attempt of the run that wrote the marker
    ],
)
def test_other_days_test_only_an_image_that_no_run_has_tested(
    tmp_path: Path, cron: str, marker_runs: list[int], due: str
) -> None:
    done = _due(tmp_path, cron, marker_runs)
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out").read_text() == f"due={due}\nmarker={MARKER}\n"


def test_an_unreadable_image_fails_the_check(tmp_path: Path) -> None:
    done = _due(tmp_path, DAILY, [], raw="echo unreadable >&2; exit 7")
    assert done.returncode == 7, done.stderr
    assert (tmp_path / "out").read_text() == ""


def test_the_marker_is_written_only_by_devel_when_the_tests_start() -> None:
    mark = next(s for s in JOBS["prepare"]["steps"] if s.get("name") == "Mark the image as tested")
    assert mark["if"] == "steps.due.outputs.due == 'true' && github.ref == 'refs/heads/devel'"
    assert mark["with"]["name"] == "${{ steps.due.outputs.marker }}"
    assert mark["with"]["retention-days"] > 7


@pytest.mark.parametrize(("red", "code"), [("none", 0), ("11", 1), ("22", 1)])
def test_release_4_0_runs_both_suites_on_the_newest_version_and_fails_with_either(
    tmp_path: Path, red: str, code: int
) -> None:
    # The first query of each run fails and the second finds it still running; neither is a verdict.
    gh = """echo "$*" >> "$LOG"
case "$*" in
  "workflow run smoke.yml "*) echo https://github.com/o/r/actions/runs/11 ;;
  "workflow run ui-tests.yml "*) echo https://github.com/o/r/actions/runs/22 ;;
  "run view "*conclusion*)
    echo x >> "seen$3"
    case "$(grep -c x "seen$3") $3" in 1*) exit 1 ;; 2*) echo ;; *" $RED") echo failure ;; *) echo success ;; esac ;;
  "run view "*status*) echo completed ;;
esac"""
    log = tmp_path / "log"
    done = _run(
        _script("release-4-0", "Start both suites on release/4.0 and wait for them"),
        tmp_path,
        {"gh": gh, "sleep": "exit 0"},
        {"VERSION": "26.10", "LOG": str(log), "RED": red, "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")},
    )
    assert done.returncode == code, done.stderr
    calls = log.read_text().splitlines()
    started = [c for c in calls if c.startswith("workflow run ")]
    assert [c.split()[2] for c in started] == ["smoke.yml", "ui-tests.yml"]
    for call in started:
        assert "--ref release/4.0 -f scope=full -f version=26.10" in call
    assert "-f tier=all" in started[1]
    assert [c.split()[2] for c in calls if "conclusion" in c] == ["11"] * 3 + ["22"] * 3


def test_release_4_0_fails_when_a_suite_does_not_start(tmp_path: Path) -> None:
    done = _run(
        _script("release-4-0", "Start both suites on release/4.0 and wait for them"),
        tmp_path,
        {"gh": "exit 1"},
        {"VERSION": "26.10", "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")},
    )
    assert done.returncode != 0


def test_release_3_3_runs_its_own_test_on_the_package_built_from_its_branch() -> None:
    build, smoke = JOBS["build-3-3"], JOBS["release-3-3"]
    assert build["steps"][0]["with"]["ref"] == "release/3.3"
    assert smoke["with"]["pkg_artifact"] == build["steps"][-1]["with"]["name"]
    marker = smoke["with"]["pytest_marker"]
    marked = [p.name for p in (ROOT / "tests/smoke").rglob("*.py") if f"pytest.mark.{marker}" in p.read_text()]
    assert marked == ["test_release_3_3.py"]
    row_keys = set(re.findall(r"outputs\.row\)\.(\w+)", str(JOBS)))
    assert row_keys == {"image_name", "mac", "freebsd_major", "php_version", "py_flavor"}


def test_a_day_with_nothing_to_test_touches_no_issue_and_a_failed_prepare_does() -> None:
    assert JOBS["report"]["if"] == (
        "${{ !cancelled() && needs.prepare.outputs.due != 'false' && github.ref == 'refs/heads/devel' }}"
    )
    assert set(JOBS["report"]["needs"]) == set(JOBS) - {"report"}
    for job in ("release-4-0", "ci-image"):
        assert JOBS[job]["if"] == "needs.prepare.outputs.due == 'true'"


def test_each_line_is_reported_by_the_result_of_its_own_tests() -> None:
    assert JOBS["report"]["strategy"]["matrix"]["include"] == [
        {"line": "release/4.0", "result": "${{ needs.release-4-0.result }}"},
        {"line": "release/3.3", "result": "${{ needs.release-3-3.result }}"},
    ]


def test_the_package_step_is_plain_sh_as_its_container_job_runs_it() -> None:
    script = _script("build-3-3", "Build the package")
    assert subprocess.run(["dash", "-n"], input=script, text=True, check=False).returncode == 0


@pytest.mark.parametrize(
    ("result", "open_titles", "expected"),
    [
        ("failure", [], "create"),
        ("skipped", [], "create"),
        ("failure", [TITLE], "edit 1"),
        ("failure", [TITLE.replace("4.0", "3.3")], "create"),
        ("success", [TITLE], "close 1"),
        ("success", [TITLE.replace("4.0", "3.3")], ""),
        ("success", [], ""),
    ],
)
def test_one_issue_per_line_opened_updated_and_closed(
    tmp_path: Path, result: str, open_titles: list[str], expected: str
) -> None:
    issues = [{"number": n, "title": t, "state": "OPEN"} for n, t in enumerate(open_titles, 1)]
    gh = """case "$2" in
  list) printf '%s\\n' "$OPEN" ;;
  create) printf 'create\\n%s\\n' "$*" >> "$LOG" ;;
  *) printf '%s %s\\n%s\\n' "$2" "$3" "$*" >> "$LOG" ;;
esac"""
    log = tmp_path / "log"
    log.touch()
    done = _run(
        _script("report", "Reconcile the tracking issue"),
        tmp_path,
        {"gh": gh},
        {
            "OPEN": json.dumps(issues),
            "LOG": str(log),
            "LINE": "release/4.0",
            "RESULT": result,
            "VERSION": "26.10",
            "RUN_URL": "https://github.com/o/r/actions/runs/5",
        },
    )
    assert done.returncode == 0, done.stderr
    action, _, call = log.read_text().partition("\n")
    assert action == expected
    if expected:
        assert "release/4.0" in call and "pfSense 26.10" in call and "/actions/runs/5" in call
    if expected == "create":
        assert f"--title {TITLE} " in call
