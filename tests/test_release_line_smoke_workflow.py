"""Release line live tests (issue #6761): what runs when, and one tracking issue per line."""

from __future__ import annotations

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


@pytest.mark.parametrize(
    ("cron", "pushed", "earlier_runs", "due"),
    [
        (WEEKLY, "2026-01-01T00:00:00Z", ["2026-06-01T10:00:00Z"], "true"),
        ("", "2026-01-01T00:00:00Z", ["2026-06-01T10:00:00Z"], "true"),  # started by hand
        (DAILY, "2026-06-01T09:59:59Z", ["2026-06-01T10:00:00Z", "2026-05-31T10:00:00Z"], "false"),
        (DAILY, "2026-06-01T10:30:00Z", ["2026-06-01T10:00:00Z", "2026-05-31T10:00:00Z"], "true"),
        (DAILY, "2026-06-01T10:30:00Z", [], "true"),
    ],
)
def test_other_days_test_only_an_image_pushed_since_the_last_scheduled_run(
    tmp_path: Path, cron: str, pushed: str, earlier_runs: list[str], due: str
) -> None:
    # Run 100 is this one: GitHub lists it too, and it must not count as an earlier run.
    runs = [{"databaseId": 100, "createdAt": "2026-06-02T10:00:00Z"}]
    runs += [{"databaseId": 99 - i, "createdAt": at} for i, at in enumerate(earlier_runs)]
    manifest = {"annotations": {"org.opencontainers.image.created": pushed}}
    done = _run(
        _script("prepare", "Decide whether the tests are due"),
        tmp_path,
        {
            "docker": f"[ \"$1\" = buildx ] || exit 0\necho '{json.dumps(manifest)}'",
            "gh": f"echo '{json.dumps(runs)}'",
        },
        {"CRON": cron, "RUN_ID": "100", "IMAGE": "x", "SMOKE_GHCR_USER": "u", "SMOKE_GHCR_TOKEN": "t"},
    )
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out").read_text() == f"due={due}\n"


def test_the_daily_check_fails_when_the_image_has_no_push_time(tmp_path: Path) -> None:
    done = _run(
        _script("prepare", "Decide whether the tests are due"),
        tmp_path,
        {"docker": "[ \"$1\" = buildx ] || exit 0\necho '{}'", "gh": "echo '[]'"},
        {"CRON": DAILY, "RUN_ID": "100", "IMAGE": "x", "SMOKE_GHCR_USER": "u", "SMOKE_GHCR_TOKEN": "t"},
    )
    assert done.returncode != 0
    assert (tmp_path / "out").read_text() == ""


@pytest.mark.parametrize(("red", "code"), [("none", 0), ("11", 1), ("22", 1)])
def test_release_4_0_runs_both_suites_on_the_newest_version_and_fails_with_either(
    tmp_path: Path, red: str, code: int
) -> None:
    gh = """echo "$*" >> "$LOG"
case "$*" in
  "workflow run smoke.yml "*) echo https://github.com/o/r/actions/runs/11 ;;
  "workflow run ui-tests.yml "*) echo https://github.com/o/r/actions/runs/22 ;;
  "run watch $RED "*) exit 1 ;;
esac"""
    log = tmp_path / "log"
    done = _run(
        _script("release-4-0", "Start both suites on release/4.0 and wait for them"),
        tmp_path,
        {"gh": gh},
        {"VERSION": "26.10", "LOG": str(log), "RED": red, "GITHUB_STEP_SUMMARY": str(tmp_path / "summary")},
    )
    assert done.returncode == code, done.stderr
    calls = log.read_text().splitlines()
    started = [c for c in calls if c.startswith("workflow run ")]
    assert [c.split()[2] for c in started] == ["smoke.yml", "ui-tests.yml"]
    for call in started:
        assert "--ref release/4.0 -f scope=full -f version=26.10" in call
    assert "-f tier=all" in started[1]
    assert [c.split()[2] for c in calls if c.startswith("run watch ")] == ["11", "22"]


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
    row_keys |= set(re.findall(r"jq -r '\.(\w+)'", _script("build-3-3", "Build the package")))
    assert row_keys == {"image_name", "mac", "freebsd_major", "php_version", "py_flavor"}


def test_a_day_with_nothing_to_test_touches_no_issue_and_a_failed_prepare_does() -> None:
    assert JOBS["report"]["if"] == "${{ !cancelled() && needs.prepare.outputs.due != 'false' }}"
    assert set(JOBS["report"]["needs"]) == set(JOBS) - {"report"}
    for job in ("release-4-0", "ci-image"):
        assert JOBS[job]["if"] == "needs.prepare.outputs.due == 'true'"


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
