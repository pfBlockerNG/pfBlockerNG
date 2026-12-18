"""Issue #4840: each workflow reads the version matrix for the release line it works on.

``release.yml`` and ``pkg-tagged-ingest.yml`` always run from ``devel`` but build and test the line
being released, so they must name it; a read that fell back to ``devel`` would drop the pfSense
versions that only the older lines still support.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = "./.github/actions/read-version-matrix"
SOURCE = "${{ github.event.inputs.source }}"


def _workflow(name: str) -> dict[Any, Any]:
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _action_reads(name: str) -> list[dict[str, Any]]:
    return [
        step for job in _workflow(name)["jobs"].values() for step in job.get("steps", []) if step.get("uses") == ACTION
    ]


def test_action_reads_for_devel_unless_told_otherwise() -> None:
    action = yaml.safe_load((ROOT / ".github/actions/read-version-matrix/action.yml").read_text(encoding="utf-8"))
    assert action["inputs"]["line"]["default"] == "devel"
    step = next(step for step in action["runs"]["steps"] if "LINE_INPUT" in step.get("env", {}))
    assert step["env"]["LINE_INPUT"] == "${{ inputs.line }}"
    assert '--line "$LINE_INPUT"' in step["run"]


def test_release_reads_the_matrix_of_the_line_it_releases() -> None:
    (read,) = _action_reads("release.yml")
    assert read["with"]["line"] == SOURCE
    jobs = _workflow("release.yml")["jobs"]
    pins = next(step for step in jobs["read-matrix"]["steps"] if step.get("id") == "pins")
    assert '--line "$INPUT_SOURCE"' in pins["run"]
    assert "supported-versions.json" not in pins["run"], "a raw read would ignore last_line"


def test_release_suites_run_on_the_versions_of_the_released_line() -> None:
    jobs = _workflow("release.yml")["jobs"]
    for job, workflow in (("ui-suite", "ui-tests.yml"), ("smoke-suite", "smoke.yml")):
        assert jobs[job]["uses"] == f"./.github/workflows/{workflow}"
        assert jobs[job]["with"]["release_line"] == SOURCE
        # PyYAML reads the bare `on:` key as boolean True.
        assert _workflow(workflow)[True]["workflow_call"]["inputs"]["release_line"]["default"] == ""
        (read,) = _action_reads(workflow)
        assert read["with"]["line"] == "${{ inputs.release_line || 'devel' }}"


def test_tagged_ingest_gates_on_the_versions_of_the_released_line() -> None:
    (read,) = _action_reads("pkg-tagged-ingest.yml")
    assert read["with"]["line"] == "${{ steps.line.outputs.release_line }}"
    steps = _workflow("pkg-tagged-ingest.yml")["jobs"]["prepare-live-gate"]["steps"]
    line = next(step for step in steps if step.get("id") == "line")
    assert 'echo "release_line=${release_line}" >> "$GITHUB_OUTPUT"' in line["run"]


def test_nightly_reads_every_matrix_for_devel() -> None:
    runs = [step.get("run", "") for step in _workflow("nightly.yml")["jobs"]["prepare"]["steps"]]
    reads = [call for run in runs for call in run.split("scripts/read-version-matrix.sh")[1:]]
    assert reads
    assert all("--line devel" in call.split(')"')[0] for call in reads)


def test_pytest_selects_the_lowest_php_of_the_matrix() -> None:
    """The image's own default PHP is fixed, so a job that relied on it would break, or test the
    wrong version, whenever the matrix's lowest one changes."""
    steps = _workflow("test.yml")["jobs"]["test"]["steps"]
    run = next(step["run"] for step in steps if step.get("name") == "Run tests")
    select = 'update-alternatives --set php "/usr/bin/php${{ fromJSON(needs.read-matrix.outputs.php_versions)[0] }}"'
    assert run.index(select) < run.index("uv run pytest")
    assert run.count("$CI_RUN") == 1, "each $CI_RUN is a new container, so a selection made in another one is lost"
    assert not any("the image's php is" in step.get("run", "") for step in steps)
