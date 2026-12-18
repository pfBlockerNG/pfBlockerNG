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
    step = action["runs"]["steps"][0]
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
    assert len(reads) == 3
    assert all("--line devel" in call.split(')"')[0] for call in reads)
