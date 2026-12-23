"""Issue #5706 -- a failed install on a pfSense beta must not discard a release, and must not be hidden.

``pkg-tagged-ingest.yml`` installs the staged packages on live VMs before it publishes the stage.
Only the installs on released pfSense versions decide between publishing and discarding. The installs
on the other versions run in a job of their own: its failure leaves the packages published and the run
red. ``scripts/resolve-legs.sh`` decides which versions are released, as it does for ``release.yml``.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
JOBS = yaml.safe_load((ROOT / ".github/workflows/pkg-tagged-ingest.yml").read_text(encoding="utf-8"))["jobs"]
RELEASED = "validate-live-pages-install"
BETA = "validate-beta-pages-install"
PROMOTE = "Promote a green stage or discard every other outcome"
REPORT = "Report a failed install on a pfSense beta"


def _leg(version: str, status: str | None) -> dict[str, Any]:
    leg = {
        "pfsense_version": version,
        "channel": "CE",
        "variant": "CE",
        "ci": True,
        "freebsd_major": "16",
        "php_version": "8.5",
        "py_flavor": "py312",
        "image_name": "pfsense-ce",
        "mac": "BC:24:11:37:9C:AC",
        "extra_pkgs": [],
    }
    return leg if status is None else {**leg, "status": status}


def _step(job: str, name: str) -> dict[str, Any]:
    return next(step for step in JOBS[job]["steps"] if step.get("name") == name)


def _build_matrices(
    legs: list[dict[str, Any]], touched: list[str], tmp_path: Path
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
    """Run the step that builds the install matrices, whole, with only the matrix download replaced."""
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for path in (ROOT / "scripts").iterdir():
        if path.name != "read-version-matrix.sh":
            (scripts / path.name).symlink_to(path)
    (scripts / "read-version-matrix.sh").write_text("printf '%s\\n' \"$FAKE_ROUTE\"\n", encoding="utf-8")
    output = tmp_path / "github_output"
    output.touch()
    result = subprocess.run(
        ["bash", "-e", "-c", _step("prepare-live-gate", "Build live-install matrix from exact staged targets")["run"]],
        cwd=tmp_path,
        env={
            "PATH": os.environ["PATH"],
            "GITHUB_OUTPUT": str(output),
            "DESTINATIONS": '["edge"]',
            "TOUCHED": json.dumps(touched),
            "CI_MATRIX": json.dumps(legs),
            "FAKE_ROUTE": json.dumps(legs),
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    lines = output.read_text(encoding="utf-8").splitlines()
    return result, {key: json.loads(value) for key, value in (line.split("=", 1) for line in lines)}


def _versions(rows: list[dict[str, Any]]) -> list[str]:
    return [row["pfsense_version"] for row in rows]


@pytest.mark.parametrize("status", ["beta", None], ids=["beta", "no status"])
def test_only_released_versions_reach_the_matrix_that_decides(status: str | None, tmp_path: Path) -> None:
    """Every staged version is installed, and one that is not released goes to the beta job."""
    legs = [_leg("2.8", "active"), _leg("2.9", "GA"), _leg("26.10", status)]
    result, outputs = _build_matrices(legs, ["edge/ce-2.8", "edge/ce-2.9", "edge/ce-26.10"], tmp_path)

    assert result.returncode == 0, result.stderr
    assert _versions(outputs["matrix"]) == ["2.8", "2.9"]
    assert _versions(outputs["beta_matrix"]) == ["26.10"]


def test_no_beta_leaves_the_beta_matrix_empty(tmp_path: Path) -> None:
    result, outputs = _build_matrices([_leg("2.8", "active")], ["edge/ce-2.8"], tmp_path)

    assert result.returncode == 0, result.stderr
    assert _versions(outputs["matrix"]) == ["2.8"]
    assert outputs["beta_matrix"] == []


def test_a_stage_with_only_beta_versions_fails_the_gate(tmp_path: Path) -> None:
    """With no released version to install on, nothing could veto the stage, so it is discarded."""
    legs = [_leg("2.8", "active"), _leg("26.10", "beta")]
    result, outputs = _build_matrices(legs, ["edge/ce-26.10"], tmp_path)

    assert result.returncode != 0, result.stdout
    assert "no released pfSense version" in result.stderr, result.stderr
    assert outputs == {}


@pytest.mark.parametrize("stray", ["edge/ce-2.9", "testing/ce-2.8"], ids=["no leg", "other channel"])
def test_a_target_that_no_install_covers_fails_the_gate(stray: str, tmp_path: Path) -> None:
    result, outputs = _build_matrices([_leg("2.8", "active")], ["edge/ce-2.8", stray], tmp_path)

    assert result.returncode != 0, result.stdout
    assert stray in result.stderr, result.stderr
    assert outputs == {}


def test_the_beta_job_runs_the_same_install_on_its_own_matrix() -> None:
    released, beta = JOBS[RELEASED], JOBS[BETA]

    assert JOBS["prepare-live-gate"]["outputs"]["beta_matrix"] == "${{ steps.build.outputs.beta_matrix }}"
    assert beta["strategy"] == {
        "fail-fast": False,
        "matrix": {"include": "${{ fromJson(needs.prepare-live-gate.outputs.beta_matrix) }}"},
    }
    # An empty matrix is an error on GitHub, so the job is skipped when no beta version was staged.
    assert beta["if"] == (
        "needs.prepare-live-gate.outputs.live_gate == 'true' && needs.prepare-live-gate.outputs.beta_matrix != '[]'"
    )
    for key in ("needs", "uses", "permissions", "with", "secrets"):
        assert beta[key] == released[key], key


def test_a_failed_beta_install_cannot_discard_the_stage_and_is_not_hidden() -> None:
    """The stage waits for the beta installs, because promoting or discarding it removes what they install.

    Their result takes no part in the choice, and nothing demotes it: a failure turns the run red.
    """
    finalize = JOBS["finalize-pkg"]
    promote = _step("finalize-pkg", PROMOTE)

    assert BETA in finalize["needs"]
    assert BETA not in promote["env"]["GATE_GREEN"]
    # A skipped or failed beta job would skip a job without always().
    assert finalize["if"].startswith("always() && ")
    assert BETA not in finalize["if"]
    assert "nonblocking" not in JOBS[BETA]["with"]


def test_the_run_ends_red_and_says_that_the_packages_are_out() -> None:
    report = _step("finalize-pkg", REPORT)
    result = subprocess.run(["bash", "-e", "-c", report["run"]], capture_output=True, text=True, timeout=30)

    # Not only a "failure": GitHub cancels a job that hits its timeout, so a hung install ends as "cancelled".
    assert report["if"] == f'contains(fromJSON(\'["failure", "cancelled"]\'), needs.{BETA}.result)'
    assert result.returncode != 0
    assert result.stdout.startswith("::error::"), result.stdout
    assert "published" in result.stdout, result.stdout


@pytest.mark.parametrize(("green", "operation"), [("true", "tagged-promote"), ("false", "tagged-discard")])
def test_only_a_promoted_stage_reaches_the_report(green: str, operation: str, tmp_path: Path) -> None:
    """The report says that the packages are published, so a discard has to end the job before it."""
    steps = JOBS["finalize-pkg"]["steps"]
    promote = _step("finalize-pkg", PROMOTE)
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/dispatch-pkg-publication.sh").write_text('echo "ran $PKG_OPERATION"\n', encoding="utf-8")
    result = subprocess.run(
        ["bash", "-e", "-c", promote["run"]],
        cwd=tmp_path,
        env={"PATH": os.environ["PATH"], "GATE_GREEN": green},
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert f"ran {operation}" in result.stdout, result.stdout
    assert (result.returncode == 0) == (green == "true"), result.stdout
    assert "continue-on-error" not in promote
    assert steps.index(promote) < steps.index(_step("finalize-pkg", REPORT))
