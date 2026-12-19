"""The functional UI tier runs in two shards per leg: unsharded it outgrew its job's time limit and was cancelled."""

from __future__ import annotations

import json
import os
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/ui-tests.yml"
LEGS = [
    {"pfsense_version": version, "variant": variant, "image_name": f"pfsense-{variant.lower()}", "channel": variant}
    for variant, version in (("CE", "2.9"), ("Plus", "26.07"))
]


def _step(job: str, needle: str) -> dict[str, Any]:
    steps = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"][job]["steps"]
    [step] = [step for step in steps if needle in step.get("run", "")]
    return dict(step)


def _prepare(tmp_path: Path, tier: str, pytest_filter: str = "") -> dict[str, str]:
    """The outputs of the prepare job's matrix step, run as the workflow declares it."""
    step = _step("prepare", "resolve-legs.sh legs")
    output = tmp_path / "output"
    output.touch()
    done = subprocess.run(
        ["sh", "-c", step["run"]],
        cwd=ROOT,
        env={
            "PATH": os.environ["PATH"],
            "GITHUB_OUTPUT": str(output),
            "CI_MATRIX": json.dumps(LEGS),
            "SHARDS_INPUT": step["env"]["SHARDS_INPUT"],
            "EVENT_NAME": "workflow_call",
            "TIER_INPUT": tier,
            "SCOPE_INPUT": "full",
            "PYTEST_FILTER_INPUT": pytest_filter,
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    return dict(line.split("=", 1) for line in output.read_text().splitlines() if "=" in line)


def test_only_the_functional_tier_is_split(tmp_path: Path) -> None:
    """Given two legs, When every tier runs unfiltered,
    Then each leg gets one render job, one browser job and the two halves of functional, from one package build."""
    outputs = _prepare(tmp_path, "all")
    jobs = json.loads(outputs["matrix"])["include"]

    expected = {("render", "0", "1"), ("browser", "0", "1"), ("functional", "0", "2"), ("functional", "1", "2")}
    assert Counter((job["version"], job["tier"], job["shard"], job["shard_total"]) for job in jobs) == Counter(
        (leg["pfsense_version"], *job) for leg in LEGS for job in expected
    )
    assert outputs["leg_count"] == str(len(jobs)) == "8"
    assert [leg["version"] for leg in json.loads(outputs["build_matrix"])["include"]] == ["2.9", "26.07"]


def test_a_filtered_functional_run_is_not_split(tmp_path: Path) -> None:
    """A ``-k`` selects few tests: a second VM would boot for an empty shard."""
    jobs = json.loads(_prepare(tmp_path, "functional", "test_foo")["matrix"])["include"]
    assert [(job["version"], job["shard"], job["shard_total"]) for job in jobs] == [
        ("2.9", "0", "1"),
        ("26.07", "0", "1"),
    ]


def test_each_job_runs_its_own_shard_under_its_own_names() -> None:
    """The shard reaches run-smoke.sh, and the two halves share neither a job name nor an artifact name."""
    step = _step("ui", "sh scripts/run-smoke.sh")
    env = step["env"]
    assert (env["SHARD"], env["SHARD_TOTAL"]) == ("${{ matrix.shard }}", "${{ matrix.shard_total }}")
    assert '--shard "${SHARD}" --shard-total "${SHARD_TOTAL}"' in step["run"]

    job = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["ui"]
    [upload] = [s for s in job["steps"] if str(s.get("uses", "")).startswith("actions/upload-artifact@")]
    assert "matrix.shard_label" in job["name"], job["name"]
    suffix = "${{ matrix.shard_total != '1' && format('-s{0}', matrix.shard) || '' }}"
    assert upload["with"]["name"].endswith(suffix), upload["with"]["name"]
