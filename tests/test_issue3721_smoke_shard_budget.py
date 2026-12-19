"""Issue #3721: the smoke shard plan fits the smoke job's time limit.

A stalled mirror once ate 24-27 minutes of the job's budget before pytest started. The apt step
that suffered it is gone (the ``ci-vm`` image bakes the tools, #3852), but the budget it guarded
remains: the longest planned shard plus the fixed per-job overhead must still fit the job's
``timeout-minutes``. The per-module duration rows that keep the plan balanced are guarded by
``test_every_smoke_module_has_a_duration_row`` in ``test_shard_union.py``.

Issue #4982: fitting is not enough. At three shards the longest one left 1.65 s, so any new smoke
case of more than about 2 s failed this test. The plan must keep a working margin below the limit,
and the shard count it plans with is the one ``smoke.yml`` fans out with, never a copy here.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SHARD_SCRIPT = ROOT / "scripts" / "shard-modules.sh"
SMOKE_DIR = "tests/smoke"
DURATIONS = ROOT / SMOKE_DIR / "module-durations.txt"
WORKFLOW = ROOT / ".github" / "workflows" / "smoke-single.yml"
FAN_OUT = ROOT / ".github" / "workflows" / "smoke.yml"

FIXED_OVERHEAD_S = 120  # VM boot, .pkg install and the two .pkg builds around pytest
# Room a normal smoke addition needs without retuning the plan: five minutes holds one new module
# as long as nine in ten of today's modules (the 90th percentile of module-durations.txt was
# 279 s on 2026-12-18), or many new cases in existing modules.
WORKING_MARGIN_S = 300


def _declared_shard_counts() -> dict[str, str]:
    """Every place smoke.yml states the per-leg shard count, by where it says it."""
    workflow = yaml.safe_load(FAN_OUT.read_text(encoding="utf-8"))
    triggers = workflow[True]  # PyYAML reads the bare `on:` key as boolean True
    counts = {
        f"on.{trigger}.inputs.shards.default": str(triggers[trigger]["inputs"]["shards"]["default"])
        for trigger in ("workflow_dispatch", "workflow_call")
    }
    for job_name, job in workflow["jobs"].items():
        for step in job.get("steps", []):
            value = (step.get("env") or {}).get("SHARDS_INPUT")
            if value is None:
                continue
            fallback = re.fullmatch(r"\$\{\{ inputs\.shards \|\| '(\d+)' \}\}", value)
            assert fallback, f"jobs.{job_name} SHARDS_INPUT has no literal fallback: {value!r}"
            counts[f"jobs.{job_name}.env.SHARDS_INPUT fallback"] = fallback.group(1)
    return counts


def _fan_out_shard_count() -> int:
    counts = _declared_shard_counts()
    assert len(set(counts.values())) == 1, f"smoke.yml states more than one shard count: {counts}"
    return int(next(iter(counts.values())))


def _weights() -> dict[str, float]:
    rows: dict[str, float] = {}
    for line in DURATIONS.read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            key, weight = line.rsplit(None, 1)
            rows[key] = float(weight)
    return rows


def _planned_seconds(shard: int, shard_total: int) -> float:
    """Load the splitter plans for one shard: module rows, minus tests deselected off it, plus bare node ids."""
    done = subprocess.run(
        ["sh", str(SHARD_SCRIPT), SMOKE_DIR, str(shard), str(shard_total)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    weights = _weights()
    epsilon = 0.01  # shard-modules.sh's weight for a module or test with no row
    total = 0.0
    deselect_next = False
    for line in done.stdout.splitlines():
        if line == "--deselect":
            deselect_next = True
            continue
        module, _, test = line.partition("::")
        key = f"{module.rsplit('/', 1)[-1]}::{test}" if test else module.rsplit("/", 1)[-1]
        weight = weights.get(key, epsilon)
        total += -weight if deselect_next else weight
        deselect_next = False
    return total


def test_smoke_yml_states_one_shard_count() -> None:
    """The dispatch default, the reusable-call default and the schedule fallback fan out alike."""
    counts = _declared_shard_counts()
    assert len(counts) == 3, f"expected the two input defaults and one SHARDS_INPUT fallback, got: {counts}"
    assert len(set(counts.values())) == 1, f"smoke.yml states more than one shard count: {counts}"


def test_the_longest_planned_shard_leaves_a_working_margin_below_the_smoke_job_timeout() -> None:
    job = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["smoke"]
    job_limit_s = job["timeout-minutes"] * 60
    shard_total = _fan_out_shard_count()

    planned = [_planned_seconds(shard, shard_total) for shard in range(shard_total)]
    worst_case = max(planned) + FIXED_OVERHEAD_S
    assert worst_case + WORKING_MARGIN_S <= job_limit_s, (
        f"longest planned shard + fixed overhead must leave {WORKING_MARGIN_S}s below the job limit.\n"
        f"  expected: <= {job_limit_s - WORKING_MARGIN_S}s ({job_limit_s}s limit - {WORKING_MARGIN_S}s margin)\n"
        f"  actual:   {worst_case:.2f}s = {max(planned):.2f}s planned + {FIXED_OVERHEAD_S}s overhead\n"
        f"  plan:     {shard_total} shards of {', '.join(f'{s:.2f}s' for s in planned)}"
    )
